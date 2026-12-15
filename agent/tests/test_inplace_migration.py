import json
import subprocess
import tempfile
import unittest
from enum import Enum
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, PropertyMock, patch

from agent.bench import Bench, get_should_run_update_phase
from agent.inplace_migration import _pending_patches, _sync_changes, is_sync_path

APP = "almadrasa_portal"
APPS_ROOT = Path("/bench/apps")
POLICY_AND_UI = [
    "almadrasa_portal/api/academic_writes.py",
    "almadrasa_portal/api/capability_policy.json",
    "frontend/src/lib/capability-policy.json",
    "frontend/src/main.tsx",
]
DOCTYPE_CHANGE = (
    "almadrasa_portal/almadrasa_portal/doctype/almadrasa_salary_advance_plan/"
    "almadrasa_salary_advance_plan.json"
)


class MigrationInputTests(unittest.TestCase):
    def setUp(self):
        self.frappe = Mock(
            get_module_list=Mock(return_value=["Almadrasa Portal"]),
            scrub=lambda name: name.lower().replace(" ", "_"),
        )
        self.frappe.get_app_path.return_value = str(APPS_ROOT / APP / APP)
        self.sync = SimpleNamespace(
            IMPORTABLE_DOCTYPES=[("core", "doctype"), ("core", "report"), ("desk", "workspace")]
        )

    def test_job_8127_policy_json_does_not_request_migration(self):
        diff = {APP: POLICY_AND_UI}
        self.assertFalse(_sync_changes(self.frappe, self.sync, diff, APPS_ROOT, False))
        self.assertTrue(get_should_run_update_phase(diff)["rebuild_frontend"])

    def test_real_portal_salary_advance_doctype_requests_migration(self):
        self.assertTrue(_sync_changes(self.frappe, self.sync, {APP: [DOCTYPE_CHANGE]}, APPS_ROOT, False))
        # No file need exist in the new tree when an old DocType was deleted.
        self.assertFalse((APPS_ROOT / APP / DOCTYPE_CHANGE).exists())

    def test_document_types_come_from_the_bench(self):
        path = f"{APP}/{APP}/form_tour/intro/intro.json"
        self.assertFalse(_sync_changes(self.frappe, self.sync, {APP: [path]}, APPS_ROOT, False))
        self.sync.IMPORTABLE_DOCTYPES.append(("desk", "form_tour"))
        self.assertTrue(_sync_changes(self.frappe, self.sync, {APP: [path]}, APPS_ROOT, False))

    def test_framework_sync_path_shapes(self):
        modules = {"portal"}
        kinds = {"doctype", "report", "web_form", "print_format", "workspace", "page"}
        cases = [
            ("hooks.py", True),
            ("patches.txt", True),
            ("modules.txt", True),
            ("fixtures/role.json", True),
            ("fixtures/archive/role.json", False),
            ("portal/custom/employee.json", True),
            ("portal/portal_dashboard/overview/overview.json", True),
            ("portal/doctype/student/config.json", False),
            ("other/doctype/student/student.json", False),
            ("portal/config/policy.json", False),
        ]
        cases += [(f"portal/{kind}/example/example.json", True) for kind in kinds]
        for path, expected in cases:
            with self.subTest(path=path):
                self.assertEqual(is_sync_path(path, modules, kinds), expected)

    def test_module_customization_must_opt_in_to_sync(self):
        with tempfile.TemporaryDirectory() as directory:
            apps_root = Path(directory).resolve()
            package = apps_root / APP / APP
            self.frappe.get_app_path.return_value = str(package)
            customization = package / APP / "custom" / "employee.json"
            customization.parent.mkdir(parents=True)
            diff = {APP: [str(customization.relative_to(apps_root / APP))]}
            customization.write_text('{"sync_on_migrate": false}')
            self.assertFalse(_sync_changes(self.frappe, self.sync, diff, apps_root, False))
            customization.write_text('{"sync_on_migrate": true}')
            self.assertTrue(_sync_changes(self.frappe, self.sync, diff, apps_root, False))

    def test_pending_even_when_a_patch_was_previously_skipped(self):
        class Phase(Enum):
            pre_model_sync = "pre"
            post_model_sync = "post"

        handler = Mock(PatchType=Phase)
        handler.get_all_patches.side_effect = lambda patch_type: [patch_type.value]
        self.frappe.get_all.return_value = ["pre"]
        self.assertTrue(_pending_patches(self.frappe, handler))
        self.frappe.get_all.assert_called_once_with("Patch Log", filters={"skipped": 0}, pluck="patch")
        self.frappe.get_all.return_value = ["pre", "post"]
        self.assertFalse(_pending_patches(self.frappe, handler))


class GuardedPhaseTests(unittest.TestCase):
    def test_ambiguous_probe_output_and_timeouts_fall_back_to_migrate(self):
        bench = Mock(spec=Bench)
        with patch("agent.bench.subprocess.run") as run:
            for output, expected in [('"clean"', False), ('"pending_patches"', True), ("", True)]:
                run.return_value.stdout = output
                self.assertEqual(
                    Bench._guarded_migration_required(bench, "container", ["site"], {}), expected
                )
                self.assertEqual(json.loads(run.call_args.kwargs["input"])["sites"], ["site"])
            run.side_effect = subprocess.TimeoutExpired("docker", 60)
            self.assertTrue(Bench._guarded_migration_required(bench, "container", ["site"], {}))

    def test_guarded_phase_order_including_no_checkout_with_pending_patches(self):
        sites = ["one.test", "two.test"]
        request = {"sites": sites, "image": "next", "update_id": "id"}
        receipt = {"runtime": {"container_id": "container", "started_at": "start"}}
        cases = [
            (["almadrasa_portal/api/teachers.py", "almadrasa_portal/www/portal.py"], False, False),
            (["frontend/src/main.tsx"], False, True),
            (POLICY_AND_UI, False, True),
            ([DOCTYPE_CHANGE], True, False),
            ([], True, False),
        ]
        for files, migrate, build in cases:
            with self.subTest(files=files, migrate=migrate, build=build):
                bench = Mock(spec=Bench)
                type(bench).sites = PropertyMock(return_value=dict.fromkeys(sites, Mock()))
                bench._apply_guarded_changes.side_effect = partial(Bench._apply_guarded_changes, bench)
                bench._guarded_migration_required.return_value = migrate
                bench._guarded_maintenance.return_value = dict.fromkeys(sites, True)
                bench.pull_app_changes.return_value = {"diff": {APP: files}}
                ledger = Mock()
                bench.attach_mock(ledger, "ledger")
                apps = [{"app": APP}] if files else []
                Bench._perform_guarded_update(bench, request, apps, ledger, receipt)
                calls = [call[0] for call in bench.mock_calls]
                self.assertEqual("migrate_sites" in calls, migrate)
                self.assertEqual("rebuild" in calls, build)
                if migrate:
                    self.assertLess(calls.index("ledger.seal"), calls.index("migrate_sites"))
                self.assertLess(calls.index("ledger.seal"), calls.index("commit_container_changes"))
                self.assertLess(calls.index("commit_container_changes"), calls.index("restart"))
