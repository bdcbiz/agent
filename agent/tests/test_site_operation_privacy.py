"""Opaque native Site operation facades; synthetic values and owned files only."""

import ast
import contextlib
import importlib.util
import io
import json
import os
import shlex
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("site_operation_store", ROOT / "registry_credentials.py")
STORE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STORE)
SECRET = "SYNTHETIC_SITE_OPERATION_PASSWORD"
ROUTES = (
    ("bench.py", "new_site", "_new_site_job", "site-new", "New Site", "high"),
    (
        "bench.py",
        "new_site_from_backup",
        "_new_site_from_backup_job",
        "site-new-backup",
        "New Site from Backup",
        "high",
    ),
    ("site.py", "restore_job", "_restore_site_job", "site-restore", "Restore Site", "default"),
    ("site.py", "backup_job", "_backup_site_job", "site-backup", "Backup Site", "backup"),
)


def subject(filename, names):
    methods = [
        n
        for n in ast.walk(ast.parse((ROOT / filename).read_text()))
        if isinstance(n, ast.FunctionDef) and n.name in names
    ]

    def job(label, priority):
        def decorate(function):
            def enqueue(instance, *args, **kwargs):
                if instance.fail_queue:
                    raise RuntimeError(SECRET)
                instance.queued = (label, priority, args, kwargs)
                return 71

            enqueue.worker = function
            return enqueue

        return decorate

    tree = ast.Module(
        body=[ast.ClassDef(name="Subject", bases=[], keywords=[], body=methods, decorator_list=[])],
        type_ignores=[],
    )
    ast.fix_missing_locations(tree)
    namespace = {
        "RegistryCredentialStore": STORE.RegistryCredentialStore,
        "RegistryCredentialError": STORE.RegistryCredentialError,
        "private_initialization_execution": getattr(STORE, "private_initialization_execution", None),
        "job": job,
        "json": json,
        "re": __import__("re"),
        "os": os,
        "Site": Mock(),
        "step": lambda label: lambda function: function,
        "shlex": shlex,
        "_PRIVATE_SITE_CLI_RUNNER": "STATIC_SYNTHETIC_CLI_RUNNER",
    }
    exec(compile(tree, str(ROOT / filename), "exec"), namespace)
    return namespace["Subject"]


class TestSiteOperationPrivacy(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def prepare(self, route):
        filename, public, worker, _purpose, _label, _priority = route
        obj = subject(filename, {public, worker})()
        obj.fail_queue = False
        obj.name = "synthetic-bench" if filename == "bench.py" else "synthetic.invalid"
        obj.server = Mock(directory=str(self.root))
        obj.bench = subject("bench.py", {"_restore_site_job", "_backup_site_job"})()
        obj.bench.fail_queue = False
        obj.bench.server = Mock(directory=str(self.root))
        obj.bench.name = "synthetic-bench"
        obj.bench.server.directory = str(self.root)
        kwargs = {
            "new_site": dict(
                name="synthetic.invalid",
                config={"url": SECRET},
                apps=["frappe"],
                mariadb_root_password=SECRET,
                admin_password=SECRET,
                create_user={"password": SECRET},
            ),
            "new_site_from_backup": dict(
                name="synthetic.invalid",
                default_config={"url": SECRET},
                apps=["frappe"],
                mariadb_root_password=SECRET,
                admin_password=SECRET,
                site_config=json.dumps({"encryption_key": SECRET}),
                database=SECRET,
                public=SECRET,
                private=SECRET,
                skip_failing_patches=False,
            ),
            "restore_job": dict(
                apps=["frappe"],
                mariadb_root_password=SECRET,
                admin_password=SECRET,
                database=SECRET,
                public=SECRET,
                private=SECRET,
                sanitized_config_content={"encryption_key": SECRET},
                skip_failing_patches=False,
            ),
            "backup_job": dict(
                with_files=True,
                offsite={"auth": {"SECRET_KEY": SECRET}},
                keep_files_locally_after_offsite_backup=True,
                stream=False,
            ),
        }[public]
        return obj, kwargs

    @staticmethod
    def queue_subject(obj, route):
        return obj if route[0] == "bench.py" else obj.bench

    def test_four_public_signatures_and_native_job_labels_remain(self):
        for route in ROUTES:
            with self.subTest(route=route[1]):
                obj, kwargs = self.prepare(route)
                self.assertEqual(getattr(obj, route[1])(**kwargs), 71)
                self.assertEqual(self.queue_subject(obj, route).queued[:2], route[4:])
                self.assertNotIn(SECRET, repr(self.queue_subject(obj, route).queued))
                self.assertEqual(len(self.queue_subject(obj, route).queued[2]), 2)

    def test_all_four_payloads_encrypted_snapshot_bound_and_one_use(self):
        for route in ROUTES:
            with self.subTest(route=route[1]):
                obj, kwargs = self.prepare(route)
                expected = {k: v for k, v in kwargs.items() if k != "name"}
                expected = json.loads(json.dumps(expected))
                getattr(obj, route[1])(**kwargs)
                ref = self.queue_subject(obj, route).queued[2][-1]
                self.assertNotIn(SECRET.encode(), (self.root / ".registry-job-secrets" / ref).read_bytes())
                binding = {"bench": "synthetic-bench", "site": "synthetic.invalid"}
                store = STORE.RegistryCredentialStore(self.root)
                self.assertEqual(store.consume_auth(route[3], binding, ref), expected)
                with self.assertRaises(STORE.RegistryCredentialError):
                    store.consume_auth(route[3], binding, ref)

    def test_cross_bench_and_other_purpose_cannot_claim_any_reference(self):
        for route in ROUTES:
            with self.subTest(route=route[1]):
                obj, kwargs = self.prepare(route)
                getattr(obj, route[1])(**kwargs)
                ref = self.queue_subject(obj, route).queued[2][-1]
                store = STORE.RegistryCredentialStore(self.root)
                with self.assertRaises(STORE.RegistryCredentialError):
                    store.consume_auth(route[3], {"bench": "other", "site": "synthetic.invalid"}, ref)
                with self.assertRaises(STORE.RegistryCredentialError):
                    store.consume_auth(
                        "registry-push", {"bench": "synthetic-bench", "site": "synthetic.invalid"}, ref
                    )
                store.consume_auth(route[3], {"bench": "synthetic-bench", "site": "synthetic.invalid"}, ref)

    def test_four_queue_failures_remove_unused_envelopes_and_suppress_exception(self):
        for route in ROUTES:
            with self.subTest(route=route[1]):
                obj, kwargs = self.prepare(route)
                obj.fail_queue = True
                obj.bench.fail_queue = True
                with self.assertRaises(STORE.RegistryCredentialError) as caught:
                    getattr(obj, route[1])(**kwargs)
                self.assertNotIn(SECRET, str(caught.exception))
                self.assertEqual(list((self.root / ".registry-job-secrets").glob("*.enc")), [])

    def test_cleanup_failure_cannot_bypass_safe_queue_error(self):
        for route in ROUTES:
            with self.subTest(route=route[1]):
                obj, kwargs = self.prepare(route)
                obj.fail_queue = True
                obj.bench.fail_queue = True
                cleanup_error = patch.object(
                    STORE.RegistryCredentialStore, "discard", side_effect=RuntimeError(SECRET)
                )
                with cleanup_error, self.assertRaises(STORE.RegistryCredentialError) as caught:
                    getattr(obj, route[1])(**kwargs)
                self.assertNotIn(SECRET, str(caught.exception))
                self.assertTrue(caught.exception.__suppress_context__)

    def app_result(self, output, available=None):
        obj = subject("site.py", {"initialization_app_result"})()
        obj.bench_execute = Mock(return_value={"output": output})

        class NativeBenchMetadata:
            @property
            def apps(self):
                raise AssertionError("Restore validation must not construct native App")

        obj.bench = NativeBenchMetadata()
        obj.bench.directory = str(self.root)
        obj.bench.apps_file = str(self.root / "apps.txt")
        available = available or {"frappe": object(), "erpnext": object()}
        (self.root / "apps.txt").write_text("\n".join(available))
        return obj.initialization_app_result()

    def test_native_restore_callback_gets_only_verified_app_names(self):
        self.assertEqual(
            self.app_result("frappe 16.0.0 version\nerpnext 16.0.0 branch\n"), {"output": "frappe\nerpnext"}
        )

    def test_reflected_unknown_output_cannot_become_app_identity(self):
        with self.assertRaises(STORE.RegistryCredentialError):
            self.app_result(SECRET)

    def test_duplicate_empty_and_invalid_app_results_fail_closed(self):
        for output in ("", "frappe\nfrappe", "https://synthetic.invalid/path", "--option"):
            with self.subTest(output=output), self.assertRaises(STORE.RegistryCredentialError):
                self.app_result(output)

    def test_streaming_metadata_diagnostic_is_private_only_in_scope(self):
        tree = ast.parse((ROOT / "site.py").read_text())
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_backup_diagnostic")
        module = ast.Module(body=[node], type_ignores=[])
        namespace = {"initialization_execution_is_private": STORE.initialization_execution_is_private}
        exec(compile(module, str(ROOT / "site.py"), "exec"), namespace)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), STORE.private_initialization_execution("Backup Site"):
            namespace["_backup_diagnostic"](SECRET)
        self.assertNotIn(SECRET, output.getvalue())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            namespace["_backup_diagnostic"]("SYNTHETIC_UNRELATED_DIAGNOSTIC")
        self.assertIn("SYNTHETIC_UNRELATED_DIAGNOSTIC", output.getvalue())

    def test_existing_site_password_is_not_on_the_queued_receiver(self):
        for route in ROUTES[2:]:
            obj, kwargs = self.prepare(route)
            obj.password = "SYNTHETIC_EXISTING_SITE_PASSWORD"
            getattr(obj, route[1])(**kwargs)
            queued_receiver = self.queue_subject(obj, route)
            self.assertIs(queued_receiver, obj.bench)
            self.assertNotIn("password", vars(queued_receiver))
            self.assertNotIn(obj.password, repr(vars(queued_receiver)))
            node = next(
                n
                for n in ast.walk(ast.parse((ROOT / "bench.py").read_text()))
                if isinstance(n, ast.FunctionDef) and n.name == route[2]
            )
            call = node.body[0].body[-1].value
            self.assertEqual(call.func.value.func.id, "Site")
            self.assertEqual(call.func.value.args[0].id, "name")

    def test_restore_callback_does_not_publish_unneeded_tool_columns(self):
        self.assertEqual(self.app_result("frappe " + SECRET), {"output": "frappe"})

    def test_private_cli_transport_has_no_password_in_operating_system_arguments(self):
        obj = subject("bench.py", {"_site_cli_execute"})()
        obj.docker_execute = Mock(return_value={"output": "synthetic native result"})
        payload = {"operation": "set-admin-password", "name": "synthetic.invalid", "admin_password": SECRET}
        obj._site_cli_execute(payload)
        args, kwargs = obj.docker_execute.call_args
        self.assertNotIn(SECRET, args[0])
        self.assertEqual(json.loads(kwargs["input"]), payload)
        self.assertIn("/home/frappe/frappe-bench/env/bin/python -B -c", args[0])

    def test_allowlisted_runner_calls_native_frappe_group_in_process(self):
        tree = ast.parse((ROOT / "bench.py").read_text())
        node = next(
            n
            for n in tree.body
            if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "_PRIVATE_SITE_CLI_RUNNER" for t in n.targets)
        )
        program = ast.literal_eval(node.value)
        module = types.ModuleType("frappe.utils.bench_helper")
        group = Mock()
        module.get_app_group = Mock(return_value=group)
        payload = dict(
            name="synthetic.invalid",
            database_user="synthetic_user",
            database_password=SECRET,
            admin_password=SECRET,
            database_name="synthetic_db",
            database_file="synthetic.sql.gz",
            public_file="synthetic-public.tar",
            private_file="synthetic-private.tar",
        )
        for operation in ("new-site", "restore", "set-admin-password"):
            with self.subTest(operation=operation):
                group.reset_mock()
                with patch.dict("sys.modules", {"frappe.utils.bench_helper": module}), patch(
                    "sys.stdin", io.StringIO(json.dumps(dict(payload, operation=operation)))
                ), patch("os.chdir"):
                    exec(compile(program, "static-private-site-cli", "exec"), {})
                self.assertIn(SECRET, group.main.call_args.kwargs["args"])
                self.assertEqual(group.main.call_args.kwargs["prog_name"], "bench")
                module.get_app_group.assert_called_with("frappe")
        group.reset_mock()
        with patch.dict("sys.modules", {"frappe.utils.bench_helper": module}), patch(
            "sys.stdin", io.StringIO(json.dumps(dict(payload, operation="arbitrary-command")))
        ), patch("os.chdir"), self.assertRaises(SystemExit):
            exec(compile(program, "static-private-site-cli", "exec"), {})
        group.main.assert_not_called()

    def test_native_limited_database_user_cleanup_on_cli_failure(self):
        obj = subject("bench.py", {"bench_new_site"})()
        obj.create_mariadb_user = Mock(return_value=("synthetic_db", "synthetic_user", SECRET))
        obj._site_cli_execute = Mock(side_effect=RuntimeError("synthetic failure"))
        obj.drop_mariadb_user = Mock()
        with self.assertRaises(RuntimeError):
            obj.bench_new_site("synthetic.invalid", "SYNTHETIC_ROOT", SECRET)
        obj.drop_mariadb_user.assert_called_once_with("synthetic.invalid", "SYNTHETIC_ROOT", "synthetic_db")
        self.assertEqual(obj._site_cli_execute.call_args.args[0]["database_password"], SECRET)

    def test_worker_scope_precedes_consume_and_all_native_calls(self):
        for _filename, _, worker, purpose, label, _ in ROUTES:
            node = next(
                n
                for n in ast.walk(ast.parse((ROOT / "bench.py").read_text()))
                if isinstance(n, ast.FunctionDef) and n.name == worker
            )
            self.assertIsInstance(node.body[0], ast.With)
            scope = node.body[0].items[0].context_expr
            self.assertEqual(scope.func.id, "private_initialization_execution")
            self.assertEqual(scope.args[0].value, label)
            self.assertIn(purpose, ast.unparse(node.body[0].body[0]))


if __name__ == "__main__":
    unittest.main()
