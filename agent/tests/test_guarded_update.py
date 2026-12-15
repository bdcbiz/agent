import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, PropertyMock, patch

from peewee import SqliteDatabase

from agent.bench import Bench
from agent.inplace_receipt import ReceiptRefused, ReceiptStore
from agent.job import JobModel, StepModel


class GuardedRuntimeTestCase(unittest.TestCase):
    def setUp(self):
        # These tests supply their own bench executor. The pre-lock mount
        # audit has a separate suite with no audit bypass.
        audit = patch("agent.inplace_receipt.audit_receipt_mounts")
        audit.start()
        self.addCleanup(audit.stop)


class LegacyCommitBaselineTests(GuardedRuntimeTestCase):
    container = "9d92d39c85181e19eb3287c2bbb3c3d7f5108a6d73bae9e89157075fb608c603"
    reference_container = "a" * 64
    startup = "sha256:c2c39fb20925d8dce79c0130cd9c9897756158972f41d0cebbae1ddff89e05b6"
    committed = "sha256:7837e85bc88c7ec552db71d9f264b2aa85f819d78c0bd47895a574213238116b"
    previous = "registry.example.invalid/fixture/bench:synthetic-inplace-51"
    started_at = "2026-11-30T13:19:57.993105557Z"
    created = "2026-12-14T15:24:19.101234567Z"
    sites = tuple(f"site-{index}.example.invalid" for index in range(6))

    def setUp(self):
        super().setUp()
        database = SqliteDatabase(":memory:")
        binding = database.bind_ctx([JobModel, StepModel])
        binding.__enter__()
        self.addCleanup(binding.__exit__, None, None, None)
        self.addCleanup(database.close)
        database.create_tables([JobModel, StepModel])
        self.job = JobModel.create(
            id=8064, name="Update Bench In Place", status="Success", agent_job_id="legacy-fixture"
        )
        self.bench = Bench.__new__(Bench)
        self.bench.name = "bench-legacy-fixture"
        self.bench.directory = "/fixtures/benches/bench-legacy-fixture"
        self.bench.server = Mock(config={})
        self.data = {
            "directory": self.bench.directory,
            "command": f"docker commit {self.container[:12]} {self.previous}",
            "output": self.committed,
            "returncode": 0,
        }
        self.step = self.add_commit(self.data)
        self.identity = {
            "container_id": self.container,
            "startup_image_id": self.startup,
            "committed_image_id": self.committed,
        }
        self.payload = {
            "version": 3,
            "update_id": "b" * 32,
            "issued_at": 0,
            "sites": list(self.sites),
            "previous_image": self.previous,
            "image": self.previous[:-2] + "52",
            "mounts": [],
        }
        self.config = {"single_container": True, "docker_image": self.previous}
        self.live = [self.container, self.startup, True, self.started_at, []]
        self.commit_metadata = [self.startup, ["base", "commit"], self.created]
        self.base_layers = ["base"]
        self.tag_id = self.committed
        self.next_tag_id = None
        self.recorded_container_id = self.container
        self.live_content = self.committed_content = b"previous app content"
        self.app_symlink = "/home/frappe/frappe-bench/apps/revision.py"
        self.next_live = None
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch("agent.inplace_receipt.time.time", return_value=0))
        stack.enter_context(
            patch.object(Bench, "bench_config", new_callable=PropertyMock, return_value=self.config)
        )
        stack.enter_context(
            patch.object(Bench, "sites", new_callable=PropertyMock, return_value=dict.fromkeys(self.sites))
        )
        stack.enter_context(patch.object(self.bench, "_verify_guarded_mounts"))
        stack.enter_context(
            patch.object(self.bench, "_guarded_maintenance", return_value=dict.fromkeys(self.sites, False))
        )
        self.legacy = stack.enter_context(
            patch.object(self.bench, "_verified_legacy_commit", wraps=self.bench._verified_legacy_commit)
        )
        self.docker = stack.enter_context(patch("agent.bench.subprocess.run", side_effect=self.run_docker))

    def add_commit(self, data):
        return StepModel.create(
            name="Commit Container Changes",
            job=self.job,
            status="Success",
            data=json.dumps(data),
            start="2026-12-14 15:24:18",
        )

    def inspect_container(self, args):
        ref = args[-1]
        if ref == self.bench.name:
            result = self.live
            if self.next_live is not None:
                self.live, self.next_live = self.next_live, None
            return result
        if ref == self.reference_container:
            return []
        if args[-2] == "{{json .HostConfig.Tmpfs}}":
            return {}
        self.assertEqual(ref, self.container[:12])
        return self.recorded_container_id

    def inspect_image(self, ref):
        if ref == self.previous:
            result = self.tag_id
            if self.next_tag_id is not None:
                self.tag_id, self.next_tag_id = self.next_tag_id, None
            return result
        return {self.committed: self.commit_metadata, self.startup: self.base_layers}[ref]

    def run_docker(self, args, **kwargs):
        docker = tuple(args[1:3])
        if docker == ("container", "inspect"):
            result = self.inspect_container(args)
        elif docker == ("image", "inspect"):
            result = self.inspect_image(args[-1])
        elif args[1] == "create":
            self.assertIn(args[-2], (self.startup, self.committed))
            self.assertIn("--read-only", args)
            return Mock(stdout=self.reference_container + "\n")
        elif args[1] == "cp":
            container, path = args[2].split(":", 1)
            self.assertTrue(path.endswith("/apps"))
            content = {
                self.container: self.live_content,
                self.reference_container: self.committed_content,
            }[container]
            with tarfile.open(fileobj=kwargs["stdout"], mode="w") as archive:
                root = tarfile.TarInfo("apps")
                root.type = tarfile.DIRTYPE
                archive.addfile(root)
                member = tarfile.TarInfo("apps/revision.py")
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
                symlink = tarfile.TarInfo("apps/internal-link")
                symlink.type = tarfile.SYMTYPE
                symlink.linkname = self.app_symlink
                archive.addfile(symlink)
            return Mock()
        elif args[1] == "exec" and args[2] == "--user":
            container = args[args.index("/usr/bin/find") - 1]
            content = self.live_content if container == self.container else self.committed_content
            return Mock(stdout=f"revision.py\0{0}.0000000000\0{len(content)}\0".encode())
        elif args[1] in ("exec", "start", "rm"):
            return Mock()
        else:
            self.fail(f"Unexpected Docker command: {args}")
        return Mock(stdout=json.dumps(result))

    def test_incident_shape_records_legacy_baseline_in_new_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            ledger = ReceiptStore(directory)
            with ledger.update(self.payload, lambda: self.bench._guarded_runtime(self.payload)) as receipt:
                runtime = receipt["runtime"]
                self.assertEqual(
                    runtime["legacy_commit"],
                    {**self.identity, "agent_job_id": 8064, "commit_step_id": self.step.id},
                )
                self.assertEqual(runtime["started_at"], self.started_at)
                self.assertRegex(runtime["app_tree_sha256"], r"^[a-f0-9]{64}$")
                self.assertEqual(runtime["maintenance"], dict.fromkeys(self.sites, False))

    def test_app_copy_timeout_is_applied_to_both_trees(self):
        for settings, expected in (
            ({}, 1500),
            ({"guarded_app_copy_timeout_seconds": 1650}, 1650),
            ({"guarded_app_copy_timeout_seconds": 1800}, 1800),
        ):
            with self.subTest(settings=settings):
                self.bench.server.config = settings
                self.docker.reset_mock()
                runtime = self.bench._guarded_runtime(self.payload)

                self.assertRegex(runtime["app_tree_sha256"], r"^[a-f0-9]{64}$")
                copies = [call for call in self.docker.call_args_list if call.args[0][1] == "cp"]
                self.assertEqual(
                    [(call.args[0][2].split(":")[0], call.kwargs["timeout"]) for call in copies],
                    [(self.reference_container, expected), (self.container, expected)],
                )

    def test_invalid_app_copy_timeout_refuses_before_copying(self):
        for value in (None, True, "1500", 1500.5, 0, -1, 1801):
            with self.subTest(value=value):
                self.bench.server.config = {"guarded_app_copy_timeout_seconds": value}
                self.docker.reset_mock()
                with self.assertRaisesRegex(ReceiptRefused, "guarded_app_copy_timeout_seconds"):
                    self.bench._guarded_runtime(self.payload)
                self.assertFalse(
                    any(call.args[0][1] in {"create", "cp"} for call in self.docker.call_args_list)
                )

    def test_either_app_copy_timeout_refuses_partial_archive_and_removes_reference(self):
        self.bench.server.config = {"guarded_app_copy_timeout_seconds": 1650}
        for container in (self.reference_container, self.container):
            with self.subTest(container=container), tempfile.TemporaryDirectory() as directory:

                def timed_out(args, container=container, **kwargs):
                    result = self.run_docker(args, **kwargs)
                    if args[1] == "cp" and args[2].split(":")[0] == container:
                        # Even a valid-looking archive does not count if Docker timed out.
                        raise subprocess.TimeoutExpired(args, kwargs["timeout"])
                    return result

                self.docker.reset_mock()
                self.docker.side_effect = timed_out
                ledger = ReceiptStore(directory)
                with self.assertRaisesRegex(ReceiptRefused, "copy exceeded 1650 seconds"), ledger.update(
                    self.payload, lambda: self.bench._guarded_runtime(self.payload)
                ):
                    self.fail("A timed-out copy unlocked the update")
                self.assertFalse(any(Path(directory).rglob(self.payload["update_id"] + ".json")))
                (created,) = [
                    call.args[0] for call in self.docker.call_args_list if call.args[0][1] == "create"
                ]
                self.assertEqual(self.docker.call_args.args[0], ["docker", "rm", "-f", "-v", created[3]])

    def test_selects_exact_record_regardless_of_insert_order(self):
        self.add_commit({**self.data, "directory": self.bench.directory + "-other"})
        self.add_commit(
            {**self.data, "command": f"docker commit {self.container[:12]} {self.payload['image']}"}
        )
        self.add_commit({**self.data, "output": self.startup})
        runtime = self.bench._guarded_runtime(self.payload)
        self.assertEqual(runtime["legacy_commit"]["commit_step_id"], self.step.id)

    def test_refuses_missing_or_ambiguous_exact_record(self):
        self.add_commit(self.data)
        with self.assertRaises(ReceiptRefused):
            self.bench._guarded_runtime(self.payload)
        StepModel.delete().execute()
        self.add_commit({**self.data, "output": self.startup})
        with self.assertRaises(ReceiptRefused):
            self.bench._guarded_runtime(self.payload)

    def test_refuses_when_recorded_docker_operand_does_not_resolve_to_full_identity(self):
        self.recorded_container_id = "a" * 64
        with self.assertRaises(ReceiptRefused):
            self.bench._guarded_runtime(self.payload)

    def test_refuses_changed_parent_layers_or_tag(self):
        for attribute, value in (
            ("commit_metadata", ["another-parent", ["base", "commit"], self.created]),
            ("base_layers", ["another-base"]),
            ("next_tag_id", self.startup),
        ):
            with self.subTest(attribute=attribute), patch.object(self, attribute, value), self.assertRaises(
                ReceiptRefused
            ):
                self.bench._guarded_runtime(self.payload)

    def test_refuses_same_container_restarted_after_commit(self):
        self.live[3] = "2026-12-14T15:25:00.000000000Z"
        with self.assertRaisesRegex(ReceiptRefused, "current container start"):
            self.bench._guarded_runtime(self.payload)

    def test_accepts_mount_order_change_during_verification(self):
        sites = {"Destination": "/sites", "Source": "/host/sites", "Type": "bind", "Mode": "rw", "RW": True}
        logs = {"Destination": "/logs", "Source": "/host/logs", "Type": "bind", "Mode": "rw", "RW": True}
        self.live[4] = [sites, logs]
        self.next_live = [*self.live[:4], [logs, sites]]
        runtime = self.bench._guarded_runtime(self.payload)
        self.assertEqual(runtime["mounts"], [logs, sites])

    def test_refuses_real_mount_change_during_verification(self):
        sites = {"Destination": "/sites", "Source": "/host/sites", "Type": "bind", "Mode": "rw", "RW": True}
        self.live[4] = [sites]
        self.next_live = [*self.live[:4], [{**sites, "Mode": "ro", "RW": False}]]
        with self.assertRaisesRegex(ReceiptRefused, "changed during verification"):
            self.bench._guarded_runtime(self.payload)

    def test_refuses_restart_during_verification(self):
        self.next_live = [*self.live]
        self.next_live[3] = "2026-12-14T15:25:00.000000000Z"
        with self.assertRaisesRegex(ReceiptRefused, "changed during verification"):
            self.bench._guarded_runtime(self.payload)

    def test_refuses_changed_apps_including_failed_update_before_commit(self):
        failed_job = JobModel.create(name="Update Bench In Place", status="Failure")
        for edit in (b"manual file edit", b"failed checkout left a new revision"):
            with self.subTest(edit=edit), tempfile.TemporaryDirectory() as directory:
                self.live_content = edit
                ledger = ReceiptStore(directory)
                with self.assertRaisesRegex(ReceiptRefused, "Running app files differ"), ledger.update(
                    self.payload, lambda: self.bench._guarded_runtime(self.payload)
                ):
                    self.fail("Mutation was unlocked without a verified app tree")
                self.assertFalse(any(Path(directory).rglob(self.payload["update_id"] + ".json")))
        self.assertFalse(StepModel.select().where(StepModel.job == failed_job).exists())

    def test_refuses_symlinks_to_unverified_app_content(self):
        for link in ("../sites/link", "/home/frappe/frappe-bench/sites/link"):
            self.app_symlink = link
            with self.subTest(link=link), self.assertRaisesRegex(ReceiptRefused, "symlink may escape"):
                self.bench._guarded_runtime(self.payload)

    def test_startup_digest_still_requires_matching_app_files(self):
        self.tag_id = self.startup
        self.bench._guarded_runtime(self.payload)
        self.live_content = b"failed update from the original image"
        with self.assertRaisesRegex(ReceiptRefused, "Running app files differ"):
            self.bench._guarded_runtime(self.payload)
        self.legacy.assert_not_called()

    def test_matching_recent_receipt_proves_content_without_legacy_lookup(self):
        for identity in (self.identity, {**self.identity, "started_at": self.started_at}):
            with self.subTest(identity=identity):
                self.config["guarded_inplace_commit"] = identity
                runtime = self.bench._guarded_runtime(self.payload)
                self.assertNotIn("legacy_commit", runtime)
                self.assertRegex(runtime["app_tree_sha256"], r"^[a-f0-9]{64}$")
        self.legacy.assert_not_called()

    def test_release_rechecks_start_without_repeating_app_tree_comparison(self):
        self.config["guarded_inplace_commit"] = self.identity
        site_objects = {name: Mock() for name in self.sites}
        with tempfile.TemporaryDirectory() as directory, patch.object(
            Bench, "sites", new_callable=PropertyMock, return_value=site_objects
        ):
            self.bench.directory = directory
            self.bench.server = Mock(
                directory=directory, config={"benches_directory": str(Path(directory).parent)}
            )
            ledger = ReceiptStore(directory)
            with ledger.update(self.payload, lambda: self.bench._guarded_runtime(self.payload)) as receipt:
                self.assertIn("app_tree_sha256", receipt["runtime"])

            with patch("agent.bench.verify_app_content") as proof:
                self.live[3] = "2026-12-01T13:19:57.993105557Z"
                with self.assertRaisesRegex(ReceiptRefused, "container changed before verification"):
                    self.bench.finalize_guarded_update(self.payload)
                for site in site_objects.values():
                    site._disable_maintenance_mode.assert_not_called()
                self.live[3] = self.started_at
                result = self.bench.finalize_guarded_update(self.payload)
                self.assertEqual(result["outcome"], "released")
                for site in site_objects.values():
                    site._disable_maintenance_mode.assert_called_once_with()
                proof.assert_not_called()

    def test_conflicting_recent_receipt_does_not_fall_back_to_legacy(self):
        for conflict in (
            {**self.identity, "committed_image_id": self.startup},
            {**self.identity, "started_at": self.created},
        ):
            with self.subTest(conflict=conflict):
                self.config["guarded_inplace_commit"] = conflict
                with self.assertRaisesRegex(ReceiptRefused, "does not match the running image"):
                    self.bench._guarded_runtime(self.payload)
        self.legacy.assert_not_called()


class GuardedCheckoutTests(GuardedRuntimeTestCase):
    def test_checkout_preserves_local_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)

            def git(*args):
                return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

            git("init", "-q")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            tracked = repo / "tracked.txt"
            tracked.write_text("original")
            git("add", "tracked.txt")
            git("commit", "-qm", "original")
            previous = git("rev-parse", "HEAD")
            tracked.write_text("candidate")
            git("commit", "-qam", "candidate")
            candidate = git("rev-parse", "HEAD")
            git("checkout", "-q", previous)

            bench = Mock(spec=Bench)
            bench.docker_execute.side_effect = lambda command, **_: {"output": git(*command.split()[1:])}
            tracked.write_text("local tracked edit")
            untracked = repo / "local.txt"
            untracked.write_text("local untracked file")
            app = {"app": "fixture", "hash": candidate, "url": str(repo)}

            with self.assertRaisesRegex(ReceiptRefused, "local app changes"):
                Bench._pull_app_change(bench, app)

            bench.set_git_remote.assert_not_called()
            self.assertEqual(previous, git("rev-parse", "HEAD"))
            self.assertEqual("local tracked edit", tracked.read_text())
            self.assertEqual("local untracked file", untracked.read_text())


class GuardedStepTests(GuardedRuntimeTestCase):
    def test_preflight_records_live_checkpoints_and_final_duration(self):
        database = SqliteDatabase(":memory:")
        self.addCleanup(database.close)
        with database.bind_ctx([JobModel, StepModel]):
            database.create_tables([JobModel, StepModel])
            job = JobModel.create(name="Update Bench In Place", status="Running")
            bench = Bench.__new__(Bench)
            bench.server = Mock(job_record=Mock(model=job), step_record=None)
            runtime = {"container_id": "pinned"}

            def inspect(request, *, cache_directory, progress):
                progress("Checking live application files")
                row = StepModel.get()
                self.assertEqual(row.name, "Guarded Preflight")
                self.assertEqual(row.status, "Running")
                self.assertIn("Checking live application files", json.loads(row.data)["output"])
                return runtime

            with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                stack.enter_context(patch.object(bench, "_guarded_runtime", side_effect=inspect))
                stack.enter_context(patch.object(bench, "_guarded_maintenance"))
                stack.enter_context(patch.object(bench, "_guarded_backup_targets", return_value={}))
                stack.enter_context(patch.object(Bench, "sites", new_callable=PropertyMock, return_value={}))
                bench.sites_directory = directory
                verified = {}
                bench._guarded_preflight({"sites": []}, [], Path(directory), verified)

            row = StepModel.get()
            self.assertEqual(row.status, "Success")
            self.assertIsNotNone(row.duration)
            self.assertIn("Guarded preflight complete", json.loads(row.data)["output"])
            self.assertEqual(verified, {**runtime, "changed_apps": []})

    def test_nested_step_restores_the_parent_record(self):
        from unittest.mock import patch

        from agent.job import step

        class Fixture:
            step_record = None
            job_record = Mock()

            @step("Parent")
            def parent(self):
                self.child()
                return "complete"

            @step("Child")
            def child(self):
                return "ready"

        parent, child = Mock(), Mock()
        fixture = Fixture()
        with patch("agent.job.Step", side_effect=[parent, child]):
            self.assertEqual("complete", fixture.parent())

        parent.start.assert_called_once_with("Parent", fixture.job_record.model.id)
        child.start.assert_called_once_with("Child", fixture.job_record.model.id)
        parent.success.assert_called_once_with("complete")
        child.success.assert_called_once_with("ready")
        self.assertIsNone(fixture.step_record)


class GuardedReceiptLifecycleTests(GuardedRuntimeTestCase):
    def setUp(self):
        super().setUp()
        import time
        import uuid

        from agent.inplace_receipt import ReceiptStore

        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.store = ReceiptStore(self.scratch.name)
        self.request = {
            "version": 3,
            "update_id": uuid.uuid4().hex,
            "issued_at": int(time.time()),
            "sites": ["a.invalid", "b.invalid"],
            "previous_image": "image-old",
            "image": "image-new",
            "mounts": [],
        }
        self.original = {"a.invalid": False, "b.invalid": True}

    def test_success_keeps_reservation_until_verified_release(self):
        from agent.inplace_receipt import hold_competing_benches

        transaction = self.store.update(self.request, lambda: {"maintenance": self.original})

        def competing():
            return hold_competing_benches([self.scratch.name])

        locked = self.assertRaisesRegex(ReceiptRefused, "holds the lock")
        with transaction, locked, competing():
            self.fail("Concurrent writer ran")
        reserved = self.assertRaisesRegex(ReceiptRefused, "requires reconciliation")
        with reserved, competing():
            self.fail("Awaiting verification did not retain ownership")

        maintenance = dict.fromkeys(self.original, True)
        release = Mock(side_effect=lambda original: maintenance.update(original))

        def verify(record):
            return maintenance.copy()

        for _ in range(2):
            self.assertEqual(
                self.store.finalize(self.request, verify, release),
                {
                    "outcome": "released",
                    "maintenance": self.original,
                },
            )
        release.assert_called_once_with(self.original)
        with hold_competing_benches([self.scratch.name]):
            self.assertEqual(maintenance, self.original)

    def test_refusal_observes_maintenance_without_releasing(self):
        release = Mock()
        evidence = self.store.finalize(self.request, lambda record: self.original, release)
        self.assertEqual(evidence, {"outcome": "refused", "maintenance": self.original})
        release.assert_not_called()

    def test_lost_handoff_reply_and_expiry_preserve_verified_evidence(self):
        from unittest.mock import patch

        files = {site: {"database.sql.gz": "digest"} for site in self.request["sites"]}
        fault = self.assertRaisesRegex(RuntimeError, "migration fault")
        with fault, self.store.update(self.request, dict) as record:
            self.store.seal(record, files)
            raise RuntimeError("migration fault")
        with patch("agent.inplace_receipt.time.time", return_value=self.request["issued_at"] + 20000):
            first = self.store.handoff(self.request, lambda sites: files)
            self.assertEqual(first, self.store.handoff(self.request, lambda sites: files))
            with self.assertRaisesRegex(ReceiptRefused, "digests changed"):
                self.store.handoff(self.request, lambda sites: {})

    def test_worker_exit_keeps_started_record_reserved(self):
        with self.assertRaises(SystemExit), self.store.update(self.request, dict):
            raise SystemExit(1)
        refused = self.assertRaisesRegex(ReceiptRefused, "reconciliation")
        with self.store.lock(), refused:
            self.store.ensure_unreserved()
        with self.assertRaisesRegex(ReceiptRefused, "no successful release"):
            self.store.finalize(self.request, Mock(), Mock())


class GuardedWriteReservationTests(GuardedRuntimeTestCase):
    def test_server_scope_and_direct_sql_wait_for_verified_release(self):
        from types import SimpleNamespace

        from agent.inplace_receipt import hold_server_scope
        from agent.server import Server
        from agent.site import Site

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "benches"
            bench_directory = root / "test-bench"
            bench_directory.mkdir(parents=True)
            server = object.__new__(Server)
            server.directory = directory
            server.benches_directory = str(root)
            server.config_file = str(Path(directory) / "config.json")
            Path(server.config_file).write_text('{"benches_directory": "' + str(root) + '"}')
            bench = SimpleNamespace(directory=str(bench_directory), server=server)
            site = SimpleNamespace(bench=bench, _run_sql_query=Mock())
            from agent.inplace_receipt import ReceiptStore, hold_server_writes

            fixture = GuardedReceiptLifecycleTests()
            fixture.setUp()
            self.addCleanup(fixture.doCleanups)
            ledger = ReceiptStore(bench.directory)
            with hold_server_scope(server), ledger.update(
                fixture.request, lambda: {"maintenance": fixture.original}
            ), self.assertRaises(ReceiptRefused), hold_server_writes(server):
                self.fail("Global writer entered an active guarded update")
            with self.assertRaises(ReceiptRefused), hold_server_writes(server):
                self.fail("Global writer entered before verification")
            for commit in (False, True):
                with self.assertRaises(ReceiptRefused):
                    Site.run_sql_query(site, "CREATE TABLE test (id int)", commit)
            site._run_sql_query.assert_not_called()
            ledger.finalize(fixture.request, lambda _: fixture.original, lambda _: None)
            with hold_server_writes(server), self.assertRaises(ReceiptRefused):
                Site.run_sql_query(site, "select 1")
            Site.run_sql_query(site, "select 1")
            site._run_sql_query.assert_called_once_with("select 1", False, False)


class GuardedStandardMountTests(GuardedRuntimeTestCase):
    def test_standard_sites_bind_must_match_host_state(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            bench = Mock(spec=Bench)
            bench._verify_guarded_binds.side_effect = Bench._verify_guarded_binds
            bench._reject_nested_site_mounts.side_effect = Bench._reject_nested_site_mounts
            bench._guarded_mount_sources.side_effect = lambda mounts: Bench._guarded_mount_sources(
                bench, mounts
            )
            mounts = []
            for name in ("sites", "logs", "config"):
                source = Path(directory) / name
                source.mkdir()
                setattr(bench, name + "_directory", str(source))
                mounts.append(
                    {
                        "Destination": "/home/frappe/frappe-bench/" + name,
                        "Type": "bind",
                        "Source": str(source),
                        "RW": True,
                    }
                )
            with patch("agent.bench.subprocess.run", return_value=Mock(returncode=0)) as probe:
                Bench._verify_guarded_mounts(bench, [], mounts, "fixture")
                self.assertEqual(3, probe.call_count)
                for invalid in ({"Source": directory}, {"Type": "volume"}, {"RW": False}):
                    with self.subTest(invalid=invalid), self.assertRaises(ReceiptRefused):
                        Bench._verify_guarded_mounts(
                            bench, [], [{**mounts[0], **invalid}, *mounts[1:]], "fixture"
                        )
                with self.assertRaises(ReceiptRefused):
                    Bench._verify_guarded_mounts(bench, [], [*mounts, mounts[0]], "fixture")
                self.assertEqual(3, probe.call_count)

    def test_nested_sites_mount_is_refused_during_preflight_and_refusal_verification(self):
        from agent.bench import CONTAINER_SITES

        bench = Mock(spec=Bench)
        bench.name = "fixture"
        bench.sites_directory = "/fixture/sites"
        bench._reject_nested_site_mounts.side_effect = Bench._reject_nested_site_mounts
        for relative in ("a.test", "a.test/site_config.json", "../sites//a.test", "common_site_config.json"):
            destination = f"{CONTAINER_SITES}/{relative}"
            primary = {"Destination": CONTAINER_SITES}
            nested = {"Destination": destination}
            bench._guarded_mount_sources.return_value = {
                CONTAINER_SITES: bench.sites_directory,
                destination: "/fixture/shadow",
            }
            inspected = Mock(returncode=0, stdout=f'true "fixture" {json.dumps([primary, nested])}')
            with self.subTest(destination=destination):
                with self.assertRaisesRegex(ReceiptRefused, "nested mount"):
                    Bench._verify_guarded_mounts(bench, [], [primary, nested], "fixture")
                refused = self.assertRaisesRegex(ReceiptRefused, "nested mount")
                with patch("agent.bench.subprocess.run", return_value=inspected), refused:
                    Bench.guarded_site_state(bench, ["a.test"])
        bench._verify_guarded_binds.assert_not_called()
        bench._guarded_maintenance.assert_not_called()

    def test_maintenance_is_read_in_container_with_site_override(self):
        bench = Mock(spec=Bench)
        bench.sites = {"a.test": None, "b.test": None}
        python_run = subprocess.run
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "common_site_config.json").write_text('{"maintenance_mode": 1}')
            for name, content in (("a.test", '{"maintenance_mode": 0}'), ("b.test", "{}")):
                (root / name).mkdir()
                (root / name / "site_config.json").write_text(content)

            (root / "frappe.py").write_text(
                """
import json
import os
from pathlib import Path
from types import SimpleNamespace

class Config(dict):
    __getattr__ = dict.__getitem__

def init(name, sites_path):
    global conf
    conf = Config(json.loads(Path("common_site_config.json").read_bytes()))
    conf.update(json.loads(Path(name, "site_config.json").read_bytes()))
    if os.environ.get("FIXTURE_DB_HOST"):
        conf["db_host"] = os.environ["FIXTURE_DB_HOST"]

def destroy():
    pass

def connect():
    pass

db = SimpleNamespace(sql=lambda query: [("fixture", "fixture-db", 3306, 1)])
"""
            )
            environment = {}

            def run_in_fixture(command, **options):
                self.assertEqual(command[:6], ["docker", "exec", "-i", "--user", "frappe", "--workdir"])
                return python_run([sys.executable, *command[9:]], cwd=root, env=environment, **options)

            with patch("agent.bench.subprocess.run", side_effect=run_in_fixture):
                self.assertEqual(
                    Bench._guarded_maintenance(bench, ["a.test", "b.test"], "fixture"),
                    {"a.test": False, "b.test": True},
                )
                sites = [Mock(name=name) for name in bench.sites]
                for name, site in zip(bench.sites, sites):
                    site.name = name
                    site.inplace_database_target.return_value = (
                        ["fixture-db", 3306, "fixture"],
                        ["fixture", "fixture-db", "3306", "1"],
                    )
                (root / "common_site_config.json").write_text(
                    '{"maintenance_mode": 1, "db_host": "fixture-db", "db_name": "fixture"}'
                )
                self.assertEqual(
                    Bench._guarded_maintenance(
                        bench, list(bench.sites), "fixture", Bench._guarded_backup_targets(sites)
                    ),
                    {"a.test": False, "b.test": True},
                )
                environment["FIXTURE_DB_HOST"] = "different-db"
                with self.assertRaisesRegex(ReceiptRefused, "backup target"):
                    Bench._guarded_maintenance(
                        bench, list(bench.sites), "fixture", Bench._guarded_backup_targets(sites)
                    )
                environment.clear()
                sites[0].inplace_database_target.return_value[1][-1] = "2"
                with self.assertRaisesRegex(ReceiptRefused, "backup target"):
                    Bench._guarded_maintenance(
                        bench, list(bench.sites), "fixture", Bench._guarded_backup_targets(sites)
                    )


class GuardedConfigEndpointTests(GuardedRuntimeTestCase):
    def test_generic_config_endpoint_leaves_root_to_reserved_operation(self):
        from agent.web import application

        server = Mock()
        with patch.dict(application.config, {"DEBUG": True}), patch("agent.web.Server", return_value=server):
            client = application.test_client()
            response = client.post("/server/update-config", json={"benches_directory": "/new/root"})
            self.assertEqual(response.status_code, 409)
            server.update_config.assert_not_called()
            self.assertEqual(client.post("/server/update-config", json={"workers": 4}).status_code, 200)
            server.update_config.assert_called_once_with({"workers": 4})
