import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from agent.bench import Bench
from agent.inplace_receipt import ReceiptRefused


class GuardedCheckoutTests(unittest.TestCase):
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


class GuardedStepTests(unittest.TestCase):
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


class GuardedReceiptLifecycleTests(unittest.TestCase):
    def setUp(self):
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
        with self.assertRaisesRegex(ReceiptRefused, "reconciliation"):
            self.store.ensure_unreserved()
        with self.assertRaisesRegex(ReceiptRefused, "no successful release"):
            self.store.finalize(self.request, Mock(), Mock())
