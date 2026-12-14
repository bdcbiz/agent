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
