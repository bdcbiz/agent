"""Exercise the guarded worker with local receipt storage and no network or Docker."""

import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent.bench import Bench
from agent.exceptions import AgentException
from agent.inplace_receipt import ReceiptRefused


class GuardedSourceIntegrationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = {"app": "portal", "hash": "a" * 40, "url": "ssh://git@github.com/org/portal.git"}
        self.request = {
            "version": 3,
            "update_id": "b" * 32,
            "issued_at": int(time.time()),
            "sites": ["site.example"],
            "mounts": [],
            "image": "candidate",
            "previous_image": "previous",
        }
        route = {"url": self.app["url"], "branch": "main", "identity": "portal_key"}
        self.config = {
            "benches_directory": directory.name,
            "guarded_inplace_sources": {"schools": {"portal": route}},
            "guarded_optimize_frontend": True,
        }
        bench = self.bench = Bench.__new__(Bench)
        bench.server = SimpleNamespace(config=self.config, directory=directory.name)
        bench.name = "schools"
        root = Path(directory.name) / bench.name
        root.mkdir()
        self.receipt = root / ".inplace-receipts-v2" / (self.request["update_id"] + ".json")
        bench.directory = bench.sites_directory = str(root)
        self.site = Mock()
        self.site.inplace_snapshot_estimate.return_value = 1
        bench._sites = Mock(return_value={"site.example": self.site})
        bench._guarded_runtime = Mock(return_value={"container_id": "c" * 64, "started_at": "now"})
        bench._guarded_backup_targets = Mock(return_value={"site.example": "db"})
        bench._guarded_maintenance = Mock(return_value={"site.example": True})
        bench._verify_guarded_start = Mock()
        bench.prepare_inplace_baseline = Mock(return_value={"site.example": {"backup": "digest"}})
        # Exercise the real phase planner and checkout without starting an RQ job.
        bench.pull_app_changes = lambda apps: Bench.pull_app_changes.__wrapped__(bench, apps)
        bench.docker_execute = Mock(side_effect=self.checkout)
        bench.set_git_remote = Mock()
        bench.setup_requirements = Mock()
        bench.migrate_sites = Mock()
        bench.rebuild = Mock()
        bench.commit_container_changes = Mock()
        bench.restart = Mock()
        self.commands = []
        self.head = "d" * 40
        self.tip = self.app["hash"]
        self.changed = "frontend/package.json"
        transport = patch("agent.inplace_sources._git", side_effect=self.transport)
        self.git = transport.start()
        self.addCleanup(transport.stop)

    def checkout(self, command, *, subdir):
        self.assertEqual(subdir, "apps/portal")
        self.commands.append(command)
        if command == "git rev-parse HEAD":
            return {"output": self.head}
        if command.startswith("git diff"):
            self.assertIn("--no-renames", command)
            return {"output": self.changed}
        return {"output": ""}

    def transport(self, source, *args, **kwargs):
        self.assertEqual(source.container, "c" * 64)
        self.assertEqual(source.identity, "portal_key")
        if args[:2] == ("ls-remote", "--get-url"):
            return (source.url + "\n").encode()
        if args[0] == "ls-remote":
            self.assertFalse(self.receipt.exists())
            self.bench.prepare_inplace_baseline.assert_not_called()
            return f"{self.tip}\trefs/heads/main\n".encode()
        self.assertEqual(args[0], "fetch")
        self.assertEqual(args[-2:], (self.app["url"], self.app["hash"]))
        self.assertIn("snapshots", json.loads(self.receipt.read_text()))
        self.commands.append("scoped fetch")
        return b""

    def update(self, *apps):
        try:
            return Bench.update_inplace_guarded.__wrapped__(self.bench, self.request, list(apps))
        finally:
            self.assertNotIn("_guarded_container_id", vars(self.bench))
            self.assertNotIn("_guarded_git_sources", vars(self.bench))

    def test_enrolled_fetch_follows_sealed_baseline_and_skips_temporary_remote(self):
        self.assertEqual(self.update(self.app), {"guarded_outcome": "awaiting_verification"})
        self.assertEqual(self.git.call_count, 4)
        self.bench.set_git_remote.assert_not_called()
        self.assertEqual(self.commands[-3], "scoped fetch")
        self.assertEqual(self.commands[-1], "git checkout --no-overwrite-ignore " + self.app["hash"])
        self.bench.setup_requirements.assert_called_once_with(True, False)
        self.bench.rebuild.assert_called_once_with(apps=["portal"], is_inplace=True)
        self.bench.migrate_sites.assert_not_called()
        self.assertNotIn("portal_key", self.receipt.read_text())

    def test_unenrolled_bench_preserves_legacy_fetch_and_migration(self):
        self.config["guarded_inplace_sources"] = {"other": {}}
        del self.config["guarded_optimize_frontend"]
        self.update(self.app)
        self.git.assert_not_called()
        self.bench.set_git_remote.assert_called_once_with("portal", self.app["url"], "inplace")
        self.assertIn("git fetch --depth 1 inplace " + self.app["hash"], self.commands)
        self.assertIn("git remote remove inplace", self.commands)
        self.bench.migrate_sites.assert_called_once_with(self.request["sites"])

    def test_duplicate_apps_refused_before_inspection_even_if_revisions_differ(self):
        with self.assertRaises(AgentException) as caught:
            self.update(self.app, {**self.app, "hash": self.head})
        self.assertEqual(caught.exception.data["guarded_outcome"], "refused")
        self.assertIn("Duplicate", caught.exception.data["output"])
        self.bench._guarded_runtime.assert_not_called()
        self.git.assert_not_called()
        self.assertFalse(self.receipt.exists())

    def test_branch_mismatch_refuses_before_baseline_and_mutation(self):
        self.tip = "e" * 40
        with self.assertRaises(AgentException) as caught:
            self.update(self.app)
        self.assertEqual(caught.exception.data["guarded_outcome"], "refused")
        self.assertFalse(self.receipt.exists())
        self.bench.prepare_inplace_baseline.assert_not_called()
        self.site._enable_maintenance_mode.assert_not_called()
        self.bench.set_git_remote.assert_not_called()
        self.bench.commit_container_changes.assert_not_called()

    def test_policy_removal_after_preflight_cannot_force_fallback(self):
        def baseline(*args):
            self.config.pop("guarded_inplace_sources")
            return {"site.example": {"backup": "digest"}}

        self.bench.prepare_inplace_baseline.side_effect = baseline
        with self.assertRaises(ReceiptRefused):
            self.update(self.app)
        self.bench.set_git_remote.assert_not_called()
        self.bench.commit_container_changes.assert_not_called()
        self.assertEqual(json.loads(self.receipt.read_text())["phase"], "failed")

    def test_unchanged_app_never_reads_source(self):
        self.head = self.app["hash"]
        self.update(self.app)
        self.assertEqual(self.commands, ["git rev-parse HEAD"])
        self.git.assert_not_called()
        self.bench.prepare_inplace_baseline.assert_not_called()


class GuardedPolicyEndpointTests(unittest.TestCase):
    def test_server_api_neither_discloses_nor_replaces_local_guard_policy(self):
        from agent.web import application

        private = {
            "guarded_app_manifest_dir": "/private/cache",
            "guarded_inplace_sources": {"schools": {"portal": {"identity": "portal_key"}}},
            "guarded_optimize_frontend": True,
        }
        server = Mock(config={**private, "workers": 2})
        with patch.dict(application.config, {"DEBUG": True}), patch("agent.web.Server", return_value=server):
            client = application.test_client()
            self.assertEqual(client.get("/server/get-config").get_json(), {"workers": 2})
            changes = {key: None for key in private}
            response = client.post("/server/update-config", json={**changes, "workers": 4})
            self.assertEqual(response.status_code, 200)
            server.update_config.assert_called_once_with({"workers": 4})
