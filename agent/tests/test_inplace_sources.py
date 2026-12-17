import subprocess
import traceback
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from agent.inplace_receipt import ReceiptRefused
from agent.inplace_sources import fetch_source, preflight_sources


class GitSourceTests(unittest.TestCase):
    def setUp(self):
        self.portal = {"app": "portal", "url": "ssh://git@github.com/org/Portal.git", "hash": "a" * 40}
        self.bridge = {"app": "bridge", "url": "ssh://git@github.com/org/bridge.git", "hash": "b" * 40}
        self.routes = {
            app["app"]: {"url": app["url"], "branch": "main", "identity": "key_" + app["app"]}
            for app in [self.portal, self.bridge]
        }
        self.policies = {"bench-1": self.routes}
        self.bench = SimpleNamespace(
            name="bench-1",
            server=SimpleNamespace(config={"guarded_inplace_sources": self.policies}),
            _guarded_container_id="c" * 64,
        )
        self.heads = {
            app["url"]: f"{app['hash']}\trefs/heads/main\n".encode() for app in [self.portal, self.bridge]
        }
        patcher = patch("agent.inplace_sources.subprocess.run", side_effect=self.git)
        self.run = patcher.start()
        self.addCleanup(patcher.stop)

    def git(self, command, **kwargs):
        self.assertEqual(command[:3], ["docker", "exec", "-w"])
        self.assertEqual(command[4], self.bench._guarded_container_id)
        self.assertEqual(command[5:7], ["env", "-i"])
        self.assertIn("GIT_ALLOW_PROTOCOL=ssh", command)
        self.assertIn("GIT_CONFIG_NOSYSTEM=1", command)
        self.assertTrue(kwargs["check"])
        self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        self.assertGreater(kwargs["timeout"], 0)
        args = command[command.index("git") + 1 :]
        if args[:2] == ["ls-remote", "--get-url"]:
            output = f"{args[2]}\n".encode()
        elif args[:3] == ["ls-remote", "--exit-code", "--refs"]:
            output = self.heads[args[3]]
        elif args[0] == "fetch":
            output = b""
        else:
            self.fail(f"Unexpected command: {args}")
        return SimpleNamespace(stdout=output)

    def test_preflight_only_reads_then_fetches_exact_sha_in_same_container_and_identity(self):
        preflight_sources(self.bench, [self.portal, self.bridge])
        self.assertEqual(self.run.call_count, 4)
        for app in (self.portal, self.bridge):
            self.assertTrue(fetch_source(self.bench, app))
        self.assertEqual(self.run.call_count, 8)
        for index, app in enumerate((self.portal, self.bridge)):
            read = self.run.call_args_list[index * 2 + 1].args[0]
            fetch = self.run.call_args_list[index * 2 + 5].args[0]
            self.assertEqual(read[-5:], ["ls-remote", "--exit-code", "--refs", app["url"], "refs/heads/main"])
            self.assertEqual(fetch[-2:], [app["url"], app["hash"]])
            self.assertIn("--no-recurse-submodules", fetch)
            self.assertIn("fetch", fetch)
            self.assertTrue(read[3].endswith("/apps/" + app["app"]))
            self.assertEqual(read[: read.index("timeout")], fetch[: fetch.index("timeout")])
            ssh = next(arg for arg in read if arg.startswith("GIT_SSH_COMMAND="))
            self.assertIn("/config/inplace-git/key_" + app["app"], ssh)
            self.assertIn("StrictHostKeyChecking=yes", ssh)
            self.assertIn("IdentitiesOnly=yes", ssh)
            self.assertIn("IdentityAgent=none", ssh)
            self.assertIn("UpdateHostKeys=no", ssh)

    def test_unenrolled_or_unconfigured_benches_keep_existing_fetch(self):
        self.bench.name = "other"
        for config in (self.bench.server.config, {}):
            self.bench.server.config = config
            preflight_sources(self.bench, [self.portal])
            self.assertFalse(fetch_source(self.bench, self.portal))
        self.run.assert_not_called()

    def test_enrolled_bench_refuses_missing_duplicate_and_misdirected_sources(self):
        for app in (
            {**self.portal, "app": "unknown"},
            {**self.portal, "url": self.bridge["url"]},
            {**self.portal, "url": self.portal["url"].lower()},
            {**self.portal, "url": "https://private@example.invalid/Portal.git"},
            {**self.portal, "app": "../app"},
            {**self.portal, "hash": "main"},
            self.bridge,
        ):
            with self.subTest(app=app), self.assertRaises(ReceiptRefused):
                preflight_sources(self.bench, [self.bridge, app])
        self.run.assert_not_called()

    def test_invalid_configuration_fails_closed(self):
        original = self.routes["portal"]
        for change in (
            {"url": "ssh://git@github.com.example.invalid/org/Portal.git"},
            {"branch": "main*"},
            {"branch": "main/../other"},
            {"identity": "../private"},
            {"identity": "key_bridge"},
            {"identity": "known_hosts"},
            {"identity": "key -F other"},
            {"extra": "unrecognized"},
        ):
            self.routes["portal"] = {**self.routes["portal"], **change}
            app = {**self.portal, "url": self.routes["portal"]["url"]}
            with self.subTest(change=change), self.assertRaises(ReceiptRefused):
                preflight_sources(self.bench, [app])
            self.routes["portal"] = original
        self.run.assert_not_called()

    def test_wrong_sha_ref_empty_or_multiple_heads_invalidate_entire_preflight(self):
        expected = self.heads[self.bridge["url"]]
        for reply in (b"", expected * 2, expected.replace(b"main", b"next"), expected.replace(b"b", b"a")):
            self.heads[self.bridge["url"]] = reply
            with self.subTest(reply=reply), self.assertRaisesRegex(ReceiptRefused, "bridge"):
                preflight_sources(self.bench, [self.portal, self.bridge])
            with self.assertRaises(ReceiptRefused):
                fetch_source(self.bench, self.portal)

    def test_refuses_git_url_rewrites_before_read_and_fetch(self):
        preflight_sources(self.bench, [self.portal])
        self.run.side_effect = None
        self.run.return_value = SimpleNamespace(stdout=b"ssh://git@github.com/org/other.git\n")
        with self.assertRaisesRegex(ReceiptRefused, "redirected"):
            fetch_source(self.bench, self.portal)
        with self.assertRaisesRegex(ReceiptRefused, "redirected"):
            preflight_sources(self.bench, [self.portal])
        self.assertEqual(self.run.call_count, 4)

    def test_fetch_refuses_absent_or_stale_preflight(self):
        with self.assertRaises(ReceiptRefused):
            fetch_source(self.bench, self.portal)
        preflight_sources(self.bench, [self.portal])
        with self.assertRaises(ReceiptRefused):
            fetch_source(self.bench, {**self.portal, "hash": "f" * 40})
        self.routes["portal"]["identity"] = "other"
        with self.assertRaises(ReceiptRefused):
            fetch_source(self.bench, self.portal)
        self.policies.clear()
        with self.assertRaises(ReceiptRefused):
            fetch_source(self.bench, self.portal)
        self.assertEqual(self.run.call_count, 2)

    def test_branch_unavailable_is_distinct_from_ssh_failure(self):
        self.run.side_effect = [
            SimpleNamespace(stdout=f"{self.bridge['url']}\n".encode()),
            subprocess.CalledProcessError(2, ["git", "ls-remote"]),
        ]
        with self.assertRaisesRegex(ReceiptRefused, "branch was not found for bridge"):
            preflight_sources(self.bench, [self.bridge])

    def test_same_policy_cannot_transfer_approval_to_another_bench_or_container(self):
        preflight_sources(self.bench, [self.portal])
        self.bench.name = "bench-2"
        self.policies["bench-2"] = self.routes
        with self.assertRaises(ReceiptRefused):
            fetch_source(self.bench, self.portal)
        self.bench.name = "bench-1"
        self.bench._guarded_container_id = "d" * 64
        with self.assertRaises(ReceiptRefused):
            fetch_source(self.bench, self.portal)
        self.assertEqual(self.run.call_count, 2)

    def test_ssh_failure_or_timeout_exposes_only_safe_diagnostic(self):
        for failure in (
            subprocess.CalledProcessError(128, ["secret-command"], output=b"secret output"),
            subprocess.TimeoutExpired("secret-command", 30),
            OSError("secret output"),
        ):
            self.run.side_effect = failure
            try:
                preflight_sources(self.bench, [self.bridge])
            except ReceiptRefused as exc:
                self.assertIn("bridge", str(exc))
                self.assertNotIn("secret", traceback.format_exc())
            else:
                self.fail("Git failure did not refuse preflight")
