"""Synthetic credential transport checks; real local Git, no sites or network."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("git_auth_subject", Path(__file__).parents[1] / "git_auth.py")
SUBJECT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUBJECT)
STORE_SPEC = importlib.util.spec_from_file_location(
    "git_auth_store_subject", Path(__file__).parents[1] / "registry_credentials.py"
)
STORE = importlib.util.module_from_spec(STORE_SPEC)
STORE_SPEC.loader.exec_module(STORE)
PASSWORD = "SYNTHETIC_GIT_PASSWORD_NEVER_LOG"
REV = "1" * 40
APP = {"app": "synthetic_app", "url": f"https://user:{PASSWORD}@source.invalid/repo", "hash": REV}


class TestGitBoundary(unittest.TestCase):
    def test_canonical_immutable_image_digest_is_preserved_in_binding(self):
        image = "registry.invalid:5443/synthetic/repository@sha256:" + "a" * 64
        binding = SUBJECT.job_binding("synthetic-bench", ["synthetic.invalid"], image, [])
        self.assertEqual(binding["image"], image)
        invalid = [
            "user@registry.invalid/repository",
            "https://" + image,
            image.replace("@", "@user@"),
            image[:-1],
            image + "?token=x",
            image.replace("sha256:", "sha512:"),
            image.replace("a" * 64, "A" * 64),
        ]
        for value in invalid:
            with self.subTest(image=value), self.assertRaises(SUBJECT.GitAuthError):
                SUBJECT.job_binding("synthetic-bench", ["synthetic.invalid"], value, [])

    def test_metadata_split_without_mutating_request(self):
        clean, auth = SUBJECT.prepare_apps([APP])
        self.assertEqual(clean, [{"app": "synthetic_app", "url": "https://source.invalid/repo", "hash": REV}])
        self.assertEqual(auth["synthetic_app"]["password"], PASSWORD)
        self.assertNotIn(PASSWORD, json.dumps(clean))
        self.assertIn(PASSWORD, APP["url"])

    def test_reject_unsafe_metadata_without_echo(self):
        for changes in (
            {"app": "../outside"},
            {"hash": "HEAD"},
            {"url": APP["url"] + "?token=x"},
            {"url": "ssh://user:secret@source.invalid/repo"},
            {"source": APP["url"]},
            {"url": APP["url"] + "/" + PASSWORD},
            {"extra": PASSWORD},
        ):
            with self.subTest(keys=list(changes)), self.assertRaises(SUBJECT.GitAuthError) as result:
                SUBJECT.prepare_apps([dict(APP, **changes)])
            self.assertNotIn(PASSWORD, str(result.exception))

    def test_decodes_credentials_only_in_private_payload(self):
        clean, auth = SUBJECT.prepare_apps(
            [dict(APP, url="https://user:encoded%40password@source.invalid/repo")]
        )
        self.assertEqual(auth["synthetic_app"]["password"], "encoded@password")
        self.assertNotIn("password", json.dumps(clean))

    def test_subprocess_failure_timeout_and_invalid_bytes_are_safe(self):
        bench = SimpleNamespace(
            name="synthetic-bench", directory="/tmp", bench_config={"single_container": True}
        )
        failures = [
            subprocess.TimeoutExpired([PASSWORD], 1, output=PASSWORD),
            OSError(PASSWORD),
            UnicodeDecodeError("utf8", PASSWORD.encode(), 0, 1, PASSWORD),
        ]
        for error in failures:
            with patch.object(SUBJECT.subprocess, "run", side_effect=error):
                with self.assertRaises(SUBJECT.GitAuthError) as result:
                    SUBJECT.pull_in_container(bench, [], {"password": PASSWORD})
                self.assertNotIn(PASSWORD, str(result.exception))

    def test_native_argv_and_failure_output_do_not_contain_credentials(self):
        bench = SimpleNamespace(
            name="synthetic-bench", directory="/tmp", bench_config={"single_container": True}
        )
        clean, auth = SUBJECT.prepare_apps([APP])
        with patch.object(
            SUBJECT.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout=PASSWORD)
        ) as run, self.assertRaises(SUBJECT.GitAuthError):
            SUBJECT.pull_in_container(bench, clean, auth)
        self.assertNotIn(PASSWORD, json.dumps(run.call_args.args))
        self.assertIn(PASSWORD, run.call_args.kwargs["input"])


class TestSourceBoundFacade(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        tree = ast.parse((Path(__file__).parents[1] / "bench.py").read_text())
        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Bench")
        method = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "update_inplace")
        self.assertEqual(method.decorator_list, [])
        module = ast.Module(body=[method], type_ignores=[])
        namespace = dict(vars(SUBJECT))
        namespace["RegistryCredentialStore"] = STORE.RegistryCredentialStore
        namespace["BenchUpdateApp"] = dict
        namespace["AgentException"] = RuntimeError
        exec(compile(ast.fix_missing_locations(module), "source-bound-bench-facade", "exec"), namespace)
        self.facade = namespace["update_inplace"]
        self.recorded = []
        self.bench = SimpleNamespace(name="synthetic-bench", server=SimpleNamespace(directory=self.root))
        self.bench._update_inplace_job = lambda *args: self.recorded.append(args) or "synthetic-job"

    def test_encrypted_reference_only_is_queued_with_exact_scope(self):
        self.assertEqual(
            self.facade(self.bench, ["synthetic.invalid"], "registry.invalid/image:review", [APP]),
            "synthetic-job",
        )
        sites, image, apps, reference = self.recorded[0]
        self.assertNotIn(PASSWORD, json.dumps(self.recorded))
        self.assertNotIn(PASSWORD, repr(self.bench))
        store = STORE.RegistryCredentialStore(self.root)
        self.assertNotIn(PASSWORD.encode(), (store.directory / reference).read_bytes())
        auth = store.consume_auth(
            "bench-inplace", SUBJECT.job_binding(self.bench.name, sites, image, apps), reference
        )
        self.assertEqual(auth["synthetic_app"]["password"], PASSWORD)

    def test_queue_failure_discards_reference_without_exposing_credentials(self):
        def denied(*args):
            raise RuntimeError("synthetic queue failure")

        self.bench._update_inplace_job = denied
        with self.assertRaises(RuntimeError):
            self.facade(self.bench, ["synthetic.invalid"], "registry.invalid/image:review", [APP])
        self.assertEqual(list(STORE.RegistryCredentialStore(self.root).directory.glob("*.enc")), [])

    def test_immutable_digest_scope_cannot_be_changed_when_consuming(self):
        image = "registry.invalid/synthetic/image@sha256:" + "a" * 64
        self.facade(self.bench, ["synthetic.invalid"], image, [APP])
        sites, _, apps, reference = self.recorded[0]
        store = STORE.RegistryCredentialStore(self.root)
        changed = image[:-1] + "b"
        with self.assertRaises(STORE.RegistryCredentialError):
            store.consume_auth(
                "bench-inplace", SUBJECT.job_binding(self.bench.name, sites, changed, apps), reference
            )
        result = store.consume_auth(
            "bench-inplace", SUBJECT.job_binding(self.bench.name, sites, image, apps), reference
        )
        self.assertEqual(result["synthetic_app"]["password"], PASSWORD)


class TestRealGitRunner(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.apps = self.root / "apps"
        self.apps.mkdir()
        self.repo = self.apps / "synthetic_app"
        self.repo.mkdir()
        self.temp = self.root / "temporary-auth"
        self.temp.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.real_git = shutil.which("git")
        self.git("init", "-q")
        self.git("config", "user.name", "Synthetic Test")
        self.git("config", "user.email", "synthetic@example.invalid")
        (self.repo / "synthetic.txt").write_text("one")
        self.git("add", ".")
        self.git("commit", "-qm", "synthetic one")
        self.old = self.git("rev-parse", "HEAD").strip()
        (self.repo / "synthetic.txt").write_text("two")
        self.git("commit", "-qam", "synthetic two")
        self.new = self.git("rev-parse", "HEAD").strip()
        self.git("checkout", "-q", self.old)
        self.git("remote", "add", "origin", APP["url"])
        (self.repo / ".git" / "FETCH_HEAD").write_text(APP["url"])

    def git(self, *args):
        return subprocess.run(
            [self.real_git, "-C", str(self.repo), *args], check=True, capture_output=True, text=True
        ).stdout

    def execute(self, mode="success", revision=None):
        # Synthetic local transport only: actual git operations remain native.
        # The facade/runner under test is unchanged except owned fixture paths.
        wrapper = self.bin / "git"
        wrapper.write_text(
            "#!/usr/bin/env python3\n"
            + "import json, os, subprocess, sys, time\n"
            + f"real={self.real_git!r}; mode={mode!r}; repo={str(self.repo)!r}\n"
            + "args=sys.argv[1:]\n"
            + f"assert {PASSWORD!r} not in json.dumps(args)\n"
            + "if 'fetch' in args:\n"
            + " ask=os.environ['GIT_ASKPASS']\n"
            + " user=subprocess.check_output([ask,'Username for https://source.invalid']).decode().strip()\n"
            + " password=subprocess.check_output([ask,'Password for https://source.invalid']).decode().strip()\n"
            + f" assert user=='user' and password=={PASSWORD!r}\n"
            + " assert password not in json.dumps(args)\n"
            + " if mode=='failure':\n"
            + "  print(password, file=sys.stderr); sys.exit(1)\n"
            + " if mode=='timeout': time.sleep(30)\n"
            + " # Target already exists in this real fixture repository.\n"
            + " sys.exit(0)\n"
            + "os.execv(real,[real,*args])\n"
        )
        wrapper.chmod(0o700)
        code = SUBJECT.CONTAINER_PROGRAM.replace(
            'pathlib.Path("/home/frappe/frappe-bench/apps")', f"pathlib.Path({str(self.apps)!r})"
        ).replace('dir="/tmp"', f"dir={str(self.temp)!r}")
        if mode == "timeout":
            code = code.replace(
                "min(120, DEADLINE - time.monotonic())", "min(0.2, DEADLINE - time.monotonic())"
            )
        clean, auth = SUBJECT.prepare_apps([dict(APP, hash=revision or self.new)])
        return subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", code],
            input=json.dumps({"apps": clean, "credentials": auth}),
            text=True,
            capture_output=True,
            env=dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"]),
            timeout=15,
        )

    def test_success_auth_via_private_askpass_and_metadata_cleanup(self):
        result = self.execute()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(json.loads(result.stdout)["diff"], {"synthetic_app": ["synthetic.txt"]})
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), self.new)
        self.assertEqual(self.git("remote", "get-url", "origin").strip(), "https://source.invalid/repo")
        self.assertFalse((self.repo / ".git" / "FETCH_HEAD").exists())
        self.assertEqual(list(self.temp.iterdir()), [])
        self.assertNotIn(PASSWORD, result.stdout + result.stderr)

    def test_nonzero_and_timeout_do_not_leak_and_clean_transient_secrets(self):
        for mode in ("failure", "timeout"):
            with self.subTest(mode=mode):
                result = self.execute(mode)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout), {"ok": False, "stage": "fetch"})
                self.assertNotIn(PASSWORD, result.stdout + result.stderr)
                self.assertEqual(list(self.temp.iterdir()), [])
                self.assertEqual(self.git("rev-parse", "HEAD").strip(), self.old)

    def test_same_revision_still_sanitizes_historical_credentials(self):
        result = self.execute(revision=self.old)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["diff"], {})
        self.assertNotIn(PASSWORD, (self.repo / ".git" / "config").read_text())
        self.assertFalse((self.repo / ".git" / "FETCH_HEAD").exists())

    def test_historical_clone_url_reflog_is_sanitized_without_changing_git_identity(self):
        reflog = self.repo / ".git" / "logs" / "HEAD"
        original = reflog.read_text()
        reflog.write_text(
            original + f"{self.old} {self.old} Synthetic <synthetic@example.invalid> "
            f"1 +0000\tclone: from {APP['url']}\n"
        )
        result = self.execute(revision=self.old)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertNotIn(PASSWORD, reflog.read_text())
        self.assertIn("clone: from https://source.invalid/repo", reflog.read_text())
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), self.old)

    def test_worktree_config_and_unexpected_token_metadata_block(self):
        for name in ("config.worktree", "description"):
            with self.subTest(name=name):
                target = self.repo / ".git" / name
                original = target.read_bytes() if target.exists() else None
                target.write_text(APP["url"])
                result = self.execute(revision=self.old)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout)["stage"], "metadata")
                self.assertNotIn(PASSWORD, result.stdout + result.stderr)
                if original is None:
                    target.unlink()
                else:
                    target.write_bytes(original)

    def test_non_target_app_metadata_is_never_changed(self):
        other = self.apps / "synthetic_other"
        shutil.copytree(self.repo, other)
        config = other / ".git" / "config"
        fetch = other / ".git" / "FETCH_HEAD"
        before = (config.read_bytes(), fetch.read_bytes())
        result = self.execute(revision=self.old)
        self.assertEqual(result.returncode, 1)
        self.assertEqual((config.read_bytes(), fetch.read_bytes()), before)
        self.assertNotIn(PASSWORD, result.stdout + result.stderr)

    def test_unsupported_local_credential_config_blocks_checkpoint(self):
        self.git("config", "credential.helper", "store")
        result = self.execute()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["stage"], "metadata")
        self.assertNotIn(PASSWORD, result.stdout + result.stderr)

    def test_historical_query_auth_is_rejected_without_echo(self):
        self.git("remote", "set-url", "origin", "https://source.invalid/repo?token=" + PASSWORD)
        result = self.execute(revision=self.old)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["stage"], "metadata")
        self.assertNotIn(PASSWORD, result.stdout + result.stderr)

    def test_symlink_fetch_head_is_not_followed(self):
        target = self.root / "preserve.txt"
        target.write_text("preserve")
        fetch = self.repo / ".git" / "FETCH_HEAD"
        fetch.unlink()
        fetch.symlink_to(target)
        result = self.execute()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(target.read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
