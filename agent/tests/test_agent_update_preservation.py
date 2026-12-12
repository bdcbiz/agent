"""Preserved native update guards and credential-safe version metadata."""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

from agent.builder import ValidationManager, parse_version_spec
from agent.local_patches import LocalPatchesWouldBeLost, guard_update

SENTINEL = "SYNTHETIC_UPSTREAM_PASSWORD_NEVER_LOG"


class TestNativeUpdatePreservation(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git = shutil.which("git")
        subprocess.run([self.git, "init", "-q", str(self.repo)], check=True, capture_output=True)
        tree = ast.parse((Path(__file__).parents[1] / "server.py").read_text())
        server = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Server")
        methods = [
            n
            for n in server.body
            if isinstance(n, ast.FunctionDef) and n.name in {"_upstream_url", "_redact_url_credentials"}
        ]
        cls = ast.ClassDef(name="Subject", bases=[], keywords=[], body=methods, decorator_list=[])
        namespace = {
            "os": os,
            "subprocess": subprocess,
            "unquote": unquote,
            "urlsplit": urlsplit,
            "urlunsplit": urlunsplit,
        }
        exec(
            compile(
                ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[])),
                "native-version-subject",
                "exec",
            ),
            namespace,
        )
        self.subject = namespace["Subject"]()
        self.subject.execute = lambda *args, **kwargs: self.fail("Raw URL must not pass through Base logs")

    def configure(self, *args):
        return subprocess.run(
            [self.git, "-C", str(self.repo), *args], check=True, text=True, capture_output=True
        ).stdout

    def test_version_url_never_logs_credentials_and_missing_remote_is_safe(self):
        self.assertEqual(self.subject._upstream_url(self.repo), "")
        self.configure(
            "remote", "add", "upstream", f"https://user:{SENTINEL}@source.invalid/repo?token={SENTINEL}"
        )
        self.assertEqual(self.subject._upstream_url(self.repo), "https://source.invalid/repo")
        self.assertEqual(self.subject._redact_url_credentials("https://user:secret@host.invalid/secret"), "")

    def test_local_patch_guard_refuses_and_preserves_exact_head(self):
        self.configure("config", "user.name", "Synthetic Test")
        self.configure("config", "user.email", "synthetic@example.invalid")
        (self.repo / "synthetic.txt").write_text("synthetic")
        self.configure("add", ".")
        self.configure("commit", "-qm", "synthetic native patch")
        before = self.configure("rev-parse", "HEAD")
        with self.assertRaises(LocalPatchesWouldBeLost):
            guard_update(str(self.repo), str(self.root))
        self.assertEqual(self.configure("rev-parse", "HEAD"), before)
        self.assertTrue((self.root / "repo-local-patches.bundle").is_file())


class TestPreservedERPVersionParser(unittest.TestCase):
    def test_python_pep440_and_rejected_python_version(self):
        self.assertTrue(ValidationManager.check_version("3.12.3", ">=3.10,<3.15"))
        self.assertFalse(ValidationManager.check_version("3.15.0", ">=3.10,<3.15"))
        self.assertEqual(type(parse_version_spec(">=3.10,<3.15")).__name__, "SimpleSpec")

    def test_node_npm_alternatives_and_rejected_node_version(self):
        requirement = "^20.19.0 || >=22.12.0"
        self.assertTrue(ValidationManager.check_version("20.19.0", requirement))
        self.assertTrue(ValidationManager.check_version("22.12.0", requirement))
        self.assertFalse(ValidationManager.check_version("21.0.0", requirement))
        self.assertEqual(type(parse_version_spec(requirement)).__name__, "NpmSpec")


if __name__ == "__main__":
    unittest.main()
