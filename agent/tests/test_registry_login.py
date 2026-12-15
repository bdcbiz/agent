import io
import os
import shlex
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from agent.exceptions import AgentException
from agent.server import Server

PASSWORD = "synthetic registry pass 'quoted' $value"
REGISTRY = {"username": "fixture-user", "password": PASSWORD, "url": "registry.example.invalid"}


class TestRegistryLogin(unittest.TestCase):
    def run_login(self, failure):
        with tempfile.TemporaryDirectory() as tmp:
            docker = Path(tmp) / "docker"
            expected_argv = ["login", "--username", "fixture-user", "--password-stdin", "--", REGISTRY["url"]]
            command = (
                "import sys\n"
                f"assert sys.argv[1:] == {expected_argv!r}\n"
                f"assert sys.stdin.buffer.read() == {(PASSWORD + chr(10)).encode()!r}\n"
                "print('child stdout:', file=sys.stdout)\n"
                "print('child stderr:', file=sys.stderr)\n"
                f"print({PASSWORD!r}, file=sys.stderr)\n"
                f"sys.exit({int(failure)})"
            )
            docker.write_text(
                f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -c {shlex.quote(command)} "$@"\n'
            )
            docker.chmod(0o700)
            server = Server.__new__(Server)
            server.directory = tmp
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.dict(os.environ, PATH=os.pathsep.join([tmp, os.environ["PATH"]])), redirect_stdout(
                stdout
            ), redirect_stderr(stderr):
                if failure:
                    with self.assertRaises(AgentException) as caught:
                        server.docker_login(REGISTRY)
                    self.assertEqual(caught.exception.data["command"], "docker login --password-stdin")
                    self.assertNotIn(PASSWORD, str(caught.exception))
                    self.assertTrue(caught.exception.__suppress_context__)
                else:
                    server.docker_login(REGISTRY)
            self.assertEqual((stdout.getvalue(), stderr.getvalue()), ("", ""))

    def test_new_bench_login_uses_stdin(self):
        self.run_login(False)

    def test_new_bench_login_failure_omits_child_output(self):
        self.run_login(True)
