from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from agent.base import Base
from agent.bench import _MARIADB_ROOT_RUNNER, Bench
from agent.exceptions import AgentException


class TestExecuteKeepsPasswordsOutOfJobData(unittest.TestCase):
    def setUp(self):
        self.base = Base()
        self.base.update_redis = MagicMock()

    def test_env_reaches_the_subprocess_but_not_the_recorded_command(self):
        command = ["sh", "-c", 'test "$AGENT_TEST_SECRET" = fake-secret && echo ok']
        with patch("builtins.print"):
            data = self.base.execute(command, directory="/tmp", env={"AGENT_TEST_SECRET": "fake-secret"})
        self.assertEqual(data["output"], "ok")
        self.assertEqual(data["command"], command)

    def test_failed_command_records_masked_command_and_traceback(self):
        with patch("builtins.print"), self.assertRaises(AgentException) as raised:
            self.base.execute("false --admin-password fake-admin", directory="/tmp")
        data = raised.exception.data
        self.assertEqual(data["command"], "false --admin-password ********")
        self.assertIn("--admin-password ********", data["traceback"])
        self.assertNotIn("fake-admin", data["traceback"])

    def test_logged_line_has_masked_command(self):
        with patch("builtins.print") as printed:
            self.base.execute("true --admin-password fake-admin", directory="/tmp")
        self.assertNotIn("fake-admin", "".join(str(call) for call in printed.call_args_list))


class TestContainerMariaDBRootTransport(unittest.TestCase):
    def test_password_and_sql_are_stdin_only_with_container_vantage_preserved(self):
        bench = object.__new__(Bench)
        bench.host = "synthetic-db.test"
        bench.db_port = 3307
        query = "CREATE USER 'synthetic' IDENTIFIED BY 'fake-created-password'"
        with patch.object(bench, "docker_execute", return_value={"output": "ok"}) as execute:
            self.assertEqual(bench._mariadb_root_execute(query, 'fake-root\\"\n'), {"output": "ok"})
        command = execute.call_args.args[0]
        self.assertEqual(shlex.split(command), ["python3", "-c", _MARIADB_ROOT_RUNNER])
        self.assertNotIn("fake-root", command)
        self.assertNotIn("fake-created-password", command)
        payload = json.loads(execute.call_args.kwargs["input"])
        self.assertEqual(payload["query"], query)
        self.assertEqual(payload["argv"], ["mysql", "-h", "synthetic-db.test", "-P", "3307", "-uroot"])
        self.assertEqual(payload["option_file"], '[client]\npassword="fake-root\\\\\\"\\n"\n')

    def test_runner_option_file_permissions_sql_stdin_cleanup_and_exit_code(self):
        # A synthetic client exercises the real isolated runner, with no server,
        # Docker, database, or production configuration involved.
        client = """import json, os, stat, sys
home = os.environ['HOME']
path = os.path.join(home, '.my.cnf')
with open(path) as f:
    option_file = f.read()
assert option_file == '[client]\\npassword="fake-root"\\n'
assert sys.stdin.read() == "CREATE USER 'fake' IDENTIFIED BY 'fake-new'"
assert not any('fake-root' in arg or 'fake-new' in arg for arg in sys.argv)
print(json.dumps({'home': home, 'home_mode': stat.S_IMODE(os.stat(home).st_mode),
                  'file_mode': stat.S_IMODE(os.stat(path).st_mode)}))
sys.exit(int(sys.argv[1]))
"""
        for expected in (0, 7):
            with self.subTest(returncode=expected), tempfile.TemporaryDirectory() as directory:
                path = os.path.join(directory, "client.py")
                with open(path, "w") as output:
                    output.write(client)
                payload = {
                    "option_file": '[client]\npassword="fake-root"\n',
                    "query": "CREATE USER 'fake' IDENTIFIED BY 'fake-new'",
                    "argv": [sys.executable, path, str(expected)],
                }
                result = subprocess.run(
                    [sys.executable, "-c", _MARIADB_ROOT_RUNNER],
                    input=json.dumps(payload),
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                proof = json.loads(result.stdout)
                self.assertEqual(proof["home_mode"], 0o700)
                self.assertEqual(proof["file_mode"], 0o600)
                self.assertFalse(os.path.exists(proof["home"]))
                self.assertNotIn("fake-root", result.stdout + result.stderr)
                self.assertNotIn("fake-new", result.stdout + result.stderr)
