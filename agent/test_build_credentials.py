"""Runtime Git credential boundary tests with synthetic values."""

import os
import socket
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import MagicMock, patch

from agent import build_credentials
from agent.build_credentials import BUILD_PREFIX, git_fetch_environment, validate_clone_urls


class TestRuntimeGitCredentials(unittest.TestCase):
    def test_only_git_child_gets_header_and_tracing_is_disabled(self):
        url = "https://github.com/example/private.git"
        token = "ghs_" + "fake" * 10
        with patch.dict(os.environ, {"GIT_TRACE_CURL": "1"}):
            env = git_fetch_environment(url, token)
            self.assertEqual(env["GIT_CONFIG_KEY_0"], f"http.{url}.extraHeader")
            self.assertTrue(env["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic "))
            self.assertNotIn("GIT_CONFIG_VALUE_0", os.environ)
            self.assertNotIn("GIT_TRACE_CURL", env)
            self.assertEqual(env["GIT_CONFIG_VALUE_1"], "false")
            self.assertEqual(env["GIT_CONFIG_VALUE_2"], "true")

    def test_rejects_raw_and_confused_clone_scope_before_agent_queue(self):
        safe = {
            "source": BUILD_PREFIX + "SRC-app",
            "git_app_source": "SRC-app",
            "url": "https://github.com/example/private.git",
        }
        validate_clone_urls([safe])
        for altered in (
            {**safe, "url": "https://x-access-token:opaque-secret@github.com/example/private.git"},
            {**safe, "git_app_source": None},
            {**safe, "source": "SRC-wrong"},
        ):
            with self.assertRaises(ValueError):
                validate_clone_urls([altered])

    def test_managed_worker_keeps_socket_for_controller_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as listener:
            path = Path(tmp) / "listener"
            listener.bind(str(path))
            descriptor = os.dup(listener.fileno())
            with ExitStack() as mocks:
                mocks.enter_context(patch.object(build_credentials, "_managed_address", return_value=path))
                mocks.enter_context(
                    patch.object(
                        build_credentials, "_address", side_effect=AssertionError("legacy socket used")
                    )
                )
                mocks.enter_context(
                    patch.dict(os.environ, {build_credentials.MANAGED_SOCKET_FD: str(descriptor)})
                )
                with self.assertRaises(TimeoutError):
                    build_credentials.wait_for_credentials(17, [], timeout=0.02)
            self.assertTrue(path.is_socket())
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_python38_socket_timeout_uses_the_build_timeout_contract(self):
        class LegacySocketTimeout(OSError):
            pass

        listener = MagicMock()
        listener.accept.side_effect = LegacySocketTimeout("timed out")
        with patch.object(build_credentials, "_worker_socket", return_value=(listener, None)), patch.object(
            build_credentials.socket, "timeout", LegacySocketTimeout
        ), self.assertRaisesRegex(TimeoutError, "Git credentials were not delivered"):
            build_credentials.wait_for_credentials(17, [], timeout=0.02)

    def test_managed_worker_refuses_a_missing_descriptor(self):
        with ExitStack() as mocks:
            mocks.enter_context(
                patch.object(build_credentials, "_managed_address", return_value=Path("/unused"))
            )
            mocks.enter_context(
                patch.object(build_credentials, "_address", side_effect=AssertionError("legacy socket used"))
            )
            mocks.enter_context(patch.dict(os.environ, {}, clear=True))
            with self.assertRaisesRegex(ValueError, "unavailable"):
                build_credentials.wait_for_credentials(17, [])

    def test_web_prefers_managed_socket_for_job(self):
        with ExitStack() as mocks:
            mocks.enter_context(
                patch.object(build_credentials, "_managed_address", return_value=Path("/managed/17/listener"))
            )
            mocks.enter_context(
                patch.object(build_credentials, "_address", side_effect=AssertionError("legacy socket used"))
            )
            factory = mocks.enter_context(patch.object(build_credentials.socket, "socket"))
            mocks.enter_context(patch.object(build_credentials, "_transfer"))
            build_credentials.contact_worker(17)
        factory.return_value.__enter__.return_value.connect.assert_called_once_with("/managed/17/listener")
