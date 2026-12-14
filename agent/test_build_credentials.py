"""Runtime Git credential boundary tests with synthetic values."""

import os
import unittest
from unittest.mock import patch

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
