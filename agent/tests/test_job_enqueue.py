from __future__ import annotations

import json
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from agent.job import Job, job


class Worker:
    def __init__(self):
        self.job_record = Job()

    @job("Test Job With Passwords")
    def run_with_passwords(self, site, mariadb_root_password, admin_password=None):
        return "done"


class TestJobEnqueue(unittest.TestCase):
    def test_record_masks_password_arguments_but_queue_gets_the_real_values(self):
        records = []

        def model():
            record = SimpleNamespace(id=1, save=MagicMock())
            records.append(record)
            return record

        queued = MagicMock()
        with ExitStack() as stack:
            stack.enter_context(patch("agent.job.JobModel", side_effect=model))
            stack.enter_context(patch("agent.job.connection"))
            stack.enter_context(patch("agent.job.get_current_job", return_value=None))
            stack.enter_context(patch("agent.job.get_agent_job_id", return_value="synthetic-agent-job"))
            stack.enter_context(patch("agent.job.queue", return_value=queued))
            stack.enter_context(patch("agent.server.Server", return_value=SimpleNamespace(config={})))
            Worker().run_with_passwords("a.test", "fake-root", admin_password="fake-admin")

        data = json.loads(records[0].data)
        self.assertEqual(data["args"], ["a.test", "********"])
        self.assertEqual(data["kwargs"], {"admin_password": "********"})
        records[0].save.assert_called_once()
        enqueued = queued.enqueue_call.call_args.kwargs
        self.assertIn("fake-root", json.dumps([enqueued.get("args"), enqueued.get("kwargs")], default=str))
        self.assertEqual(enqueued["kwargs"]["admin_password"], "fake-admin")
