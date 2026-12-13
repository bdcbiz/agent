"""Native TLS job display data must not retain its certificate private key."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from peewee import SqliteDatabase

from agent.base import Base
from agent.job import Job, JobModel, StepModel
from agent.proxy import Proxy


def synthetic_file_writer(real_open, fail_write):
    def write_file(path, *args, **kwargs):
        if fail_write and str(path).endswith("privkey.pem"):
            raise OSError("synthetic config write failure")
        return real_open(path, *args, **kwargs)

    return write_file


class TestNativeCertificateJobPrivacy(unittest.TestCase):
    def run_native_job(self, *, keyword=False, fail_write=False, restart_receiver=False):
        # The certificate is synthetic. Native job/step wrappers, SQLite and local
        # certificate-file writes are real; Redis delivery and NGINX are mocked.
        marker = "SYNTHETIC_CERTIFICATE_PRIVATE_VALUE"
        certificate = {"privkey.pem": marker, "fullchain.pem": "synthetic-public-chain"}
        original = copy.deepcopy(certificate)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = SqliteDatabase(root / "jobs.sqlite3")
            with database.bind_ctx([JobModel, StepModel]):
                database.create_tables([JobModel, StepModel])

                def receiver():
                    proxy = object.__new__(Proxy)
                    Base.__init__(proxy)
                    proxy.directory = str(root)
                    proxy.nginx_directory = str(root)
                    proxy.hosts_directory = str(root / "hosts")
                    proxy._proxy_config_modification_lock = None
                    proxy.job = None
                    proxy.step = None
                    proxy.reload_nginx = Mock()
                    return proxy

                proxy = receiver()
                queued = Mock()
                with ExitStack() as stack:
                    stack.enter_context(patch("agent.job.connection"))
                    current = stack.enter_context(patch("agent.job.get_current_job", return_value=None))
                    stack.enter_context(
                        patch("agent.job.get_agent_job_id", return_value="synthetic-controller-id")
                    )
                    stack.enter_context(patch("agent.job.queue", return_value=queued))
                    stack.enter_context(patch("agent.server.Server", return_value=SimpleNamespace(config={})))
                    if keyword:
                        job_id = proxy.add_host_job("owned.test", "synthetic-target", certificate=certificate)
                    else:
                        job_id = proxy.add_host_job("owned.test", "synthetic-target", certificate)

                    row = JobModel.get_by_id(job_id)
                    self.assertNotIn(marker, row.data)
                    display = json.loads(row.data)
                    self.assertEqual(
                        display["kwargs"].get("certificate") if keyword else display["args"][2], "********"
                    )
                    delivery = queued.enqueue_call.call_args.kwargs
                    delivered_certificate = (
                        delivery["kwargs"]["certificate"] if keyword else delivery["args"][2]
                    )
                    self.assertEqual(delivered_certificate, original)
                    self.assertEqual(certificate, original)

                    if restart_receiver:
                        proxy = receiver()
                        proxy.job = Job()
                        proxy.job.model = JobModel.get_by_id(job_id)
                    current.return_value = object()
                    with patch("builtins.open", side_effect=synthetic_file_writer(open, fail_write)):
                        if fail_write:
                            with self.assertRaisesRegex(OSError, "synthetic config write failure"):
                                proxy.add_host_job(*delivery["args"], **delivery["kwargs"])
                        else:
                            proxy.add_host_job(*delivery["args"], **delivery["kwargs"])

                    row = JobModel.get_by_id(job_id)
                    self.assertEqual(row.status, "Failure" if fail_write else "Success")
                    self.assertNotIn(marker, row.data)
                    for step in StepModel.select():
                        self.assertNotIn(marker, step.data or "")
                    if fail_write:
                        proxy.reload_nginx.assert_not_called()
                    else:
                        self.assertEqual((root / "hosts/owned.test/privkey.pem").read_text(), marker)
                        proxy.reload_nginx.assert_called_once_with()
                    self.assertEqual(delivered_certificate, original)
            database.close()

    def test_native_positional_certificate_display_and_delivery(self):
        self.run_native_job()

    def test_native_keyword_certificate_display_and_delivery_after_receiver_restart(self):
        self.run_native_job(keyword=True, restart_receiver=True)

    def test_native_file_write_failure_has_no_key_in_job_or_step_display(self):
        self.run_native_job(fail_write=True)
