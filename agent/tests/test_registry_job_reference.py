import base64
import json
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from flask import Flask
from peewee import SqliteDatabase
from rq.serializers import DefaultSerializer

from agent.base import AgentException, Base
from agent.builder import _push_registry_image
from agent.job import Job, JobModel, StepModel, job
from agent.registry_credentials import resolve_registry, scrub_job_response
from agent.server import Server

PASSWORD = "synthetic-only registry credential !"
URL = "registry.example.invalid"
REF = {"credential_ref": "press-default", "url": URL}
LEGACY = {"url": URL, "username": "fixture", "password": PASSWORD}


class TestJob(Base):
    def __init__(self):
        super().__init__()
        self.job_record = Job()

    @job("fixture registry")
    def run(self, image, registry):
        return {"image": image, "registry": registry}


class RegistryJobReferenceTest(unittest.TestCase):
    def test_ref_only_reaches_sqlite_rq_and_pending_job_api(self):
        database = SqliteDatabase(":memory:")
        fake_queue = Mock()
        app = Flask("registry-fixture")
        with ExitStack() as contexts:
            contexts.enter_context(database.bind_ctx([JobModel, StepModel]))
            contexts.enter_context(app.test_request_context())
            contexts.enter_context(patch("agent.job.connection"))
            contexts.enter_context(patch("agent.job.queue", return_value=fake_queue))
            contexts.enter_context(patch("agent.job.get_current_job", return_value=None))
            contexts.enter_context(patch("agent.job._configured_job_timeout", return_value=None))
            database.create_tables([JobModel, StepModel])
            identifier = TestJob().run("fixture", registry=REF)
            payload = json.loads(JobModel.get_by_id(identifier).data)
            self.assertIn(REF, payload["args"])
            args = fake_queue.enqueue_call.call_args.kwargs
            encoded = DefaultSerializer.dumps((args["args"], args["kwargs"]))
            self.assertIn(b"press-default", encoded)
            self.assertNotIn(PASSWORD.encode(), encoded)
            self.assertNotIn("password", json.dumps(payload))
            with self.assertRaisesRegex(ValueError, "Invalid registry credential reference"):
                TestJob().run("fixture", registry=LEGACY)
            self.assertEqual(JobModel.select().count(), 1)
            self.assertEqual(fake_queue.enqueue_call.call_count, 1)
            stale = JobModel.create(
                name="historical", status="Running", data=json.dumps({"kwargs": {"registry": LEGACY}})
            )
            from agent import web

            with ExitStack() as api_contexts:
                api_contexts.enter_context(patch.object(web, "connection"))
                api_contexts.enter_context(patch.object(web, "NginxReloadManager"))
                api_contexts.enter_context(patch.object(web, "get_status_from_rq", return_value=None))
                self.assertIn("press-default", web.jobs(id=identifier).get_data(as_text=True))
                response = web.jobs(id=stale.id).get_data(as_text=True)
                self.assertNotIn(PASSWORD, response)
                self.assertIn("[redacted]", response)
        database.close()

    def test_only_private_worker_file_and_authorized_endpoint_resolve(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "registry-credentials.json"
            local = {"username": "fixture", "password": PASSWORD, "urls": [URL]}
            path.write_text(json.dumps({"press-default": local}))
            path.chmod(0o600)
            self.assertEqual(resolve_registry(REF, work), LEGACY)
            with self.assertRaisesRegex(ValueError, "not configured"):
                resolve_registry({**REF, "url": "other.example.invalid"}, work)
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "unavailable or unsafe"):
                resolve_registry(REF, work)

    def test_server_push_omits_cli_output_on_success_and_failure(self):
        server = Server.__new__(Server)
        server.directory = "/fixture"
        image = URL + "/project:latest"
        run_push = Server._push_images_to_registry.__wrapped__
        with ExitStack() as contexts:
            contexts.enter_context(patch("agent.server.resolve_registry", return_value=LEGACY))
            contexts.enter_context(patch.object(server, "docker_login"))
            process = contexts.enter_context(patch("agent.server.subprocess.run"))
            run_push(server, [image], REF)
            process.assert_called_once_with(
                ["docker", "push", "--", image],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd="/fixture",
                check=True,
            )
            process.side_effect = subprocess.CalledProcessError(1, "docker push", output=PASSWORD)
            with self.assertRaises(AgentException) as caught:
                run_push(server, [image], REF)
            self.assertNotIn(PASSWORD, str(caught.exception))
            self.assertTrue(caught.exception.__suppress_context__)

    def test_success_and_registry_failure_output_are_sanitized(self):
        basic = base64.b64encode(f"fixture:{PASSWORD}".encode()).decode()
        builder = SimpleNamespace(
            image_repository=URL + "/project",
            image_tag="latest",
            output={"push": []},
            _publish_throttled_output=Mock(),
        )
        client = Mock()
        client.images.push.return_value = iter([{"status": "pushed " + PASSWORD, "aux": {"header": basic}}])
        _push_registry_image(builder, client, LEGACY)
        self.assertNotIn(PASSWORD, json.dumps(builder.output))
        self.assertNotIn(basic, json.dumps(builder.output))
        self.assertIn("pushed", json.dumps(builder.output))
        client.images.push.return_value = iter([{"error": PASSWORD, "errorDetail": {"message": basic}}])
        with self.assertRaisesRegex(RuntimeError, "^Docker image push failed$") as caught:
            _push_registry_image(builder, client, LEGACY)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn(PASSWORD, json.dumps(builder.output))
        self.assertNotIn(basic, json.dumps(builder.output))
        unrelated = {"database": {"password": "database fixture"}}
        self.assertEqual(scrub_job_response(unrelated, "/no-test-dir"), unrelated)
