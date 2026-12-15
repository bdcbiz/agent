import base64
import json
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import docker
import requests
from flask import Flask
from peewee import SqliteDatabase
from rq.serializers import DefaultSerializer

from agent.base import AgentException, Base
from agent.builder import ImageBuilder, RegistryPushFailure, _push_registry_image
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
        with self.assertRaisesRegex(
            RegistryPushFailure, r"^Docker image push failed: \[redacted\]$"
        ) as caught:
            _push_registry_image(builder, client, LEGACY)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn(PASSWORD, json.dumps(builder.output))
        self.assertNotIn(basic, json.dumps(builder.output))
        unrelated = {"database": {"password": "database fixture"}}
        self.assertEqual(scrub_job_response(unrelated, "/no-test-dir"), unrelated)

    @staticmethod
    def push_fixture():
        return SimpleNamespace(
            image_repository=URL + "/project",
            image_tag="latest",
            registry_auth=Mock(return_value=LEGACY),
            output={"push": []},
            _publish_throttled_output=Mock(),
        )

    def test_stream_error_detail_reaches_step_failure_instead_of_generic_outer_wrapper(self):
        client = Mock()
        basic = base64.b64encode(f"fixture:{PASSWORD}".encode()).decode()
        different_token = "ghp_" + "a" * 32
        client.images.push.return_value = iter(
            [
                {
                    "error": "generic failure",
                    "errorDetail": {
                        "message": (
                            "denied: requested access to the resource is denied, "
                            f"password={json.dumps(PASSWORD)}, "
                            f'Authorization: ["Basic {basic}"], token={different_token}'
                        )
                    },
                }
            ]
        )
        builder = self.push_fixture()
        builder._push_image = lambda cli, reg: _push_registry_image(builder, cli, reg)
        with ExitStack() as contexts:
            contexts.enter_context(patch("agent.builder.docker.from_env", return_value=client))
            contexts.enter_context(patch("agent.builder.is_registry_healthy", return_value=True))
            caught = contexts.enter_context(self.assertRaises(RegistryPushFailure))
            ImageBuilder._push_docker_image.__wrapped__(builder)
        self.assertTrue(caught.exception.__suppress_context__)
        reason = builder.output["push"][-1]["error"]
        self.assertIn("denied: requested access to the resource is denied", reason)
        self.assertIn(reason, str(caught.exception))
        self.assertNotIn("generic failure", reason)
        serialized = json.dumps(builder.output) + str(caught.exception)
        for secret in (PASSWORD, basic, different_token):
            self.assertNotIn(secret, serialized)
        builder._publish_throttled_output.assert_called_once_with(True)

    def test_sdk_http_and_transport_errors_retain_sanitized_reason(self):
        response = requests.Response()
        response.status_code = 413
        signed = "https://user:temporary-auth@registry.example.invalid/upload?sig=temporary-signature"
        for error, expected in [
            (
                docker.errors.APIError(
                    "request failed", response=response, explanation=f"request body too large: {signed}"
                ),
                "Docker API HTTP 413: request body too large",
            ),
            (
                requests.exceptions.ReadTimeout(
                    f"read timeout calling {signed} with token=temporary-token "
                    "and /v2/upload?_state=temporary-state"
                ),
                "ReadTimeout: read timeout",
            ),
        ]:
            with self.subTest(expected=expected):
                builder = self.push_fixture()
                client = Mock()
                client.images.push.side_effect = error
                with self.assertRaises(RegistryPushFailure) as caught:
                    _push_registry_image(builder, client, LEGACY)
                self.assertIn(expected, str(caught.exception))
                self.assertTrue(caught.exception.__suppress_context__)
                serialized = json.dumps(builder.output) + str(caught.exception)
                for secret in ("temporary-auth", "temporary-signature", "temporary-token", "temporary-state"):
                    self.assertNotIn(secret, serialized)

    def test_missing_detail_falls_back_to_error_and_limits_message_length(self):
        builder = self.push_fixture()
        client = Mock()
        client.images.push.return_value = iter(
            [{"errorDetail": {}, "error": "connection reset by peer " + "x" * 800}]
        )
        with self.assertRaisesRegex(RegistryPushFailure, "connection reset by peer"):
            _push_registry_image(builder, client, LEGACY)
        self.assertLessEqual(len(builder.output["push"][-1]["error"]), 512)

    def test_progress_publish_failure_does_not_hide_terminal_reason(self):
        builder = self.push_fixture()
        builder._publish_throttled_output.side_effect = RuntimeError("fixture redis exception")
        client = Mock()
        client.images.push.return_value = iter([{"error": "unexpected EOF"}])
        with self.assertRaisesRegex(RegistryPushFailure, "unexpected EOF") as caught:
            _push_registry_image(builder, client, LEGACY)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn("fixture redis exception", str(caught.exception))

    def test_unresolved_reference_is_recorded_without_the_resolution_exception(self):
        builder = self.push_fixture()
        builder.registry_auth.side_effect = ValueError(PASSWORD)
        with ExitStack() as contexts:
            connect = contexts.enter_context(patch("agent.builder.docker.from_env"))
            caught = contexts.enter_context(
                self.assertRaisesRegex(RegistryPushFailure, "credential reference could not be resolved")
            )
            ImageBuilder._push_docker_image.__wrapped__(builder)
        connect.assert_not_called()
        self.assertNotIn(PASSWORD, json.dumps(builder.output))
        self.assertNotIn(PASSWORD, str(caught.exception))
