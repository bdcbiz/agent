import base64
import json
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import docker
import requests
from flask import Flask
from peewee import SqliteDatabase
from rq.serializers import DefaultSerializer

from agent.base import AgentException, Base
from agent.builder import (
    ImageBuilder,
    JobContext,
    PatchImageBuilder,
    RegistryPushFailure,
    _push_registry_image,
)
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

    @staticmethod
    def push_fixture():
        return SimpleNamespace(
            image_repository=URL + "/project",
            image_tag="latest",
            registry_auth=Mock(return_value=LEGACY),
            output={"push": []},
            _publish_throttled_output=Mock(),
        )

    def test_stream_progress_only_copies_approved_layer_fields(self):
        builder = self.push_fixture()
        client = Mock()
        client.images.push.return_value = iter(
            [
                {"id": "abc123def456", "status": "Pushed", "progress": PASSWORD, "aux": {"token": PASSWORD}},
                {"id": PASSWORD, "status": "Pushing"},
                {"id": "abc123def456", "status": PASSWORD},
            ]
        )
        _push_registry_image(builder, client, LEGACY)
        self.assertEqual(builder.output["push"], [{"id": "layer-1", "status": "Pushed"}])

    def test_hex_layer_ids_are_local_and_stable_per_attempt(self):
        for credential in ("a" * 12, "b" * 64):
            for failure in (False, True):
                with self.subTest(length=len(credential), failure=failure):
                    builder = self.push_fixture()
                    client = Mock()
                    events = [
                        {"id": credential, "status": "Pushing"},
                        {"id": "abc123def456", "status": "Waiting"},
                        {"id": credential, "status": "Pushed"},
                    ]
                    if failure:
                        events.append({"error": "unexpected EOF"})
                    client.images.push.return_value = iter(events)
                    if failure:
                        with self.assertRaises(RegistryPushFailure):
                            _push_registry_image(builder, client, LEGACY)
                    else:
                        _push_registry_image(builder, client, LEGACY)
                    self.assertEqual(
                        builder.output["push"][:3],
                        [
                            {"id": "layer-1", "status": "Pushing"},
                            {"id": "layer-2", "status": "Waiting"},
                            {"id": "layer-1", "status": "Pushed"},
                        ],
                    )
                    self.assertNotIn(credential, json.dumps(builder.output))
                    client.images.push.return_value = iter([{"id": credential, "status": "Pushing"}])
                    _push_registry_image(builder, client, LEGACY)
                    self.assertEqual(builder.output["push"][-1]["id"], "layer-1")

    def test_hex_credential_never_reaches_progress_job_or_step(self):
        for kind in (ImageBuilder, PatchImageBuilder):
            for credential in ("a" * 12, "b" * 64):
                for failure in (False, True):
                    with self.subTest(kind=kind.__name__, length=len(credential), failure=failure):
                        self.assert_persisted_push_failure(
                            kind, credential, (credential,), layer_id=credential, failure=failure
                        )

    def test_transport_and_http_classes_do_not_copy_upstream_text(self):
        response = requests.Response()
        response.status_code = 413
        cases = [
            (docker.errors.APIError("raw", response=response, explanation=PASSWORD), "http_4xx", 413),
            (requests.exceptions.ReadTimeout(PASSWORD), "timeout", None),
            (ConnectionResetError(PASSWORD), "connection_reset", None),
            (EOFError(PASSWORD), "unexpected_eof", None),
            (RuntimeError(PASSWORD), "unknown", None),
        ]
        for error, classification, status in cases:
            with self.subTest(classification=classification):
                builder = self.push_fixture()
                client = Mock()
                client.images.push.side_effect = error
                with self.assertRaises(RegistryPushFailure) as caught:
                    _push_registry_image(builder, client, LEGACY)
                expected = {"stage": "push", "classification": classification, "http_status": status}
                self.assertEqual(caught.exception.data, {"push_failure": expected})
                self.assertEqual(builder.output["push"][-1]["push_failure"], expected)
                self.assertNotIn(PASSWORD, json.dumps(builder.output) + str(caught.exception))
                self.assertTrue(caught.exception.__suppress_context__)

    def test_progress_publish_failure_does_not_preempt_the_docker_error(self):
        builder = self.push_fixture()
        builder._publish_throttled_output.side_effect = RuntimeError(PASSWORD)
        client = Mock()
        client.images.push.return_value = iter(
            [
                {"id": "abc123def456", "status": "Pushing"},
                {"error": "unexpected EOF", "errorDetail": {"message": PASSWORD}},
            ]
        )
        with self.assertRaises(RegistryPushFailure) as caught:
            _push_registry_image(builder, client, LEGACY)
        self.assertNotIn(PASSWORD, str(caught.exception))
        self.assertEqual(caught.exception.data["push_failure"]["classification"], "unexpected_eof")
        self.assertEqual(builder._publish_throttled_output.call_count, 2)

    def test_unresolved_reference_does_not_copy_exception(self):
        builder = self.push_fixture()
        builder.registry_auth.side_effect = ValueError(PASSWORD)
        with ExitStack() as contexts:
            connect = contexts.enter_context(patch("agent.builder.docker.from_env"))
            caught = contexts.enter_context(self.assertRaises(RegistryPushFailure))
            ImageBuilder._push_docker_image.__wrapped__(builder)
        connect.assert_not_called()
        self.assertEqual(caught.exception.data["push_failure"]["stage"], "credential")
        self.assertNotIn(PASSWORD, json.dumps(builder.output) + str(caught.exception))

    def test_review_leak_samples_never_reach_progress_job_or_step_on_both_paths(self):
        raw_password = "fixture-secret-987"
        encoded = base64.b64encode(
            json.dumps({"username": "fixture-user", "password": raw_password}).encode()
        ).decode()
        escaped = "".join(f"\\u{ord(ch):04x}" for ch in raw_password)
        split = "fixture-secret-\n987"
        without_scheme = "fixture-user:opaque-userinfo@registry.example.invalid"
        escaped_url = r"http:\/\/fixture-user:opaque-escaped@registry.example.invalid"
        samples = (encoded, escaped, split, without_scheme, escaped_url)
        markers = (*samples, raw_password, "fixture-secret-", "opaque-userinfo", "opaque-escaped")
        for kind in (ImageBuilder, PatchImageBuilder):
            for sample in samples:
                with self.subTest(kind=kind.__name__, sample_index=samples.index(sample)):
                    self.assert_persisted_push_failure(kind, sample, markers)

    def assert_persisted_push_failure(self, kind, sample, markers, layer_id="abc123def456", failure=True):
        builder = kind.__new__(kind)
        Base.__init__(builder)
        builder._job_context = JobContext()
        builder.output = {"build": [], "push": []}
        builder.image_repository = URL + "/project"
        builder.image_tag = "latest"
        builder.no_push = False
        builder.build_failed = False
        registry = {**LEGACY, "password": layer_id} if layer_id != "abc123def456" else LEGACY
        builder.registry_auth = Mock(return_value=registry)
        builder.context_manager = Mock(clone_instructions=[])
        builder.validation_manager = Mock()
        builder.build_directory = "/synthetic"
        builder.tar_build_context = Mock()
        builder._build_image = Mock()
        builder._cleanup_context = Mock()
        builder._start_base_container = Mock()
        builder._pull_app_updates = Mock()
        builder._commit_patch_image = Mock()
        builder._cleanup_container = Mock()
        progress = []
        builder.last_published = datetime.min
        builder.update_redis = lambda: progress.append(json.loads(builder.data["output"]))
        client = Mock()
        events = [{"id": layer_id, "status": "Pushing", "progress": sample}]
        if failure:
            events.append({"errorDetail": {"code": 503, "message": sample}, "error": sample})
        client.images.push.return_value = iter(events)
        database = SqliteDatabase(":memory:")
        with ExitStack() as contexts:
            contexts.enter_context(database.bind_ctx([JobModel, StepModel]))
            contexts.enter_context(database.connection_context())
            contexts.enter_context(patch("agent.job.connection"))
            contexts.enter_context(patch("agent.job.get_current_job", return_value=object()))
            contexts.enter_context(patch("agent.builder.docker.from_env", return_value=client))
            contexts.enter_context(patch("agent.builder.is_registry_healthy", return_value=True))
            database.create_tables([JobModel, StepModel])
            builder.job_record.model = JobModel.create(name="fixture", status="Pending")
            run = builder.run_remote_builder if kind is ImageBuilder else builder.run_patch_build
            if failure:
                with self.assertRaises(RegistryPushFailure) as caught:
                    run()
            else:
                run()
            job_row = JobModel.get_by_id(builder.job_record.model.id)
            step_row = StepModel.get(StepModel.job == job_row)
            if failure:
                diagnosis = {"stage": "push", "classification": "http_5xx", "http_status": 503}
                self.assertEqual(job_row.status, "Failure")
                self.assertEqual(step_row.status, "Failure")
                self.assertEqual(json.loads(job_row.data), {"push_failure": diagnosis})
                self.assertEqual(json.loads(step_row.data), {"push_failure": diagnosis})
                self.assertEqual(caught.exception.data, {"push_failure": diagnosis})
                self.assertTrue(caught.exception.__suppress_context__)
                self.assertEqual(progress[-1]["push"][-1]["push_failure"], diagnosis)
            else:
                self.assertEqual(job_row.status, "Success")
                self.assertEqual(step_row.status, "Success")
            self.assertTrue(any(item.get("id") == "layer-1" for item in progress[-1]["push"]))
            serialized = json.dumps(progress) + job_row.data + step_row.data
            if failure:
                serialized += str(caught.exception)
            for marker in markers:
                self.assertNotIn(marker, serialized)

    def test_unrelated_job_password_remains_outside_registry_redaction(self):
        unrelated = {"database": {"password": "database fixture"}}
        self.assertEqual(scrub_job_response(unrelated, "/no-test-dir"), unrelated)
