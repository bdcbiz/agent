"""Disconnected stdout cannot turn completed native work into a failed job."""

from __future__ import annotations

import errno
import io
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, redirect_stdout, suppress
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from peewee import SqliteDatabase
from redis.exceptions import ConnectionError as RedisConnectionError

from agent.base import Base
from agent.bench import Bench
from agent.exceptions import AgentException
from agent.job import Job, JobModel, Step, StepModel, job
from agent.registry_credentials import private_new_bench_execution


@contextmanager
def broken_stdout(buffering=1):
    reader, writer = os.pipe()
    os.close(reader)
    stream = os.fdopen(writer, "w", buffering=buffering)
    try:
        with redirect_stdout(stream):
            yield
    finally:
        with suppress(BrokenPipeError):
            stream.close()


class TestBrokenPipeLog(unittest.TestCase):
    def setUp(self):
        self.base = Base()
        self.base.data = {"status": "Success", "output": "synthetic result"}
        self.base.skip_output_log = False
        self.base.update_redis = Mock()

    def test_real_closed_pipe_still_updates_redis(self):
        with broken_stdout():
            self.base.log()
        self.base.update_redis.assert_called_once_with()

    def test_full_buffered_pipe_write_still_updates_redis(self):
        self.base.data["output"] = "SYNTHETIC_BUFFERED_OUTPUT" * 2048
        with broken_stdout(buffering=-1):
            self.base.log()
        self.base.update_redis.assert_called_once_with()

    def test_normal_stdout_json_and_update_are_unchanged(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.base.log()
        self.assertEqual(json.loads(output.getvalue()), self.base.data)
        self.base.update_redis.assert_called_once_with()

    def test_redis_failure_after_broken_pipe_is_not_suppressed(self):
        self.base.update_redis.side_effect = RedisConnectionError("synthetic unavailable Redis")
        with broken_stdout(), self.assertRaises(RedisConnectionError):
            self.base.log()

    def test_other_stdout_errors_are_not_suppressed(self):
        with patch(
            "builtins.print", side_effect=OSError(errno.ENOSPC, "synthetic full sink")
        ), self.assertRaises(OSError) as caught:
            self.base.log()
        self.assertEqual(caught.exception.errno, errno.ENOSPC)
        self.base.update_redis.assert_not_called()

    def test_serialization_errors_even_broken_pipe_are_not_sink_errors(self):
        class InvalidValue:
            def __str__(self):
                raise BrokenPipeError("synthetic serialization failure")

        self.base.data = {"output": InvalidValue()}
        with patch("builtins.print") as printed, self.assertRaises(BrokenPipeError):
            self.base.log()
        printed.assert_not_called()
        self.base.update_redis.assert_not_called()

    def test_private_scope_still_masks_the_redis_payload(self):
        base = Base()
        base.job_record = SimpleNamespace(model=SimpleNamespace(id=1))
        base.step_record = None
        base.skip_output_log = False
        base.data = {"command": "SYNTHETIC_SECRET_COMMAND", "output": "SYNTHETIC_SECRET_OUTPUT"}
        redis = Mock()
        with patch(
            "agent.base.connection", return_value=redis
        ), private_new_bench_execution(), broken_stdout():
            base.log()
        payload = redis.lset.call_args.args[2]
        self.assertNotIn("SYNTHETIC_SECRET", payload)
        redis.expire.assert_called_once_with("agent:job:1", 6 * 3600)


class CommitWorker(Bench):
    @job("Synthetic Native Commit")
    def native_commit(self, image):
        return self.commit_container_changes(image)


class TestNativeCommitContinues(unittest.TestCase):
    def test_closed_final_stdout_preserves_native_config_and_durable_step_and_job(self):
        self.run_native_commit(command_fails=False)

    def test_broken_stdout_does_not_hide_failed_commit_or_change_config(self):
        self.run_native_commit(command_fails=True)

    def run_native_commit(self, command_fails):
        # Only the external Docker command boundary is synthetic. Base.execute,
        # the native Bench method, Step/Job wrappers and SQLite writes are real.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            db_path = root / "jobs.sqlite3"
            database = SqliteDatabase(db_path)
            with database.bind_ctx([JobModel, StepModel]):
                database.create_tables([JobModel, StepModel])
                worker = object.__new__(CommitWorker)
                Base.__init__(worker)
                worker.name = "synthetic-bench"
                worker.directory = str(root)
                worker.server = SimpleNamespace(job_record=Job(), step_record=None)
                worker.job_record.model = JobModel.create(name="Synthetic Native Commit", status="Pending")
                worker.step_record = Step()
                worker._update_config = Mock()
                reader, writer = os.pipe()
                stream = os.fdopen(writer, "w", buffering=1)
                commands = []

                def run_subprocess(command, *args):
                    commands.append(command)
                    if command.startswith("docker ps "):
                        return "synthetic-container", 0
                    self.assertEqual(command, "docker commit synthetic-container synthetic-image:next")
                    os.close(reader)  # The command finishes; its final Base.log now loses stdout.
                    if command_fails:
                        raise subprocess.CalledProcessError(7, command, output="synthetic command failure")
                    (root / "synthetic-committed-image").write_text("synthetic image exists")
                    return "sha256:synthetic-committed-image", 0

                worker.run_subprocess = run_subprocess
                redis = Mock()
                try:
                    with ExitStack() as stack:
                        stack.enter_context(patch("agent.job.get_current_job", return_value=object()))
                        stack.enter_context(patch("agent.job.connection", return_value=redis))
                        stack.enter_context(patch("agent.base.connection", return_value=redis))
                        stack.enter_context(redirect_stdout(stream))
                        if command_fails:
                            with self.assertRaises(AgentException) as raised:
                                worker.native_commit("synthetic-image:next")
                            result = raised.exception.data
                        else:
                            result = worker.native_commit("synthetic-image:next")
                finally:
                    with suppress(OSError):
                        os.close(reader)
                    with suppress(BrokenPipeError):
                        stream.close()
                expected_status = "Failure" if command_fails else "Success"
                self.assertEqual(result["status"], expected_status)
                self.assertEqual(len(commands), 2)
                self.assertEqual((root / "synthetic-committed-image").exists(), not command_fails)
                if command_fails:
                    worker._update_config.assert_not_called()
                else:
                    worker._update_config.assert_called_once_with(
                        bench_config={"docker_image": "synthetic-image:next"}
                    )
                self.assertEqual(json.loads(redis.lset.call_args.args[2])["status"], expected_status)
                database.close()
            # Reopen the actual on-disk SQLite database independently of the ORM.
            with sqlite3.connect(db_path) as persisted:
                job_status, job_data = persisted.execute("SELECT status,data FROM jobmodel").fetchone()
                step_status, step_data = persisted.execute("SELECT status,data FROM stepmodel").fetchone()
            self.assertEqual(job_status, expected_status)
            self.assertEqual(step_status, expected_status)
            self.assertEqual(
                json.loads(job_data)["output"],
                "synthetic command failure" if command_fails else "sha256:synthetic-committed-image",
            )
            self.assertEqual(json.loads(step_data)["status"], expected_status)
