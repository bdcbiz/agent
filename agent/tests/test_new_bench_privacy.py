"""New Bench privacy scope regressions; real subprocesses, synthetic data only."""

import concurrent.futures
import copy
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from agent.base import Base
from agent.job import step
from agent.registry_credentials import (
    RegistryCredentialError,
    initialization_execution_is_private,
    initialization_operation,
    new_bench_execution_is_private,
    private_initialization_data,
    private_initialization_execution,
    private_new_bench_execution,
)

SECRET = "SYNTHETIC_NEW_BENCH_OUTPUT_PASSWORD"


class TestNewBenchPrivacy(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def subject(self):
        base = Base()
        base.directory = str(self.root)
        records = []
        base.log = lambda: records.append(copy.deepcopy(base.data))
        base.update_redis = lambda: None
        return base, records

    def test_reflected_command_output_and_failure_never_reach_logs(self):
        subject, records = self.subject()
        command = [sys.executable, "-c", "import os,sys;print(os.environ['SYNTHETIC']);sys.exit(1)"]
        with self.assertRaises(RegistryCredentialError) as caught, private_new_bench_execution():
            subject.execute(command, env={"SYNTHETIC": SECRET})
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn(SECRET, repr(records))
        self.assertEqual(records[-1]["status"], "Failure")
        self.assertFalse(new_bench_execution_is_private())

    def test_native_command_input_and_exit_status_preserved_without_output(self):
        subject, records = self.subject()
        receipt = self.root / "synthetic-receipt"
        command = [
            sys.executable,
            "-c",
            "import sys,pathlib;value=sys.stdin.read();"
            "pathlib.Path(sys.argv[1]).write_text(str(bool(value)));print(value)",
            str(receipt),
        ]
        with private_new_bench_execution():
            result = subject.execute(command, input=SECRET)
        self.assertEqual(receipt.read_text(), "True")
        self.assertEqual(result["returncode"], 0)
        self.assertNotIn(SECRET, repr(records))

    def test_unrelated_concurrent_context_keeps_native_output_and_flag_resets(self):
        private, private_records = self.subject()
        unrelated, _ = self.subject()
        command = [sys.executable, "-c", "print('SYNTHETIC_UNRELATED_CONTROL')"]
        with private_new_bench_execution(), concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(unrelated.execute, command)
            private.execute(command)
            self.assertIn("SYNTHETIC_UNRELATED_CONTROL", future.result()["output"])
        self.assertNotIn("SYNTHETIC_UNRELATED_CONTROL", repr(private_records))
        self.assertFalse(new_bench_execution_is_private())
        self.assertIn("SYNTHETIC_UNRELATED_CONTROL", private.execute(command)["output"])

    def test_private_scope_failure_resets_before_another_operation(self):
        with self.assertRaises(RegistryCredentialError), private_new_bench_execution():
            raise ValueError(SECRET)
        self.assertFalse(new_bench_execution_is_private())

    def test_site_parser_output_is_memory_only_and_fixed_label_is_preserved(self):
        subject, records = self.subject()
        command = [sys.executable, "-c", "import os;print(os.environ['SYNTHETIC'])"]
        for operation in ("New Site", "New Site from Backup", "Restore Site", "Backup Site"):
            with private_initialization_execution(operation):
                result = subject.execute(command, env={"SYNTHETIC": SECRET})
                self.assertIn(SECRET, result["output"])
                self.assertNotIn(SECRET, repr(subject.data))
                self.assertEqual(initialization_operation(), operation)
                subject.publish_data({"private": SECRET})
                subject.publish_lines([SECRET])
                self.assertNotIn(SECRET, repr(subject.data))
                self.assertNotIn(SECRET, repr(records))
        self.assertFalse(initialization_execution_is_private())

    def test_base_exception_is_sanitized_and_nested_scope_restores_outer_label(self):
        with private_initialization_execution("New Bench"):
            with self.assertRaises(RegistryCredentialError) as caught, private_initialization_execution(
                "Restore Site"
            ):
                raise KeyboardInterrupt(SECRET)
            self.assertNotIn(SECRET, str(caught.exception))
            self.assertEqual(initialization_operation(), "New Bench")
        self.assertFalse(initialization_execution_is_private())

    def test_private_persisted_data_allows_no_arbitrary_configuration_fields(self):
        with private_initialization_execution("Backup Site"):
            safe = private_initialization_data(
                {
                    "status": {"private": SECRET},
                    "output": SECRET,
                    "traceback": SECRET,
                    "config": {"password": SECRET},
                }
            )
        self.assertNotIn(SECRET, repr(safe))
        self.assertEqual(safe["status"], "Running")

    def test_user_supplied_scope_label_rejected(self):
        with self.assertRaises(RegistryCredentialError) as caught, private_initialization_execution(SECRET):
            self.fail("untrusted operation label accepted")
        self.assertNotIn(SECRET, str(caught.exception))

    def test_step_error_and_success_serialization_private_only(self):
        class Subject:
            @step("Synthetic step")
            def operation(self, fail):
                if fail:
                    raise ValueError(SECRET)
                return {"native_result": SECRET}

        subject = Subject()
        record = Mock()
        subject.step_record = record
        subject.job_record = SimpleNamespace(model=SimpleNamespace(id=1))
        with self.assertRaises(RegistryCredentialError), private_new_bench_execution():
            subject.operation(True)
        self.assertNotIn(SECRET, repr(record.failure.call_args))
        subject.step_record = record
        with private_new_bench_execution():
            result = subject.operation(False)
        self.assertEqual(result, {"native_result": SECRET})
        self.assertNotIn(SECRET, repr(record.success.call_args))
        subject.step_record = record
        with self.assertRaises(ValueError):
            subject.operation(True)
        self.assertIn(SECRET, repr(record.failure.call_args))


if __name__ == "__main__":
    unittest.main()
