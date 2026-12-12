"""Synthetic source-bound facade tests; the queue here is an explicit unit spy."""

import ast
import concurrent.futures
import copy
import importlib.util
import inspect
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("new_bench_store", ROOT / "registry_credentials.py")
STORE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STORE)
SECRET = "SYNTHETIC_NEW_BENCH_REGISTRY_PASSWORD"
REGISTRY = {"url": "registry.invalid", "username": "synthetic", "password": SECRET}


def source_bound_server():
    server = next(
        node
        for node in ast.parse((ROOT / "server.py").read_text()).body
        if isinstance(node, ast.ClassDef) and node.name == "Server"
    )
    methods = [
        node
        for node in server.body
        if isinstance(node, ast.FunctionDef) and node.name in {"new_bench", "_new_bench_job"}
    ]

    def job(name, priority):
        def decorate(function):
            def enqueue(instance, *args, **kwargs):
                instance.job_name, instance.priority = name, priority
                if instance.queue_failure:
                    raise RuntimeError(SECRET)
                instance.queued = (args, kwargs)
                return 7

            enqueue.worker_body = function
            return enqueue

        return decorate

    tree = ast.Module(
        body=[ast.ClassDef(name="Subject", bases=[], keywords=[], body=methods, decorator_list=[])],
        type_ignores=[],
    )
    ast.fix_missing_locations(tree)
    namespace = {
        "RegistryCredentialStore": STORE.RegistryCredentialStore,
        "RegistryCredentialError": STORE.RegistryCredentialError,
        "private_new_bench_execution": STORE.private_new_bench_execution,
        "job": job,
        "Bench": Mock(),
    }
    exec(compile(tree, str(ROOT / "server.py"), "exec"), namespace)
    return namespace["Subject"], namespace["Bench"]


class TestNewBenchRegistryFacade(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        subject, self.bench = source_bound_server()
        self.server = subject()
        self.server.directory = str(self.root)
        self.server.queue_failure = False
        self.server.docker_login = Mock()
        self.server.bench_init = Mock()
        self.config = {"docker_image": "registry.invalid/synthetic:qa", "single_container": True}
        self.common = {"synthetic": True}
        self.mounts = [{"source": "synthetic", "destination": "/synthetic", "is_absolute_path": False}]

    def enqueue(self):
        return self.server.new_bench("synthetic-bench", self.config, self.common, REGISTRY, self.mounts)

    def perform(self, args=None):
        queued, kwargs = self.server.queued
        return self.server._new_bench_job.worker_body(self.server, *(args or queued), **kwargs)

    def records(self):
        return list((self.root / ".registry-job-secrets").glob("*.enc"))

    def test_public_signature_and_native_job_identity_preserved(self):
        self.assertEqual(
            list(inspect.signature(self.server.new_bench).parameters),
            ["name", "bench_config", "common_site_config", "registry", "mounts"],
        )
        self.assertEqual(self.enqueue(), 7)
        self.assertEqual((self.server.job_name, self.server.priority), ("New Bench", "low"))

    def test_queue_has_no_plain_registry_and_worker_preserves_creation_calls(self):
        self.enqueue()
        args, kwargs = self.server.queued
        self.assertNotIn(SECRET, json.dumps((args, kwargs)))
        self.assertEqual(len(args), 2)
        self.assertRegex(args[1], r"^[a-f0-9]{64}\.enc$")
        self.assertNotIn(SECRET.encode(), self.records()[0].read_bytes())
        self.perform()
        self.server.docker_login.assert_called_once_with(REGISTRY)
        self.server.bench_init.assert_called_once_with("synthetic-bench", self.config, REGISTRY)
        self.bench.assert_called_once_with("synthetic-bench", self.server, mounts=self.mounts)
        self.bench.return_value.update_config.assert_called_once_with(self.common, self.config)
        self.bench.return_value.generate_supervisor_config.assert_called_once_with()
        self.bench.return_value.deploy.assert_called_once_with()
        self.bench.return_value.setup_nginx.assert_called_once_with()
        self.assertEqual(self.records(), [])

    def test_multi_container_creation_stays_native(self):
        self.bench.return_value.bench_config = {"single_container": False}
        self.enqueue()
        self.perform()
        self.bench.return_value.generate_supervisor_config.assert_not_called()
        self.bench.return_value.deploy.assert_called_once_with()

    def test_changed_name_cannot_claim_reference(self):
        self.enqueue()
        original, _ = self.server.queued
        with self.assertRaises(STORE.RegistryCredentialError):
            self.perform(["other", original[1]])
        self.server.docker_login.assert_not_called()
        self.assertEqual(len(self.records()), 1)
        self.perform()
        self.assertEqual(self.records(), [])

    def test_initialization_payload_is_opaque_and_snapshot_bound(self):
        self.common["redis_cache"] = "redis://:" + SECRET + "@synthetic.invalid"
        self.config["environment_variables"] = {"SYNTHETIC": SECRET}
        self.mounts[0]["source"] = SECRET
        expected = copy.deepcopy((self.config, self.common, self.mounts))
        self.enqueue()
        self.assertNotIn(SECRET, json.dumps(self.server.queued))
        self.assertNotIn("redis_cache", json.dumps(self.server.queued))
        self.assertNotIn(SECRET.encode(), self.records()[0].read_bytes())
        self.config.clear()
        self.common.clear()
        self.mounts.clear()
        self.perform()
        self.server.bench_init.assert_called_once_with("synthetic-bench", expected[0], REGISTRY)
        self.bench.return_value.update_config.assert_called_once_with(expected[1], expected[0])
        self.bench.assert_called_once_with("synthetic-bench", self.server, mounts=expected[2])

    def test_other_purpose_cannot_consume_new_bench_reference(self):
        self.enqueue()
        args, _ = self.server.queued
        store = STORE.RegistryCredentialStore(self.root)
        with self.assertRaises(STORE.RegistryCredentialError):
            store.consume_auth("bench-inplace", {"name": args[0]}, args[1])
        self.perform()

    def test_replay_does_not_login_or_create_again(self):
        self.enqueue()
        self.perform()
        with self.assertRaises(STORE.RegistryCredentialError) as caught:
            self.perform()
        self.assertNotIn(SECRET, str(caught.exception))
        self.server.docker_login.assert_called_once()
        self.bench.assert_called_once()

    def test_enqueue_failure_discards_unused_envelope(self):
        self.server.queue_failure = True
        with self.assertRaises(STORE.RegistryCredentialError) as caught:
            self.enqueue()
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual(self.records(), [])

    def test_enqueue_and_discard_failure_never_reflect_original_secret(self):
        self.server.queue_failure = True
        discard = patch.object(STORE.RegistryCredentialStore, "discard", side_effect=RuntimeError(SECRET))
        discard.start()
        self.addCleanup(discard.stop)
        with self.assertRaises(STORE.RegistryCredentialError) as caught:
            self.enqueue()
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)

    def test_expired_new_bench_reference_is_removed_without_creation(self):
        self.enqueue()
        store = STORE.RegistryCredentialStore(self.root)
        path = self.records()[0]
        plaintext = store.cipher.decrypt(path.read_bytes())
        path.write_bytes(store.cipher.encrypt_at_time(plaintext, int(time.time()) - STORE.MAX_AGE - 1))
        with self.assertRaises(STORE.RegistryCredentialError):
            self.perform()
        self.assertEqual(self.records(), [])
        self.server.docker_login.assert_not_called()

    def test_two_simultaneous_claims_allow_one_creation_only(self):
        self.enqueue()

        def claim():
            try:
                self.perform()
                return True
            except STORE.RegistryCredentialError:
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: claim(), range(2)))
        self.assertEqual(sum(results), 1)
        self.server.docker_login.assert_called_once()
        self.bench.assert_called_once()
        self.assertEqual(self.records(), [])

    def test_worker_failure_leaves_no_credential_envelope(self):
        self.enqueue()
        self.server.docker_login.side_effect = RuntimeError(SECRET)
        with self.assertRaises(STORE.RegistryCredentialError) as caught:
            self.perform()
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertEqual(self.records(), [])
        self.bench.assert_not_called()

    def test_invalid_registry_rejected_before_queue_or_store(self):
        with self.assertRaises(STORE.RegistryCredentialError) as caught:
            self.server.new_bench("synthetic", self.config, self.common, {"password": SECRET})
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertFalse(hasattr(self.server, "queued"))
        self.assertFalse((self.root / ".registry-job-secrets").exists())


if __name__ == "__main__":
    unittest.main()
