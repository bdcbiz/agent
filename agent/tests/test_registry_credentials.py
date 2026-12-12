"""Synthetic filesystem and source-bound publish regressions; no daemon/network/site."""

from __future__ import annotations

import ast
import concurrent.futures
import importlib.util
import json
import os
import shlex
import signal
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "registry_credentials_test_subject", ROOT / "registry_credentials.py"
)
CREDENTIALS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CREDENTIALS)
PASSWORD = "SYNTHETIC_REGISTRY_PASSWORD_NEVER_LOG"
REGISTRY = {"url": "registry.invalid", "username": "synthetic-user", "password": PASSWORD}
IMAGES = ["registry.invalid/synthetic/image:review"]


class TestRegistryCredentialStore(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store = CREDENTIALS.RegistryCredentialStore(self.root)

    def test_shared_purpose_and_canonical_binding_are_enforced(self):
        binding = {"bench": "synthetic", "apps": [{"app": "synthetic", "hash": "a" * 40}]}
        reference = self.store.store_auth("bench-inplace", binding, {"password": PASSWORD})
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume_auth("registry-pull", binding, reference)
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume_auth("bench-inplace", {**binding, "bench": "other"}, reference)
        reordered = {"apps": binding["apps"], "bench": "synthetic"}
        self.assertEqual(
            self.store.consume_auth("bench-inplace", reordered, reference), {"password": PASSWORD}
        )

    def test_unsupported_purpose_is_rejected_before_creation(self):
        for purpose in ("arbitrary", None, []):
            with self.assertRaises(CREDENTIALS.RegistryCredentialError):
                self.store.store_auth(purpose, {"scope": "synthetic"}, {"password": PASSWORD})
        self.assertEqual(list(self.store.directory.glob("*.enc")), [])

    def test_registry_endpoint_cannot_put_userinfo_or_query_credentials_in_argv(self):
        for endpoint in (
            "https://synthetic:" + PASSWORD + "@registry.invalid",
            "synthetic:" + PASSWORD + "@registry.invalid",
            "registry.invalid?token=" + PASSWORD,
            "registry.invalid#" + PASSWORD,
            "-" + PASSWORD,
            "registry.invalid\x00",
            "registry.invalid/synthetic",
        ):
            with self.assertRaises(CREDENTIALS.RegistryCredentialError) as caught:
                self.store.store(IMAGES, {**REGISTRY, "url": endpoint})
            self.assertNotIn(PASSWORD, str(caught.exception))
        self.assertEqual(list(self.store.directory.glob("*.enc")), [])

    def test_public_endpoint_forms_and_immutable_image_digest_are_preserved(self):
        image = ["registry.invalid/synthetic/image@sha256:" + "a" * 64]
        for endpoint in (
            "registry.invalid",
            "https://registry.invalid",
            "registry.invalid:5000",
            "[::1]:5000",
        ):
            registry = {**REGISTRY, "url": endpoint}
            reference = self.store.store(image, registry)
            self.assertEqual(self.store.consume(image, reference), registry)
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.store(["synthetic:" + PASSWORD + "@registry.invalid/synthetic"], REGISTRY)

    def test_image_query_fragment_and_backslash_never_enter_queue_scope(self):
        for image in (
            "registry.invalid/synthetic?token=" + PASSWORD,
            "registry.invalid/synthetic#" + PASSWORD,
            "registry.invalid\\synthetic:" + PASSWORD,
        ):
            with self.assertRaises(CREDENTIALS.RegistryCredentialError) as caught:
                self.store.store([image], REGISTRY)
            self.assertNotIn(PASSWORD, str(caught.exception))
        self.assertEqual(list(self.store.directory.glob("*.enc")), [])

    def test_missing_crypto_dependency_does_not_break_module_import(self):
        import builtins

        native_import = builtins.__import__

        def without_crypto(name, *args, **kwargs):
            if name.startswith("cryptography"):
                raise ImportError("synthetic unavailable dependency")
            return native_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=without_crypto):
            spec = importlib.util.spec_from_file_location(
                "credential_lazy_import", ROOT / "registry_credentials.py"
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            with self.assertRaisesRegex(module.RegistryCredentialError, "dependency is unavailable"):
                module.RegistryCredentialStore(self.root)

    def test_encrypted_private_one_use_envelope(self):
        reference = self.store.store(IMAGES, REGISTRY)
        path = self.store.directory / reference
        self.assertNotIn(PASSWORD.encode(), path.read_bytes())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((path.parent / ".key").stat().st_mode), 0o600)
        self.assertEqual(self.store.consume(IMAGES, reference), REGISTRY)
        self.assertFalse(path.exists())
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume(IMAGES, reference)

    def test_wrong_images_do_not_consume_another_job_credentials(self):
        reference = self.store.store(IMAGES, REGISTRY)
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume(["registry.invalid/synthetic/other:review"], reference)
        self.assertEqual(self.store.consume(IMAGES, reference), REGISTRY)

    def test_real_two_thread_consumption_has_exactly_one_winner(self):
        reference = self.store.store(IMAGES, REGISTRY)

        def consume():
            try:
                self.store.consume(IMAGES, reference)
                return "consumed"
            except CREDENTIALS.RegistryCredentialError:
                return "denied"

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            result = list(executor.map(lambda _: consume(), range(2)))
        self.assertCountEqual(result, ["consumed", "denied"])

    def test_concurrent_store_initialization_keeps_one_shared_key(self):
        directory = self.root / "simultaneous-initialization"
        directory.mkdir()

        def create(_):
            store = CREDENTIALS.RegistryCredentialStore(directory)
            return store.store(IMAGES, REGISTRY)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            references = list(executor.map(create, range(2)))
        store = CREDENTIALS.RegistryCredentialStore(directory)
        self.assertEqual([store.consume(IMAGES, ref) for ref in references], [REGISTRY, REGISTRY])

    def test_next_submission_prunes_only_expired_encrypted_records(self):
        reference = self.store.store(IMAGES, REGISTRY)
        path = self.store.directory / reference
        plain = self.store.cipher.decrypt(path.read_bytes())
        path.write_bytes(self.store.cipher.encrypt_at_time(plain, int(time.time()) - CREDENTIALS.MAX_AGE - 2))
        current = self.store.store(IMAGES, REGISTRY)
        self.assertFalse(path.exists())
        self.assertEqual(self.store.consume(IMAGES, current), REGISTRY)

    def test_expired_envelope_is_denied_and_removed(self):
        reference = self.store.store(IMAGES, REGISTRY)
        path = self.store.directory / reference
        plain = self.store.cipher.decrypt(path.read_bytes())
        path.write_bytes(self.store.cipher.encrypt_at_time(plain, int(time.time()) - CREDENTIALS.MAX_AGE - 2))
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume(IMAGES, reference)
        self.assertFalse(path.exists())

    def test_reference_traversal_and_symlink_are_denied(self):
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume(IMAGES, "../outside")
        reference = self.store.store(IMAGES, REGISTRY)
        path = self.store.directory / reference
        path.unlink()
        outside = self.root / "outside"
        outside.write_text("synthetic unrelated file")
        path.symlink_to(outside)
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume(IMAGES, reference)
        self.assertEqual(outside.read_text(), "synthetic unrelated file")

    def test_hardlink_and_world_readable_file_are_denied(self):
        reference = self.store.store(IMAGES, REGISTRY)
        path = self.store.directory / reference
        link = self.root / "hardlink"
        os.link(path, link)
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume(IMAGES, reference)
        link.unlink()
        path.chmod(0o644)
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume(IMAGES, reference)

    def test_corrupt_record_and_insecure_key_are_denied(self):
        reference = self.store.store(IMAGES, REGISTRY)
        path = self.store.directory / reference
        path.write_bytes(b"synthetic-corruption")
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            self.store.consume(IMAGES, reference)
        (self.store.directory / ".key").chmod(0o644)
        with self.assertRaises(CREDENTIALS.RegistryCredentialError):
            CREDENTIALS.RegistryCredentialStore(self.root)


class SafeAgentException(Exception):
    def __init__(self, data):
        self.data = data
        super().__init__(data)


def source_bound_server():
    """Compile actual changed method bodies; the queue boundary is an explicit unit spy."""
    tree = ast.parse((ROOT / "server.py").read_text())
    server = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Server")
    wanted = {
        "docker_login",
        "push_images_to_registry",
        "_push_images_to_registry_job",
        "_push_images_to_registry",
        "_registry_image_command",
    }
    methods = [node for node in server.body if isinstance(node, ast.FunctionDef) and node.name in wanted]

    def queued(_name):
        def decorate(function):
            def enqueue(instance, *args, **kwargs):
                if instance.queue_failure:
                    raise RuntimeError("synthetic queue failure")
                instance.queue_arguments = (args, kwargs)
                instance.native_job_data = json.dumps({"args": args, "kwargs": kwargs})
                return 1

            enqueue.worker_body = function
            return enqueue

        return decorate

    module = ast.Module(
        body=[ast.ClassDef(name="Subject", bases=[], keywords=[], body=methods, decorator_list=[])],
        type_ignores=[],
    )
    ast.fix_missing_locations(module)
    namespace = {
        "job": queued,
        "step": lambda _: lambda function: function,
        "RegistryCredentialStore": CREDENTIALS.RegistryCredentialStore,
        "subprocess": subprocess,
        "AgentException": SafeAgentException,
        "shlex": shlex,
        "os": os,
        "signal": signal,
    }
    exec(compile(module, str(ROOT / "server.py"), "exec"), namespace)
    return namespace["Subject"]


class TestNativePublishBoundary(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.server = source_bound_server()()
        self.server.directory = str(self.root)
        self.server.queue_failure = False
        self.server.executed = []
        self.server.execute = self.server.executed.append
        binary = self.root / "docker"
        binary.write_text(
            "#!/usr/bin/env python3\nimport json,os,sys\n"
            "if sys.argv[1] in ('push','pull'):\n"
            " print(os.environ['SYNTHETIC_EXPECTED_PASSWORD'],file=sys.stderr)\n sys.exit(0)\n"
            "p=sys.stdin.read()\n"
            "result={'argv':sys.argv[1:],"
            "'stdin_matches':p==os.environ['SYNTHETIC_EXPECTED_PASSWORD']}\n"
            "open(os.environ['SYNTHETIC_DOCKER_RECEIPT'],'w').write(json.dumps(result))\n"
            "print(p,file=sys.stderr)\nsys.exit(int(os.environ.get('SYNTHETIC_LOGIN_EXIT','0')))\n"
        )
        binary.chmod(0o700)
        self.receipt = self.root / "docker-receipt.json"
        self.environment = patch.dict(
            os.environ,
            {
                "PATH": str(self.root) + os.pathsep + os.environ["PATH"],
                "SYNTHETIC_DOCKER_RECEIPT": str(self.receipt),
                "SYNTHETIC_EXPECTED_PASSWORD": PASSWORD,
            },
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_queue_has_only_reference_and_worker_uses_real_password_stdin(self):
        self.assertEqual(self.server.push_images_to_registry(IMAGES, REGISTRY), 1)
        self.assertNotIn(PASSWORD, self.server.native_job_data)
        self.assertNotIn("registry_settings", self.server.native_job_data)
        args, kwargs = self.server.queue_arguments
        self.server._push_images_to_registry_job.worker_body(self.server, *args, **kwargs)
        receipt = json.loads(self.receipt.read_text())
        self.assertTrue(receipt["stdin_matches"])
        self.assertIn("--password-stdin", receipt["argv"])
        self.assertNotIn(PASSWORD, json.dumps(receipt["argv"]))
        self.assertEqual(self.server.executed, [])
        self.assertEqual(list((self.root / ".registry-job-secrets").glob("*.enc")), [])

    def test_reflected_password_on_login_failure_never_leaves_method(self):
        login_failure = patch.dict(os.environ, {"SYNTHETIC_LOGIN_EXIT": "1"})
        with login_failure, self.assertRaises(SafeAgentException) as caught:
            self.server.docker_login(REGISTRY)
        self.assertNotIn(PASSWORD, str(caught.exception))
        self.assertNotIn(PASSWORD, json.dumps(caught.exception.data))

    def test_timeout_does_not_forward_captured_output(self):
        timeout = patch.object(
            subprocess, "run", side_effect=subprocess.TimeoutExpired("docker", 30, stderr=PASSWORD)
        )
        with timeout, self.assertRaises(SafeAgentException) as caught:
            self.server.docker_login(REGISTRY)
        self.assertNotIn(PASSWORD, str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)

    def test_queue_failure_removes_encrypted_envelope(self):
        self.server.queue_failure = True
        with self.assertRaises(RuntimeError):
            self.server.push_images_to_registry(IMAGES, REGISTRY)
        self.assertEqual(list((self.root / ".registry-job-secrets").glob("*.enc")), [])


if __name__ == "__main__":
    unittest.main()
