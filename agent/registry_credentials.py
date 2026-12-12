"""Short-lived registry credentials kept out of RQ and native job records."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import time
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

MAX_AGE = 600
MAX_RECORDS = 128
MAX_BYTES = 65536
REFERENCE = re.compile(r"[a-f0-9]{64}\.enc\Z")
PURPOSES = frozenset(
    {
        "registry-push",
        "registry-pull",
        "bench-inplace",
        "bench-new",
        "site-new",
        "site-new-backup",
        "site-restore",
        "site-backup",
    }
)
INITIALIZATION_OPERATIONS = frozenset(
    {
        "New Bench",
        "New Site",
        "New Site from Backup",
        "Restore Site",
        "Backup Site",
    }
)
_PRIVATE_INITIALIZATION = ContextVar("agent_private_initialization_execution", default=None)


class RegistryCredentialError(RuntimeError):
    pass


def new_bench_execution_is_private():
    return initialization_operation() == "New Bench"


def initialization_operation():
    return _PRIVATE_INITIALIZATION.get()


def initialization_execution_is_private():
    return initialization_operation() is not None


def initialization_preserves_output():
    # Existing Site workflows parse SQL/installed-app output in memory.
    return initialization_operation() in INITIALIZATION_OPERATIONS - {"New Bench"}


def private_initialization_data(data):
    """Allow only fixed labels and typed status/timing metadata to persist."""
    operation = initialization_operation()
    if operation is None:
        return data
    status = data.get("status")
    if not isinstance(status, str) or status not in {"Pending", "Running", "Success", "Failure"}:
        status = "Running"
    result = {"command": operation + " command", "status": status, "output": operation + " operation"}
    for key in ("start", "end", "duration"):
        if isinstance(data.get(key), (datetime, timedelta, int, float)):
            result[key] = data[key]
    if data.get("returncode") is None or type(data.get("returncode")) is int:
        result["returncode"] = data.get("returncode")
    return result


@contextmanager
def private_initialization_execution(operation):
    """A fixed operation scope; never accept names/configuration as labels."""
    if operation not in INITIALIZATION_OPERATIONS:
        raise RegistryCredentialError("Private initialization operation is invalid")
    token = _PRIVATE_INITIALIZATION.set(operation)
    try:
        yield
    except BaseException:
        # Native Job/RQ exception serialization happens after this scope exits.
        raise RegistryCredentialError(operation + " initialization failed") from None
    finally:
        _PRIVATE_INITIALIZATION.reset(token)


@contextmanager
def private_new_bench_execution():
    """Protect only synchronous New Bench execution; never change another task."""
    with private_initialization_execution("New Bench"):
        yield


def _check_private(info, mode):
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
        raise RegistryCredentialError("Registry credential store is not private")


@contextmanager
def _private_file(path, flags):
    descriptor = os.open(path, flags | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        _check_private(info, 0o600)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_BYTES:
            raise RegistryCredentialError("Registry credential reference is invalid")
        mode = "r+b" if flags & os.O_RDWR else ("wb" if flags & os.O_WRONLY else "rb")
        with os.fdopen(descriptor, mode, closefd=False) as stream:
            yield stream
    finally:
        os.close(descriptor)


class RegistryCredentialStore:
    """Host-side encrypted one-use envelopes; never a bench/image directory."""

    def __init__(self, agent_directory):
        try:
            from cryptography.fernet import Fernet, InvalidToken
        except ImportError:
            raise RegistryCredentialError(
                "Required credential encryption dependency is unavailable"
            ) from None
        self.fernet = Fernet
        self.invalid_token = InvalidToken
        base = Path(agent_directory).absolute()
        if base.resolve() != base or not base.is_dir():
            raise RegistryCredentialError("Agent directory must be canonical")
        self.directory = base / ".registry-job-secrets"
        self.directory.mkdir(mode=0o700, exist_ok=True)
        info = self.directory.lstat()
        _check_private(info, 0o700)
        if not stat.S_ISDIR(info.st_mode):
            raise RegistryCredentialError("Registry credential store is invalid")
        self.cipher = self._cipher()

    def _cipher(self):
        lock = self.directory / ".key.lock"
        with _private_file(lock, os.O_RDWR | os.O_CREAT) as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            key = self.directory / ".key"
            try:
                with _private_file(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as target:
                    os.write(target.fileno(), self.fernet.generate_key())
                    os.fsync(target.fileno())
            except FileExistsError:
                pass
            with _private_file(key, os.O_RDONLY) as target:
                return self.fernet(target.read())

    @staticmethod
    def _scope(images):
        if not isinstance(images, list) or not images or not all(isinstance(x, str) and x for x in images):
            raise RegistryCredentialError("Registry image selection is invalid")
        if any(
            len(x) > 1024
            or x.startswith("-")
            or "://" in x
            or any(c in x for c in "?#\\")
            or any(ord(c) < 33 for c in x)
            for x in images
        ):
            raise RegistryCredentialError("Registry image selection is invalid")
        if any("@" in x and not re.fullmatch(r"[^@]+@sha256:[a-f0-9]{64}", x) for x in images):
            raise RegistryCredentialError("Registry image selection is invalid")
        return hashlib.sha256(json.dumps(images, separators=(",", ":")).encode()).hexdigest()

    @staticmethod
    def validate_registry(registry):
        if not isinstance(registry, dict) or not all(
            isinstance(registry.get(key), str) and registry[key] for key in ("url", "username", "password")
        ):
            raise RegistryCredentialError("Registry authentication is not configured")
        endpoint = registry["url"]
        try:
            if len(endpoint) > 1024 or endpoint.startswith("-") or any(ord(c) < 33 for c in endpoint):
                raise ValueError
            parsed = urlsplit(endpoint if "://" in endpoint else "//" + endpoint)
            if (
                parsed.scheme not in ("", "http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.query
                or parsed.fragment
                or parsed.path not in ("", "/")
            ):
                raise ValueError
            _ = parsed.port  # Native URL parser rejects malformed/out-of-range ports.
            if not re.fullmatch(r"[A-Za-z0-9.:-]+", parsed.hostname):
                raise ValueError
            if any(ord(c) < 33 for c in registry["username"]):
                raise ValueError
        except ValueError:
            raise RegistryCredentialError("Registry authentication endpoint is invalid") from None

    def _path(self, reference):
        if not isinstance(reference, str) or not REFERENCE.fullmatch(reference):
            raise RegistryCredentialError("Registry credential reference is invalid")
        return self.directory / reference

    def _remove(self, path, stream):
        current = path.lstat()
        opened = os.fstat(stream.fileno())
        if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
            raise RegistryCredentialError("Registry credential reference changed")
        path.unlink()

    def _prune(self):
        records = list(self.directory.glob("*.enc"))
        if len(records) > MAX_RECORDS:
            raise RegistryCredentialError("Registry credential store capacity reached")
        for path in records:
            with suppress(FileNotFoundError), _private_file(path, os.O_RDONLY) as stream:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
                if os.fstat(stream.fileno()).st_nlink != 1:
                    continue
                timestamp = self.cipher.extract_timestamp(stream.read())
                if time.time() - timestamp > MAX_AGE:
                    self._remove(path, stream)
        if len(list(self.directory.glob("*.enc"))) >= MAX_RECORDS:
            raise RegistryCredentialError("Registry credential store capacity reached")

    def store(self, images, registry):
        self._scope(images)
        self.validate_registry(registry)
        return self.store_auth("registry-push", {"images": images}, registry)

    @staticmethod
    def _binding(purpose, binding):
        if (
            not isinstance(purpose, str)
            or purpose not in PURPOSES
            or not isinstance(binding, dict)
            or not binding
        ):
            raise RegistryCredentialError("Credential job scope is invalid")
        try:
            value = json.dumps(binding, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError):
            raise RegistryCredentialError("Credential job scope is invalid") from None
        if len(value) > MAX_BYTES // 2:
            raise RegistryCredentialError("Credential job scope is invalid")
        return hashlib.sha256(value.encode()).hexdigest()

    def store_auth(self, purpose, binding, payload):
        scope = self._binding(purpose, binding)
        if not isinstance(payload, dict):
            raise RegistryCredentialError("Authentication payload is invalid")
        self._prune()
        try:
            encoded = json.dumps(
                {"version": 2, "purpose": purpose, "binding": scope, "payload": payload},
                allow_nan=False,
            ).encode()
        except (TypeError, ValueError):
            raise RegistryCredentialError("Authentication payload is invalid") from None
        if len(encoded) > MAX_BYTES // 2:
            raise RegistryCredentialError("Registry authentication payload is too large")
        path = self._path(secrets.token_hex(32) + ".enc")
        token = self.cipher.encrypt(encoded)
        with _private_file(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as stream:
            os.write(stream.fileno(), token)
            os.fsync(stream.fileno())
        return path.name

    def consume(self, images, reference):
        self._scope(images)
        return self.consume_auth("registry-push", {"images": images}, reference)

    def consume_auth(self, purpose, binding, reference):
        scope = self._binding(purpose, binding)
        path = self._path(reference)
        try:
            with _private_file(path, os.O_RDONLY) as stream:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
                if os.fstat(stream.fileno()).st_nlink != 1:
                    raise RegistryCredentialError("Registry credential reference was already consumed")
                token = stream.read()
                payload = json.loads(self.cipher.decrypt(token))
                if payload.get("version") != 2 or payload.get("purpose") != purpose:
                    raise RegistryCredentialError("Registry credential reference is invalid")
                if payload.get("binding") != scope:
                    raise RegistryCredentialError("Registry credential reference does not match this job")
                self._remove(path, stream)
                self.cipher.decrypt(token, ttl=MAX_AGE)
                if not isinstance(payload["payload"], dict):
                    raise RegistryCredentialError("Authentication payload is invalid")
                return payload["payload"]
        except (OSError, self.invalid_token, ValueError, KeyError):
            raise RegistryCredentialError("Registry credential reference expired or unavailable") from None

    def discard(self, reference):
        path = self._path(reference)
        try:
            with _private_file(path, os.O_RDONLY) as stream:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
                self._remove(path, stream)
        except FileNotFoundError:
            return
