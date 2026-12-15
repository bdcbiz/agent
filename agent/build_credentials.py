"""One-job credential rendezvous. Only the Git fetch subprocess receives plaintext."""

import base64
import hashlib
import json
import os
import re
import socket
import stat
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

LIMIT = 65536
MANAGED_SOCKET_ROOT = Path("/run/almadrasa-agent-credentials")
MANAGED_SOCKET_FD = "ALMADRASA_CREDENTIAL_SOCKET_FD"
BUILD_PREFIX = "credential-free-v1-app-"
GITHUB_URL = re.compile(r"https://github[.]com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+[.]git\Z")
TOKEN = re.compile(r"ghs_[A-Za-z0-9_.-]{15,2048}\Z")


def validate_clone_urls(instructions):
    """Reject credential-bearing URLs before the Agent job is serialized."""
    for app in instructions:
        url = app.get("url", "")
        if not isinstance(url, str) or any(ch.isspace() for ch in url):
            raise ValueError("Invalid build clone URL")
        source = app.get("source", "")
        marker = app.get("git_app_source")
        if not isinstance(source, str):
            raise ValueError("Invalid build clone source")
        if marker:
            if (
                not isinstance(marker, str)
                or source != BUILD_PREFIX + marker
                or not GITHUB_URL.fullmatch(url)
            ):
                raise ValueError("Invalid GitHub App clone identity")
        elif source.startswith(BUILD_PREFIX):
            raise ValueError("GitHub App clone cache requires a runtime source")
        parsed = urlsplit(url)
        safe_http = parsed.scheme in ("http", "https") and parsed.username is None
        safe_ssh = parsed.scheme == "ssh" and parsed.hostname == "github.com" and parsed.username == "git"
        if not (
            parsed.hostname
            and parsed.password is None
            and not parsed.query
            and not parsed.fragment
            and (safe_http or safe_ssh)
            and not re.search(r"(?i)(?:gh[pousr]_|github_pat_)[A-Za-z0-9_.-]{15,}", url)
        ):
            raise ValueError("Build clone URL must be credential-free")


def _job_id(job_id):
    if not re.fullmatch(r"[1-9][0-9]{0,17}", str(job_id)):
        raise ValueError("invalid builder job ID")
    return str(job_id)


def _managed_address(job_id):
    directory = MANAGED_SOCKET_ROOT / _job_id(job_id)
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o750:
        raise ValueError("unsafe managed credential socket directory")
    return directory / "listener"


def _address(job_id):
    _job_id(job_id)
    namespace = hashlib.sha256(os.fsencode(os.getcwd())).hexdigest()[:16]
    directory = Path(tempfile.gettempdir()) / f"ag-git-{os.getuid()}-{namespace}"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("unsafe credential socket directory")
    return directory / str(job_id)


def _transfer(connection, value=None):
    if value is not None:
        data = json.dumps(value, separators=(",", ":")).encode()
        if len(data) > LIMIT:
            raise ValueError("credential message is too large")
        connection.sendall(data + b"\n")
        return None
    with connection.makefile("rb") as stream:
        data = stream.readline(LIMIT + 2)
        if not data.endswith(b"\n") or len(data) > LIMIT + 1:
            raise ValueError("invalid credential message")
        return json.loads(data)


def contact_worker(job_id, envelope=None):
    """Call only behind the existing authenticated Agent HTTPS route."""
    message = {"operation": "offer"} if envelope is None else {"operation": "deliver", "envelope": envelope}
    path = _managed_address(job_id) or _address(job_id)
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(path))
        _transfer(client, message)
        return _transfer(client)


def _worker_socket(job_id):
    path = _managed_address(job_id)
    descriptor = os.environ.pop(MANAGED_SOCKET_FD, None)
    if (path is None) != (descriptor is None):
        raise ValueError("managed credential socket is unavailable")
    if descriptor is None:
        return socket.socket(socket.AF_UNIX), _address(job_id)
    listener = socket.socket(fileno=int(descriptor))
    try:
        if listener.family != socket.AF_UNIX or listener.getsockname() != str(path):
            raise ValueError("unexpected managed credential socket")
        return listener, None
    except BaseException:
        listener.close()
        raise


def wait_for_credentials(job_id, instructions, *, timeout=240):
    expected = {row["source"] for row in instructions}
    requested = [
        {field: row[field] for field in ("app", "source", "hash", "url", "git_app_source")}
        for row in instructions
    ]
    private = X25519PrivateKey.generate()
    offer = {
        "job": str(job_id),
        "challenge": os.urandom(24).hex(),
        "public_key": base64.b64encode(
            private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ).decode(),
        "sources": requested,
    }
    server, legacy_path = _worker_socket(job_id)
    deadline = time.monotonic() + timeout
    with server:
        if legacy_path is not None:
            server.bind(str(legacy_path))
        try:
            server.listen(4)
            while (remaining := deadline - time.monotonic()) > 0:
                server.settimeout(remaining)
                try:
                    connection, _ = server.accept()
                except socket.timeout:
                    break
                with connection:
                    connection.settimeout(min(5, remaining))
                    try:
                        message = _transfer(connection)
                        if message == {"operation": "offer"}:
                            _transfer(connection, offer)
                            continue
                        credentials = _unseal(private, offer["challenge"], message["envelope"])
                        if set(credentials) != expected or not all(
                            isinstance(value, str) and TOKEN.fullmatch(value)
                            for value in credentials.values()
                        ):
                            raise ValueError("credential scope mismatch")
                        _transfer(connection, {"accepted": True})
                        return credentials
                    except (ValueError, KeyError, TypeError, OSError):
                        continue
        finally:
            if legacy_path is not None:
                legacy_path.unlink(missing_ok=True)
    raise TimeoutError("Git credentials were not delivered to this build")


def _unseal(private, challenge, envelope):
    from cryptography.exceptions import InvalidTag

    try:
        if envelope["challenge"] != challenge:
            raise ValueError("credential challenge mismatch")
        peer = X25519PublicKey.from_public_bytes(base64.b64decode(envelope["key"], validate=True))
        material = private.exchange(peer)
        key = hashlib.sha256(b"press-agent-git-v1:" + material).digest()
        payload = ChaCha20Poly1305(key).decrypt(
            base64.b64decode(envelope["nonce"], validate=True),
            base64.b64decode(envelope["message"], validate=True),
            challenge.encode(),
        )
        return json.loads(payload)
    except InvalidTag:
        raise ValueError("invalid credential envelope") from None


def git_fetch_environment(url, token):
    if not GITHUB_URL.fullmatch(url) or not TOKEN.fullmatch(token):
        raise ValueError("invalid Git fetch authorization")
    encoded = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    # Do not inherit unknown configuration overrides or trace destinations.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_TERMINAL_PROMPT="0",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_COUNT="3",
        GIT_CONFIG_KEY_0=f"http.{url}.extraHeader",
        GIT_CONFIG_VALUE_0=f"Authorization: Basic {encoded}",
        GIT_CONFIG_KEY_1="http.followRedirects",
        GIT_CONFIG_VALUE_1="false",
        GIT_CONFIG_KEY_2="http.sslVerify",
        GIT_CONFIG_VALUE_2="true",
    )
    return env
