"""Store guarded image evidence only when the Docker host protects it."""

import json
import os
import re
import stat
import subprocess
import uuid
from contextlib import contextmanager, suppress
from pathlib import Path

from agent.inplace_receipt import ReceiptRefused


def _file_identity(path):
    info = path.stat()
    return info.st_dev, info.st_ino


def _local_docker_socket():
    endpoint = os.environ.get("DOCKER_HOST") if not os.environ.get("DOCKER_CONTEXT") else None
    if not endpoint:
        endpoint = subprocess.check_output(
            ["docker", "context", "inspect", "--format", '{{(index .Endpoints "docker").Host}}'],
            text=True,
            timeout=15,
        ).strip()
    if not endpoint.startswith("unix:///"):
        raise ValueError("Host path proof requires a local Unix Docker socket")
    socket = Path(endpoint[len("unix://") :]).resolve(strict=True)
    if not socket.is_socket():
        raise ValueError("Host path proof requires a local Unix Docker socket")
    return socket


def _host_mount_points():
    # A writable bind of /export may contain a nested host bind alias to an
    # otherwise private parent. Inspect the Linux host topology as well.
    with Path("/proc/self/mountinfo").open(encoding="utf-8") as stream:
        for line in stream:
            raw = line.split()[4]
            yield Path(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), raw))


def _writable_sources(container_id):
    # Inspect stopped containers too. An existing container can be started
    # with its writable binds even when the guarded bench itself is locked.
    ids = subprocess.check_output(
        ["docker", "container", "ls", "--all", "--quiet", "--no-trunc"], text=True, timeout=30
    ).split()
    if container_id not in ids or any(not re.fullmatch(r"[a-f0-9]{64}", value) for value in ids):
        raise ValueError("Incomplete Docker container inventory")
    for start in range(0, len(ids), 64):
        batch = ids[start : start + 64]
        rows = subprocess.check_output(
            ["docker", "container", "inspect", "--format", "{{json .Mounts}}", *batch],
            text=True,
            timeout=30,
        ).splitlines()
        if len(rows) != len(batch):
            raise ValueError("Incomplete Docker mount inventory")
        for serialized in rows:
            for mount in json.loads(serialized):
                if mount["Type"] == "tmpfs":
                    continue
                source = Path(mount["Source"])
                if type(mount["RW"]) is not bool or not source.is_absolute():
                    raise ValueError("Unknown Docker mount")
                # A read-only parent bind need not make every nested mount
                # recursively read-only. An overlapping bind is ineligible.
                yield source


def _exposes(source, directory, identities):
    if _file_identity(source) in identities:
        return True
    directory_identity = _file_identity(directory)
    return any(_file_identity(parent) == directory_identity for parent in source.parents)


def _check_mount(mount, directory, identities, socket, socket_identity, host_mounts):
    source = mount.resolve(strict=True)
    nested = [child for child in host_mounts if source in child.parents]
    safe = True
    for path in [source, *nested]:
        try:
            reachable = path.resolve(strict=True)
            if _exposes(reachable, directory, identities):
                raise ReceiptRefused("A container mount exposes the guarded receipt directory")
            if reachable in socket.parents or _file_identity(reachable) == socket_identity:
                safe = False
        except OSError:
            safe = False
    return safe


def cache_isolated(directory, container_id):
    """Check real host paths and inode aliases in the local Docker inventory."""
    try:
        if directory is None or directory.resolve(strict=True) != directory:
            return False
        socket = _local_docker_socket()
        host_mounts = tuple(_host_mount_points())
        identities = {_file_identity(path) for path in (*directory.parents, directory)}
        socket_identity = _file_identity(socket)
        cache = directory / "app-image-proof"
        if cache.exists():
            identities.add(_file_identity(cache))
        isolated = True
        for mount in _writable_sources(container_id):
            try:
                if not _check_mount(mount, directory, identities, socket, socket_identity, host_mounts):
                    isolated = False
            except OSError:
                isolated = False
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, IndexError):
        return False
    return isolated


@contextmanager
def _private_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("Unsafe image proof cache directory")
        yield descriptor
    finally:
        os.close(descriptor)


def read_image_proof(directory, key):
    try:
        with _private_directory(directory) as parent:
            fd = os.open("app-image-proof", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1
                ):
                    return None
                data = stream.read(4097)
                if len(data) > 4096:
                    return None
                record = json.loads(data)
        proof = record["proof"]
        if (
            record["key"] == key
            and set(proof) == {"app_tree_sha256", "app_tree_loader_sha256"}
            and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in proof.values())
        ):
            return proof
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def save_image_proof(directory, key, proof):
    try:
        with _private_directory(directory) as parent:
            staged = "app-image-proof-" + uuid.uuid4().hex
            fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            try:
                with os.fdopen(fd, "w") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    json.dump({"key": key, "proof": proof}, stream)
                os.replace(staged, "app-image-proof", src_dir_fd=parent, dst_dir_fd=parent)
            finally:
                with suppress(OSError):
                    os.unlink(staged, dir_fd=parent)
    except OSError:
        # An unavailable cache never substitutes for the uncached proof.
        pass
