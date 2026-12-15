"""Host-side Docker mount checks for guarded receipt paths."""

import json
import os
import re
import subprocess
from pathlib import Path

from agent.exceptions import ReceiptRefused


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


def _mount_sources(required_container):
    # Inspect stopped containers too. An existing container can be started
    # with its writable binds even when the guarded bench itself is locked.
    ids = subprocess.check_output(
        ["docker", "container", "ls", "--all", "--quiet", "--no-trunc"], text=True, timeout=30
    ).split()
    if (required_container is not None and required_container not in ids) or any(
        not re.fullmatch(r"[a-f0-9]{64}", value) for value in ids
    ):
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


def canonical_receipt_path(path):
    """Reject path aliases, including symlinks in any existing ancestor."""
    path = Path(path).absolute()
    try:
        resolved = path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as error:
        raise ReceiptRefused("Could not resolve the guarded receipt path") from error
    if resolved != path:
        raise ReceiptRefused("Guarded receipt paths must be canonical and contain no symlinks")
    return path


def _receipts_exposed(source, directory, identities, directory_identity):
    if source == directory or directory in source.parents or _file_identity(source) in identities:
        return True
    return directory_identity is not None and any(
        _file_identity(parent) == directory_identity for parent in source.parents
    )


def _reachable_sources(mount, host_mounts):
    source = mount.resolve(strict=True)
    yield source
    for child in host_mounts:
        if source in child.parents:
            yield child.resolve(strict=True)


def audit_receipt_mounts(directory, *, required_container=None):
    """Prove the receipt path is isolated, or refuse before any write."""
    directory = canonical_receipt_path(directory)
    try:
        socket = _local_docker_socket()
        host_mounts = tuple(_host_mount_points())
        identities = {_file_identity(path) for path in directory.parents}
        directory_identity = _file_identity(directory) if directory.exists() else None
        if directory_identity is not None:
            identities.add(directory_identity)
        reachable = set()
        for mount in _mount_sources(required_container):
            for source in _reachable_sources(mount, host_mounts):
                if _receipts_exposed(source, directory, identities, directory_identity):
                    raise ReceiptRefused("A container mount exposes the guarded receipt directory")
                reachable.add(source)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, IndexError) as error:
        raise ReceiptRefused("Could not prove the guarded receipt directory is isolated") from error
    return socket, reachable
