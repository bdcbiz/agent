"""Verify an in-place app tree against a local, immutable Docker image."""

import hashlib
import json
import re
import subprocess
import tarfile
import tempfile
import uuid
from datetime import datetime
from pathlib import PurePosixPath

from agent.inplace_receipt import ReceiptRefused, sha256_stream


def docker_inspect(args):
    try:
        result = subprocess.run(
            ["docker", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=60,
        )
        return json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise ReceiptRefused("Could not inspect the guarded container or image") from error


def docker_timestamp(value):
    # Docker emits RFC3339Nano. Keep nanoseconds on Python versions whose
    # datetime parser only supports milliseconds and microseconds.
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})", value)
    if not match:
        raise ValueError("Invalid Docker timestamp")
    seconds, fraction, zone = match.groups()
    instant = datetime.fromisoformat(seconds + zone.replace("Z", "+00:00"))
    if instant.year <= 1:
        raise ValueError("Docker timestamp was never set")
    return instant, int((fraction or "").ljust(9, "0"))


def _reject_app_mounts(path, mounts):
    for row in mounts:
        destination = PurePosixPath(row["Destination"])
        if destination == path or destination in path.parents or path in destination.parents:
            raise ReceiptRefused("A mount shadows the committed app tree")


def _app_symlink_target(member, entry, app_root):
    target = PurePosixPath(member.linkname)
    if target.is_absolute():
        if (target != app_root and app_root not in target.parents) or ".." in target.parts:
            raise ReceiptRefused("An app symlink may escape the committed app tree")
    else:
        # Leading traversal is relative to the entry's ordinary parent
        # directories. Refuse traversal through a potentially symlinked name.
        leading = next((i for i, part in enumerate(target.parts) if part != ".."), len(target.parts))
        if ".." in target.parts[leading:] or leading >= len(entry.parts) - 1:
            raise ReceiptRefused("An app symlink may escape the committed app tree")
    return member.linkname


def _entry_identity(archive, member, path, app_root):
    content = None
    if member.isfile():
        with archive.extractfile(member) as source:
            content = sha256_stream(source)
    elif member.issym():
        content = _app_symlink_target(member, path, app_root)
    elif member.islnk():
        target = PurePosixPath(member.linkname)
        if target.is_absolute() or ".." in target.parts or path.parts[0] != target.parts[0]:
            raise ReceiptRefused("An app hardlink escapes the committed app tree")
        content = member.linkname
    elif not member.isdir():
        raise ReceiptRefused("Unsupported entry in the committed app tree")
    attributes = sorted(
        (key, value) for key, value in member.pax_headers.items() if key.startswith("SCHILY.xattr.")
    )
    return member.type.hex(), member.mode, member.uid, member.gid, content, attributes


def _without_derived_bytecode(entries):
    file_types = {kind.hex() for kind in tarfile.REGULAR_TYPES}
    link_types = {tarfile.SYMTYPE.hex(), tarfile.LNKTYPE.hex()}
    # A tracked link can make a cache entry part of the effective app tree.
    link_targets = {
        PurePosixPath(target).name for kind, _, _, _, target, _ in entries.values() if kind in link_types
    }
    entries = {
        entry: identity
        for entry, identity in entries.items()
        if not (
            entry.suffix in {".pyc", ".pyo"} and identity[0] in file_types and entry.name not in link_targets
        )
    }
    cache_directories = {
        entry
        for entry, identity in entries.items()
        if entry.name == "__pycache__"
        and identity[0] == tarfile.DIRTYPE.hex()
        and entry.name not in link_targets
    }
    # Keep cache directories containing any entry that still needs verification.
    occupied = {parent for entry in entries.keys() - cache_directories for parent in entry.parents}
    empty_caches = cache_directories - occupied
    return {entry: identity for entry, identity in entries.items() if entry not in empty_caches}


def _app_tree(container, path):
    entries = {}
    with tempfile.TemporaryFile() as output:
        subprocess.run(
            ["docker", "cp", f"{container}:{path}", "-"],
            stdout=output,
            stderr=subprocess.DEVNULL,
            timeout=300,
            check=True,
        )
        output.seek(0)
        with tarfile.open(fileobj=output, mode="r|") as archive:
            for member in archive:
                entry = PurePosixPath(member.name)
                if entry.is_absolute() or ".." in entry.parts or entry in entries:
                    raise ReceiptRefused("Invalid path in the committed app tree")
                entries[entry] = _entry_identity(archive, member, entry, path)
    root = PurePosixPath(path.name)
    if root not in entries or entries[root][0] != tarfile.DIRTYPE.hex():
        raise ReceiptRefused("The app tree is not a directory")
    if any(entry != root and root not in entry.parents for entry in entries):
        raise ReceiptRefused("Unexpected path outside the committed app tree")
    return {str(entry): identity for entry, identity in _without_derived_bytecode(entries).items()}


def verify_app_content(bench_path, container_id, mounts, image_id):
    path = PurePosixPath(bench_path) / "apps"
    _reject_app_mounts(path, mounts)
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise ReceiptRefused("Expected an immutable image ID for the committed app tree")

    reference = "guarded-app-proof-" + uuid.uuid4().hex
    try:
        tmpfs = docker_inspect(
            ["container", "inspect", "--format", "{{json .HostConfig.Tmpfs}}", container_id]
        )
        _reject_app_mounts(path, [{"Destination": destination} for destination in tmpfs or {}])
        subprocess.run(
            [
                "docker",
                "exec",
                container_id,
                "sh",
                "-ec",
                'test "$(readlink -e -- "$1")" = "$1"',
                "app-tree",
                str(path),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=True,
        )
        created = None
        try:
            created = subprocess.run(
                [
                    "docker",
                    "create",
                    "--name",
                    reference,
                    "--label",
                    f"com.frappe.agent.inplace-proof.for={container_id}",
                    "--network",
                    "none",
                    "--pull",
                    "never",
                    "--entrypoint",
                    "/bin/false",
                    image_id,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=60,
                check=True,
            ).stdout.strip()
            if not re.fullmatch(r"[a-f0-9]{64}", created):
                raise ReceiptRefused("Could not identify the app image inspection container")
            _reject_app_mounts(
                path, docker_inspect(["container", "inspect", "--format", "{{json .Mounts}}", created])
            )
            committed = _app_tree(created, path)
            if _app_tree(container_id, path) != committed:
                raise ReceiptRefused("Running app files differ from the committed image")
        finally:
            subprocess.run(
                ["docker", "rm", "-v", reference],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
                # A failed create may never have materialized the container.
                check=bool(created),
            )
    except (OSError, subprocess.SubprocessError, tarfile.TarError) as error:
        raise ReceiptRefused("Could not compare running app files with the committed image") from error
    return hashlib.sha256(json.dumps(committed, sort_keys=True).encode()).hexdigest()
