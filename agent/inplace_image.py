"""Verify an in-place app tree against a local, immutable Docker image."""

import base64
import hashlib
import json
import re
import subprocess
import tarfile
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path, PurePosixPath
from posixpath import normpath

from agent.inplace_receipt import ReceiptRefused, sha256_stream

MAX_BYTECODE_PROOF_BYTES = 8 * 1024 * 1024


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


def _link_targets(members, root):
    targets = set()
    for entry, member in members.items():
        if member.islnk():
            targets.add(PurePosixPath(member.linkname))
        elif member.issym():
            target = PurePosixPath(member.linkname)
            if target.is_absolute():
                targets.add(target.relative_to(root.parent))
            else:
                targets.add(PurePosixPath(normpath(entry.parent / target)))
    return targets


class _AppTree:
    def __init__(self, archive, members, entries, root):
        self.archive = archive
        self.members = members
        self.entries = entries
        self.link_targets = _link_targets(members, root)

    def plain_file(self, path):
        member = self.members.get(path)
        if member is None or not member.isfile():
            return False
        # A linked file or directory could make the cache loadable under
        # another name, including by a sourceless loader.
        return (
            all(
                parent in self.members and self.members[parent].isdir() and parent not in self.link_targets
                for parent in path.parents
                if parent != PurePosixPath(".")
            )
            and path not in self.link_targets
        )

    def encode(self, path):
        with self.archive.extractfile(self.members[path]) as stream:
            return base64.b64encode(stream.read()).decode("ascii")

    def mtime(self, path):
        member = self.members[path]
        # Preserve whole seconds without rounding PAX nanoseconds through a float.
        return int(Decimal(member.pax_headers.get("mtime", str(member.mtime))))


def _bytecode_proof_inputs(committed, running, root, differences):
    batch = []
    total = 0
    for cache in sorted(differences):
        if cache.parent.name != "__pycache__" or not re.fullmatch(r".+\.[^.]+\.pyc", cache.name):
            return []
        name = cache.name.rsplit(".", 2)[0]
        source = cache.parent.parent / (name + ".py")
        if any(not tree.plain_file(path) for tree in (committed, running) for path in (source, cache)):
            return []
        if committed.entries[source] != running.entries[source]:
            return []
        total += committed.members[source].size + committed.members[cache].size + running.members[cache].size
        if total > MAX_BYTECODE_PROOF_BYTES:
            return []
        try:
            sides = [[tree.mtime(source), tree.encode(cache)] for tree in (committed, running)]
        except (InvalidOperation, ValueError, OverflowError):
            return []
        batch.append([str(root.parent / source), cache.name, running.encode(source), sides])
    return batch


def _proven_bytecode_differences(container, root, committed, running):
    if committed.entries.keys() != running.entries.keys():
        return set()
    differences = {
        entry for entry, identity in committed.entries.items() if running.entries[entry] != identity
    }
    batch = _bytecode_proof_inputs(committed, running, root, differences)
    if not batch:
        return set()
    checker = Path(__file__).with_name("inplace_bytecode.py").read_text(encoding="utf-8")
    result = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            "--user",
            "frappe",
            container,
            str(root.parent / "env/bin/python"),
            "-I",
            "-S",
            "-B",
            "-c",
            checker,
        ],
        input=json.dumps(batch),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=30,
        check=True,
        text=True,
    )
    return differences if result.stdout.strip() == "true" else set()


@contextmanager
def _app_tree(container, path):
    entries = {}
    members = {}
    with tempfile.TemporaryFile() as output:
        subprocess.run(
            ["docker", "cp", f"{container}:{path}", "-"],
            stdout=output,
            stderr=subprocess.DEVNULL,
            timeout=300,
            check=True,
        )
        output.seek(0)
        with tarfile.open(fileobj=output, mode="r:") as archive:
            root = PurePosixPath(path.name)
            for member in archive:
                entry = PurePosixPath(member.name)
                if entry.is_absolute() or ".." in entry.parts or entry in entries:
                    raise ReceiptRefused("Invalid path in the committed app tree")
                if entry != root and root not in entry.parents:
                    raise ReceiptRefused("Unexpected path outside the committed app tree")
                members[entry] = member
                entries[entry] = _entry_identity(archive, member, entry, path)
            if root not in members or not members[root].isdir():
                raise ReceiptRefused("The app tree is not a directory")
            yield _AppTree(archive, members, entries, path)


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
            with _app_tree(created, path) as committed, _app_tree(container_id, path) as running:
                proven = _proven_bytecode_differences(container_id, path, committed, running)
                expected = {
                    str(entry): identity
                    for entry, identity in committed.entries.items()
                    if entry not in proven
                }
                observed = {
                    str(entry): identity for entry, identity in running.entries.items() if entry not in proven
                }
                if observed != expected:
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
    return hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest()
