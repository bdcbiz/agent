"""Verify an in-place app tree against a local, immutable Docker image."""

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
DEFAULT_APP_COPY_TIMEOUT_SECONDS = 1500
MAX_APP_COPY_TIMEOUT_SECONDS = 1800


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

    def read(self, path):
        with self.archive.extractfile(self.members[path]) as stream:
            return stream.read()

    def standard_source_candidate(self, path):
        # A package or another supported module type can shadow a .py file.
        return not any(
            entry.suffix == ".pth"
            or (
                entry.parent == path.parent
                and (
                    entry.name == path.stem
                    or (entry.name.startswith(path.stem + ".") and entry.suffix in {".so", ".pyd", ".pyc"})
                )
            )
            for entry in self.members
        )

    def mtime(self, path):
        member = self.members[path]
        # Preserve whole seconds without rounding PAX nanoseconds through a float.
        return int(Decimal(member.pax_headers.get("mtime", str(member.mtime))))


def _stage_cache(files, source, cache, committed, running):
    files.mkdir()
    files.chmod(0o755)
    (files / source.name).write_bytes(running.read(source))
    for side, tree in (("committed", committed), ("running", running)):
        (files / side).write_bytes(tree.read(cache))
    for file in files.iterdir():
        file.chmod(0o444)


def _bytecode_proof_inputs(committed, running, root, differences, staged):
    batch = []
    total = 0
    for index, cache in enumerate(differences):
        if cache.parent.name != "__pycache__" or not re.fullmatch(r".+\.[^.]+\.pyc", cache.name):
            return []
        source = cache.parent.parent / (cache.name.rsplit(".", 2)[0] + ".py")
        if any(not tree.plain_file(path) for tree in (committed, running) for path in (source, cache)):
            return []
        stored_cache = committed.entries[cache]
        live_cache = running.entries[cache]
        if (
            committed.entries[source] != running.entries[source]
            or stored_cache[:4] != live_cache[:4]
            or stored_cache[5] != live_cache[5]
            or not running.standard_source_candidate(source)
        ):
            return []
        total += running.members[source].size + committed.members[cache].size + running.members[cache].size
        if total > MAX_BYTECODE_PROOF_BYTES:
            return []
        try:
            mtimes = [tree.mtime(source) for tree in (committed, running)]
        except (InvalidOperation, ValueError, OverflowError):
            return []
        _stage_cache(staged / str(index), source, cache, committed, running)
        batch.append([str(root.parent / source), cache.name, mtimes])
    return batch


def _run_bytecode_proof(image_id, root, staged, batch):
    name = "guarded-bytecode-proof-" + uuid.uuid4().hex
    destination = "/guarded-bytecode"
    checker = Path(__file__).with_name("inplace_bytecode.py").read_text(encoding="utf-8")
    created = None
    try:
        created = subprocess.run(
            [
                "docker",
                "create",
                "--name",
                name,
                "--network",
                "none",
                "--pull",
                "never",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--user",
                "frappe",
                "--workdir",
                "/",
                "--interactive",
                "--mount",
                f"type=bind,source={staged},target={destination},readonly",
                "--entrypoint",
                str(root.parent / "env/bin/python"),
                image_id,
                "-I",
                "-S",
                "-B",
                "-c",
                checker,
                destination,
            ],
            capture_output=True,
            timeout=60,
            check=True,
            text=True,
        ).stdout.strip()
        if not re.fullmatch(r"[a-f0-9]{64}", created):
            raise ReceiptRefused("Could not identify the guarded bytecode verifier")
        identity, readonly, network, mounts = docker_inspect(
            [
                "container",
                "inspect",
                "--format",
                "[{{json .Image}},{{json .HostConfig.ReadonlyRootfs}},"
                "{{json .HostConfig.NetworkMode}},{{json .Mounts}}]",
                created,
            ]
        )
        if (
            identity != image_id
            or readonly is not True
            or network != "none"
            or len(mounts) != 1
            or mounts[0]["Type"] != "bind"
            or mounts[0]["Source"] != str(staged)
            or mounts[0]["Destination"] != destination
            or mounts[0]["RW"] is not False
        ):
            raise ReceiptRefused("Guarded bytecode verifier does not match the pinned read-only image")
        result = subprocess.run(
            ["docker", "start", "--attach", "--interactive", created],
            input=json.dumps(batch),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=True,
            text=True,
        )
    finally:
        subprocess.run(
            ["docker", "rm", "-f", "-v", name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
            check=bool(created),
        )
    return json.loads(result.stdout)


def _proven_bytecode_differences(image_id, root, committed, running):
    if committed.entries.keys() != running.entries.keys():
        return {}
    differences = sorted(
        entry for entry, identity in committed.entries.items() if running.entries[entry] != identity
    )
    if not differences:
        return {}
    with tempfile.TemporaryDirectory(prefix="guarded-bytecode-") as directory:
        private_parent = Path(directory).resolve()
        private_parent.chmod(0o700)
        # The daemon binds only this child. The host still requires access
        # through the Agent-owned parent to reach it and its snapshots.
        staged = private_parent / "snapshot"
        staged.mkdir()
        staged.chmod(0o755)
        batch = _bytecode_proof_inputs(committed, running, root, differences, staged)
        if not batch:
            return {}
        try:
            results = _run_bytecode_proof(image_id, root, staged, batch)
        except ValueError:
            return {}
    methods = {"recompiled", "stale-timestamp-header"}
    if (
        not isinstance(results, list)
        or len(results) != len(differences)
        or any(
            not isinstance(pair, list) or len(pair) != 2 or any(reason not in methods for reason in pair)
            for pair in results
        )
    ):
        return {}
    return dict(zip(differences, results))


def _app_content_evidence(image_id, root, committed, running):
    proofs = _proven_bytecode_differences(image_id, root, committed, running)
    if committed.entries.keys() != running.entries.keys() or any(
        running.entries[entry] != identity and entry not in proofs
        for entry, identity in committed.entries.items()
    ):
        raise ReceiptRefused("Running app files differ from the committed image")
    entries = {str(entry): identity for entry, identity in committed.entries.items()}
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()
    evidence = [
        {
            "path": str(path),
            "committed_sha256": committed.entries[path][4],
            "running_sha256": running.entries[path][4],
            "proof": {"loader": "SourceFileLoader", "committed": proofs[path][0], "running": proofs[path][1]},
        }
        for path in proofs
    ]
    return digest, evidence


@contextmanager
def _app_tree(container, path, copy_timeout):
    entries = {}
    members = {}
    with tempfile.TemporaryFile() as output:
        try:
            subprocess.run(
                ["docker", "cp", f"{container}:{path}", "-"],
                stdout=output,
                stderr=subprocess.DEVNULL,
                timeout=copy_timeout,
                check=True,
            )
        except subprocess.TimeoutExpired as error:
            raise ReceiptRefused(f"Guarded app tree copy exceeded {copy_timeout} seconds") from error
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


def verify_app_content(
    bench_path,
    container_id,
    mounts,
    image_id,
    *,
    bytecode_evidence=None,
    copy_timeout=DEFAULT_APP_COPY_TIMEOUT_SECONDS,
):
    if type(copy_timeout) is not int or not 1 <= copy_timeout <= MAX_APP_COPY_TIMEOUT_SECONDS:
        raise ReceiptRefused(
            f"guarded_app_copy_timeout_seconds must be an integer from 1 to {MAX_APP_COPY_TIMEOUT_SECONDS}"
        )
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
            with _app_tree(created, path, copy_timeout) as committed, _app_tree(
                container_id, path, copy_timeout
            ) as running:
                digest, evidence = _app_content_evidence(image_id, path, committed, running)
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
    if bytecode_evidence is not None:
        bytecode_evidence.extend(evidence)
    return digest
