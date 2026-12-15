"""Verify an in-place app tree against a local, immutable Docker image."""

import hashlib
import json
import os
import re
import subprocess
import tarfile
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime
from decimal import Decimal, InvalidOperation
from math import floor
from pathlib import Path, PurePosixPath
from posixpath import normpath
from threading import Event, Timer

from agent.inplace_proof_cache import cache_isolated, read_image_proof, save_image_proof
from agent.inplace_receipt import ReceiptRefused, sha256_stream

MAX_BYTECODE_PROOF_BYTES = 8 * 1024 * 1024
DEFAULT_APP_COPY_TIMEOUT_SECONDS = 1500
MAX_APP_COPY_TIMEOUT_SECONDS = 1800
# Bump when the archive, mount, or entry-identity proof changes.
APP_TREE_PROOF_VERSION = 2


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


def _reject_metadata_tool_mounts(mounts):
    tools = (
        "/bin",
        "/lib",
        "/lib64",
        "/usr/bin",
        "/usr/lib",
        "/usr/lib64",
        "/usr/local/lib",
        "/etc/ld.so.preload",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
    )
    for destination in tools:
        _reject_app_mounts(PurePosixPath(destination), mounts)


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
        self.file_stats = None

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
        # A timestamp close to a second boundary can be rounded by the
        # interpreter's float representation. The verifier considers ±1s.
        return int(Decimal(self.file_stats[path][0]))


def _stage_cache(files, source, cache, committed, running):
    files.mkdir()
    files.chmod(0o755)
    (files / source.name).write_bytes(running.read(source))
    for side, tree in (("committed", committed), ("running", running)):
        (files / side).write_bytes(tree.read(cache))
    for file in files.iterdir():
        file.chmod(0o444)


def _bytecode_source(cache):
    return cache.parent.parent / (cache.name.rsplit(".", 2)[0] + ".py")


def _bytecode_proof_inputs(committed, running, root, differences, staged):
    batch = []
    total = 0
    for index, cache in enumerate(differences):
        if cache.parent.name != "__pycache__" or not re.fullmatch(r".+\.[^.]+\.pyc", cache.name):
            return []
        source = _bytecode_source(cache)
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
                "--no-healthcheck",
                "--log-driver",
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


def _app_content_evidence(image_id, root, committed, running, digest=None):
    proofs = _proven_bytecode_differences(image_id, root, committed, running)
    if committed.entries.keys() != running.entries.keys() or any(
        running.entries[entry] != identity and entry not in proofs
        for entry, identity in committed.entries.items()
    ):
        raise ReceiptRefused("Running app files differ from the committed image")
    if any(
        path not in proofs and running.file_stats[path] != metadata
        for path, metadata in committed.file_stats.items()
    ):
        raise ReceiptRefused("Running app file metadata differs from the committed image")

    digest = digest or _app_tree_digest(committed)
    evidence = [
        {
            "path": str(path),
            "committed_sha256": committed.entries[path][4],
            "running_sha256": running.entries[path][4],
            "source": {
                "path": str(_bytecode_source(path)),
                "sha256": committed.entries[_bytecode_source(path)][4],
                "committed_stat": committed.file_stats[_bytecode_source(path)],
                "running_stat": running.file_stats[_bytecode_source(path)],
            },
            "proof": {"loader": "SourceFileLoader", "committed": proofs[path][0], "running": proofs[path][1]},
        }
        for path in proofs
    ]
    return digest, evidence


def _app_tree_digest(tree):
    entries = {str(entry): identity for entry, identity in tree.entries.items()}
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def _image_proof(tree):
    metadata = {str(path): values for path, values in tree.file_stats.items()}
    return {
        "app_tree_sha256": _app_tree_digest(tree),
        "app_tree_loader_sha256": hashlib.sha256(json.dumps(metadata, sort_keys=True).encode()).hexdigest(),
    }


def _stat_app_files(container, path, timeout):
    # Docker's tar exporter can discard subsecond mtime. CPython compares
    # int(stat().st_mtime), which can round up near the next second.
    result = subprocess.run(
        [
            "docker",
            "exec",
            "--user",
            "0:0",
            "--env",
            "LD_PRELOAD=",
            "--env",
            "LD_LIBRARY_PATH=",
            "--env",
            "LD_AUDIT=",
            container,
            "/usr/bin/find",
            "-P",
            str(path),
            "-type",
            "f",
            "-printf",
            r"%P\0%T@\0%s\0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
        check=True,
    ).stdout
    fields = result.split(b"\0")
    if fields.pop() or len(fields) % 3:
        raise ReceiptRefused("Incomplete application file metadata")
    stats = {}
    root = PurePosixPath(path.name)
    for index in range(0, len(fields), 3):
        name, mtime, size = fields[index : index + 3]
        file = root / os.fsdecode(name)
        if file in stats or not re.fullmatch(rb"-?[0-9]+\.[0-9]+", mtime) or not size.isdigit():
            raise ReceiptRefused("Invalid application file metadata")
        stats[file] = [mtime.decode("ascii"), int(size)]
    return stats


def _bind_file_stats(tree, before, after):
    if before != after:
        raise ReceiptRefused("Application file metadata changed while taking the snapshot")
    files = {path for path, member in tree.members.items() if member.isfile() or member.islnk()}
    if before.keys() != files:
        raise ReceiptRefused("Application file metadata does not cover the archived files")
    for path in files:
        member = tree.members[path]
        mtime, size = before[path]
        archived = tree.members[PurePosixPath(member.linkname)] if member.islnk() else member
        archived_mtime = member.pax_headers.get("mtime", str(member.mtime))
        if size != archived.size or floor(Decimal(mtime)) != floor(Decimal(archived_mtime)):
            raise ReceiptRefused("Application file metadata does not match the archive")
    tree.file_stats = before
    return tree


def _read_app_tree(archive, path):
    entries = {}
    members = {}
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
    return _AppTree(archive, members, entries, path)


@contextmanager
def _app_tree(container, path, copy_timeout):
    before = _stat_app_files(container, path, copy_timeout)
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
            tree = _read_app_tree(archive, path)
            yield _bind_file_stats(tree, before, _stat_app_files(container, path, copy_timeout))


@contextmanager
def _docker_app_stream(container, path, copy_timeout):
    # The warm path only needs hashes and metadata. Stream those directly
    # without writing a second copy of the live tree to disk.
    command = ["docker", "cp", f"{container}:{path}", "-"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        timed_out = Event()

        def expire():
            timed_out.set()
            process.kill()

        watchdog = Timer(copy_timeout, expire)
        watchdog.start()
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|", bufsize=1024 * 1024) as archive:
                yield archive
            # Drain any Docker tar padding before checking the exit code.
            while process.stdout.read(1024 * 1024):
                pass
            if process.wait() and not timed_out.is_set():
                raise subprocess.CalledProcessError(process.returncode, command)
        finally:
            watchdog.cancel()
            if process.poll() is None:
                process.kill()
            watchdog.join()
            if timed_out.is_set():
                raise ReceiptRefused(f"Guarded app tree copy exceeded {copy_timeout} seconds")


def verify_app_content(
    bench_path,
    container_id,
    mounts,
    image_id,
    *,
    bytecode_evidence=None,
    copy_timeout=DEFAULT_APP_COPY_TIMEOUT_SECONDS,
    loader_evidence=None,
    cache_directory=None,
    progress=None,
):
    if type(copy_timeout) is not int or not 1 <= copy_timeout <= MAX_APP_COPY_TIMEOUT_SECONDS:
        raise ReceiptRefused(
            f"guarded_app_copy_timeout_seconds must be an integer from 1 to {MAX_APP_COPY_TIMEOUT_SECONDS}"
        )
    path = PurePosixPath(bench_path) / "apps"
    _reject_app_mounts(path, mounts)
    _reject_metadata_tool_mounts(mounts)
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise ReceiptRefused("Expected an immutable image ID for the committed app tree")

    report = progress or (lambda message: None)
    try:
        tmpfs = docker_inspect(
            ["container", "inspect", "--format", "{{json .HostConfig.Tmpfs}}", container_id]
        )
        tmpfs_mounts = [{"Destination": destination} for destination in tmpfs or {}]
        _reject_app_mounts(path, tmpfs_mounts)
        _reject_metadata_tool_mounts(tmpfs_mounts)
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
        proof, evidence = _verify_trees(path, container_id, image_id, copy_timeout, cache_directory, report)
    except (OSError, subprocess.SubprocessError, tarfile.TarError, InvalidOperation, KeyError) as error:
        raise ReceiptRefused("Could not compare running app files with the committed image") from error
    if bytecode_evidence is not None:
        bytecode_evidence.extend(evidence)
    if loader_evidence is not None:
        loader_evidence.update(proof)
    return proof["app_tree_sha256"]


def _verify_trees(path, container_id, image_id, copy_timeout, cache_directory, report):
    key = [image_id, APP_TREE_PROOF_VERSION, str(path)]
    cached_proof = None
    if cache_isolated(cache_directory, container_id):
        cached_proof = read_image_proof(cache_directory, key)
    if cached_proof is not None:
        report("Checking live application files against the saved image cache")
        before = _stat_app_files(container_id, path, copy_timeout)
        with _docker_app_stream(container_id, path, copy_timeout) as archive:
            running = _read_app_tree(archive, path)
        running = _bind_file_stats(running, before, _stat_app_files(container_id, path, copy_timeout))
        live_proof = _image_proof(running)
        if live_proof == cached_proof and cache_isolated(cache_directory, container_id):
            report("Saved image proof cache hit")
            return cached_proof, []

    # Retake the live snapshot after reading the image for the uncached proof.
    report("Checking saved image files")
    with _saved_app_tree(container_id, path, image_id, copy_timeout) as committed:
        proof = _image_proof(committed)
        report("Checking live application files")
        with _app_tree(container_id, path, copy_timeout) as running:
            _, evidence = _app_content_evidence(image_id, path, committed, running, proof["app_tree_sha256"])
    if cache_isolated(cache_directory, container_id):
        save_image_proof(cache_directory, key, proof)
    return proof, evidence


def verify_rollback_app_content(
    bench_path, restored_container, runtime, *, copy_timeout=DEFAULT_APP_COPY_TIMEOUT_SECONDS
):
    """Independently validate a restored container against a REVIEW36 receipt."""
    query = [
        "container",
        "inspect",
        "--format",
        "[{{json .Id}},{{json .Image}},{{json .State.Running}},{{json .State.StartedAt}},{{json .Mounts}}]",
        restored_container,
    ]
    observed = docker_inspect(query)
    container_id, image_id, running, _, mounts = observed
    if not running or image_id != runtime.get("image_id"):
        raise ReceiptRefused("Restored container does not use the receipt image")
    restored_proof = {}
    # The baseline must be read again from the pinned image. A warm cache
    # from the failed release is deliberately outside the recovery contract.
    verify_app_content(
        bench_path,
        container_id,
        mounts,
        image_id,
        loader_evidence=restored_proof,
        copy_timeout=copy_timeout,
    )
    if docker_inspect(query) != observed or any(
        runtime.get(key) != value for key, value in restored_proof.items()
    ):
        raise ReceiptRefused("Restored app proof does not match the receipt")
    return restored_proof


@contextmanager
def _saved_app_tree(container_id, path, image_id, copy_timeout):
    reference = "guarded-app-proof-" + uuid.uuid4().hex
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
                "--no-healthcheck",
                "--log-driver",
                "none",
                "--pull",
                "never",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--entrypoint",
                "/bin/sleep",
                image_id,
                "infinity",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=60,
            check=True,
        ).stdout.strip()
        if not re.fullmatch(r"[a-f0-9]{64}", created):
            raise ReceiptRefused("Could not identify the app image inspection container")
        mounts = docker_inspect(["container", "inspect", "--format", "{{json .Mounts}}", created])
        _reject_app_mounts(path, mounts)
        _reject_metadata_tool_mounts(mounts)
        subprocess.run(
            ["docker", "start", created],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
            check=True,
        )
        with _app_tree(created, path, copy_timeout) as committed:
            yield committed
    finally:
        subprocess.run(
            ["docker", "rm", "-f", "-v", reference],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
            # A failed create may never have materialized the container.
            check=bool(created),
        )
