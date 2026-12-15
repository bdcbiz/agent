"""Restore the signed cutover snapshot on a separate, held rollback bench."""

import gzip
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path, PurePosixPath

from agent import hub_window as runtime
from agent import hub_window_evidence as e

ROOT = Path("/var/backups/almadrasa/hub-window")
ARCHIVES = {"database": "database.sql.gz", "public": "public.tar.gz", "private": "private.tar.gz"}

IMPORT = r"""
import hashlib
import json
import subprocess
import sys

import frappe

frappe.init(sys.argv[1], sites_path=".")
conf = frappe.conf
endpoint = [conf.get("db_host") or "localhost", int(conf.get("db_port") or 3306), conf.db_name]
options = [
    "mariadb", "--defaults-file=/run/almadrasa/hub-restore.cnf", "--protocol=TCP",
    "--local-infile=0", "--batch", "--skip-column-names",
    "--host", endpoint[0], "--port", str(endpoint[1]), "--database", endpoint[2],
]
def query(sql):
    return subprocess.check_output(options + ["--execute", sql], stderr=subprocess.DEVNULL, text=True).strip()

identity = {"configured": endpoint, "connected": query(
    "SELECT DATABASE(), @@hostname, @@port, @@server_id"
).split("\t")}
canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
assert hashlib.sha256(canonical).hexdigest() == sys.argv[2]
assert query("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()") == "0"
subprocess.run(options + ["--one-database", "--binary-mode"], stdin=sys.stdin.buffer,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
"""


def _directory(path):
    name = path.lstat()
    e.require(
        stat.S_ISDIR(name.st_mode) and name.st_uid == 0 and not name.st_mode & 0o022,
        "Snapshot path is not protected by root",
    )


@contextmanager
def _archives(record_id, snapshot):
    e.identifier(record_id)
    directory = ROOT / record_id
    _directory(ROOT)
    _directory(directory)
    with ExitStack() as stack:
        files = {}
        for role, name in ARCHIVES.items():
            fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            stream = stack.enter_context(os.fdopen(fd, "rb"))
            info = os.fstat(stream.fileno())
            e.require(
                stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "Snapshot archive is not a protected regular file",
            )
            e.require(hashlib.file_digest(stream, "sha256").hexdigest() == snapshot[role], "Archive differs")
            stream.seek(0)
            files[role] = stream
        yield files


def _extract(stream, directory):
    paths = set()
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            e.require(
                not name.is_absolute() and ".." not in name.parts and (member.isfile() or member.isdir()),
                "Unsafe snapshot archive member",
            )
            if member.isdir():
                directory.joinpath(*name.parts).mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            e.require(name.parts and name not in paths, "Duplicate snapshot path")
            paths.add(name)
            target = directory.joinpath(*name.parts)
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out, archive.extractfile(member) as data:
                shutil.copyfileobj(data, out)
    return _tree(directory)


def _tree(directory):
    result = {}
    for path in sorted(directory.rglob("*")):
        if path.is_dir() and not path.is_symlink():
            continue
        e.require(stat.S_ISREG(path.lstat().st_mode), "Unexpected restored file type")
        with path.open("rb") as stream:
            result[path.relative_to(directory).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    return e.digest(result)


def apply_snapshot(files, site, import_database):
    """Import verified archives while the caller holds the empty target."""
    destinations = {kind: site / kind / "files" for kind in ("public", "private")}
    for dest in destinations.values():
        e.require(
            dest.is_dir() and dest.resolve() == dest and not any(dest.iterdir()),
            "Rollback files must land in an independent empty tree",
        )
    with tempfile.TemporaryDirectory(prefix=".hub-restore-", dir=site) as work:
        prepared = {}
        for kind in destinations:
            path = Path(work) / kind
            path.mkdir(mode=0o700)
            prepared[kind] = _extract(files[kind], path)
        with gzip.GzipFile(fileobj=files["database"]) as database:
            import_database(database)
        for kind, dest in destinations.items():
            os.replace(Path(work) / kind, dest)
            e.require(_tree(dest) == prepared[kind], "Restored files changed during installation")
    return prepared


def _import_database(held, stream):
    cmd = [
        "docker",
        "exec",
        "-i",
        "--user",
        "frappe",
        "--workdir",
        runtime.SITES,
        held["container"],
        runtime.BENCH_ROOT + "/env/bin/python",
        "-B",
        "-c",
        IMPORT,
        e.SITE,
        held["db"],
    ]
    with subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ) as proc:
        try:
            shutil.copyfileobj(stream, proc.stdin)
            proc.stdin.close()
            e.require(proc.wait(timeout=3600) == 0, "Independent database import failed")
        except (OSError, subprocess.TimeoutExpired) as exc:
            proc.kill()
            raise ValueError("Independent database import failed") from exc


def _paths(held):
    return Path("/home/frappe/benches") / held["target"] / "sites" / e.SITE


def _snapshot(freeze_id, approval):
    runtime.latch(freeze_id)
    held, snapshot = e.freeze(freeze_id, approval)
    e.require(held["target"] == e.ROLLBACK, "Restore destination is not the independent rollback bench")
    return held, snapshot


def restore(server, freeze_id, approval):
    held, snapshot = _snapshot(freeze_id, approval)
    runtime.observe(held, snapshot, extra={"restore": 0})
    directory = runtime.state_directory(server)
    with _archives(held["snapshot"], snapshot) as files:
        runtime.reserve_once(directory, "restore-" + held["snapshot"], held["container"])
        fingerprints = apply_snapshot(files, _paths(held), lambda data: _import_database(held, data))
    runtime.observe(held, snapshot, extra={"restored": snapshot["db_contents"]})
    runtime.reserve_once(
        directory,
        "restored-" + held["snapshot"],
        json.dumps({"container": held["container"], "files": fingerprints}),
    )
    return held


def verify_restored(freeze_id, approval):
    from agent.server import Server

    held, snapshot = _snapshot(freeze_id, approval)
    verify_restored_files(Server(), held)
    runtime.observe(held, snapshot, extra={"restored": snapshot["db_contents"]})
    return held


def verify_restored_files(server, held):
    marker = runtime.state_directory(server) / ("restored-" + held["snapshot"])
    receipt = json.loads(marker.read_text())
    e.require(receipt["container"] == held["container"], "Restore belongs to another container")
    for kind in ("public", "private"):
        e.require(_tree(_paths(held) / kind / "files") == receipt["files"][kind], "Rollback files drifted")


if __name__ == "__main__":
    import argparse

    from agent.inplace_receipt import hold_server_writes
    from agent.server import Server

    parser = argparse.ArgumentParser()
    parser.add_argument("freeze")
    parser.add_argument("approval")
    args = parser.parse_args()
    server = Server()
    with hold_server_writes(server):
        restore(server, args.freeze, args.approval)
    print("Rollback snapshot restored with external holds in place")
