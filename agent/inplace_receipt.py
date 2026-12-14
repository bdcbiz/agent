"""Persistent, single-consumer recovery evidence. Never runs a restore."""

import copy
import fcntl
import json
import os
import re
import tempfile
import time
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path

from filelock import FileLock, Timeout

VERSION = 3
MAX_AGE = 4 * 60 * 60
MAX_CLOCK_SKEW = 30


class ReceiptRefused(RuntimeError):
    pass


def _valid_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
        raise ReceiptRefused("Invalid guarded update identifier")
    return value


def validate_request(payload, *, check_age=True):
    if (
        not isinstance(payload, dict)
        or set(payload)
        != {
            "version",
            "update_id",
            "issued_at",
            "sites",
            "previous_image",
            "image",
            "mounts",
        }
        or type(payload.get("version")) is not int
        or payload.get("version") != VERSION
    ):
        raise ReceiptRefused("Guarded update protocol 3 is required")
    _valid_id(payload.get("update_id"))
    timestamp = payload.get("issued_at")
    now = time.time()
    if type(timestamp) is not int or (check_age and not now - MAX_AGE <= timestamp <= now + MAX_CLOCK_SKEW):
        raise ReceiptRefused("Guarded update request is outside its time window")
    sites = payload.get("sites")
    if (
        not isinstance(sites, list)
        or not sites
        or any(
            not isinstance(site, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", site)
            for site in sites
        )
        or sites != sorted(set(sites))
    ):
        raise ReceiptRefused("Guarded update must name an exact sorted site set")
    if any(not isinstance(payload.get(key), str) or not payload[key] for key in ("previous_image", "image")):
        raise ReceiptRefused("Guarded update needs the previous and intended image")
    _validate_mounts(payload.get("mounts"))


def _validate_mounts(mounts):
    if not isinstance(mounts, list):
        raise ReceiptRefused("Guarded update needs explicit mounts")
    for mount in mounts:
        if (
            not isinstance(mount, dict)
            or set(mount) != {"source", "destination", "is_absolute_path"}
            or type(mount["is_absolute_path"]) is not bool
            or any(not isinstance(mount[key], str) or not mount[key] for key in ("source", "destination"))
        ):
            raise ReceiptRefused("Guarded update mount specification is invalid")
    if len({mount["destination"] for mount in mounts}) != len(mounts):
        raise ReceiptRefused("Guarded update has duplicate mount destinations")


def file_digest(path):
    if path.is_symlink() or not path.is_file():
        raise ReceiptRefused("Recovery evidence file is missing or is a symlink")
    with path.open("rb") as stream:
        return sha256_stream(stream)


def sha256_stream(stream):
    value = sha256()
    while chunk := stream.read(1024 * 1024):
        value.update(chunk)
    return value.hexdigest()


def site_digests(directory, tables):
    site = Path(directory)
    if (site / "database.sql.gz").exists():
        return {name: file_digest(site / name) for name in ("previous_tables.json", "database.sql.gz")}
    return {
        name: file_digest(site / name)
        for name in ["previous_tables.json", *(f".migrate/{table}.sql.gz" for table in sorted(tables))]
    }


class ReceiptStore:
    def __init__(self, bench_dir):
        self.root = Path(bench_dir) / ".inplace-receipts-v2"
        if self.root.is_symlink():
            raise ReceiptRefused("Guarded update receipt directory is a symlink")
        self.root.mkdir(mode=0o700, exist_ok=True)

    @contextmanager
    def lock(self):
        try:
            with FileLock(str(self.root / ".bench.lock"), timeout=0):
                yield
        except Timeout as error:
            raise ReceiptRefused("Another guarded bench operation holds the lock") from error

    def _path(self, update_id):
        return self.root / (_valid_id(update_id) + ".json")

    def _write(self, record):
        destination = self._path(record["request"]["update_id"])
        with tempfile.NamedTemporaryFile(mode="w", dir=self.root, delete=False) as stream:
            staged = Path(stream.name)
            json.dump(record, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            staged.replace(destination)
        finally:
            staged.unlink(missing_ok=True)
        directory = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def _read(self, path):
        if path.is_symlink() or not path.is_file():
            raise ReceiptRefused("Guarded update receipt is unavailable")
        try:
            return json.loads(path.read_bytes())
        except (OSError, ValueError) as error:
            raise ReceiptRefused("Guarded update receipt is unreadable") from error

    def ensure_unreserved(self):
        for path in self.root.glob("*.json"):
            if self._read(path)["phase"] != "finished":
                raise ReceiptRefused("An earlier guarded update still requires reconciliation")

    def _begin(self, payload, runtime):
        validate_request(payload)
        if self._path(payload["update_id"]).exists():
            raise ReceiptRefused("Guarded update request was already used")
        self.ensure_unreserved()
        record = {"request": copy.deepcopy(payload), "runtime": runtime(), "phase": "started"}
        self._write(record)
        return record

    @contextmanager
    def update(self, payload, runtime):
        with self.lock():
            record = self._begin(payload, runtime)
            try:
                yield record
            except Exception:
                record["phase"] = "failed"
                self._write(record)
                raise
            else:
                record["phase"] = "awaiting_verification"
                self._write(record)

    def seal(self, record, site_files):
        if set(site_files) != set(record["request"]["sites"]):
            raise ReceiptRefused("Guarded baseline does not cover every requested site")
        record["snapshots"] = site_files
        self._write(record)

    def handoff(self, payload, verify_files):
        """Return read-only evidence, including after an earlier reply was lost."""
        with self.lock():
            validate_request(payload, check_age=False)
            record = self._read(self._path(payload["update_id"]))
            if record["phase"] not in ("failed", "handed-off"):
                raise ReceiptRefused("Guarded recovery is unavailable for this receipt phase")
            if payload != record["request"]:
                raise ReceiptRefused("Guarded recovery request does not match the original update")
            if not record.get("snapshots"):
                raise ReceiptRefused("Guarded recovery baseline was never completed")
            if verify_files(payload["sites"]) != record["snapshots"]:
                raise ReceiptRefused("Guarded recovery baseline digests changed")
            record["phase"] = "handed-off"
            self._write(record)
            return record

    def finalize(self, payload, verify_runtime, release):
        """Release the successful hold only after an operator's verified cutover."""
        with self.lock():
            validate_request(payload, check_age=False)
            path = self._path(payload["update_id"])
            if not path.exists():
                # The Agent refused before any mutation. Observe only.
                self.ensure_unreserved()
                return {"maintenance": verify_runtime(None), "outcome": "refused"}
            record = self._read(path)
            if record["request"] != payload or record["phase"] not in ("awaiting_verification", "finished"):
                raise ReceiptRefused("The guarded update has no successful release evidence")
            verify_runtime(record)
            if record["phase"] == "awaiting_verification":
                release(record["runtime"]["maintenance"])
                observed = verify_runtime(record)
                if observed != record["runtime"]["maintenance"]:
                    raise ReceiptRefused("Site maintenance did not return to its original state")
                record["phase"] = "finished"
                self._write(record)
            return {"maintenance": verify_runtime(record), "outcome": "released"}


@contextmanager
def hold_server_scope(server, *, exclusive=False):
    """Serialize global writers against guarded and ordinary bench operations."""
    path = Path(server.directory) / ".guarded-bench-writes.lock"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
            fcntl.flock(descriptor, mode | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ReceiptRefused("A competing server operation holds the write lock") from error
        yield
    finally:
        os.close(descriptor)


@contextmanager
def hold_server_writes(server):
    with hold_server_scope(server, exclusive=True):
        # Read the configured root under the stable lock. A different process may
        # have resolved its Server instance before a shared filesystem was switched.
        root = Path(server.config["benches_directory"])
        if root.resolve() != Path(server.benches_directory).resolve():
            raise ReceiptRefused("The server bench directory changed before this operation")
        with hold_competing_benches(
            directory
            for directory in root.iterdir()
            if (directory / ".inplace-receipts-v2").exists()
            or (directory / ".inplace-receipts-v2").is_symlink()
        ):
            yield


@contextmanager
def hold_bench_write(bench):
    with hold_server_scope(bench.server):
        verify_bench_root(bench)
        with hold_competing_benches([bench.directory]):
            yield


def verify_bench_root(bench):
    if Path(bench.directory).parent.resolve() != Path(bench.server.config["benches_directory"]).resolve():
        raise ReceiptRefused("The server bench directory changed before this operation")
    if not Path(bench.directory).is_dir():
        raise ReceiptRefused("The bench directory is unavailable")


@contextmanager
def hold_competing_benches(directories):
    with ExitStack() as stack:
        for directory in sorted(set(directories)):
            if Path(directory).is_dir():
                ledger = ReceiptStore(directory)
                stack.enter_context(ledger.lock())
                ledger.ensure_unreserved()
        yield
