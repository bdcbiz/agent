"""Persistent, single-consumer recovery evidence. Never runs a restore."""

import copy
import fcntl
import json
import os
import re
import stat
import time
import uuid
from contextlib import ExitStack, contextmanager, suppress
from hashlib import sha256
from pathlib import Path

from agent.exceptions import ReceiptRefused
from agent.inplace_mounts import audit_receipt_mounts, canonical_receipt_path

VERSION = 3
MAX_AGE = 4 * 60 * 60
MAX_CLOCK_SKEW = 30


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


@contextmanager
def _open_directory(path):
    # Open each component relative to the previous pinned directory; reject
    # a parent symlink even if it was swapped in after canonicalization.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except OSError as error:
                raise ReceiptRefused("Could not open a canonical guarded directory") from error
            os.close(descriptor)
            descriptor = child
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def _open_receipt_directory(bench, name):
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=bench)
    except OSError as error:
        raise ReceiptRefused("Could not open the guarded receipt directory") from error
    try:
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ReceiptRefused("Guarded receipt directory is not private")
        yield descriptor
    finally:
        os.close(descriptor)


def _receipt_file(info):
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o022
        and info.st_nlink == 1
    )


class ReceiptStore:
    def __init__(self, bench_dir):
        self.root = canonical_receipt_path(Path(bench_dir) / ".inplace-receipts-v2")
        self._directory_fd = None

    @contextmanager
    def lock(self):
        # This is a required control for receipts, even with no image proof
        # cache or with a cache that is unavailable.
        audit_receipt_mounts(self.root)
        with _open_directory(self.root.parent) as bench:
            with suppress(FileExistsError):
                os.mkdir(self.root.name, mode=0o700, dir_fd=bench)
            with _open_receipt_directory(bench, self.root.name) as directory:
                self._directory_fd = directory
                try:
                    self._verify_directory()
                    try:
                        descriptor = os.open(
                            ".bench.lock",
                            os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                            0o600,
                            dir_fd=directory,
                        )
                    except OSError as error:
                        raise ReceiptRefused("Could not open the guarded bench lock") from error
                    try:
                        if not _receipt_file(os.fstat(descriptor)):
                            raise ReceiptRefused("Guarded bench lock is not a private regular file")
                        try:
                            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except BlockingIOError as error:
                            raise ReceiptRefused("Another guarded bench operation holds the lock") from error
                        os.fchmod(descriptor, 0o600)
                        yield
                    finally:
                        os.close(descriptor)
                finally:
                    self._directory_fd = None

    def _verify_directory(self):
        try:
            current = canonical_receipt_path(self.root).lstat()
            pinned = os.fstat(self._directory_fd)
            if (
                (current.st_dev, current.st_ino) != (pinned.st_dev, pinned.st_ino)
                or current.st_uid != os.geteuid()
                or stat.S_IMODE(current.st_mode) != 0o700
            ):
                raise ReceiptRefused("Guarded receipt directory changed during the operation")
        except (OSError, TypeError) as error:
            raise ReceiptRefused("Could not verify the guarded receipt directory") from error

    def _locked_directory(self):
        if self._directory_fd is None:
            raise ReceiptRefused("Guarded receipt access requires the bench lock")
        return self._directory_fd

    def _path(self, update_id):
        return _valid_id(update_id) + ".json"

    def _exists(self, path):
        try:
            os.stat(path, dir_fd=self._locked_directory(), follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def _write(self, record):
        self._verify_directory()
        audit_receipt_mounts(self.root)
        self._verify_directory()
        directory = self._directory_fd
        destination = self._path(record["request"]["update_id"])
        staged = "receipt-" + uuid.uuid4().hex + ".tmp"
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "w") as stream:
                json.dump(record, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(staged, destination, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(staged, dir_fd=directory)

    def _read(self, path):
        try:
            descriptor = os.open(
                path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._locked_directory()
            )
            with os.fdopen(descriptor, "rb") as stream:
                if not _receipt_file(os.fstat(stream.fileno())):
                    raise ReceiptRefused("Guarded update receipt is not a private regular file")
                return json.load(stream)
        except (OSError, ValueError) as error:
            raise ReceiptRefused("Guarded update receipt is unreadable") from error

    def ensure_unreserved(self):
        for path in os.listdir(self._locked_directory()):
            if path.endswith(".json") and self._read(path)["phase"] != "finished":
                raise ReceiptRefused("An earlier guarded update still requires reconciliation")

    def _begin(self, payload, runtime):
        validate_request(payload)
        if self._exists(self._path(payload["update_id"])):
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
            if not self._exists(path):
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
def guarded_receipt_store(bench):
    """Check the guarded path before either the server or bench lock is opened."""
    verify_bench_root(bench)
    ledger = ReceiptStore(bench.directory)
    audit_receipt_mounts(ledger.root)
    with hold_server_scope(bench.server):
        verify_bench_root(bench)
        yield ledger


@contextmanager
def hold_server_scope(server, *, exclusive=False):
    """Serialize global writers against guarded and ordinary bench operations."""
    path = canonical_receipt_path(Path(server.directory) / ".guarded-bench-writes.lock")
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
    directory = canonical_receipt_path(bench.directory)
    root = canonical_receipt_path(bench.server.config["benches_directory"])
    if directory.parent != root:
        raise ReceiptRefused("The server bench directory changed before this operation")
    if not directory.is_dir():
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
