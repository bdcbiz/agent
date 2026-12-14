"""Freshness gate for the Agent's in-place table recovery."""

import gzip
import json
import re
import time
from pathlib import Path


class RecoveryRefused(RuntimeError):
    pass


def window_name(update_id):
    if not isinstance(update_id, str) or not re.fullmatch(r"[0-9a-f]{32}", update_id):
        raise RecoveryRefused("In-place recovery refused: missing or invalid update ID")
    return update_id


def archive(site_dir, update_id):
    """Move the previous window's inputs aside before taking a new baseline."""
    site_dir = Path(site_dir)
    root = site_dir / ".migrate-archive"
    root.mkdir(mode=0o700, exist_ok=True)
    target = root / window_name(update_id)
    target.mkdir(mode=0o700)
    for name in (".migrate", "previous_tables.json", "touched_tables.json"):
        source = site_dir / name
        if source.exists() or source.is_symlink():
            source.rename(target / name)
    return target


def _validate_table_list(tables):
    if not isinstance(tables, list) or not tables:
        raise RecoveryRefused("In-place recovery refused: invalid previous table list")
    if any(not isinstance(table, str) or not re.fullmatch(r"[\w .-]+", table) for table in tables):
        raise RecoveryRefused("In-place recovery refused: invalid previous table list")
    if len(tables) != len(set(tables)):
        raise RecoveryRefused("In-place recovery refused: invalid previous table list")


def _check_snapshot_directory(directory, tables, fresh, verify_payload):
    if not directory.is_dir() or directory.is_symlink():
        raise RecoveryRefused("In-place recovery refused: missing snapshot directory")
    expected = {table + ".sql.gz" for table in tables}
    if {entry.name for entry in directory.iterdir()} != expected:
        raise RecoveryRefused("In-place recovery refused: snapshot inventory mismatch")
    for name in expected:
        path = directory / name
        fresh(path)
        if verify_payload:
            with gzip.open(path, "rb") as snapshot:
                while snapshot.read(1024 * 1024):
                    pass


def _check_payload(directory, tables, fresh, verify_payload):
    database = directory.parent / "database.sql.gz"
    if database.exists():
        fresh(database)
        if verify_payload:
            with gzip.open(database, "rb") as snapshot:
                while snapshot.read(1024 * 1024):
                    pass
    else:
        _check_snapshot_directory(directory, tables, fresh, verify_payload)


def check(site_dir, started_ns, *, verify_payload=False):
    """Fail closed before any site on the bench is restored."""
    site_dir = Path(site_dir)
    if type(started_ns) is not int or not 0 < started_ns <= time.time_ns():
        raise RecoveryRefused("In-place recovery refused: invalid update start")
    directory = site_dir / ".migrate"

    def fresh(path):
        if path.is_symlink() or not path.is_file():
            raise RecoveryRefused("In-place recovery refused: missing baseline file")
        stat = path.stat()
        if stat.st_size == 0 or stat.st_mtime_ns < started_ns:
            raise RecoveryRefused("In-place recovery refused: empty or stale baseline file")

    try:
        previous = site_dir / "previous_tables.json"
        fresh(previous)
        tables = json.loads(previous.read_bytes())
        _validate_table_list(tables)
        _check_payload(directory, tables, fresh, verify_payload)
    except (OSError, ValueError, EOFError) as error:
        raise RecoveryRefused("In-place recovery refused: unreadable baseline") from error
    return tables


def baseline_path(site_dir, update_id):
    return Path(site_dir) / ".migrate-archive" / window_name(update_id) / "baseline"


def start(site_dir, update_id):
    """Archive legacy inputs, then reserve a private per-window baseline."""
    archive(site_dir, update_id)
    baseline = baseline_path(site_dir, update_id)
    baseline.mkdir(mode=0o700)
    (baseline / ".migrate").mkdir(mode=0o700)
    with (baseline / "started.json").open("x") as stream:
        json.dump(time.time_ns(), stream)
    return baseline


def validate(site_dir, update_id, *, verify_payload=False):
    baseline = baseline_path(site_dir, update_id)
    try:
        anchor = baseline / "started.json"
        if baseline.is_symlink() or anchor.is_symlink():
            raise RecoveryRefused("In-place recovery refused: invalid update receipt")
        started = json.loads(anchor.read_bytes())
    except (OSError, ValueError) as error:
        raise RecoveryRefused("In-place recovery refused: missing or invalid update receipt") from error
    return check(baseline, started, verify_payload=verify_payload)
