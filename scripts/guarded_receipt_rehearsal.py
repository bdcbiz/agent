"""Run the warm-receipt rollback gate in the dedicated local fixture daemon."""

import gzip
import json
import os
import subprocess
import tempfile
import time
import uuid
from contextlib import ExitStack, suppress
from pathlib import Path

from agent.inplace_image import docker_inspect, verify_app_content, verify_rollback_app_content
from agent.inplace_receipt import ReceiptRefused, ReceiptStore, site_digests

FIXTURE_SOCKET = "unix:///run/review37.sock"
PYTHON_IMAGE = "python:3.12.3-slim-bookworm"
MARIADB_IMAGE = "mariadb:11.8"
APP_ROOT = "/bench"
APP_FILE = "/bench/apps/revision.py"
SITE = "portal.test"


def docker(*args, data=None, timeout=60):
    return subprocess.run(
        ["docker", *args], input=data, stdout=subprocess.PIPE, check=True, timeout=timeout
    ).stdout


def output(*args, **options):
    return docker(*args, **options).decode().strip()


def remove(kind, name):
    with suppress(subprocess.SubprocessError):
        docker(kind, "rm", "-f", *(["-v"] if kind == "container" else []), name)


def container(stack, *args):
    name = "review37-" + uuid.uuid4().hex
    stack.callback(remove, "container", name)
    identifier = output(
        "create",
        "--name",
        name,
        "--pull",
        "never",
        "--network",
        "none",
        "--log-driver",
        "none",
        *args,
        timeout=240,
    )
    docker("start", identifier, timeout=240)
    return identifier


def set_revision(container_id, revision):
    code = (
        "from pathlib import Path; p=Path("
        + repr(APP_FILE)
        + "); p.parent.mkdir(parents=True, exist_ok=True); p.write_text("
        + repr("REVISION = " + repr(revision) + "\n")
        + ")"
    )
    docker("exec", container_id, "python", "-I", "-B", "-c", code)


def app(stack, image):
    return container(stack, "--no-healthcheck", "--entrypoint", "/bin/sleep", image, "infinity")


def mariadb(stack):
    cid = container(
        stack,
        "--read-only",
        "--tmpfs",
        "/var/lib/mysql:rw,size=512m",
        "--tmpfs",
        "/run/mysqld:rw",
        "--tmpfs",
        "/tmp:rw",
        "--env",
        "MARIADB_ROOT_PASSWORD=rehearsal-only",
        MARIADB_IMAGE,
        "--skip-networking",
    )
    for _ in range(60):
        ping = subprocess.run(
            [
                "docker",
                "exec",
                "-e",
                "MYSQL_PWD=rehearsal-only",
                cid,
                "mariadb",
                "-uroot",
                "-N",
                "-e",
                "SELECT 1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        if ping.returncode == 0:
            return cid
        time.sleep(1)
    raise RuntimeError("Local MariaDB fixture did not become ready")


def sql(cid, statement):
    return docker(
        "exec", "-e", "MYSQL_PWD=rehearsal-only", "-i", cid, "mariadb", "-uroot", "-N", data=statement
    )


def dump(cid):
    raw = docker(
        "exec",
        "-e",
        "MYSQL_PWD=rehearsal-only",
        cid,
        "mariadb-dump",
        "-uroot",
        "--single-transaction",
        "--skip-dump-date",
        "--skip-comments",
        "--databases",
        "portal",
    )
    return gzip.compress(raw, mtime=0)


def prove(container_id, image, cache, progress=None):
    mounts = docker_inspect(["container", "inspect", "--format", "{{json .Mounts}}", container_id])
    evidence = {"image_id": image}
    verify_app_content(
        APP_ROOT,
        container_id,
        mounts,
        image,
        cache_directory=cache,
        loader_evidence=evidence,
        progress=progress,
    )
    return evidence


def expect_failed_release(receipt, request, running, image, database, snapshots, stages):
    try:
        with receipt.update(request, lambda: prove(running, image, receipt.root, stages.append)) as record:
            if "Saved image proof cache hit" not in stages:
                raise AssertionError("Receipt was not produced by a warm proof")
            receipt.seal(record, snapshots(request["sites"]))
            set_revision(running, "failed update")
            sql(database, b"UPDATE portal.review37 SET revision='failed update';")
            prove(running, image, receipt.root)
    except ReceiptRefused as error:
        if "Running app files differ" not in str(error):
            raise
    else:
        raise AssertionError("Live drift was accepted")


def restore_mariadb(root, stack, snapshot, handoff):
    restored_db = mariadb(stack)
    sql(restored_db, gzip.decompress(snapshot.read_bytes()))
    restored_dump = root / "restored-dump"
    restored_dump.mkdir()
    (restored_dump / "database.sql.gz").write_bytes(dump(restored_db))
    (restored_dump / "previous_tables.json").write_bytes(
        snapshot.with_name("previous_tables.json").read_bytes()
    )
    if site_digests(restored_dump, []) != handoff["snapshots"][SITE]:
        raise AssertionError("Independent MariaDB restore digest differs from the receipt")
    if sql(restored_db, b"SELECT revision FROM portal.review37;").strip() != b"previous":
        raise AssertionError("Independent MariaDB restore returned the wrong revision")

    return restored_db


def assert_reserved(receipt):
    try:
        with receipt.lock():
            receipt.ensure_unreserved()
    except ReceiptRefused as error:
        if "requires reconciliation" not in str(error):
            raise
    else:
        raise AssertionError("Independent verification unexpectedly released the reservation")


def rehearse(root, stack):
    print("Preparing pinned local application image", flush=True)
    seed = app(stack, PYTHON_IMAGE)
    set_revision(seed, "previous")
    tag = "review37-previous:" + uuid.uuid4().hex
    image = output("commit", seed, tag, timeout=240)
    stack.callback(remove, "image", tag)
    if output("image", "inspect", "--format", "{{.Id}}", tag) != image:
        raise RuntimeError("Fixture image could not be pinned")
    running = app(stack, image)

    print("Preparing the original MariaDB fixture", flush=True)
    database = mariadb(stack)
    sql(
        database,
        b"CREATE DATABASE portal; CREATE TABLE portal.review37 (revision VARCHAR(40)); "
        b"INSERT INTO portal.review37 VALUES ('previous');",
    )
    site = root / SITE
    site.mkdir()
    (site / "previous_tables.json").write_text('["review37"]')
    snapshot = site / "database.sql.gz"
    snapshot.write_bytes(dump(database))
    receipt = ReceiptStore(root)
    with receipt.lock():
        prove(running, image, receipt.root)
    stages = []
    request = {
        "version": 3,
        "update_id": uuid.uuid4().hex,
        "issued_at": int(time.time()),
        "sites": [SITE],
        "previous_image": image,
        "image": "rehearsal:candidate",
        "mounts": [],
    }

    def snapshots(names):
        return {name: site_digests(root / name, []) for name in names}

    expect_failed_release(receipt, request, running, image, database, snapshots, stages)

    handoff = receipt.handoff(request, snapshots)
    (receipt.root / "app-image-proof").unlink()
    print("Warm receipt recorded and live drift refused", flush=True)
    restored_app = app(stack, handoff["runtime"]["image_id"])
    verify_rollback_app_content(APP_ROOT, restored_app, handoff["runtime"])

    print("Pinned app proof matched; restoring into independent MariaDB", flush=True)
    restored_db = restore_mariadb(root, stack, snapshot, handoff)
    assert_reserved(receipt)

    print(
        json.dumps(
            {
                "warm_receipt": True,
                "live_drift_refused": True,
                "restored_image": image,
                "content_proof": handoff["runtime"]["app_tree_sha256"],
                "loader_proof": handoff["runtime"]["app_tree_loader_sha256"],
                "independent_mariadb": restored_db != database,
                "restored_dump_matches": True,
                "reservation_held": True,
            },
            sort_keys=True,
        )
    )


def main():
    if (
        os.environ.get("DOCKER_HOST") != FIXTURE_SOCKET
        or os.environ.get("DOCKER_CONTEXT")
        or output("container", "ls", "-aq")
    ):
        raise SystemExit("Use the dedicated empty local rehearsal daemon")
    with tempfile.TemporaryDirectory(prefix="warm-restore-", dir="/lab") as scratch, ExitStack() as stack:
        rehearse(Path(scratch), stack)


if __name__ == "__main__":
    main()
