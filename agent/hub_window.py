"""Runtime evidence for the explicitly admitted Hub move."""

import hashlib
import http.client
import json
import os
import subprocess
from pathlib import Path

from agent import hub_window_evidence as e

BENCH_ROOT = "/home/frappe/frappe-bench"
SITES = BENCH_ROOT + "/sites"
SOURCE_CONFIG = Path("/home/frappe/benches") / e.SOURCE / "sites" / e.SITE / "site_config.json"

PROBE = r"""
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import frappe

context = json.load(sys.stdin)
sites = Path.cwd()
temporary = None
if context.get("source_config") is not None:
    temporary = tempfile.TemporaryDirectory()
    local = Path(temporary.name)
    (local / context["site"]).mkdir()
    (local / context["site"] / "site_config.json").write_text(context["source_config"])
    shutil.copyfile(sites / "common_site_config.json", local / "common_site_config.json")
    shutil.copyfile(sites / "apps.txt", local / "apps.txt")
    sites = local

frappe.init(context["site"], sites_path=str(sites))
conf = frappe.conf
maintenance = (1, "1") if context.get("maintenance", True) else (None, 0, "0")
assert conf.get("maintenance_mode") in maintenance
assert conf.get("curriculum_content_event_egress_enabled") in (0, "0", False)
assert conf.get("db_type", "mariadb") == "mariadb" and not conf.get("db_socket")
config_path = Path(conf.sdui_signed_v3_config_file)
if not config_path.is_absolute():
    config_path = Path.cwd().parent / config_path
assert config_path.resolve(strict=True) == Path(context["sdui"])
assert config_path.is_file() and os.access(config_path, os.R_OK)

frappe.connect()
try:
    frappe.db.rollback()
    frappe.db.sql("START TRANSACTION READ ONLY")
    actual = frappe.db.sql("SELECT DATABASE(), @@hostname, @@port, @@server_id")[0]
    endpoint = [conf.get("db_host") or "localhost", int(conf.get("db_port") or 3306), conf.db_name]
    def normalize(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    identity = {"configured": endpoint, "connected": [str(value) for value in actual]}
    result = {"db": hashlib.sha256(normalize(identity)).hexdigest()}
    if "restore" in context:
        assert frappe.db.sql(
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()"
        )[0][0] == context["restore"]
    if context.get("restored"):
        tables = [row[0] for row in frappe.db.sql(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = DATABASE() ORDER BY table_name"
        )]
        counts = {}
        for table in ("tabDocType", "tabUser", "tabFile"):
            assert table in tables
            counts[table] = frappe.db.sql("SELECT COUNT(*) FROM `" + table + "`")[0][0]
        assert counts["tabDocType"] > 0
        contents = hashlib.sha256(normalize({"tables": tables, "counts": counts})).hexdigest()
        assert contents == context["restored"]
    if context.get("opening"):
        from edu_hub.curriculum_content.issued_releases import audit_restore
        from edu_hub.curriculum_content.outbox_epoch import current_epoch

        # The launcher for real writers reads the same ephemeral mounted value.
        fd = os.open("/run/almadrasa/hub-outbox-witness", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r") as witness:
            info = os.fstat(witness.fileno())
            assert stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0
            os.environ["CURRICULUM_OUTBOX_DEPLOYMENT_WITNESS"] = witness.read(66).strip()
        epoch = current_epoch()
        export = Path(conf.curriculum_content_node1_receipts_file).read_bytes()
        report = audit_restore()
        document = json.loads(export)
        exported = datetime.fromisoformat(document["exported_at"].replace("Z", "+00:00"))
        assert exported.tzinfo is not None
        coverage = context["coverage"]
        units = {row["unit"]: row for row in report["units"]}
        assert report["node1_receipts_available"]
        assert all(unit in units and not units[unit]["blocked"] and units[unit]["coverage_sha256"] == sha
                   for unit, sha in coverage.items())
        assert all(
            row["blocked"] for unit, row in units.items() if unit[:8] in context["held_units"]
        )
        started = datetime.fromisoformat(epoch["started_at"])
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        result.update(epoch=epoch["coverage_epoch"], started=int(started.timestamp()),
                      export=hashlib.sha256(export).hexdigest(),
                      count=len(document["receipts"]), exported=int(exported.timestamp()),
                      report=hashlib.sha256(normalize(report)).hexdigest())
    print(json.dumps(result))
finally:
    frappe.db.rollback()
    frappe.destroy()
    if temporary:
        temporary.cleanup()
"""


def _run(args, payload=None):
    result = subprocess.run(args, input=payload, capture_output=True, text=True, timeout=60, check=False)
    if result.returncode:
        raise ValueError("Hub runtime probe failed")
    return result.stdout


def _inspect(target):
    fmt = "[{{json .Id}},{{json .Config.Image}},{{json .Image}},{{json .State.Running}},{{json .Mounts}}]"
    return json.loads(_run(["docker", "inspect", "--format", fmt, target]))


def verify_rollback_runtime(record, approval):
    held, _ = e.freeze(record, approval)
    e.require(held["target"] == e.ROLLBACK, "This is not the independent rollback bench")
    _identity(held)
    return held


def _identity(held):
    target = held["target"]
    identity = _inspect(target)
    container, ref, image_id, running, mounts = identity
    e.require(
        running and (container, ref) == (held["container"], held["image"]),
        "Running container or digest differs from signed evidence",
    )
    image = json.loads(
        _run(["docker", "image", "inspect", "--format", "[{{json .Id}},{{json .RepoDigests}}]", ref])
    )
    e.require(image[0] == image_id and ref in image[1], "Pinned registry image is not the running image")
    if target == e.ROLLBACK:
        e.require(image_id in (e.OLD_CONFIG, e.OLD_IMAGE.split("@")[1]), "Wrong rollback image config")
    config = BENCH_ROOT + "/config"
    matching = [m for m in mounts if m["Destination"] == config]
    e.require(
        len(matching) == 1
        and matching[0]["Type"] == "bind"
        and not matching[0]["RW"]
        and matching[0]["Source"] == f"/home/frappe/benches/{target}/config",
        "Unexpected SDUI configuration bind",
    )
    e.require(
        not any(
            m["Destination"].startswith(config + "/") or m["Destination"].startswith(SITES + "/")
            for m in mounts
        ),
        "Nested bind shadows the approved configuration",
    )
    sites = [m for m in mounts if m["Destination"] == SITES]
    e.require(
        len(sites) == 1
        and sites[0]["Type"] == "bind"
        and sites[0]["RW"]
        and sites[0]["Source"] == f"/home/frappe/benches/{target}/sites",
        "Unexpected primary site mount",
    )
    return identity


def _held_services(container):
    # supervisorctl reports a non-zero exit status for stopped programs.
    result = subprocess.run(
        ["docker", "exec", container, "supervisorctl", "status"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    states = {row[0]: row[1] for line in result.stdout.splitlines() if len(row := line.split()) >= 2}
    e.require(
        states and all(state in ("STOPPED", "RUNNING") for state in states.values()),
        "Cannot establish the off-database process hold",
    )
    writers = [
        state
        for name, state in states.items()
        if any(token in name.lower() for token in ("worker", "schedul", "web", "gunicorn", "socketio"))
    ]
    e.require(
        len(writers) >= 3 and all(state == "STOPPED" for state in writers),
        "Direct serving or outbox workers remain running",
    )


def _edge():
    connection = http.client.HTTPSConnection(e.SITE, timeout=8)
    try:
        connection.request("GET", "/api/method/ping", headers={"Cache-Control": "no-cache"})
        e.require(connection.getresponse().status == 503, "The public edge is not frozen")
    finally:
        connection.close()


def observe(held, snapshot, *, prospective=False, extra=None):
    before = _identity(held)
    _edge()
    _held_services(held["container"])
    _held_services(_inspect(e.SOURCE)[0])
    context = {"site": e.SITE, "sdui": e.SDUI, **(extra or {})}
    if prospective:
        source = SOURCE_CONFIG
        e.require(source.is_file() and not source.is_symlink(), "Missing regular source site configuration")
        raw = source.read_bytes()
        e.require(
            hashlib.sha256(raw).hexdigest() == snapshot["site_config"],
            "Site configuration changed after the cutover snapshot",
        )
        context["source_config"] = raw.decode()
    result = json.loads(
        _run(
            [
                "docker",
                "exec",
                "-i",
                "--user",
                "frappe",
                "--workdir",
                SITES,
                held["container"],
                f"{BENCH_ROOT}/env/bin/python",
                "-B",
                "-c",
                PROBE,
            ],
            payload=json.dumps(context),
        )
    )
    e.require(result["db"] == held["db"], "The Frappe connection differs from the cutover database proof")
    e.require(_identity(held) == before, "Container changed during runtime verification")
    return result


def verify_cutover(freeze_id, approval, *, prospective=True):
    latch(freeze_id)
    held, snapshot = e.freeze(freeze_id, approval)
    observe(held, snapshot, prospective=prospective)
    return held


def verify_opening(open_id, approval):
    opened, held, snapshot, epoch, export, studio, audit = e.opening(open_id, approval)
    latch(opened["freeze"])
    if held["target"] == e.ROLLBACK:
        from agent.hub_window_restore import verify_restored_files
        from agent.server import Server

        verify_restored_files(Server(), held)
    observed = observe(
        held,
        snapshot,
        extra={
            "opening": True,
            "coverage": studio["coverage"],
            "held_units": sorted(e.HELD),
        },
    )
    expected = {
        "db": held["db"],
        "epoch": epoch["epoch"],
        "started": epoch["started"],
        "export": export["file"],
        "count": export["count"],
        "exported": export["exported"],
        "report": audit["report"],
    }
    e.require(observed == expected, "Live epoch, NODE1 export or post-GO audit no longer matches")
    return {**held, "freeze_id": opened["freeze"]}


def latch(record):
    e._protected_directory(e.ROOT)
    e.require(
        e._file(e.ROOT / "active").decode().strip() == record,
        "The independently held window does not match this transaction",
    )


def check_before_move(hub_window, target, name):
    if hub_window is not None:
        verify_cutover(hub_window["freeze"], hub_window["approval"])
        e.require(
            not os.path.lexists(Path(target.sites_directory) / name),
            "The admitted destination already has a site directory",
        )


def finish_migration(site, hub_window, activate):
    if hub_window is not None:
        verify_cutover(hub_window["freeze"], hub_window["approval"], prospective=False)
    elif activate:
        site.disable_maintenance_mode()


def validate_migration(site, source, target, activate, skip_patches, skip_backups, scripts, contract):
    e.require(
        (site, source, target) == (e.SITE, e.SOURCE, e.FORWARD)
        and activate is False
        and skip_patches is False
        and skip_backups is False
        and not scripts
        and isinstance(contract, dict)
        and set(contract) == {"freeze", "approval"},
        "Hub migration is outside the admitted operation",
    )
    verify_cutover(contract["freeze"], contract["approval"])


def state_directory(server):
    directory = Path(server.directory) / "hub-window-state"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    e.require(
        directory.is_dir()
        and not directory.is_symlink()
        and info.st_uid == os.geteuid()
        and info.st_mode & 0o077 == 0,
        "Unprotected Hub Agent state directory",
    )
    return directory


def reserve_once(directory, name, value):
    with (directory / name).open("x") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def open_site(server, approval, opening):
    """Open internal routing once, while external edge and worker holds still apply."""
    from agent.bench import Bench
    from agent.site import Site

    e.identifier(opening)
    opened, held, *_ = e.opening(opening, approval)
    latch(opened["freeze"])
    # One-shot local receipt. An incomplete attempt needs inspection, never a second opening.
    marker = state_directory(server)
    completed = marker / (opening + ".complete")
    if completed.is_file():
        observe(held, e.load("snapshot", held["snapshot"], historical=True), extra={"maintenance": False})
        return {"opening": opening, "target": held["target"]}
    verify_opening(opening, approval)
    reserve_once(marker, "opening-" + opened["freeze"], opening)
    from filelock import FileLock

    benches = [e.SOURCE, held["target"]]
    if held["target"] == e.ROLLBACK:
        benches.insert(1, e.FORWARD)
    for name in benches:
        bench = Bench(name, server)
        with FileLock(os.path.join(bench.directory, "nginx.config.lock")):
            # A consistent snapshot on rollback may still exist on the failed forward bench.
            # Never regenerate a serving route there.
            if name == e.FORWARD and held["target"] == e.ROLLBACK:
                e.require(
                    e.SITE not in bench.valid_sites,
                    "The failed destination still owns a local route",
                )
            bench.generate_nginx_config(ignore_missing_site_configs=name != held["target"])
    target = Bench(held["target"], server)
    server._reload_nginx()
    Site(e.SITE, target)._disable_maintenance_mode()
    observed = observe(
        held, e.load("snapshot", held["snapshot"], historical=True), extra={"maintenance": False}
    )
    e.require(observed["db"] == held["db"], "The opened database changed")
    reserve_once(marker, completed.name, held["container"])
    return {"opening": opening, "target": held["target"]}
