"""Versioned, signed Hub window records. This file is shared with Agent."""

import base64
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SITE = "hub.almadrasa.ai"
SERVER = "app2.almadrasa.ai"
CANDIDATE = "deploy-0005-000058"
BUILD = "67cunu4mcb"
ADMISSION = "hub-67cunu4mcb-app2"
SOURCE = "bench-0005-000051-app2"
FORWARD = "bench-0005-000058-app2"
ROLLBACK = "bench-0005-hub-rollback-app2"
REPO = "registry.almadrasa.ai/press/cp1.almadrasa.internal/bench-0005"
IMAGE = REPO + "@sha256:eb7633cb8fceeef651bc40e4eb79d3d3ebfc044561eb5a9c42c02817052f8454"
OLD_IMAGE = REPO + "@sha256:3d0cc23a1bef80d60f962db99e7945dca85c5071be443597cdf57579f0a1da85"
OLD_CONFIG = "sha256:ed4a37b921e0f44df14f5aa1a450d69334808e7639a76abd6937fee9ee313f12"
HELD = {"469030cd", "b9a8e025", "8a7b6f19", "fbd094c7", "70d3df8b", "4908631c", "45dbaa82"}
SDUI = "/home/frappe/frappe-bench/config/sdui-secrets/v3.json"
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
UNIT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
JOB = re.compile(r"[a-z0-9]{6,32}\Z")
ROOT = Path("/etc/almadrasa/hub-window")
COMMON = {"kind", "admission", "site", "issued", "expires"}
FIELDS = {
    "owner": ("operations", {"decision"}),
    "decision": (
        "owner",
        {"candidate", "build", "server", "source", "forward", "rollback", "image", "rollback_image"},
    ),
    "snapshot": (
        "operations",
        {
            "approval",
            "source_db",
            "restore_db",
            "site_config",
            "database",
            "public",
            "private",
            "db_contents",
        },
    ),
    "freeze": (
        "operations",
        {"snapshot", "target", "container", "image", "db", "edge", "direct", "dispatch"},
    ),
    "epoch": ("operations", {"freeze", "epoch", "started"}),
    "export": ("node1", {"epoch", "file", "exported", "count"}),
    "studio": ("studio", {"export", "coverage"}),
    "audit": ("operations", {"studio", "report"}),
    "opening": ("operations", {"freeze", "epoch", "export", "studio", "audit"}),
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identifier(value):
    require(type(value) is str and DIGEST.fullmatch(value), "Expected a signed record identifier")
    return value


def _file(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            "Window record must be protected by root",
        )
        data = stream.read(256 * 1024 + 1)
    require(len(data) <= 256 * 1024, "Window record is too large")
    return data


def _protected_directory(path):
    info = path.lstat()
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
        "Window directory must be protected by root",
    )


def load(kind, record_id, now=None, *, historical=False):
    identifier(record_id)
    now = int(time.time()) if now is None else now
    for directory in (ROOT, ROOT / "records", ROOT / "keys"):
        _protected_directory(directory)
    envelope = json.loads(_file(ROOT / "records" / (record_id + ".json")))
    require(set(envelope) == {"record", "signature"}, "Invalid evidence envelope")
    record = envelope["record"]
    role, fields = FIELDS[kind]
    require(type(record) is dict and set(record) == COMMON | fields, "Unexpected window record fields")
    require(digest(record) == record_id, "Window record fingerprint changed")
    key = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(_file(ROOT / "keys" / (role + ".pub")).strip(), validate=True)
    )
    key.verify(base64.b64decode(envelope["signature"], validate=True), canonical(record))
    require(
        (record["kind"], record["admission"], record["site"]) == (kind, ADMISSION, SITE),
        "Window record scope differs",
    )
    issued, expires = record["issued"], record["expires"]
    maximum = {"owner": 7 * 86400, "decision": 7 * 86400, "freeze": 3600, "opening": 300}.get(kind, 86400)
    require(
        type(issued) is int
        and type(expires) is int
        and 0 < expires - issued <= maximum
        and 0 < issued <= now
        and (historical or now < expires),
        "Window record freshness failed",
    )
    return record


def owner(approval):
    admission = load("owner", approval)
    row = load("decision", admission["decision"])
    require(row["issued"] <= admission["issued"], "Admission predates the owner decision")
    require(
        tuple(
            row[k]
            for k in (
                "candidate",
                "build",
                "server",
                "source",
                "forward",
                "rollback",
                "image",
                "rollback_image",
            )
        )
        == (CANDIDATE, BUILD, SERVER, SOURCE, FORWARD, ROLLBACK, IMAGE, OLD_IMAGE),
        "Owner decision does not approve this deployment scope",
    )
    return row


def freeze(freeze_id, approval, *, historical=False):
    row = load("freeze", freeze_id, historical=historical)
    snap = load("snapshot", row["snapshot"], historical=historical)
    require(snap["approval"] == approval, "Cutover snapshot belongs to another approval")
    owner(approval)
    for key in ("source_db", "restore_db", "site_config", "database", "public", "private", "db_contents"):
        identifier(snap[key])
    require(snap["source_db"] != snap["restore_db"], "Rollback database is not independent")
    require(row["target"] in (FORWARD, ROLLBACK), "Unapproved destination")
    expected = (IMAGE, snap["source_db"]) if row["target"] == FORWARD else (OLD_IMAGE, snap["restore_db"])
    require((row["image"], row["db"]) == expected, "Image or database differs from the snapshot target")
    identifier(row["container"])
    require(
        all(row[key] == "held" for key in ("edge", "direct", "dispatch")),
        "Edge, direct-write and dispatch holds must all be attested",
    )
    return row, snap


def opening(open_id, approval):
    opened = load("opening", open_id)
    held, snap = freeze(opened["freeze"], approval, historical=True)
    epoch = load("epoch", opened["epoch"])
    export = load("export", opened["export"])
    studio = load("studio", opened["studio"])
    audit = load("audit", opened["audit"])
    for row, key in ((epoch, "epoch"), (export, "file"), (audit, "report")):
        identifier(row[key])
    coverage = studio["coverage"]
    require(
        type(coverage) is dict and any(unit.startswith("323ba66e") for unit in coverage),
        "Studio clearance must include the selected Hub unit",
    )
    require(
        all(
            UNIT.fullmatch(unit) and unit[:8] not in HELD and identifier(value)
            for unit, value in coverage.items()
        ),
        "Studio clearance contains an unapproved unit",
    )
    require(type(export["count"]) is int and export["count"] > 0, "NODE1 export count is missing")
    started, exported = epoch["started"], export["exported"]
    require(
        type(started) is int
        and type(exported) is int
        and started < exported
        and held["issued"]
        <= started
        <= epoch["issued"]
        <= exported
        <= export["issued"]
        <= studio["issued"]
        <= audit["issued"]
        <= opened["issued"],
        "Epoch, export, Studio approval and post-GO audit are out of order",
    )
    require(
        epoch["freeze"] == opened["freeze"]
        and export["epoch"] == opened["epoch"]
        and studio["export"] == opened["export"]
        and audit["studio"] == opened["studio"],
        "Opening evidence belongs to another acceptance chain",
    )
    return opened, held, snap, epoch, export, studio, audit
