import base64
import gzip
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent import hub_window as runtime
from agent import hub_window_evidence as evidence
from agent import hub_window_restore as restore


class TestHubWindow(unittest.TestCase):
    def test_owner_decision_is_signed_by_owner_and_matches_exact_rollback_scope(self):
        from time import time

        now = int(time())
        with tempfile.TemporaryDirectory() as work, patch.object(evidence, "ROOT", Path(work)):
            root = Path(work)
            (root / "keys").mkdir()
            (root / "records").mkdir()
            keys = {role: Ed25519PrivateKey.generate() for role in ("owner", "operations")}
            for role, key in keys.items():
                (root / "keys" / (role + ".pub")).write_bytes(
                    base64.b64encode(key.public_key().public_bytes_raw())
                )

            def save(kind, role, **fields):
                row = {
                    "kind": kind,
                    "admission": evidence.ADMISSION,
                    "site": evidence.SITE,
                    "issued": now,
                    "expires": now + 60,
                    **fields,
                }
                record_id = evidence.digest(row)
                (root / "records" / (record_id + ".json")).write_text(
                    json.dumps(
                        {
                            "record": row,
                            "signature": base64.b64encode(keys[role].sign(evidence.canonical(row))).decode(),
                        }
                    )
                )
                return record_id

            scope = {
                "candidate": evidence.CANDIDATE,
                "build": evidence.BUILD,
                "server": evidence.SERVER,
                "source": evidence.SOURCE,
                "forward": evidence.FORWARD,
                "rollback": evidence.ROLLBACK,
                "image": evidence.IMAGE,
                "rollback_image": evidence.OLD_IMAGE,
            }
            good = save("decision", "owner", **scope)
            evidence.owner(save("owner", "operations", decision=good))
            scope["rollback"] = evidence.SOURCE
            wrong_scope = save("decision", "owner", **scope)
            with self.assertRaisesRegex(ValueError, "does not approve"):
                evidence.owner(save("owner", "operations", decision=wrong_scope))
            with self.assertRaises(InvalidSignature):
                forged = save("decision", "operations", **scope)
                evidence.owner(save("owner", "operations", decision=forged))

    def test_nested_mount_cannot_shadow_verified_config(self):
        held = {"target": evidence.FORWARD, "container": "a" * 64, "image": evidence.IMAGE}
        config = runtime.BENCH_ROOT + "/config"
        mounts = [
            {
                "Destination": config,
                "Type": "bind",
                "RW": False,
                "Source": f"/home/frappe/benches/{evidence.FORWARD}/config",
            }
        ]
        mounts.append(
            {
                "Destination": runtime.SITES,
                "Type": "bind",
                "RW": True,
                "Source": f"/home/frappe/benches/{evidence.FORWARD}/sites",
            }
        )
        valid = [held["container"], held["image"], "image-id", True, mounts]
        with (
            patch.object(runtime, "_inspect", return_value=valid),
            patch.object(runtime, "_run", return_value=json.dumps(["image-id", [evidence.IMAGE]])),
        ):
            runtime._identity(held)
            mounts.append({"Destination": runtime.SITES + "/" + evidence.SITE + "/site_config.json"})
            with self.assertRaisesRegex(ValueError, "Nested bind"):
                runtime._identity(held)

    def test_effective_database_drift_is_detected_by_fresh_probe(self):
        held = {"container": "a" * 64, "db": "b" * 64}
        with (
            patch.object(runtime, "_identity", return_value=["a" * 64]),
            patch.object(runtime, "_inspect", return_value=["source"]),
            patch.object(runtime, "_edge"),
            patch.object(runtime, "_held_services"),
            patch.object(
                runtime, "_run", side_effect=[json.dumps({"db": "b" * 64}), json.dumps({"db": "c" * 64})]
            ),
        ):
            runtime.observe(held, {})
            with self.assertRaisesRegex(ValueError, "cutover database"):
                runtime.observe(held, {})

    def test_open_refuses_before_reading_runtime_if_proof_missing(self):
        with (
            patch.object(evidence, "opening", side_effect=ValueError("missing post-GO audit")),
            patch.object(runtime, "observe") as read,
        ):
            with self.assertRaisesRegex(ValueError, "missing post-GO audit"):
                runtime.verify_opening("a" * 64, "b" * 64)
        read.assert_not_called()

    def test_archive_refuses_a_symlink_before_import(self):
        storage = io.BytesIO()
        with tarfile.open(fileobj=storage, mode="w:gz") as archive:
            row = tarfile.TarInfo("symlink")
            row.type = tarfile.SYMTYPE
            row.linkname = "/etc/passwd"
            archive.addfile(row)
        storage.seek(0)
        with tempfile.TemporaryDirectory() as work, self.assertRaisesRegex(ValueError, "Unsafe"):
            restore._extract(storage, Path(work))


def _archive(value):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        item = tarfile.TarInfo("lesson/cover.png")
        item.size = len(value)
        archive.addfile(item, io.BytesIO(value))
    stream.seek(0)
    return stream


@unittest.skipUnless(os.environ.get("HUB_RESTORE_TEST_HOSTS"), "requires two isolated MariaDB instances")
class TestRealSnapshotRestore(unittest.TestCase):
    def test_restores_database_and_files_without_changing_original_or_other_database(self):
        source, target = os.environ["HUB_RESTORE_TEST_HOSTS"].split(",")

        def run(host, binary, *args, data=None):
            return subprocess.run(
                [binary, "--no-defaults", "--protocol=TCP", "--skip-ssl", "--host", host, "-uroot", *args],
                input=data,
                capture_output=True,
                check=True,
                timeout=30,
            ).stdout

        def sql(host, command, database=""):
            return run(
                host,
                "mariadb",
                "--batch",
                "--skip-column-names",
                "-e",
                command,
                *([database] if database else []),
            )

        self.assertNotEqual(sql(source, "SELECT @@server_id"), sql(target, "SELECT @@server_id"))
        sql(
            source,
            "CREATE DATABASE snapshot; CREATE TABLE snapshot.lesson (name varchar(30)); "
            "INSERT INTO snapshot.lesson VALUES ('first'), ('second')",
        )
        sql(
            target,
            "CREATE DATABASE independent; CREATE DATABASE other; "
            "CREATE TABLE other.lesson (name varchar(30)); INSERT INTO other.lesson VALUES ('other')",
        )
        raw = run(source, "mariadb-dump", "--single-transaction", "snapshot")
        public, private = b"original public cover", b"independent private attachment"
        files = {
            "database": io.BytesIO(gzip.compress(raw)),
            "public": _archive(public),
            "private": _archive(private),
        }
        with tempfile.TemporaryDirectory() as work:
            site = Path(work)
            for kind in ("public", "private"):
                (site / kind / "files").mkdir(parents=True)
            restore.apply_snapshot(
                files,
                site,
                lambda stream: run(target, "mariadb", "independent", data=stream.read()),
            )
            self.assertEqual((site / "public/files/lesson/cover.png").read_bytes(), public)
            self.assertEqual((site / "private/files/lesson/cover.png").read_bytes(), private)
        self.assertEqual(
            sql(source, "SELECT name FROM lesson ORDER BY name", "snapshot"),
            sql(target, "SELECT name FROM lesson ORDER BY name", "independent"),
        )
        self.assertEqual(sql(target, "SELECT name FROM lesson", "other"), b"other\n")
