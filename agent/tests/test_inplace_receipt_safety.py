"""Guard receipt storage independently from image caching."""

import errno
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from agent.inplace_proof_cache import cache_isolated
from agent.inplace_receipt import ReceiptRefused, ReceiptStore, guarded_receipt_store, verify_bench_root

CONTAINER = "1" * 64
PAYLOAD = {
    "version": 3,
    "update_id": "a" * 32,
    "sites": ["site.test"],
    "previous_image": "previous",
    "image": "candidate",
    "mounts": [],
}


class TestReceiptSafety(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.benches = self.root / "benches"
        self.benches.mkdir()
        self.bench = self.benches / "bench"
        self.bench.mkdir()
        self.receipts = self.bench / ".inplace-receipts-v2"
        self.socket = self.root / "docker.sock"
        self.socket.touch()
        self.payload = {**PAYLOAD, "issued_at": int(time.time())}
        socket = patch("agent.inplace_mounts._local_docker_socket", return_value=self.socket)
        topology = patch("agent.inplace_mounts._host_mount_points", return_value=())
        socket.start()
        topology.start()
        self.addCleanup(socket.stop)
        self.addCleanup(topology.stop)

    def inventory(self, *sources):
        data = json.dumps([{"Type": "bind", "Source": str(source), "RW": True} for source in sources])
        return patch("agent.inplace_mounts.subprocess.check_output", side_effect=[CONTAINER, data] * 8)

    def test_aliased_receipt_ancestor_is_refused_before_opening_lock(self):
        alias = self.root / "aliased-benches"
        alias.symlink_to(self.benches, target_is_directory=True)
        bench = Mock(directory=str(alias / "bench"))
        bench.server.config = {"benches_directory": str(self.benches)}
        with self.inventory(self.benches) as docker:
            with self.assertRaisesRegex(ReceiptRefused, "no symlinks"):
                verify_bench_root(bench)
            refused = self.assertRaisesRegex(ReceiptRefused, "no symlinks")
            with refused, ReceiptStore(alias / "bench").lock():
                self.fail("aliased bench lock was acquired")
        docker.assert_not_called()
        self.assertFalse(self.receipts.exists())

    def test_receipt_directory_symlink_cannot_create_lock_or_receipt_at_target(self):
        exposed = self.root / "exposed"
        exposed.mkdir()
        self.receipts.symlink_to(exposed, target_is_directory=True)
        refused = self.assertRaisesRegex(ReceiptRefused, "no symlinks")
        with self.inventory(exposed), refused, ReceiptStore(self.bench).update(self.payload, Mock()):
            self.fail("symlinked receipt was created")
        self.assertEqual(list(exposed.iterdir()), [])

    def test_bind_overlapping_real_ancestor_is_refused_before_mkdir(self):
        refused = self.assertRaisesRegex(ReceiptRefused, "exposes")
        with self.inventory(self.benches), refused, ReceiptStore(self.bench).lock():
            self.fail("lock acquired through an exposed receipt path")
        self.assertFalse(self.receipts.exists())

    def test_guarded_http_and_job_store_refuses_before_opening_the_server_fence(self):
        bench = Mock(directory=str(self.bench))
        bench.server.config = {"benches_directory": str(self.benches)}
        bench.server.directory = str(self.root)
        refused = self.assertRaisesRegex(ReceiptRefused, "exposes")
        with self.inventory(self.root), refused, guarded_receipt_store(bench):
            self.fail("opened guarded scope before checking mount exposure")
        self.assertFalse((self.root / ".guarded-bench-writes.lock").exists())
        self.assertFalse(self.receipts.exists())

    def test_missing_mount_evidence_cannot_authorize_a_receipt_lock(self):
        with patch(
            "agent.inplace_mounts.subprocess.check_output", side_effect=OSError(errno.EIO, "Docker")
        ), self.assertRaisesRegex(ReceiptRefused, "Could not prove"), ReceiptStore(self.bench).lock():
            self.fail("unverified receipt path was opened")
        self.assertFalse(self.receipts.exists())

    def test_safe_receipt_works_when_socket_exposure_disables_optional_cache(self):
        store = ReceiptStore(self.bench)
        with self.inventory(self.socket), store.update(self.payload, lambda: {"image_id": "previous"}):
            self.assertFalse(cache_isolated(store.root, CONTAINER))
        record = json.loads((store.root / (self.payload["update_id"] + ".json")).read_text())
        self.assertEqual(record["phase"], "awaiting_verification")

    def test_lock_symlink_never_opens_its_target(self):
        self.receipts.mkdir(mode=0o700)
        target = self.root / "unrelated-file"
        target.write_text("unchanged")
        (self.receipts / ".bench.lock").symlink_to(target)
        refused = self.assertRaisesRegex(ReceiptRefused, "Could not open")
        with self.inventory(), refused, ReceiptStore(self.bench).lock():
            self.fail("symlinked lock was acquired")
        self.assertEqual(target.read_text(), "unchanged")

    def test_parent_swap_while_locked_cannot_redirect_receipt_write(self):
        exposed = self.root / "other-bench"
        alternate_receipts = exposed / self.receipts.name
        alternate_receipts.mkdir(parents=True)
        store = ReceiptStore(self.bench)
        with self.inventory(), store.lock():
            self.bench.rename(self.benches / "renamed")
            self.bench.symlink_to(exposed, target_is_directory=True)
            with self.assertRaisesRegex(ReceiptRefused, "no symlinks"):
                store.seal({"request": self.payload}, {"site.test": {}})
        self.assertEqual(list(alternate_receipts.iterdir()), [])

    def test_mount_added_after_reservation_cannot_receive_receipt(self):
        store = ReceiptStore(self.bench)

        def preflight():
            inventory.side_effect = [
                CONTAINER,
                json.dumps(
                    [
                        {
                            "Type": "bind",
                            "Source": str(self.bench),
                            "RW": True,
                        }
                    ]
                ),
            ]
            return {"image_id": "previous"}

        refused = self.assertRaisesRegex(ReceiptRefused, "exposes")
        with self.inventory() as inventory, refused, store.update(self.payload, preflight):
            self.fail("receipt was written after mount topology changed")
        self.assertEqual(list(self.receipts.glob("*.json")), [])
