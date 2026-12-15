import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agent.inplace_mounts import audit_receipt_mounts
from agent.inplace_proof_cache import cache_isolated, read_image_proof, save_image_proof
from agent.inplace_receipt import ReceiptRefused

CONTAINER = "a" * 64
KEY = ["sha256:" + "a" * 64, 2, "/bench/apps"]
PROOF = {"app_tree_sha256": "a" * 64, "app_tree_loader_sha256": "b" * 64}


class ImageCacheTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.cache = self.root / "bench" / "receipts"
        self.cache.mkdir(parents=True, mode=0o700)
        self.filename = self.cache / "app-image-proof"
        socket = patch("agent.inplace_mounts._local_docker_socket", return_value=Path(sys.executable))
        topology = patch("agent.inplace_mounts._host_mount_points", return_value=())
        socket.start()
        topology.start()
        self.addCleanup(socket.stop)
        self.addCleanup(topology.stop)

    def test_exact_file_mode_owner_and_regular_file(self):
        save_image_proof(self.cache, KEY, PROOF)
        attrs = self.filename.stat()
        self.assertEqual(attrs.st_uid, os.geteuid())
        self.assertTrue(stat.S_ISREG(attrs.st_mode))
        self.assertEqual(stat.S_IMODE(attrs.st_mode), 0o600)
        self.assertEqual(read_image_proof(self.cache, KEY), PROOF)
        for mode in (0o400, 0o640, 0o700, 0o6600):
            with self.subTest(mode=mode):
                self.filename.chmod(mode)
                self.assertIsNone(read_image_proof(self.cache, KEY))
        self.filename.chmod(0o600)
        with patch(
            "agent.inplace_proof_cache.os.fstat",
            side_effect=[
                self.cache.stat(),
                SimpleNamespace(st_mode=attrs.st_mode, st_uid=os.geteuid() + 1, st_nlink=1),
            ],
        ):
            self.assertIsNone(read_image_proof(self.cache, KEY))

    def test_symlink_fifo_and_hardlink_never_provide_proof(self):
        save_image_proof(self.cache, KEY, PROOF)
        other = self.root / "elsewhere"
        self.filename.rename(other)
        self.filename.symlink_to(other)
        self.assertIsNone(read_image_proof(self.cache, KEY))
        self.filename.unlink()
        os.mkfifo(self.filename, 0o600)
        self.assertIsNone(read_image_proof(self.cache, KEY))
        self.filename.unlink()
        os.link(other, self.filename)
        self.assertIsNone(read_image_proof(self.cache, KEY))

    def test_real_source_paths_not_the_container_destinations_determine_exposure(self):
        sibling = self.cache.parent / "sites"
        sibling.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(self.cache.parent, target_is_directory=True)

        def exposed(source, writable):
            rows = json.dumps(
                [{"Type": "bind", "Source": str(source), "Destination": "/unrelated", "RW": writable}]
            )
            with patch("agent.inplace_mounts.subprocess.check_output", side_effect=[CONTAINER, rows]):
                return audit_receipt_mounts(self.cache, required_container=CONTAINER)

        for source, write in ((alias, True), (self.root, True), (self.root, False)):
            refused = self.assertRaisesRegex(ReceiptRefused, "exposes the guarded receipt directory")
            with self.subTest(source=source, write=write), refused:
                exposed(source, write)
        self.assertTrue(exposed(sibling, True))

    def test_nested_host_bind_alias_blocks_cache(self):
        exported = self.root / "exported"
        exported.mkdir()
        alias = exported / "alias"
        alias.symlink_to(self.cache.parent, target_is_directory=True)
        with patch("agent.inplace_mounts._host_mount_points", return_value=[alias]), patch(
            "agent.inplace_mounts._mount_sources", return_value=[exported]
        ), self.assertRaisesRegex(ReceiptRefused, "exposes the guarded receipt directory"):
            audit_receipt_mounts(self.cache, required_container=CONTAINER)

    def test_missing_nested_host_mount_does_not_mask_a_known_parent_exposure(self):
        with patch("agent.inplace_mounts._host_mount_points", return_value=[self.root / "missing"]), patch(
            "agent.inplace_mounts._mount_sources", return_value=[self.root]
        ), self.assertRaisesRegex(ReceiptRefused, "exposes the guarded receipt directory"):
            audit_receipt_mounts(self.cache, required_container=CONTAINER)

    def test_unavailable_or_incomplete_mount_inventory_disables_cache(self):
        with patch("agent.inplace_mounts.subprocess.check_output", return_value=""):
            self.assertFalse(cache_isolated(self.cache, CONTAINER))
        with patch("agent.inplace_mounts.subprocess.check_output", side_effect=OSError):
            self.assertFalse(cache_isolated(self.cache, CONTAINER))
