"""Regression coverage for cached reference verification with synthetic Docker responses."""

import functools
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from agent import inplace_image, inplace_manifest
from agent.inplace_receipt import ReceiptRefused
from agent.tests import test_inplace_image as fixtures


class TestManifestFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.TestAppContent.setUpClass()

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.cache_dir = Path(self.directory.name)
        self.helper = fixtures.TestAppContent(
            "test_accepts_portal_stale_committed_cache_and_recompiled_running_cache"
        )
        self.committed = {
            fixtures.SOURCE_PATH: self.helper.source,
            self.helper.cache: self.helper.stale,
        }
        self.running = {
            fixtures.SOURCE_PATH: self.helper.source,
            self.helper.cache: self.helper.fresh,
        }
        self.copies = []
        self.reference_creates = []
        original_create = self.helper.create_verifier

        def tracked_create(command, state):
            if "--mount" not in command:
                self.reference_creates.append(command)
            return original_create(command, state)

        create_patch = patch.object(self.helper, "create_verifier", side_effect=tracked_create)
        create_patch.start()
        self.addCleanup(create_patch.stop)
        original_tree = inplace_image._app_tree

        @contextmanager
        def tracked_tree(container, path, timeout):
            self.copies.append(container)
            with original_tree(container, path, timeout) as tree:
                yield tree

        tree_patch = patch.object(inplace_image, "_app_tree", side_effect=tracked_tree)
        tree_patch.start()
        self.addCleanup(tree_patch.stop)
        verify_patch = patch.object(
            fixtures,
            "verify_app_content",
            functools.partial(inplace_image.verify_app_content, manifest_dir=self.cache_dir),
        )
        verify_patch.start()
        self.addCleanup(verify_patch.stop)

    def verify(self, running=None):
        differences = []
        digest = self.helper.verify(
            self.committed, self.running if running is None else running, evidence=differences
        )
        return digest, differences

    def test_warm_matches_cold_with_recompiled_cache(self):
        cold = self.verify()
        self.assertEqual(self.copies, [fixtures.IMAGE_CONTAINER, fixtures.LIVE_CONTAINER])
        self.assertEqual(cold[1][0]["proof"]["committed"], "stale-timestamp-header")
        self.assertEqual(cold[1][0]["proof"]["running"], "recompiled")
        self.assertEqual(len(self.reference_creates), 1)
        self.copies.clear()
        self.reference_creates.clear()
        self.assertEqual(self.verify(), cold)
        self.assertEqual(self.copies, [fixtures.LIVE_CONTAINER])
        self.assertEqual(self.reference_creates, [])

    def test_tampered_manifest_falls_back_to_reference(self):
        cold = self.verify()
        (manifest_path,) = self.cache_dir.glob("*.manifest")
        data = bytearray(manifest_path.read_bytes())
        data[-2] ^= 1
        manifest_path.write_bytes(data)
        self.copies.clear()
        self.assertEqual(self.verify(), cold)
        self.assertEqual(self.copies, [fixtures.IMAGE_CONTAINER, fixtures.LIVE_CONTAINER])
        self.assertIsNotNone(
            inplace_manifest.load_manifest(self.cache_dir, fixtures.IMAGE, fixtures.BENCH / "apps")
        )

    def test_changed_source_is_refused_with_cached_reference(self):
        self.verify()
        changed = {**self.running, fixtures.SOURCE_PATH: b"revision = 99\n"}
        self.copies.clear()
        with self.assertRaisesRegex(ReceiptRefused, "files differ"):
            self.verify(changed)
        self.assertEqual(self.copies, [fixtures.LIVE_CONTAINER])
