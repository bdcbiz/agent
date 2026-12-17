import stat
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from agent.inplace_image import _app_content_evidence, _AppTree
from agent.inplace_manifest import load_manifest, private_cache_dir, save_manifest
from agent.inplace_receipt import ReceiptRefused

ROOT = PurePosixPath("/bench/apps")
IMAGE = "sha256:" + "4" * 64


def fixture():
    members = {}
    identities = {}
    for name, kind, content in [
        ("apps", tarfile.DIRTYPE, None),
        ("apps/demo.py", tarfile.REGTYPE, "8" * 64),
        ("apps/link", tarfile.SYMTYPE, "demo.py"),
        ("apps/hardlink", tarfile.LNKTYPE, "apps/demo.py"),
    ]:
        item = tarfile.TarInfo(name)
        item.type = kind
        if item.issym() or item.islnk():
            item.linkname = content
        item.pax_headers["mtime"] = "123.999999999"
        members[PurePosixPath(name)] = item
        identities[PurePosixPath(name)] = (
            kind.hex(),
            0o640,
            123,
            456,
            content,
            [("SCHILY.xattr.user.a", "x")],
        )
    return _AppTree(None, members, identities, ROOT)


class TestManifest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.ref = fixture()
        self.assertTrue(save_manifest(self.path, IMAGE, ROOT, self.ref))
        (self.file,) = self.path.glob("*.manifest")

    def load(self):
        return load_manifest(self.path, IMAGE, ROOT)

    def test_round_trip_and_live_checks(self):
        decoded = self.load()
        self.assertEqual(self.ref.entries, decoded.entries)
        self.assertEqual(decoded.link_targets, self.ref.link_targets)
        self.assertEqual(decoded.mtime(PurePosixPath("apps/demo.py")), 123)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        for index, change in enumerate(["35", 0o600, 124, 457, "1" * 64, []]):
            tree = fixture()
            name = PurePosixPath("apps/demo.py")
            parts = list(tree.entries[name])
            parts[index] = change
            tree.entries[name] = tuple(parts)
            with self.subTest(index=index), self.assertRaises(ReceiptRefused):
                _app_content_evidence(IMAGE, ROOT, decoded, tree)
        del tree.entries[name]
        with self.assertRaises(ReceiptRefused):
            _app_content_evidence(IMAGE, ROOT, decoded, tree)

    def test_manifest_bound_to_schema_image_and_root(self):
        for identity, root in [(IMAGE, PurePosixPath("/other/apps")), (IMAGE[:-1] + "9", ROOT)]:
            self.assertTrue(save_manifest(self.path, identity, root, self.ref))
            other = next(p for p in self.path.glob("*.manifest") if p != self.file)
            other.write_bytes(self.file.read_bytes())
            self.assertIsNone(load_manifest(self.path, identity, root))
            other.unlink()
        with patch("agent.inplace_manifest._SCHEMA", "next"):
            self.assertIsNone(self.load())

    def test_untrusted_locations_are_ignored(self):
        self.file.chmod(0o640)
        self.assertIsNone(self.load())
        self.file.chmod(0o600)
        moved = self.file.rename(self.path / "moved")
        self.file.symlink_to(moved)
        self.assertIsNone(self.load())
        self.path.chmod(0o755)
        self.assertFalse(save_manifest(self.path, IMAGE, ROOT, self.ref))
        self.assertIsNone(self.load())

    def test_key_loss_or_mismatch_never_authenticates_old_manifest(self):
        key = self.path / ".reference-key"
        key.write_bytes(bytes(32))
        self.assertIsNone(self.load())
        key.unlink()
        self.assertIsNone(self.load())

    def test_interrupted_write_preserves_trusted_copy(self):
        with patch("agent.inplace_manifest.os.replace", side_effect=OSError):
            self.assertFalse(save_manifest(self.path, IMAGE, ROOT, self.ref))
        self.assertEqual(self.load().entries, self.ref.entries)
        self.assertEqual(len(list(self.path.iterdir())), 2)

    def test_cache_must_not_overlap_container_binds(self):
        self.assertEqual(private_cache_dir(self.path, []), self.path.resolve())
        for host in (self.path.parent, self.path, self.path / "child"):
            self.assertIsNone(private_cache_dir(self.path, [{"Source": str(host)}]))
