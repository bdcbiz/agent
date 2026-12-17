"""Exercise the real isolated checker on runtime-created cache entries."""

import hashlib
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import unittest
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from agent import inplace_image as image
from agent.inplace_receipt import ReceiptRefused

ROOT = PurePosixPath("/bench/apps")
IMAGE = "sha256:" + "1" * 64
MODULE = "portal/api/teachers.py"
PACKAGE = "portal/api/__init__.py"
CACHE_DIR = "portal/api/__pycache__"
MTIME = 1797261821
SOURCE = b"raise RuntimeError('verification must never execute source')\n"
PYTHON = shlex.split(os.environ.get("AGENT_TEST_BENCH_PYTHON", sys.executable))
RUN = subprocess.run


def isolated(script, *args, data=""):
    return RUN(
        [*PYTHON, "-I", "-S", "-B", "-c", script, *args],
        input=data,
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    ).stdout


def cache_for(path, source=SOURCE):
    script = """
import importlib.machinery, importlib.util, sys
path, source = sys.argv[1], sys.stdin.buffer.read()
loader = importlib.machinery.SourceFileLoader("fixture", path)
def read(pathname):
    if pathname != path:
        raise FileNotFoundError()
    return source
loader.get_data = read
loader.path_stats = lambda p: {"mtime": int(sys.argv[2]), "size": len(source)}
loader.set_data = lambda p, data, **kwargs: print(p, bytes(data).hex())
sys.dont_write_bytecode = False
loader.get_code("fixture")
"""
    name, data = isolated(script, str(ROOT / path), str(MTIME), data=source.decode()).split()
    return str(PurePosixPath(name).relative_to(ROOT)), bytes.fromhex(data)


def run_checker(image_id, root, staged, batch):
    assert image_id == IMAGE and root == ROOT
    checker = Path(image.__file__).with_name("inplace_bytecode.py").read_text(encoding="utf-8")
    return json.loads(isolated(checker, str(staged), data=json.dumps(batch)))


@contextmanager
def tree(files, metadata=None):
    def copy(*args, stdout, **kwargs):
        directories = {p for name in files for p in PurePosixPath(name).parents}
        with tarfile.open(fileobj=stdout, mode="w") as archive:
            for name in sorted({str(p) for p in directories} | files.keys()):
                info = tarfile.TarInfo(str(PurePosixPath("apps") / name))
                content = files.get(name)
                info.uid = info.gid = 1000
                info.mtime = MTIME
                if content is None:
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                else:
                    info.size = len(content)
                for key, value in (metadata or {}).get(name, {}).items():
                    setattr(info, key, value)
                archive.addfile(info, io.BytesIO(content or b""))

    with patch.object(image.subprocess, "run", side_effect=copy), image._app_tree("fixture", ROOT, 30) as app:
        yield app


class TestAddedBytecode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cache, cls.fresh = cache_for(MODULE)
        cls.init_cache, cls.init = cache_for(PACKAGE, b"")
        _, cls.other = cache_for(MODULE, SOURCE.replace(b"never", b"often"))
        cls.source = {MODULE: SOURCE, PACKAGE: b""}
        cls.live = {**cls.source, cls.cache: cls.fresh}

    def verify(self, live, metadata=None, committed=None, checker=run_checker):
        proof = patch.object(image, "_run_bytecode_proof", side_effect=checker)
        baseline = self.source if committed is None else committed
        with tree(baseline) as stored, tree(live, metadata) as running, proof:
            return image._app_content_evidence(IMAGE, ROOT, stored, running)

    def test_accepts_new_directory_only_with_proven_caches_and_keeps_image_digest(self):
        baseline, _ = self.verify(self.source)
        digest, rows = self.verify({**self.live, self.init_cache: self.init})
        self.assertEqual(digest, baseline)
        evidence = {row["path"]: row for row in rows}
        self.assertEqual(set(evidence), {"apps/" + p for p in (CACHE_DIR, self.cache, self.init_cache)})
        for name, data in ((self.cache, self.fresh), (self.init_cache, self.init)):
            row = evidence["apps/" + name]
            self.assertIsNone(row["committed_sha256"])
            self.assertEqual(row["running_sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(row["proof"]["committed"], "absent")
            self.assertEqual(row["proof"]["running"], "recompiled")

    def test_accepts_mixed_changed_and_added_caches_in_existing_directory(self):
        stale = self.fresh[:8] + bytes(4) + self.fresh[12:]
        stored = {**self.source, self.cache: stale}
        digest, rows = self.verify({**self.live, self.init_cache: self.init}, committed=stored)
        self.assertEqual(digest, self.verify(stored, committed=stored)[0])
        self.assertEqual(len(rows), 2)

    def test_rejects_non_reproducible_or_stale_additions(self):
        for data in (
            self.other,
            self.fresh + b"trailing",
            self.fresh[:8] + bytes(4) + self.fresh[12:],
            self.fresh[:12] + bytes(4) + self.fresh[16:],
            self.fresh[:4] + b"\x03" + self.fresh[5:],
            bytes(4) + self.fresh[4:],
            b"short",
        ):
            with self.subTest(data=data[:16]), self.assertRaises(ReceiptRefused):
                self.verify({**self.live, self.cache: data})

    def test_rejects_unknown_entries_missing_sources_edits_and_empty_directories(self):
        for extra in ("startup.pth", "native.so", "hidden.py", "unknown.cpython-314.pyc", ".hidden"):
            with self.subTest(name=extra), self.assertRaises(ReceiptRefused):
                self.verify({**self.live, CACHE_DIR + "/" + extra: b"other"})
        for live in (
            {**self.source, CACHE_DIR: None},
            {**self.live, "portal/__pycache__": None},
            {**self.live, MODULE: b"different"},
            {**self.live, "portal/api/teachers.so": b""},
            {**self.source, self.cache.replace(".pyc", ".opt-1.pyc"): self.fresh},
            {**self.source, CACHE_DIR + "/teachers.cpython-999.pyc": self.fresh},
            {MODULE: SOURCE, self.cache: self.fresh},
        ):
            with self.subTest(paths=list(live)), self.assertRaises(ReceiptRefused):
                self.verify(live)
        with self.assertRaises(ReceiptRefused):
            self.verify(self.live, committed={PACKAGE: b""})

    def test_rejects_links_permissions_ownership_and_attributes(self):
        for name in (CACHE_DIR, self.cache):
            for metadata in (
                {"type": tarfile.SYMTYPE, "linkname": "teachers.py", "size": 0},
                {"type": tarfile.LNKTYPE, "linkname": "apps/" + MODULE, "size": 0},
                {"mode": 0o777},
                {"mode": 0o4644},
                {"uid": 0},
                {"gid": 0},
                {"pax_headers": {"SCHILY.xattr.user.extra": "unknown"}},
            ):
                with self.subTest(name=name, metadata=metadata), self.assertRaises(ReceiptRefused):
                    self.verify(self.live, {name: metadata})

    def test_rejects_cache_aliased_by_existing_links(self):
        alias = "portal/alias"
        for target in (MODULE, self.cache, CACHE_DIR, "portal/api"):
            info = {alias: {"type": tarfile.SYMTYPE, "linkname": str(ROOT / target)}}
            committed = {**self.source, alias: b""}
            running = {**self.live, alias: b""}
            baseline = tree(committed, info)
            refusal = self.assertRaises(ReceiptRefused)
            with self.subTest(target=target), baseline as stored, tree(running, info) as live, refusal:
                image._app_content_evidence(IMAGE, ROOT, stored, live)

    def test_rejects_mixed_batch_with_one_bad_cache(self):
        stale = self.fresh[:8] + bytes(4) + self.fresh[12:]
        stored = {**self.source, self.cache: stale}
        live = {**self.live, self.init_cache: self.init + b"trailing"}
        with self.assertRaises(ReceiptRefused):
            self.verify(live, committed=stored)

    def test_rejects_unexpected_proof_results_or_size_overflow(self):
        for pair in (None, [], ["absent", "stale-timestamp-header"], ["recompiled", "recompiled"], [{}, []]):
            with self.subTest(pair=pair), self.assertRaises(ReceiptRefused):
                self.verify(self.live, checker=lambda *args, pair=pair: [pair])
        with patch.object(image, "MAX_BYTECODE_PROOF_BYTES", 1), self.assertRaises(ReceiptRefused):
            self.verify(self.live)
