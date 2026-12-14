import base64
import io
import json
import os
import shlex
import subprocess
import sys
import tarfile
import unittest
from pathlib import PurePosixPath
from unittest.mock import Mock, patch

from agent.inplace_image import verify_app_content
from agent.inplace_receipt import ReceiptRefused

BENCH = PurePosixPath("/bench")
IMAGE = "sha256:" + "2" * 64
IMAGE_CONTAINER = "3" * 64
LIVE_CONTAINER = "4" * 64
SOURCE_PATH = "portal/api/teachers.py"
SOURCE_MTIME = 1797261821  # 2026-12-14 15:23:41 UTC
STALE_MTIME = 1797178754  # 2026-12-13 16:19:14 UTC
RUN = subprocess.run


class TestAppContent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # CI normally uses its own Python; the local matrix also exercises a
        # different bench interpreter than the Agent's interpreter.
        cls.bench_python = shlex.split(os.environ.get("AGENT_TEST_BENCH_PYTHON", sys.executable))
        cls.source = b"revision = 2\n#" + b" " * (29440 - len(b"revision = 2\n#"))
        cls.stale_source = b"revision = 1\n#" + b" " * (28354 - len(b"revision = 1\n#"))
        cls.cache_name, cls.fresh = cls.build_cache(cls.source, SOURCE_MTIME)
        _, cls.stale = cls.build_cache(cls.stale_source, STALE_MTIME)
        cls.cache = f"portal/api/__pycache__/{cls.cache_name}"

    @classmethod
    def build_cache(cls, source, mtime):
        result = RUN(
            [
                *cls.bench_python,
                "-I",
                "-S",
                "-B",
                "-c",
                """
import base64, importlib._bootstrap_external as ext, importlib.util, json, sys
source = base64.b64decode(sys.stdin.read())
path = sys.argv[1]
code = compile(source, path, "exec", dont_inherit=True, optimize=0)
cache = ext._code_to_timestamp_pyc(code, int(sys.argv[2]), len(source))
print(json.dumps([importlib.util.cache_from_source(path).rsplit("/", 1)[-1],
                  base64.b64encode(cache).decode()]))
""",
                str(BENCH / "apps" / SOURCE_PATH),
                str(mtime),
            ],
            input=base64.b64encode(source).decode(),
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        tag, contents = json.loads(result.stdout)
        return tag, base64.b64decode(contents)

    def archive(self, output, files, links):
        paths = {PurePosixPath("apps") / name for name in files.keys() | links.keys()}
        dirs = {parent for path in paths for parent in path.parents if parent != PurePosixPath(".")}
        with tarfile.open(fileobj=output, mode="w") as archive:
            for path in sorted(dirs):
                member = tarfile.TarInfo(str(path))
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
            for name, content in files.items():
                member = tarfile.TarInfo(f"apps/{name}")
                member.mtime = SOURCE_MTIME
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
            for name, target in links.items():
                member = tarfile.TarInfo(f"apps/{name}")
                member.type = tarfile.SYMTYPE
                member.linkname = target
                archive.addfile(member)

    def verify(self, committed, running, links=None):
        def docker(command, **kwargs):
            if command[1] == "cp":
                container = command[2].split(":", 1)[0]
                files = {IMAGE_CONTAINER: committed, LIVE_CONTAINER: running}[container]
                self.archive(kwargs["stdout"], files, links or {})
            elif command[1:3] == ["exec", "-i"]:
                self.assertEqual(
                    command[3:11],
                    ["--user", "frappe", LIVE_CONTAINER, "/bench/env/bin/python", "-I", "-S", "-B", "-c"],
                )
                return RUN([*self.bench_python, *command[7:]], **kwargs)
            elif command[1] == "create":
                return Mock(stdout=IMAGE_CONTAINER + "\n")
            elif command[1:3] == ["container", "inspect"]:
                return Mock(stdout="null" if command[-1] == LIVE_CONTAINER else "[]")
            return Mock()

        with patch("agent.inplace_image.subprocess.run", side_effect=docker):
            return verify_app_content(str(BENCH), LIVE_CONTAINER, [], IMAGE)

    def test_accepts_portal_stale_committed_cache_and_recompiled_running_cache(self):
        source = {SOURCE_PATH: self.source}
        self.assertRegex(
            self.verify({**source, self.cache: self.stale}, {**source, self.cache: self.fresh}),
            r"^[a-f0-9]{64}$",
        )

    def test_accepts_definitely_stale_timestamp_with_identical_source_size(self):
        different = self.source.replace(b"revision = 2", b"revision = 9")
        _, older = self.build_cache(different, STALE_MTIME)
        source = {SOURCE_PATH: self.source}
        self.assertRegex(
            self.verify({**source, self.cache: older}, {**source, self.cache: self.fresh}),
            r"^[a-f0-9]{64}$",
        )

    def test_refuses_uncertain_timestamp_with_different_code(self):
        different = self.source.replace(b"revision = 2", b"revision = 9")
        _, older = self.build_cache(different, SOURCE_MTIME - 1)
        source = {SOURCE_PATH: self.source}
        with self.assertRaisesRegex(ReceiptRefused, "files differ"):
            self.verify({**source, self.cache: older}, {**source, self.cache: self.fresh})

    def test_refuses_sourceless_or_legacy_bytecode(self):
        for path in ("module.pyc", "module.pyo", "portal/api/teachers.pyc", self.cache):
            with self.subTest(path=path), self.assertRaisesRegex(ReceiptRefused, "files differ"):
                self.verify({path: self.stale}, {path: self.fresh})

    def test_refuses_fresh_cache_with_different_code_and_identical_source(self):
        different = self.source.replace(b"revision = 2", b"revision = 9")
        _, other = self.build_cache(different, SOURCE_MTIME)
        self.assertNotEqual(self.fresh, other)
        source = {SOURCE_PATH: self.source}
        for committed in (self.fresh, self.stale):
            with self.subTest(stale=committed == self.stale), self.assertRaisesRegex(
                ReceiptRefused, "files differ"
            ):
                self.verify({**source, self.cache: committed}, {**source, self.cache: other})

    def test_refuses_native_extensions_and_path_files_inside_cache(self):
        for name in ("native.so", "startup.pth"):
            path = f"portal/api/__pycache__/{name}"
            source = {SOURCE_PATH: self.source}
            with self.subTest(path=path), self.assertRaisesRegex(ReceiptRefused, "files differ"):
                self.verify(
                    {**source, self.cache: self.stale, path: b"before"},
                    {**source, self.cache: self.fresh, path: b"after"},
                )

    def test_refuses_cache_aliased_by_symlink(self):
        source = {SOURCE_PATH: self.source}
        for target in (f"api/__pycache__/{self.cache_name}", "api/__pycache__"):
            links = {"portal/alias": target}
            with self.subTest(target=target), self.assertRaisesRegex(ReceiptRefused, "files differ"):
                self.verify({**source, self.cache: self.stale}, {**source, self.cache: self.fresh}, links)

    def test_refuses_cache_with_symlink_source(self):
        source = {"portal/api/real.py": self.source}
        with self.assertRaisesRegex(ReceiptRefused, "files differ"):
            self.verify(
                {**source, self.cache: self.stale},
                {**source, self.cache: self.fresh},
                {SOURCE_PATH: "real.py"},
            )

    def test_refuses_source_edits_even_inside_cache(self):
        for path in (SOURCE_PATH, "portal/api/__pycache__/teachers.py"):
            with self.subTest(path=path), self.assertRaisesRegex(ReceiptRefused, "files differ"):
                self.verify({path: b"revision = 1"}, {path: b"revision = 2"})

    def test_refuses_undecidable_headers_and_missing_cache(self):
        source = {SOURCE_PATH: self.source}
        for other in (b"short", self.fresh[:4] + b"\1\0\0\0" + self.fresh[8:]):
            with self.subTest(other=other[:8]), self.assertRaisesRegex(ReceiptRefused, "files differ"):
                self.verify({**source, self.cache: self.stale}, {**source, self.cache: other})
        with self.assertRaisesRegex(ReceiptRefused, "files differ"):
            self.verify({**source, self.cache: self.stale}, source)
