import base64
import hashlib
import io
import json
import os
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from contextlib import contextmanager
from functools import partial
from pathlib import Path, PurePosixPath
from unittest.mock import Mock, patch

from agent.inplace_image import verify_app_content
from agent.inplace_receipt import ReceiptRefused, ReceiptStore

BENCH = PurePosixPath("/bench")
IMAGE = "sha256:" + "2" * 64
IMAGE_CONTAINER = "3" * 64
LIVE_CONTAINER = "4" * 64
PROOF_CONTAINER = "5" * 64
RESTORED_CONTAINER = "6" * 64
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

    def create_verifier(self, command, state):
        if "--mount" not in command:
            return Mock(stdout=IMAGE_CONTAINER + "\n")
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertEqual(command[command.index("--pull") + 1], "never")
        self.assertIn("--read-only", command)
        position = command.index("--entrypoint")
        self.assertEqual(command[position + 1 : position + 3], ["/bench/env/bin/python", IMAGE])
        state["flags"] = command[position + 3 :]
        self.assertEqual(state["flags"][:4], ["-I", "-S", "-B", "-c"])
        mount = command[command.index("--mount") + 1]
        self.assertTrue(mount.endswith(",target=/guarded-bytecode,readonly"))
        state["staged"] = Path(mount.split(",")[1].split("=", 1)[1])
        return Mock(stdout=PROOF_CONTAINER + "\n")

    @staticmethod
    @contextmanager
    def stream(copy, container, path, _timeout):
        with io.BytesIO() as output:
            copy(["docker", "cp", f"{container}:{path}", "-"], stdout=output)
            output.seek(0)
            with tarfile.open(fileobj=output, mode="r|") as archive:
                yield archive

    def verify(
        self,
        committed,
        running,
        links=None,
        *,
        evidence=None,
        container_id=LIVE_CONTAINER,
        verifier_image=IMAGE,
        verifier_writable=False,
        snapshot_competitor=False,
        cache_directory=None,
        progress=None,
        copied=None,
    ):
        state = {}
        copied = [] if copied is None else copied

        def inspect(command):
            if command[-1] != PROOF_CONTAINER:
                return Mock(stdout="null" if command[-1] == container_id else "[]")
            return Mock(
                stdout=json.dumps(
                    [
                        verifier_image,
                        True,
                        "none",
                        [
                            {
                                "Type": "bind",
                                "Source": str(state["staged"]),
                                "Destination": "/guarded-bytecode",
                                "RW": verifier_writable,
                            }
                        ],
                    ]
                )
            )

        def start(command, **kwargs):
            self.assertEqual(command[-1], PROOF_CONTAINER)
            self.assertEqual(verifier_image, IMAGE)
            self.assertFalse(verifier_writable)
            staged = state["staged"]
            self.assertEqual((staged / "0" / "teachers.py").read_bytes(), self.source)
            if snapshot_competitor:
                (staged / "0" / "teachers.so").touch()
            return RUN([*self.bench_python, *state["flags"][:-1], str(staged)], **kwargs)

        def copy(command, **kwargs):
            container = command[2].split(":", 1)[0]
            copied.append(container)
            files = {IMAGE_CONTAINER: committed, container_id: running}[container]
            self.archive(kwargs["stdout"], files, links or {})

        def live_path_check(command, **kwargs):
            # The only live command may check the app path. Never run Python there.
            self.assertEqual(command[2:5], [container_id, "sh", "-ec"])
            return Mock()

        handlers = {
            "cp": copy,
            "create": lambda command, **kwargs: self.create_verifier(command, state),
            "container": lambda command, **kwargs: inspect(command),
            "start": start,
            "exec": live_path_check,
            "rm": lambda command, **kwargs: Mock(),
        }

        def docker(command, **kwargs):
            return handlers[command[1]](command, **kwargs)

        with patch("agent.inplace_image.subprocess.run", side_effect=docker), patch(
            "agent.inplace_image._docker_app_stream", side_effect=partial(self.stream, copy)
        ):
            return verify_app_content(
                str(BENCH),
                container_id,
                [],
                IMAGE,
                bytecode_evidence=evidence,
                cache_directory=cache_directory,
                progress=progress,
            )

    def test_warm_saved_image_still_copies_live_files(self):
        source = {SOURCE_PATH: self.source}
        copied = []
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            cold = self.verify(source, source, cache_directory=cache, copied=copied)
            self.assertEqual(copied, [IMAGE_CONTAINER, LIVE_CONTAINER])
            copied.clear()
            progress = []
            warm = self.verify(source, source, cache_directory=cache, copied=copied, progress=progress.append)
            self.assertEqual(warm, cold)
            self.assertEqual(copied, [LIVE_CONTAINER])
            self.assertIn("Saved image proof cache hit", progress)
            changed = {SOURCE_PATH: self.stale_source}
            with self.assertRaisesRegex(ReceiptRefused, "Running app files differ"):
                self.verify(source, changed, cache_directory=cache)

    def test_cache_key_changes_and_corruption_take_the_full_path(self):
        source = {SOURCE_PATH: self.source}
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            self.verify(source, source, cache_directory=cache)
            record = cache / "app-image-proof"
            original = json.loads(record.read_text())
            other_key = {"key": ["sha256:" + "9" * 64, *original["key"][1:]], "digest": original["digest"]}
            cases = [("{invalid", 1), (json.dumps(other_key), 1), (json.dumps(original), 99)]
            for data, proof_version in cases:
                with self.subTest(data=data, proof_version=proof_version):
                    record.write_text(data)
                    copied = []
                    with patch("agent.inplace_image.APP_TREE_PROOF_VERSION", proof_version):
                        self.verify(source, source, cache_directory=cache, copied=copied)
                    self.assertIn(IMAGE_CONTAINER, copied)

    def test_cached_digest_preserves_the_bytecode_comparison(self):
        base = {SOURCE_PATH: self.source, self.cache: self.stale}
        live = {**base, self.cache: self.fresh}
        evidence = []
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            digest = self.verify(base, base, cache_directory=cache)
            self.assertEqual(self.verify(base, live, cache_directory=cache, evidence=evidence), digest)
        self.assertEqual(len(evidence), 1)

    def test_accepts_portal_stale_committed_cache_and_recompiled_running_cache(self):
        source = {SOURCE_PATH: self.source}
        self.assertRegex(
            self.verify({**source, self.cache: self.stale}, {**source, self.cache: self.fresh}),
            r"^[a-f0-9]{64}$",
        )

    def test_portal_restore_matches_persisted_receipt_for_the_full_pinned_tree(self):
        committed = {SOURCE_PATH: self.source, self.cache: self.stale}
        running = {SOURCE_PATH: self.source, self.cache: self.fresh}
        payload = {
            "version": 3,
            "update_id": "a" * 32,
            "issued_at": int(time.time()),
            "sites": ["portal.test"],
            "previous_image": IMAGE,
            "image": "updated",
            "mounts": [],
        }
        snapshots = {"portal.test": {"database.sql.gz": "fixture-digest"}}

        def baseline():
            differences = []
            digest = self.verify(committed, running, evidence=differences)
            return {
                "image_id": IMAGE,
                "app_tree_sha256": digest,
                "accepted_bytecode_differences": differences,
            }

        with tempfile.TemporaryDirectory() as directory:
            store = ReceiptStore(directory)
            failure = self.assertRaisesRegex(RuntimeError, "fixture update failed")
            with failure, store.update(payload, baseline) as receipt:
                store.seal(receipt, snapshots)
                raise RuntimeError("fixture update failed")
            recovery = store.handoff(payload, lambda sites: snapshots)["runtime"]

        restored_differences = []
        restored = self.verify(
            committed, committed, evidence=restored_differences, container_id=RESTORED_CONTAINER
        )
        self.assertEqual(recovery["image_id"], IMAGE)
        self.assertEqual(restored, recovery["app_tree_sha256"])
        self.assertNotEqual(restored, self.verify(running, running))
        self.assertEqual(restored_differences, [])
        self.assertEqual(
            recovery["accepted_bytecode_differences"],
            [
                {
                    "path": "apps/" + self.cache,
                    "committed_sha256": hashlib.sha256(self.stale).hexdigest(),
                    "running_sha256": hashlib.sha256(self.fresh).hexdigest(),
                    "proof": {
                        "loader": "SourceFileLoader",
                        "committed": "stale-timestamp-header",
                        "running": "recompiled",
                    },
                }
            ],
        )

    def test_stages_bind_under_private_agent_owned_parent(self):
        source = {SOURCE_PATH: self.source}
        proof_calls = []

        def check_mount(image_id, root, staged, batch):
            self.assertEqual(image_id, IMAGE)
            self.assertEqual(stat.S_IMODE(staged.parent.stat().st_mode), 0o700)
            self.assertEqual(staged.parent.stat().st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o755)
            self.assertEqual((staged / "0" / "teachers.py").read_bytes(), self.source)
            proof_calls.append(staged.parent)
            return [["stale-timestamp-header", "recompiled"]]

        with patch("agent.inplace_image._run_bytecode_proof", side_effect=check_mount):
            self.verify({**source, self.cache: self.stale}, {**source, self.cache: self.fresh})
        self.assertEqual(len(proof_calls), 1)
        self.assertFalse(proof_calls[0].exists())

    def test_refuses_untrusted_or_writable_verifier_before_running_it(self):
        committed = {SOURCE_PATH: self.source, self.cache: self.stale}
        running = {SOURCE_PATH: self.source, self.cache: self.fresh}
        for settings in ({"verifier_image": "unverified"}, {"verifier_writable": True}):
            with self.subTest(settings=settings), self.assertRaisesRegex(
                ReceiptRefused, "pinned read-only image"
            ):
                self.verify(committed, running, **settings)

    def test_refuses_cache_for_a_shadowed_or_nonstandard_loader(self):
        source = {SOURCE_PATH: self.source}
        for competitor in ("portal/api/teachers.so", "portal/api/teachers/__init__.py", "portal/hook.pth"):
            with self.subTest(competitor=competitor), self.assertRaisesRegex(ReceiptRefused, "files differ"):
                self.verify(
                    {**source, self.cache: self.stale, competitor: b"unchanged"},
                    {**source, self.cache: self.fresh, competitor: b"unchanged"},
                )
        with self.assertRaisesRegex(ReceiptRefused, "files differ"):
            self.verify(
                {**source, self.cache: self.stale},
                {**source, self.cache: self.fresh},
                snapshot_competitor=True,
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
