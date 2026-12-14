import io
import tarfile
import unittest
from pathlib import PurePosixPath
from unittest.mock import patch

from agent.inplace_image import _app_tree


class TestAppContent(unittest.TestCase):
    def app_tree(self, files, links=None):
        def copy_app_tree(command, *, stdout, **_):
            with tarfile.open(fileobj=stdout, mode="w") as archive:
                directories = ["apps", "apps/portal"]
                if any(name.startswith("__pycache__/") for name in files):
                    directories.append("apps/portal/__pycache__")
                for name in directories:
                    directory = tarfile.TarInfo(name)
                    directory.type = tarfile.DIRTYPE
                    archive.addfile(directory)
                for name, contents in files.items():
                    member = tarfile.TarInfo(f"apps/portal/{name}")
                    member.size = len(contents)
                    archive.addfile(member, io.BytesIO(contents))
                for name, target in (links or {}).items():
                    member = tarfile.TarInfo(f"apps/portal/{name}")
                    member.type = tarfile.SYMTYPE
                    member.linkname = target
                    archive.addfile(member)

        with patch("agent.inplace_image.subprocess.run", side_effect=copy_app_tree):
            return _app_tree("container", PurePosixPath("/bench/apps"))

    def test_regenerated_or_missing_python_bytecode_does_not_change_app_tree(self):
        source = {"teachers.py": b"version = 2"}
        committed = self.app_tree(
            {**source, "__pycache__/teachers.cpython-314.pyc": b"stale", "teachers.pyo": b"old optimize"}
        )
        running = self.app_tree(
            {**source, "__pycache__/teachers.cpython-314.pyc": b"regenerated", "teachers.pyc": b"adjacent"}
        )

        self.assertEqual(committed, running)
        self.assertEqual(committed, self.app_tree(source))
        self.assertNotIn("apps/portal/__pycache__", running)
        self.assertIn("apps/portal/teachers.py", running)

    def test_source_changes_are_detected_even_inside_a_cache_directory(self):
        for path in ("teachers.py", "__pycache__/teachers.py"):
            with self.subTest(path=path):
                committed = self.app_tree({path: b"version = 1", "__pycache__/teachers.pyc": b"same"})
                running = self.app_tree({path: b"version = 2", "__pycache__/teachers.pyc": b"same"})

                self.assertNotEqual(committed, running)

    def test_bytecode_referenced_by_a_tracked_link_is_compared(self):
        links = {"teachers.py": "__pycache__/teachers.pyc"}
        committed = self.app_tree({"__pycache__/teachers.pyc": b"first"}, links)
        running = self.app_tree({"__pycache__/teachers.pyc": b"second"}, links)

        self.assertNotEqual(committed, running)
