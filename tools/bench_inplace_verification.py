"""Benchmark local app-tree verification using deterministic, synthetic tar data."""

import argparse
import io
import json
import statistics
import sys
import tarfile
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path, PurePosixPath
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent import inplace_image as image
from agent import inplace_manifest as manifest
from agent.inplace_receipt import ReceiptRefused

ROOT = PurePosixPath("/app")
IMAGE_ID = "sha256:" + "a" * 64


def synthetic_tar(changed=False):
    files = {f"app/app_{i:03}.py": f"VALUE = {i}\n".encode() for i in range(100)}
    for package in range(100):
        for index in range(40):
            files[f"app/node_modules/pkg{package:03}/file{index:02}.js"] = (
                f"export const value = {package * 40 + index};\n".encode() * 8
            )
    if changed:
        files["app/app_000.py"] = b"VALUE = -1\n"
    directories = {"app", "app/node_modules"}
    for name in files:
        directories.update(str(p) for p in PurePosixPath(name).parents if str(p) != ".")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(directories):
            member = tarfile.TarInfo(name)
            member.type = tarfile.DIRTYPE
            member.mode = 0o755
            archive.addfile(member)
        for name, content in sorted(files.items()):
            member = tarfile.TarInfo(name)
            member.mode = 0o644
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return output.getvalue()


class Benchmark:
    def __init__(self):
        self.archive = synthetic_tar()
        self.altered = synthetic_tar(changed=True)
        self.counters = {}
        self.original_open = manifest._open_private
        self.original_hash = image.sha256_stream

    def reset(self):
        self.counters.update(tar_bytes=0, hashed_bytes=0, manifest_bytes=0)

    def copy_tree(self, args, **kwargs):
        if args[:2] != ["docker", "cp"]:
            raise AssertionError(f"Unexpected subprocess: {args}")
        data = self.altered if args[2] == "changed:/app" else self.archive
        kwargs["stdout"].write(data)
        self.counters["tar_bytes"] += len(data)

    @contextmanager
    def counted_open(self, path):
        with self.original_open(path) as stream:
            benchmark = self

            class Reader:
                def read(self, size=-1):
                    data = stream.read(size)
                    benchmark.counters["manifest_bytes"] += len(data)
                    return data

            yield Reader()

    def counted_hash(self, stream):
        benchmark = self

        class Reader:
            def read(self, size=-1):
                data = stream.read(size)
                benchmark.counters["hashed_bytes"] += len(data)
                return data

        return self.original_hash(Reader())

    def cold(self):
        with ExitStack() as stack:
            reference = stack.enter_context(image._app_tree("committed", ROOT, 60))
            live = stack.enter_context(image._app_tree("running", ROOT, 60))
            return image._app_content_evidence(IMAGE_ID, ROOT, reference, live)

    def warm(self, cache, container="running"):
        reference = manifest.load_manifest(cache, IMAGE_ID, ROOT)
        if reference is None:
            raise RuntimeError("Manifest could not be loaded")
        with image._app_tree(container, ROOT, 60) as live:
            return image._app_content_evidence(IMAGE_ID, ROOT, reference, live)

    def sample(self, verify):
        self.reset()
        start = time.perf_counter()
        evidence = verify()
        elapsed = time.perf_counter() - start
        row = {
            "seconds": round(elapsed, 6),
            "logical_input_bytes": self.counters["tar_bytes"] + self.counters["manifest_bytes"],
            **self.counters,
        }
        return evidence, row

    def measure(self, cache, samples):
        with image._app_tree("committed", ROOT, 60) as reference:
            if not manifest.save_manifest(cache, IMAGE_ID, ROOT, reference):
                raise RuntimeError("Manifest could not be saved")
        results = {"cold": [], "warm": []}
        for _ in range(samples):
            cold, row = self.sample(self.cold)
            results["cold"].append(row)
            warm, row = self.sample(lambda: self.warm(cache))
            results["warm"].append(row)
            if cold != warm:
                raise AssertionError("Cold and warm evidence differ")
        try:
            self.warm(cache, "changed")
        except ReceiptRefused:
            pass
        else:
            raise AssertionError("Changed source was accepted")
        return results


def run(samples):
    benchmark = Benchmark()
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="inplace-bench-"))
        stack.enter_context(patch.object(image.subprocess, "run", side_effect=benchmark.copy_tree))
        stack.enter_context(patch.object(image, "sha256_stream", side_effect=benchmark.counted_hash))
        stack.enter_context(patch.object(manifest, "_open_private", side_effect=benchmark.counted_open))
        cache = Path(directory) / "cache"
        cache.mkdir(mode=0o700)
        benchmark.reset()
        results = benchmark.measure(cache, samples)
    return {
        "samples": results,
        "median_seconds": {
            name: statistics.median(row["seconds"] for row in rows) for name, rows in results.items()
        },
        "note": (
            "Synthetic in-memory docker cp payloads plus actual manifest/key reads; "
            "hashed_bytes counts file content passed to SHA-256. Timings include manifest loading "
            "and decoding, exclude initial cache creation, Docker and physical disk/cache effects."
        ),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=3)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("--samples must be positive")
    print(json.dumps(run(args.samples), indent=2))
