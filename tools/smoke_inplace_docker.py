"""Exercise guarded app verification against a disposable local Docker image."""

import argparse
import json
import re
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent.inplace_image import verify_app_content
from agent.inplace_receipt import ReceiptRefused


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, text=True, **kwargs)


SETUP = """import os, pathlib, py_compile
source = pathlib.Path('/bench/apps/demo/api/teachers.py')
source.parent.mkdir(parents=True, exist_ok=True)
assets = source.parent / "assets"
assets.mkdir()
for i in range(4100):
    (assets / f"chunk-{i}.js").write_text(f"export const value = {i};" * 8)
source.write_text('revision = 1\\n')
os.utime(source, (1797178754, 1797178754))
py_compile.compile(str(source), doraise=True)
extra = source.parent / "new" / "added.py"
extra.parent.mkdir()
extra.write_text("value = 3")
os.utime(extra, (1797261821, 1797261821))
source.write_text('revision = 2\\n')
os.utime(source, (1797261821, 1797261821))
"""
RECOMPILE = """import py_compile
py_compile.compile('/bench/apps/demo/api/new/added.py', doraise=True)
py_compile.compile('/bench/apps/demo/api/teachers.py', doraise=True)
"""
CHANGE = """from pathlib import Path
Path('/bench/apps/demo/api/teachers.py').write_text('revision = 99\\n')
"""


def smoke(base):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/:@-]*", base):
        raise ValueError("Invalid local image reference")
    suffix = uuid.uuid4().hex
    tag = "guarded-smoke:" + suffix
    name = "guarded-smoke-" + suffix
    # Resolve locally before building so a missing base cannot trigger a pull.
    docker("image", "inspect", base, stdout=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(prefix="guarded-smoke-") as directory:
        work = Path(directory)
        (work / "setup.py").write_text(SETUP)
        (work / "Dockerfile").write_text(
            f"FROM {base}\n"
            "USER root\n"
            "RUN useradd --no-create-home frappe && mkdir -p /bench/env/bin /bench/apps && "
            "if [ ! -x /bench/env/bin/python ]; then "
            'ln -s "$(command -v python3)" /bench/env/bin/python; fi\n'
            "COPY setup.py /tmp/guarded-smoke-setup.py\n"
            "RUN /bench/env/bin/python -B /tmp/guarded-smoke-setup.py && "
            "rm /tmp/guarded-smoke-setup.py\n"
        )
        try:
            docker("build", "--network", "none", "--pull=false", "-t", tag, str(work))
            image_id = docker(
                "image", "inspect", "--format", "{{.Id}}", tag, capture_output=True
            ).stdout.strip()
            container_id = docker(
                "run",
                "-d",
                "--name",
                name,
                "--network",
                "none",
                "--pull",
                "never",
                "--entrypoint",
                "/bin/sh",
                image_id,
                "-c",
                "while :; do sleep 3600; done",
                capture_output=True,
            ).stdout.strip()
            cache = work / "manifest"
            cache.mkdir(mode=0o700)

            def run_python(code):
                docker("exec", container_id, "/bench/env/bin/python", "-B", "-c", code)

            def verify(use_cache=True):
                evidence = []
                digest = verify_app_content(
                    "/bench",
                    container_id,
                    [],
                    image_id,
                    manifest_dir=cache if use_cache else None,
                    bytecode_evidence=evidence,
                )
                return digest, evidence

            assert_proofs(run_python, verify, cache)
        finally:
            # Names and tags are unique to this invocation, including on partial failures.
            subprocess.run(
                ["docker", "rm", "-f", "-v", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            subprocess.run(
                ["docker", "image", "rm", "--no-prune", tag],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )


def compare_timings(verify, expected):
    times = {"full": [], "cached": []}
    for i in range(3):
        for mode in ("full", "cached") if i % 2 == 0 else ("cached", "full"):
            started = time.perf_counter()
            evidence = verify(mode == "cached")
            times[mode].append(round(time.perf_counter() - started, 5))
            if evidence != expected:
                raise AssertionError("Comparison evidence differs")
    return {"seconds": times, "median": {k: statistics.median(v) for k, v in times.items()}}


def assert_proofs(run_python, verify, cache):
    run_python(RECOMPILE)
    cold = verify()
    proofs = {(row["proof"]["committed"], row["proof"]["running"]) for row in cold[1]}
    if proofs != {
        ("stale-timestamp-header", "recompiled"),
        ("absent", "verified-cache-directory"),
        ("absent", "recompiled"),
    }:
        raise AssertionError(f"Unexpected verification evidence {proofs}")
    if not list(cache.glob("*.manifest")):
        raise AssertionError("Missing reference manifest")
    timing = compare_timings(verify, cold)
    asset = "from pathlib import Path; p = Path('/bench/apps/demo/api/assets/chunk-0.js'); "
    run_python(asset + "p.chmod(0o600)")
    assert_refused(verify)
    run_python(asset + "p.chmod(0o644); p.unlink()")
    assert_refused(verify)
    run_python(asset + "p.write_text('export const value = 0;' * 8)")
    if verify() != cold:
        raise AssertionError("The synthetic fixture did not recover")
    run_python(CHANGE)
    assert_refused(verify)
    print(
        json.dumps({"status": "passed", "timing": timing, "digest": cold[0], "evidence": cold[1]}, indent=2)
    )


def assert_refused(verify):
    try:
        verify()
    except ReceiptRefused as error:
        if "files differ" not in str(error):
            raise
    else:
        raise AssertionError("A changed app tree was accepted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="press-guard-tests:local-1217")
    smoke(parser.parse_args().base)
