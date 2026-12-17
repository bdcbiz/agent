"""Prove timestamp-based caches with Python from the pinned bench image."""

import importlib._bootstrap_external as bootstrap
import importlib.machinery
import importlib.util
import json
import struct
import sys
from pathlib import Path


def cache_proof(code, source_size, mtime, cache):
    if len(cache) < 16 or cache[:4] != importlib.util.MAGIC_NUMBER:
        return None
    flags, cached_mtime, cached_size = struct.unpack_from("<III", cache, 4)
    if flags != 0:
        return None

    # Docker tar timestamps may be rounded to whole seconds. A header
    # within one second is not enough evidence of rejection by itself.
    possible_mtimes = {(mtime + delta) & 0xFFFFFFFF for delta in (-1, 0, 1)}
    if cached_size != source_size or cached_mtime not in possible_mtimes:
        return "stale-timestamp-header"

    expected = bootstrap._code_to_timestamp_pyc(code, cached_mtime, source_size)
    return "recompiled" if cache == expected else None


def prove(item, snapshot):
    path, cache_name, mtimes = item
    module = Path(path).stem
    if module == "__init__":
        source_path = snapshot / "package" / "__init__.py"
        module = "package"
    else:
        source_path = snapshot / Path(path).name
    if not module.isidentifier():
        return None
    spec = importlib.machinery.PathFinder.find_spec(module, [str(snapshot)])
    if (
        spec is None
        or type(spec.loader) is not importlib.machinery.SourceFileLoader
        or spec.origin != str(source_path)
        or cache_name != Path(importlib.util.cache_from_source(path, optimization="")).name
    ):
        return None
    source = source_path.read_bytes()
    try:
        # Do not execute source or deserialize any supplied bytecode.
        code = compile(source, path, "exec", dont_inherit=True, optimize=0)
    except (SyntaxError, ValueError, OverflowError):
        return None
    if mtimes[0] is None:
        # New cache bytes have no trusted counterpart. Even a stale header
        # must never excuse an unexpected payload or trailing data.
        expected = bootstrap._code_to_timestamp_pyc(code, mtimes[1], len(source))
        return ["absent", "recompiled"] if (snapshot / "running").read_bytes() == expected else None
    return [
        cache_proof(code, len(source), mtime, (snapshot / side).read_bytes())
        for mtime, side in zip(mtimes, ("committed", "running"))
    ]


if __name__ == "__main__":
    root = Path(sys.argv[1])
    print(json.dumps([prove(item, root / str(i)) for i, item in enumerate(json.load(sys.stdin))]))
