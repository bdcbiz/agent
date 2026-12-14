"""Check timestamp-based bytecode with the bench's own Python interpreter."""

import base64
import importlib._bootstrap_external as bootstrap
import importlib.util
import json
import struct
import sys


def cache_matches_source(code, source_size, mtime, cache):
    if len(cache) < 16 or cache[:4] != importlib.util.MAGIC_NUMBER:
        return False
    flags, cached_mtime, cached_size = struct.unpack_from("<III", cache, 4)
    if flags != 0:
        return False

    # Docker tar timestamps may be rounded to whole seconds. A header
    # within one second is not enough evidence of rejection by itself.
    possible_mtimes = {(mtime + delta) & 0xFFFFFFFF for delta in (-1, 0, 1)}
    if cached_size != source_size or cached_mtime not in possible_mtimes:
        return True

    expected = bootstrap._code_to_timestamp_pyc(code, cached_mtime, source_size)
    return cache == expected


def prove(item):
    path, cache_name, encoded_source, sides = item
    expected_name = importlib.util.cache_from_source(path, optimization="").rpartition("/")[2]
    if cache_name != expected_name:
        return False
    source = base64.b64decode(encoded_source, validate=True)
    try:
        # Do not execute source or deserialize any supplied bytecode.
        code = compile(source, path, "exec", dont_inherit=True, optimize=0)
        return all(
            cache_matches_source(code, len(source), mtime, base64.b64decode(value, validate=True))
            for mtime, value in sides
        )
    except (SyntaxError, ValueError, OverflowError):
        return False


if __name__ == "__main__":
    print(json.dumps(all(prove(item) for item in json.load(sys.stdin))))
