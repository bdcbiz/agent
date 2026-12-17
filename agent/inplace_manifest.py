"""Private, authenticated cache of an immutable Docker reference, never of live state."""

import base64
import hashlib
import hmac
import io
import json
import os
import re
import stat
import tarfile
import tempfile
from contextlib import contextmanager, suppress
from pathlib import Path, PurePosixPath

_SCHEMA = "guarded-apps-1"
_LIMIT = 512 * 1024 * 1024
_KEY = ".reference-key"
_CACHE_ERRORS = (OSError, ValueError, TypeError, OverflowError, KeyError, RecursionError)


def private_cache_dir(directory, mounts):
    """Reject a cache exposed to this bench through any host bind."""
    if not directory:
        return None
    try:
        path = Path(directory)
        if not path.is_absolute() or path.is_symlink():
            return None
        resolved = path.resolve(strict=True)
        for mount in mounts:
            if not mount.get("Source"):
                continue
            source = Path(mount["Source"]).resolve()
            if resolved == source or source in resolved.parents or resolved in source.parents:
                return None
        return resolved
    except (OSError, ValueError, TypeError, RuntimeError):
        return None


def _location(directory, image_id, root):
    directory = Path(directory)
    if (
        not directory.is_absolute()
        or not root.is_absolute()
        or not re.fullmatch("sha256:[a-f0-9]{64}", image_id)
    ):
        raise ValueError("Invalid cache identity")
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Expected an Agent-private directory")
    context = json.dumps([_SCHEMA, image_id, str(root)]).encode()
    return directory / (hashlib.sha256(context).hexdigest() + ".manifest"), context


@contextmanager
def _open_private(path):
    def opener(filename, flags):
        return os.open(filename, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(path, "rb", opener=opener) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
            or info.st_size > _LIMIT
        ):
            raise ValueError("Unsafe file")
        yield stream


def _key(directory, create=False):
    path = directory / _KEY
    if create and not path.exists():
        try:
            with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
                stream.write(os.urandom(32))
        except FileExistsError:
            pass
    with _open_private(path) as stream:
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("Invalid key")
    return key


def save_manifest(cache_dir, image_id, root, tree):
    """Persist only a Docker-created reference tree supplied by the verifier."""
    if cache_dir is None:
        return False
    temp = None
    try:
        path, context = _location(cache_dir, image_id, root)
        mac = hmac.new(_key(path.parent, create=True), context, "sha256")
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            temp = Path(out.name)
            out.write(bytes(mac.digest_size))
            size = mac.digest_size
            for name, identity in tree.entries.items():
                member = tree.members[name]
                # Rechecking changed caches needs the reference bytes, never source code.
                payload = None
                if member.isfile() and name.parent.name == "__pycache__" and name.suffix == ".pyc":
                    if member.size > 8 * 1024 * 1024:
                        return False
                    payload = base64.b64encode(tree.read(name)).decode("ascii")
                mtime = member.pax_headers.get("mtime", str(member.mtime))
                line = (
                    json.dumps(
                        [str(name), identity, member.size, mtime, payload], separators=(",", ":")
                    ).encode()
                    + b"\n"
                )
                size += len(line)
                if size > _LIMIT:
                    return False
                mac.update(line)
                out.write(line)
            out.seek(0)
            out.write(mac.digest())
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
        temp = None
        return True
    except _CACHE_ERRORS:
        return False
    finally:
        if temp is not None:
            with suppress(OSError):
                temp.unlink()


class _CacheBytes:
    def __init__(self):
        self.bytecode = {}

    def extractfile(self, member):
        return io.BytesIO(self.bytecode[member.name])


def load_manifest(cache_dir, image_id, root):
    """Treat any cache failure as a miss. Authenticate the exact records used."""
    if cache_dir is None:
        return None

    try:
        path, context = _location(cache_dir, image_id, root)
        mac = hmac.new(_key(path.parent), context, "sha256")
        with _open_private(path) as stream:
            expected = stream.read(mac.digest_size)
            with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024) as checked:
                total = len(expected)
                while chunk := stream.read(1024 * 1024):
                    total += len(chunk)
                    if total > _LIMIT:
                        return None
                    mac.update(chunk)
                    checked.write(chunk)
                if not hmac.compare_digest(expected, mac.digest()):
                    return None
                checked.seek(0)
                return _decode(checked, root)
    except _CACHE_ERRORS:
        return None


def _decode(stream, root):
    from agent.inplace_image import _AppTree

    members, entries, archive = {}, {}, _CacheBytes()
    for line in stream:
        name, identity, size, mtime, payload = json.loads(line)
        entry = PurePosixPath(name)
        if entry in members or entry.is_absolute() or ".." in entry.parts or entry.parts[:1] != (root.name,):
            return None
        member = tarfile.TarInfo(name)
        kind, member.mode, member.uid, member.gid, content, attrs = identity
        member.type, member.size = bytes.fromhex(kind), size
        member.pax_headers["mtime"] = mtime
        if member.islnk() or member.issym():
            member.linkname = content
        if payload is not None:
            archive.bytecode[name] = base64.b64decode(payload, validate=True)
        members[entry] = member
        entries[entry] = (*identity[:5], [tuple(pair) for pair in attrs])
    if not members[PurePosixPath(root.name)].isdir():
        return None
    return _AppTree(archive, members, entries, root)
