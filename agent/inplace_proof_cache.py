"""Store guarded image evidence only when the Docker host protects it."""

import json
import os
import re
import stat
import uuid
from contextlib import contextmanager, suppress

from agent.exceptions import ReceiptRefused
from agent.inplace_mounts import _file_identity, audit_receipt_mounts


def cache_isolated(directory, container_id):
    """An optional cache requires isolation and no exposed Docker socket."""
    if directory is None:
        return False
    try:
        socket, sources = audit_receipt_mounts(directory, required_container=container_id)
        identity = _file_identity(socket)
        return all(source not in socket.parents and _file_identity(source) != identity for source in sources)
    except (OSError, ReceiptRefused):
        return False


@contextmanager
def _private_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("Unsafe image proof cache directory")
        yield descriptor
    finally:
        os.close(descriptor)


def read_image_proof(directory, key):
    try:
        with _private_directory(directory) as parent:
            fd = os.open("app-image-proof", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1
                ):
                    return None
                data = stream.read(4097)
                if len(data) > 4096:
                    return None
                record = json.loads(data)
        proof = record["proof"]
        if (
            record["key"] == key
            and set(proof) == {"app_tree_sha256", "app_tree_loader_sha256"}
            and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in proof.values())
        ):
            return proof
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def save_image_proof(directory, key, proof):
    try:
        with _private_directory(directory) as parent:
            staged = "app-image-proof-" + uuid.uuid4().hex
            fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            try:
                with os.fdopen(fd, "w") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    json.dump({"key": key, "proof": proof}, stream)
                os.replace(staged, "app-image-proof", src_dir_fd=parent, dst_dir_fd=parent)
            finally:
                with suppress(OSError):
                    os.unlink(staged, dir_fd=parent)
    except OSError:
        # An unavailable cache never substitutes for the uncached proof.
        pass
