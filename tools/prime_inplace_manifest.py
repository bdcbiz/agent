"""Prepare a host-private reference outside an update window, from a pinned local image."""

import argparse
import re
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent.bench import CONTAINER_BENCH
from agent.inplace_image import MAX_APP_COPY_TIMEOUT_SECONDS, _reference_tree, docker_inspect
from agent.inplace_manifest import save_manifest


def prime(directory, image_id):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise ValueError("Supply a full immutable image ID")
    if docker_inspect(["image", "inspect", "--format", "{{json .Id}}", image_id]) != image_id:
        raise ValueError("The local image ID differs")
    path = PurePosixPath(CONTAINER_BENCH) / "apps"
    with _reference_tree("offline", path, image_id, MAX_APP_COPY_TIMEOUT_SECONDS) as tree:
        if not save_manifest(directory, image_id, path, tree):
            raise RuntimeError("Could not save a private image manifest")
        print(f"Stored {len(tree.entries)} reference entries")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("image_id")
    args = parser.parse_args()
    prime(args.directory, args.image_id)
