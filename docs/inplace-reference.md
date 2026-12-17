# Guarded update options

New server settings are optional and excluded from generic server configuration read and write requests. The job payload cannot supply them. Keep an independently verified recovery baseline. None of the settings permits ignoring a real app difference.

## Reference cache

Set `guarded_app_manifest_dir` to an existing private absolute path owned by the Agent user, mode 0700. Use a host-only directory with trusted parents, outside all bench mounts, application trees and backups accessible to app users. Store it on a volume with a quota. The cache contains path metadata, digests, link targets and reference Python bytecode. Protect it like application code. The adjacent random key authenticates records under this host trust boundary. Anyone able to replace both the key and the cache must already be trusted as the Agent.

Each local image ID, app path and schema has its own authenticated reference. Files are limited to 512 MiB each. Remove obsolete manifests as their images retire. Removing the key invalidates all manifests. During a quiet window, a trusted host operator can prepare a reference in advance using the verified local immutable image ID.

```sh
python tools/prime_inplace_manifest.py "$PRIVATE_DIRECTORY" "$IMAGE_ID"
```

The tool creates a stopped local reference container with networking disabled, reads its app tree and removes that container. It does not access a running bench. A new image needs a new reference. Without priming, the first successful cold comparison stores one. A missing, unauthenticated or unreadable reference causes a full comparison. The live tree is copied and hashed on every update. The restoration check retains its independent full comparison. Never supply a cache directory shared with application users.

New CPython cache entries require an identical source and exact timestamp-based bytecode from recompilation in the pinned interpreter. Cache directories require matching ownership and ordinary modes. Modified sources, deleted entries, unsafe links, unsupported interpreter tags and unproven caches trigger refusal. Keep the initial refusal for investigation if the runtime does not reproduce the fixture results.

## Phase decisions

Set `guarded_optimize_frontend` to literal JSON true only for servers where the identified frontend metadata and documentation paths are known to be non-migration or non-shipping inputs. Changes to backend hooks, migration patches and ordinary JSON keep the existing migration decisions. A changed frontend package manifest still triggers Node setup and frontend build. Rename detection is disabled for the phase diff to include both the removed and added path. If in doubt leave the option absent.

See [Git reads](inplace-sources.md) for separate access configuration. Remove opt-in settings to restore uncached verification and existing phase rules. Revoke grants separately. Reverting code must preserve any server-specific recovery integration.

## Tests

Use the installed Agent environment and run the guarded test modules under `agent/tests`. The [synthetic benchmark](inplace-benchmark.md) compares equivalent evidence. For the Docker smoke test use `python tools/smoke_inplace_docker.py --base "$LOCAL_IMAGE"` with a local Debian Python test image that has no frappe account or bench. It creates a disposable synthetic bench, checks added and changed bytecode in an isolated interpreter and rejects an edited source.
