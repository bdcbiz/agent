# Guarded update review gate

The Agent tests use Ubuntu 24.04 and CPython 3.8.18. The GitHub Actions Python versions manifest includes that pairing. The same Python minor version is available locally in the Docker Python 3.8 image. Review uses the existing lint, unit-test and shim checks.

## Migration scope

A changed release migrates by default. An operator can authorize the probe to consider a skip using Agent host configuration, after auditing the release's complete diff and migration dependencies. The key is the bench name. The entry matches the immutable previous image ID, the sorted site names and the exact old and new commits of every changed repository. For example, using placeholder values in the configuration:

    {
      "guarded_migration_skip": {
        "bench-name": {
          "image_id": "sha256:<previous image ID>",
          "sites": ["portal.test"],
          "revisions": {
            "almadrasa_portal": {"from": "<previous Git SHA>", "to": "<candidate Git SHA>"}
          }
        }
      }
    }

Record a release-specific audit of Frappe sync inputs, application hooks, and any fixture aliases or code/data dependencies before adding an entry. Every site then runs the Frappe probe in a read-only database transaction. A schema or fixture change, a migration hook, a package alias, a pending patch or an uncertain observation still requests migration. A release with an empty tree diff and an audited commit change also checks hooks and aliases. An already-current checkout still checks for pending patches. The Job 8127 release has no skip entry.

## Image proof and recovery

The Agent requires a canonical guarded receipt path before opening either guarded lock. It inventories Linux host mounts and all local Docker containers, including stopped containers. An alias, overlapping mount, or incomplete inventory refuses the guarded operation before publishing a receipt or taking the bench lock. File operations stay anchored to the pinned directory opened without following symlinks. The Agent checks isolation again before replacing a receipt. The separate optional cache uses a regular single-link file owned by the Agent's effective UID with mode 0600 under the private mode-0700 receipt directory. A Docker socket bind makes a verified path ineligible for caching, so the Agent compares the full image and live tree. The protection assumes trusted control of the local Docker daemon, host mount namespace and Agent user.

The legacy `app_tree_sha256` stays compatible with existing operator tooling. New receipts also include `app_tree_loader_sha256`, derived from precise filesystem mtimes and sizes observed before and after reading the archive. A Docker tar timestamp alone can lose the fractional second involved in Python's cache decision. The existing verifier still validates acceptable bytecode-only differences inside the pinned image. Its receipt evidence includes the affected source fingerprint and exact stat values.

For a new receipt, perform the existing failed-release handoff and verify the independent database restore against the snapshot digests. On the newly created old-image container, run `verify_rollback_app_content(bench_path, restored_container, receipt["runtime"])`. It checks the running container's immutable image ID and verifies both receipt fingerprints by reading that image and the restored tree. The runtime identity is checked again after the comparison. Keep the reservation until the normal operator reconciliation verifies the restored database and app together.


## Combined local rollback rehearsal

Run `python scripts/guarded_receipt_rehearsal.py` on a dedicated Linux fixture daemon with the Unix socket `/run/review37.sock`, its own empty container inventory, and the existing local `python:3.12.3-slim-bookworm` and `mariadb:11.8` images. The runner uses a scratch directory under `/lab`. Keep the fixture daemon isolated from deployment networks and put its data store in RAM or on a test volume. The rehearsal uses pinned local images and isolated fixture containers. It writes a receipt from a warm proof, refuses live drift, and removes the cache before verifying the independently created previous-image container. It restores the recorded dump into a second MariaDB instance, compares the new dump and table-list digests with the receipt, and verifies that the reservation still needs operator reconciliation.
