# Git reads for guarded in-place updates

The Agent can check release access before site maintenance and the rollback snapshot. For an enrolled bench, **every changed app** must have an exact source mapping. Unchanged apps require no network call. A bench absent from the policy keeps its existing Git behavior.

## Example for the schools bench

Merge the following into the Agent server configuration only after provisioning the read identities. The values of `identity` below are filenames. Press must independently approve the matching App Sources for this bench through `bench_git_ssh_sources` and send these exact SSH URLs, including case.

```json
{
  "guarded_inplace_sources": {
    "bench-example": {
      "portal": {
        "url": "ssh://git@github.com/example-org/portal.git",
        "branch": "main",
        "identity": "portal"
      },
      "bridge": {
        "url": "ssh://git@github.com/example-org/bridge.git",
        "branch": "main",
        "identity": "bridge"
      }
    }
  }
}
```

* Provision a separate, approved, read-only GitHub deploy key for each repository. The Agent never creates, copies, registers, rotates or removes keys. Keep private values out of the policy, Press payloads and job logs.
* Use the bench's existing `config` bind mount. The paths in this example are `/home/frappe/frappe-bench/config/inplace-git/portal`, `.../bridge` and `.../known_hosts`. Supply independently verified GitHub host keys. Use regular files, separate key material, restrictive permissions (0400 or 0600 for keys) and protect the directory against replacement. Keep these files out of app directories, image layers and ordinary config exports.
* The container's Git user needs noninteractive read access and `git`, `ssh`, `env` and GNU `timeout` on `/usr/bin:/bin`. Processes running as that user can also read the keys. Only use this arrangement where the bench workload is trusted with those repository reads. The per-command SSH selection does not isolate keys from other code running as that user.
* Agent policy accepts exact GitHub SSH URLs. Branch components can contain letters, digits, hyphens and underscores. Use plain filenames containing those same characters for identities. Add a separate entry before updating any additional app on this bench.

## What the check proves

The Agent runs `git ls-remote --get-url` in the app directory to reject URL rewrites. It then runs `git ls-remote --exit-code --refs` for the configured `refs/heads/...` in the verified container. A single, exact match to the requested 40-character SHA is required. SSH uses only the selected identity, disables interactive prompts and agent fallback, and verifies the pinned host keys without updating them. The preflight adds no remote, downloads no objects and writes no Git configuration.

A missing route, inaccessible repository, absent branch or different tip refuses the guarded operation before the update begins. An SSH failure identifies the app but suppresses raw Git and SSH output. Check the bench mapping, read grant, trusted hosts, connectivity and branch. If the tip moved, review the intended release before requesting another update.

After the baseline, the Agent checks that the selected container, source, branch, identity filename and requested revision still match the successful preflight. It fetches that exact SHA directly with the same SSH settings and no temporary remote. A later branch advance cannot substitute another revision. The preflight cannot guarantee that a later transfer succeeds or that a grant is read-only. Verify permission scope separately and revoke access through the provisioning system when no longer needed. Removing the Agent policy alone restores legacy behavior and does not revoke GitHub access.
