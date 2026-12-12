"""Stop an agent update from silently discarding commits this estate carries.

`Server.update_agent_web` / `update_agent_cli` bring the repo up to date with

    git reset --hard
    git clean -fd
    git fetch upstream
    git checkout <branch>
    git merge --ff-only upstream/<branch>

`reset --hard` is not the dangerous part -- it resets the *current* branch to its
own tip, so anything committed survives it. The damage is done by `checkout
<branch>`: it moves HEAD off the branch that carries the local commits and onto
upstream's, and the working tree -- which is what the editable install actually
serves -- becomes pristine upstream. Six changes this fleet cannot run without go
with it, with no warning and no failed step:

    offsite backups stop going to MinIO and start going to Amazon; the agent venv
    reinstalls a botocore that cannot import under python 3.12; the supervisor
    template loses HOME/USER and git breaks for the agent; the ACL handling Kano's
    uid-1001 frappe depends on disappears; Press goes blind to the host's real
    listening ports and resumes handing out colliding offsets.

So the update refuses while such commits exist, *before* it touches anything, and
says which commits and what to do about it. Two explicit opt-outs remain, because
a wall that cannot be climbed deliberately is just a different outage:

    discard_local_patches=True   take upstream, drop the local commits (use when
                                 upstream has absorbed them)
    (documented carry-forward)   rebase the local commits onto a new upstream base
                                 out of band -- see patches/agent/README.md

A recovery bundle of every ref is written before either opt-out proceeds, so the
commits are retrievable even after a deliberate discard.
"""

from __future__ import annotations

import os
import subprocess

from agent.exceptions import AgentException

RECOVERY_BUNDLE = "repo-local-patches.bundle"


class LocalPatchesWouldBeLost(AgentException):
    """Raised instead of running an update that would drop local commits."""


def _git(directory: str, *args: str) -> str:
    """Run git in `directory`, returning stripped stdout. Empty string on failure.

    Deliberately quiet: this runs on the refusal path, where a git that is
    unhappy for an unrelated reason must not turn into a confusing traceback.
    """
    try:
        result = subprocess.run(
            ("git", *args),
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def current_branch(directory: str) -> str:
    return _git(directory, "rev-parse", "--abbrev-ref", "HEAD")


def local_commits(directory: str) -> list[dict]:
    """Commits reachable from HEAD but from no remote-tracking branch.

    Defined against `--remotes` rather than against the update target so it needs
    no network and stays correct whatever branch Press asks for: a commit that
    exists on no remote is, by definition, one only this host is carrying.
    """
    out = _git(directory, "log", "--no-color", "--format=%h\t%s", "HEAD", "--not", "--remotes")
    if not out:
        return []
    commits = []
    for line in out.splitlines():
        sha, _, subject = line.partition("\t")
        if sha:
            commits.append({"commit": sha, "subject": subject})
    return commits


def write_recovery_bundle(directory: str, agent_directory: str) -> str | None:
    """Bundle every ref next to the agent config so a discard stays reversible."""
    path = os.path.join(agent_directory, RECOVERY_BUNDLE)
    if _git(directory, "bundle", "create", path, "--all") == "" and not os.path.exists(path):
        return None
    return path


def guard_update(
    directory: str,
    agent_directory: str,
    discard_local_patches: bool = False,
) -> list[dict]:
    """Refuse an update that would discard local commits. Call before any mutation.

    Returns the local commits found (empty when the repo is clean of them).
    Raises LocalPatchesWouldBeLost when there are some and no opt-out was given.
    """
    commits = local_commits(directory)
    if not commits:
        return []

    branch = current_branch(directory)

    if discard_local_patches:
        # Deliberate. Still make it recoverable, and still leave a trace.
        write_recovery_bundle(directory, agent_directory)
        return commits

    bundle = write_recovery_bundle(directory, agent_directory)
    raise LocalPatchesWouldBeLost(
        {
            "status": "Failure",
            "error": "Agent update refused: it would discard local patches",
            "reason": (
                f"{len(commits)} commit(s) on branch '{branch}' exist on no remote. "
                "An update checks out the upstream branch, which would drop them from "
                "the working tree the agent actually runs. This estate's offsite "
                "backups (MinIO endpoint_url), python 3.12 botocore pin, supervisor "
                "HOME/USER, uid/ACL handling and /server/used-ports all live in these "
                "commits."
            ),
            "branch": branch,
            "local_commits": commits,
            "recovery_bundle": bundle,
            "how_to_proceed": [
                "To take upstream anyway (only once upstream carries these fixes): "
                'POST /update with {"discard_local_patches": true}.',
                "To move the patches onto a newer upstream: run the carry-forward "
                "procedure in /tmp/albasar-platform/patches/agent/README.md, which "
                "rebases the branch and reinstalls, then update.",
            ],
        }
    )
