"""Let a bench container and its host agent share the bench directory when their
`frappe` users do not have the same uid.

The problem
-----------
The bench image creates its user with a bare ``RUN useradd -ms /bin/bash frappe``
(``press/docker/Dockerfile``), so on a fresh Debian/Ubuntu base it lands on
**uid 1000**, and every file baked into the image -- the venv, the apps, the
home directory -- is owned by 1000. The agent then bind-mounts
``<benches>/<bench>/{sites,logs,config}`` into that container and starts it with
``docker run -u frappe``, which resolves against the *image's* passwd file, so
the container is always uid 1000 no matter what the host looks like.

Frappe Cloud provisions its own nodes so the host ``frappe`` is also uid 1000
and the whole arrangement lines up by luck. An adopted box does not have that
luxury: on a branch server uid 1000 is often already a human's desktop account,
``frappe`` gets 1001, and three things break, all of them ownership:

===================================  ==========  ==========  ==============================================
Step                                 Writer      Blocked     Symptom
===================================  ==========  ==========  ==============================================
``Initialize Bench`` (``cp -LR``)    container   host dirs   ``cp: cannot create directory\
 'configmount/./pids'``
``Update Bench Configuration``       agent       container   ``PermissionError: config/redis-queue.conf``
``New Site`` (``bench new-site``)    container   agent file  ``PermissionError:\
 './sites/common_site_config.json'``
===================================  ==========  ==========  ==============================================

Why not just renumber, or just pass ``--user``
----------------------------------------------
*Renumbering the host* is the right answer on a **fresh** box and is what the
``user`` ansible role now tries first. It is not an answer on a box where uid
1000 is a logged-in human account -- ``usermod -u 1000 frappe`` fails with
``UID '1000' already in use``, and evicting a live desktop session is not a
deployment step.

*Passing ``--user <hostuid>``* was measured, not assumed. Running the real bench
image as ``1001:1001`` gives you: no passwd entry, so ``whoami`` fails and
``$HOME`` resolves to ``/`` for every tool that expands ``~`` (shell, git, npm,
python); and ``Permission denied`` on every write outside the three bind mounts,
because the venv and the app tree are image content owned by 1000. Making that
work means a root entrypoint that ``usermod``s and then ``chown -R``s a ~10 GB
tree -- on overlayfs that copies up every file into the container layer, on
every container start, on every server in the fleet, to fix a condition that
only arises on adopted boxes.

So the two identities have to coexist, and something has to keep that true.

What this module does
---------------------
POSIX ACLs give both uids access. The wrinkle -- and the reason the first
attempt at this needed a cron -- is that a new file's ACL mask is intersected
with the creating process's mode bits, and the agent writes its config files
``0600`` (``base.set_config`` copies from a ``NamedTemporaryFile``, which is
``0600`` by construction), which masks every named-user entry down to ``---``.
A default ACL alone therefore does *not* survive the agent rewriting a config
file, which is precisely breakage #2 above.

Rather than paper over that with a timer, this module fixes it where it
happens: every place the agent creates or rewrites a file in a bench directory
calls :func:`share_path` immediately afterwards, which re-applies the named-user
entries and lifts the mask. The reconciler (:func:`reconcile`) still exists, but
as a safety net for files written by paths nobody has annotated yet -- not as
the mechanism.

Everything here is a **no-op when the host `frappe` uid already matches the
image's**, which is the overwhelmingly common case and the case on every
Frappe-Cloud-provisioned node. On an aligned host the agent behaves exactly as
it did before this module existed. Nothing in here is allowed to raise: a
failure to widen permissions is logged and swallowed, because it must never be
the reason a deploy fails.
"""

from __future__ import annotations

import functools
import grp
import json
import os
import pwd
import shutil
import subprocess
import sys

# The bench image's `frappe` user. Set by `RUN useradd -ms /bin/bash frappe` in
# press/docker/Dockerfile against a fresh Debian/Ubuntu base, where UID_MIN is
# 1000 and no other regular user exists. Overridable so a future image that
# pins something else does not need a code change here.
BENCH_IMAGE_UID = int(os.environ.get("AGENT_BENCH_IMAGE_UID", 1000))
BENCH_IMAGE_GID = int(os.environ.get("AGENT_BENCH_IMAGE_GID", 1000))

RECONCILER_PATH = "/usr/local/sbin/press-bench-acl"
SYSTEMD_DIR = "/etc/systemd/system"
SERVICE_NAME = "press-bench-acl.service"
TIMER_NAME = "press-bench-acl.timer"


def _log(message: str) -> None:
    print(f"[uid_compat] {message}", file=sys.stderr, flush=True)


def never_raises(func):
    """Widening permissions must never be the reason a deploy fails."""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as exc:  # Deliberate broad exception boundary.
            _log(f"{func.__name__} failed, continuing: {exc!r}")
            return None

    return wrapper


AGENT_DIRECTORY = os.environ.get("AGENT_DIRECTORY", "/home/frappe/agent")


def _configured_agent_identity() -> tuple[int, int] | None:
    """The uid/gid the agent *runs as*, discovered without being the agent.

    The reconciler runs from systemd as root, and root is not a meaningful
    "host identity" -- granting root access to a directory root already owns
    the world of achieves nothing, while the uid that actually needs the grant
    (the agent's `frappe`) is left out. So when we are root we go and find out
    who the agent is, rather than answering with ourselves.
    """
    try:
        with open(os.path.join(AGENT_DIRECTORY, "config.json")) as handle:
            user = json.load(handle).get("user")
        if user:
            entry = pwd.getpwnam(user)
            return entry.pw_uid, entry.pw_gid
    except (OSError, ValueError, KeyError):
        pass
    # Fall back to whoever owns the agent's own directory.
    try:
        info = os.stat(AGENT_DIRECTORY)
        if info.st_uid != 0:
            return info.st_uid, info.st_gid
    except OSError:
        pass
    return None


@functools.lru_cache(maxsize=1)
def host_identity() -> tuple[int, int]:
    """(uid, gid) the *agent* runs as, which is not always who is asking."""
    override = os.environ.get("AGENT_HOST_UID")
    if override:
        return int(override), int(os.environ.get("AGENT_HOST_GID", override))
    if os.geteuid() == 0:
        configured = _configured_agent_identity()
        if configured:
            return configured
    return os.getuid(), os.getgid()


@functools.lru_cache(maxsize=1)
def is_aligned() -> bool:
    """True when the host and the image agree on the uid, i.e. nothing to do."""
    return host_identity()[0] == BENCH_IMAGE_UID


@functools.lru_cache(maxsize=1)
def _setfacl() -> str | None:
    return shutil.which("setfacl")


def _acl_spec(default: bool) -> list[str]:
    """Named-user/-group entries for both identities, plus an open mask.

    The mask matters: without an explicit ``m::rwX`` a restrictive mode on the
    file collapses every named entry.
    """
    host_uid, host_gid = host_identity()
    entries = [
        f"u:{BENCH_IMAGE_UID}:rwX",
        f"u:{host_uid}:rwX",
        f"g:{BENCH_IMAGE_GID}:rwX",
        f"g:{host_gid}:rwX",
        "m::rwX",
    ]
    spec: list[str] = []
    for entry in entries:
        if default:
            spec += ["-d", "-m", entry]
        else:
            spec += ["-m", entry]
    return spec


@never_raises
def share_path(path: str, recursive: bool = False) -> bool:
    """Give both the host agent and the container's uid access to `path`.

    Call this immediately after creating or rewriting anything inside a bench
    directory. Returns True if it did something, False if there was nothing to
    do (aligned host, missing path, no setfacl).
    """
    if is_aligned():
        return False
    if not path or not os.path.exists(path):
        return False

    setfacl = _setfacl()
    if not setfacl:
        _log("setfacl not found; install the `acl` package. Falling back to chmod g+rwX.")
        return _chmod_fallback(path, recursive)

    command = [setfacl]
    if recursive:
        command.append("-R")
    command += _acl_spec(default=False)
    command.append(path)
    _run_setfacl(command)

    # Default entries only apply to directories, and only affect things created
    # afterwards. Applied separately so a file argument does not fail the call.
    if os.path.isdir(path):
        default_command = [setfacl]
        if recursive:
            default_command.append("-R")
        default_command += _acl_spec(default=True)
        default_command.append(path)
        _run_setfacl(default_command)
    return True


def _run_setfacl(command: list[str]) -> None:
    """setfacl, escalating once if we do not own what we are fixing.

    A default ACL is inherited by everything the *container* creates, but a new
    file's mask is intersected with its mode, so a 0644 file comes out with
    `mask::r--` and every named entry `#effective:r--` -- readable, not
    writable. Lifting the mask afterwards needs ownership or privilege, and the
    agent owns neither for a file the container just wrote. That is why
    `Update Bench Configuration` still failed on
    `config/redis-queue.conf` with the default ACL correctly in place.

    Where the agent has passwordless sudo this recovers it. Where it does not,
    the caller is expected to have arranged for the files to be agent-owned in
    the first place (see `chown_to_host_suffix`), and this quietly gives up.
    """
    result = subprocess.run(command, capture_output=True)
    if result.returncode == 0:
        return
    stderr = (result.stderr or b"").decode(errors="replace")
    if "Operation not permitted" not in stderr and "Permission denied" not in stderr:
        raise subprocess.CalledProcessError(result.returncode, command, stderr=result.stderr)
    escalated = subprocess.run(["sudo", "-n", *command], capture_output=True)
    if escalated.returncode != 0:
        _log(
            "setfacl could not reach files owned by another uid and sudo is not "
            f"available: {stderr.strip()[:200]}"
        )


def copy_out_run_args() -> str:
    """`docker run` arguments for the two bench_init copy-out containers.

    Empty on an aligned host, so the emitted command is exactly what it has
    always been. On a misaligned host the copy runs as root so it can hand the
    result to the agent -- see `copy_out_command`.
    """
    try:
        return "" if is_aligned() else "--user 0:0 "
    except Exception:  # Must never break a deploy.
        return ""


def copy_out_command(source: str, mount: str) -> str:
    """The command those containers run.

    Aligned host: the bare `cp` this has always been.
    Misaligned host: the same `cp`, then a chown to the agent's uid, because the
    agent has to *rewrite* some of what is copied -- `config/redis-queue.conf`
    and `config/redis-cache.conf` get a fresh password on every
    `Update Bench Configuration`. Leaving them owned by the container makes that
    step fail with PermissionError, and the inherited ACL cannot rescue it: a
    new file's mask is intersected with its mode, so a 0644 file arrives at
    `mask::r--` with every named entry `#effective:r--`, and lifting that mask
    needs ownership the agent does not have.

    Ownership therefore goes to the party that modifies; the container reads and
    writes through the named-user ACL entry, whose mask the agent -- now the
    owner -- can lift.
    """
    try:
        if is_aligned():
            return f"cp -LR {source}/. {mount}"
        host_uid, host_gid = host_identity()
        return f'bash -c "cp -LR {source}/. {mount} && chown -R {host_uid}:{host_gid} {mount}"'
    except Exception:  # Deliberate broad exception boundary.
        return f"cp -LR {source}/. {mount}"


@never_raises
def chown_to_host_suffix(target: str) -> str:
    """Shell suffix that hands a container-written tree to the host's agent uid.

    The agent has to *rewrite* some of what the bench image copies out --
    `config/redis-queue.conf` and `config/redis-cache.conf` get a fresh redis
    password on every `Update Bench Configuration`. If those files stay owned by
    the container's uid, the agent can read them and nothing else, because it
    can neither write them nor lift their ACL mask.

    So the copy is chowned to the agent as it is made. Ownership then sits with
    the party that needs to modify; the container gets its access from the
    inherited named-user ACL entry, whose mask the agent -- now the owner -- is
    free to lift.

    Empty string on an aligned host, so the emitted command is unchanged there.
    """
    if is_aligned():
        return ""
    host_uid, host_gid = host_identity()
    return f" && chown -R {host_uid}:{host_gid} {target}"


@never_raises
def container_root_args() -> str:
    """`--user 0:0` when the copy has to be able to chown. Empty when aligned."""
    return "" if is_aligned() else "--user 0:0 "


def _chmod_fallback(path: str, recursive: bool) -> bool:
    """Last resort when `acl` is not installed: widen the group bits.

    Strictly worse than ACLs -- it needs the two identities to share a group --
    but better than leaving a 0600 file the container cannot read.
    """
    targets = [path]
    if recursive and os.path.isdir(path):
        for root, dirnames, filenames in os.walk(path):
            targets += [os.path.join(root, n) for n in dirnames + filenames]
    for target in targets:
        try:
            mode = os.stat(target).st_mode & 0o7777
            os.chmod(target, mode | ((mode & 0o600) >> 3))
        except OSError:
            continue
    return True


@never_raises
def container_user_args() -> str:
    """Extra `docker run` arguments so the container can also reach host-owned files.

    Returns "" on an aligned host, so the emitted command is unchanged there.
    On a misaligned host the container keeps its own uid -- everything in the
    image is owned by it -- and gains the host `frappe` group as a supplementary
    group, which is what makes group-readable host files reachable without
    touching the image.
    """
    if is_aligned():
        return ""
    _, host_gid = host_identity()
    return f"--group-add {host_gid} "


@never_raises
def describe() -> dict:
    """What this host looks like. Used by the reconciler and worth logging once."""
    host_uid, host_gid = host_identity()

    def _name(lookup, value):
        try:
            return lookup(value).pw_name if hasattr(lookup(value), "pw_name") else lookup(value).gr_name
        except KeyError:
            return None

    return {
        "host_uid": host_uid,
        "host_gid": host_gid,
        "host_user": _name(pwd.getpwuid, host_uid),
        "host_group": _name(grp.getgrgid, host_gid),
        "image_uid": BENCH_IMAGE_UID,
        "image_gid": BENCH_IMAGE_GID,
        "aligned": is_aligned(),
        "setfacl": _setfacl(),
    }


def reconcile(benches_directory: str) -> int:
    """Safety net. Re-assert shared access across every bench directory.

    The annotated call sites in `server.bench_init`, `base.set_config` and
    `bench.set_bench_config` are the mechanism; this is here for files written
    by a path nobody has annotated yet, and to repair a directory that predates
    this module. Cheap and idempotent on an aligned host: it returns
    immediately.
    """
    if is_aligned():
        print(json.dumps({"aligned": True, "changed": 0}))
        return 0
    if not os.path.isdir(benches_directory):
        print(json.dumps({"error": f"no such directory: {benches_directory}"}))
        return 1

    changed = 0
    for entry in sorted(os.listdir(benches_directory)):
        path = os.path.join(benches_directory, entry)
        if not os.path.isdir(path):
            continue
        if share_path(path, recursive=True):
            changed += 1
    share_path(benches_directory)
    print(json.dumps({"aligned": False, "benches": changed, **describe()}))
    return 0


RECONCILER_TEMPLATE = """#!/bin/sh
# Managed by agent/uid_compat.py -- do not edit by hand.
# Safety net for hosts where the `frappe` user is not uid {image_uid}: re-assert
# shared ACLs on the bench directories. The agent already does this inline at
# every place it writes; this catches anything that slipped through.
exec {python} -m agent.uid_compat reconcile {benches_directory}
"""

SERVICE_TEMPLATE = """[Unit]
Description=Re-assert shared bench-directory ACLs for a non-1000 frappe uid
Documentation=file://{repo}/agent/uid_compat.py

[Service]
Type=oneshot
ExecStart={reconciler}
"""

TIMER_TEMPLATE = """[Unit]
Description=Periodic bench-directory ACL reconciliation

[Timer]
OnBootSec=2min
OnUnitActiveSec=10min
AccuracySec=1min

[Install]
WantedBy=timers.target
"""


def install_reconciler(benches_directory: str, repo_directory: str, python: str) -> int:
    """Write and enable the reconciler units. Root only; no-op when aligned."""
    if is_aligned():
        print(json.dumps({"aligned": True, "installed": False}))
        return 0
    if os.geteuid() != 0:
        print(json.dumps({"error": "install-reconciler must run as root"}))
        return 1

    with open(RECONCILER_PATH, "w") as handle:
        handle.write(
            RECONCILER_TEMPLATE.format(
                image_uid=BENCH_IMAGE_UID,
                python=python,
                benches_directory=benches_directory,
            )
        )
    os.chmod(RECONCILER_PATH, 0o755)

    with open(os.path.join(SYSTEMD_DIR, SERVICE_NAME), "w") as handle:
        handle.write(SERVICE_TEMPLATE.format(repo=repo_directory, reconciler=RECONCILER_PATH))
    with open(os.path.join(SYSTEMD_DIR, TIMER_NAME), "w") as handle:
        handle.write(TIMER_TEMPLATE)

    subprocess.run(["systemctl", "daemon-reload"], check=False)
    subprocess.run(["systemctl", "enable", "--now", TIMER_NAME], check=False)
    print(json.dumps({"aligned": False, "installed": True, "timer": TIMER_NAME}))
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(
            "usage: python -m agent.uid_compat "
            "{describe|reconcile <dir>|install-reconciler <dir> <repo> <python>}"
        )
        return 2
    command = argv[1]
    if command == "describe":
        print(json.dumps(describe(), indent=1))
        return 0
    if command == "reconcile":
        return reconcile(argv[2] if len(argv) > 2 else "/home/frappe/benches")
    if command == "install-reconciler":
        return install_reconciler(
            argv[2] if len(argv) > 2 else "/home/frappe/benches",
            argv[3] if len(argv) > 3 else "/home/frappe/agent/repo",
            argv[4] if len(argv) > 4 else sys.executable,
        )
    print(f"unknown command: {command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
