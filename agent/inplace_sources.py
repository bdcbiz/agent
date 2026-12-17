"""Opt-in, bench-scoped GitHub reads for guarded in-place updates."""

import re
import subprocess
from dataclasses import dataclass

from agent.inplace_receipt import ReceiptRefused

_BENCH = "/home/frappe/frappe-bench"
_KEY_DIR = f"{_BENCH}/config/inplace-git"
_GITHUB = re.compile(r"ssh://git@github\.com/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.git")


@dataclass(frozen=True)
class _Source:
    bench: str
    container: str
    app: str
    url: str
    revision: str
    ref: str
    identity: str


def _routes(bench):
    policies = bench.server.config.get("guarded_inplace_sources", {})
    if not isinstance(policies, dict):
        raise ReceiptRefused("Invalid guarded Git source policy")
    if bench.name not in policies:
        return None
    routes = policies[bench.name]
    if not isinstance(routes, dict) or not routes:
        raise ReceiptRefused("Missing guarded Git sources for this bench")
    identities = set()
    for route in routes.values():
        if (
            not isinstance(route, dict)
            or set(route) != {"url", "branch", "identity"}
            or not all(isinstance(value, str) for value in route.values())
        ):
            raise ReceiptRefused("Invalid guarded Git source configuration")
        identity = route["identity"]
        if (
            not re.fullmatch(r"[a-zA-Z0-9_-]+", identity)
            or identity == "known_hosts"
            or identity in identities
        ):
            raise ReceiptRefused("Each guarded Git source requires a distinct identity")
        identities.add(identity)
    return routes


def _source(bench, app, routes):
    name = app["app"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or not re.fullmatch(r"[0-9a-f]{40}", app["hash"]):
        raise ReceiptRefused("Invalid guarded Git application revision")
    route = routes.get(name)
    if not route or not _GITHUB.fullmatch(route["url"]) or route["url"] != app.get("url"):
        raise ReceiptRefused(f"Git source for {name} is not approved on this bench")
    branch = route["branch"]
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", branch):
        raise ReceiptRefused(f"Invalid guarded release branch for {name}")
    return _Source(
        bench.name,
        bench._guarded_container_id,
        name,
        route["url"],
        app["hash"],
        f"refs/heads/{branch}",
        route["identity"],
    )


def _git(source, *args, timeout=30):
    # Do not route raw SSH diagnostics through Agent's job/Redis command logger.
    # The only interpolated shell value is a validated filename, never key material.
    ssh = (
        "ssh -F /dev/null -o HostName=github.com -o Port=22 -o User=git "
        "-o BatchMode=yes -o ConnectTimeout=10 "
        "-o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes "
        "-o UpdateHostKeys=no -o GlobalKnownHostsFile=/dev/null "
        f"-o UserKnownHostsFile={_KEY_DIR}/known_hosts -o IdentityFile={_KEY_DIR}/{source.identity}"
    )
    command = [
        "docker",
        "exec",
        "-w",
        f"{_BENCH}/apps/{source.app}",
        source.container,
        "env",
        "-i",
        "PATH=/usr/bin:/bin",
        "GIT_TERMINAL_PROMPT=0",
        "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_CONFIG_NOSYSTEM=1",
        "GIT_ALLOW_PROTOCOL=ssh",
        f"GIT_SSH_COMMAND={ssh}",
        "timeout",
        str(timeout),
        "git",
        *args,
    ]
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        code = getattr(error, "returncode", None)
        if code == 2 and "--exit-code" in args:
            raise ReceiptRefused(f"Release branch was not found for {source.app}") from None
        if code == 124 or isinstance(error, subprocess.TimeoutExpired):
            raise ReceiptRefused(f"Git {args[0]} timed out for {source.app}") from None
        raise ReceiptRefused(
            f"Git {args[0]} failed for {source.app}. Check SSH access, host keys and connectivity."
        ) from None
    return result.stdout


def _check_url(source):
    # Refuse repository-local insteadOf rewrites before either network operation.
    if _git(source, "ls-remote", "--get-url", source.url) != f"{source.url}\n".encode():
        raise ReceiptRefused(f"Git URL was redirected for {source.app}")


def preflight_sources(bench, changed):
    """Check every changed app against a single advertised head before maintenance."""
    routes = _routes(bench)
    if routes is None:
        return
    bench._guarded_git_sources = {}
    sources = [_source(bench, app, routes) for app in changed]
    if len({source.app for source in sources}) != len(sources):
        raise ReceiptRefused("Duplicate guarded Git source")
    for source in sources:
        _check_url(source)
        heads = _git(source, "ls-remote", "--exit-code", "--refs", source.url, source.ref)
        if heads != f"{source.revision}\t{source.ref}\n".encode():
            raise ReceiptRefused(f"Release does not match the configured branch head for {source.app}")
    bench._guarded_git_sources = {source.app: source for source in sources}


def fetch_source(bench, app):
    """Fetch the checked revision, returning False only for a bench outside the policy."""
    routes = _routes(bench)
    approved = getattr(bench, "_guarded_git_sources", None)
    if routes is None and approved is None:
        return False
    source = _source(bench, app, routes or {})
    if not approved or approved.get(source.app) != source:
        raise ReceiptRefused(f"Git source preflight is missing or stale for {source.app}")
    _check_url(source)
    _git(
        source,
        "fetch",
        "--no-tags",
        "--no-recurse-submodules",
        "--depth=1",
        source.url,
        source.revision,
        timeout=300,
    )
    return True
