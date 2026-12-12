"""In-place Git authentication travels via stdin, never native job arguments.

The container program emits only reviewed filenames or fixed failure codes. Git's
raw output is deliberately never returned to Base.execute, Redis or JobModel.
"""

from __future__ import annotations

import json
import re
import subprocess
from urllib.parse import unquote, urlsplit, urlunsplit

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST_IMAGE = re.compile(
    r"[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/"
    r"(?:[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*/)*"
    r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*@sha256:[a-f0-9]{64}\Z"
)


class GitAuthError(RuntimeError):
    pass


def prepare_apps(apps):  # noqa: C901 - fail-closed boundary validates every persisted field
    """Separate HTTPS userinfo before the native @job decorator can persist it."""
    try:
        if not isinstance(apps, list) or not 1 <= len(apps) <= 64:
            raise ValueError
        clean, credentials, seen = [], {}, set()
        for app in apps:
            if not isinstance(app, dict) or set(app) - {"app", "url", "hash", "source"}:
                raise ValueError
            name, revision, value = app["app"], app["hash"], app["url"]
            if not NAME.fullmatch(name) or not SHA.fullmatch(revision) or name in seen:
                raise ValueError
            if not isinstance(value, str) or any(ord(c) < 33 for c in value):
                raise ValueError
            url = urlsplit(value)
            if url.scheme != "https" or not url.hostname or url.query or url.fragment:
                raise ValueError
            if url.port not in (None, 443) or not url.path.startswith("/"):
                raise ValueError
            host = url.hostname
            if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
                raise ValueError
            safe = urlunsplit(("https", host, url.path, "", ""))
            row = {"app": name, "url": safe, "hash": revision}
            if "source" in app:
                if not isinstance(app["source"], str) or not NAME.fullmatch(app["source"]):
                    raise ValueError
                row["source"] = app["source"]
            username, password = unquote(url.username or ""), unquote(url.password or "")
            if any(c in username + password for c in "\x00\r\n"):
                raise ValueError
            if password and (password in safe or url.password in safe):
                raise ValueError
            credentials[name] = {"username": username, "password": password}
            clean.append(row)
            seen.add(name)
        return clean, credentials
    except (KeyError, TypeError, ValueError):
        raise GitAuthError("In-place Git source metadata is invalid") from None


def job_binding(bench, sites, image, apps):
    if not isinstance(bench, str) or not NAME.fullmatch(bench):
        raise GitAuthError("In-place Git scope is invalid")
    if not isinstance(sites, list) or not sites or len(sites) > 1000:
        raise GitAuthError("In-place Git scope is invalid")
    if any(not isinstance(s, str) or not NAME.fullmatch(s) for s in sites):
        raise GitAuthError("In-place Git scope is invalid")
    if not isinstance(image, str) or not image or len(image) > 512 or any(c.isspace() for c in image):
        raise GitAuthError("In-place Git scope is invalid")
    if "://" in image or ("@" in image and not DIGEST_IMAGE.fullmatch(image)):
        raise GitAuthError("In-place Git scope is invalid")
    return {"bench": bench, "sites": sites, "image": image, "apps": apps}


# Executed with isolated Python inside the selected native Bench container.
# Never interpolate secrets, app names, URLs or revisions into this program.
CONTAINER_PROGRAM = r"""
import json, os, pathlib, re, shutil, signal, stat, subprocess, sys, tempfile, time
from urllib.parse import urlsplit, urlunsplit

ROOT = pathlib.Path("/home/frappe/frappe-bench/apps")
STAGE = "input"
TMP = None
DEADLINE = time.monotonic() + 600
def fail():
    raise RuntimeError("safe-failure")
def run(repo, args, env=None):
    timeout = min(120, DEADLINE - time.monotonic())
    if timeout <= 0:
        fail()
    with subprocess.Popen(["git", "-c", "core.hooksPath=/dev/null",
            "-c", "http.followRedirects=false", "-C", str(repo), *args], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env or ENV, start_new_session=True) as process:
        try:
            output, _ = process.communicate(timeout=timeout)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            raise
        if process.returncode:
            fail()
        return output
ENV = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "HOME")}
ENV.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ALLOW_PROTOCOL": "https",
    "GIT_OPTIONAL_LOCKS": "0"})
def clean_url(value):
    u = urlsplit(value)
    if u.scheme not in ("http", "https") or not u.hostname or u.query or u.fragment:
        fail()
    host = u.hostname
    if u.port:
        host += ":" + str(u.port)
    return urlunsplit((u.scheme, host, u.path, "", ""))
def repo_path(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
        fail()
    p = ROOT / name
    if (p.resolve() != p or not p.is_dir() or (p / ".git").resolve() != p / ".git"
            or not (p / ".git").is_dir()):
        fail()
    return p
def metadata_guard(repo, mutable):
    gitdir = repo / ".git"
    if (gitdir / "config.worktree").exists() or (gitdir / "objects/info/alternates").exists():
        fail()
    count = total = 0
    pattern = re.compile(rb'https?://[^\s<>"\x27]+')
    for directory, dirs, files in os.walk(gitdir, followlinks=False):
        base = pathlib.Path(directory)
        for name in list(dirs):
            path = base / name
            if path.is_symlink():
                fail()
            if path == gitdir / "objects":
                dirs.remove(name)
        for name in files:
            path = base / name
            info = path.lstat()
            count += 1
            total += info.st_size
            if (count > 10000 or total > 67108864 or info.st_size > 4194304
                    or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
                fail()
            raw = path.read_bytes()
            def strip(match):
                value = match.group().decode("utf-8")
                u = urlsplit(value)
                if u.query or u.fragment:
                    fail()
                if u.username is None and u.password is None:
                    return match.group()
                # Reflog URLs are non-operational clone metadata. Other unexpected
                # credential-bearing metadata blocks instead of rewriting binary data.
                if not mutable or (gitdir / "logs") not in path.parents:
                    fail()
                return clean_url(value).encode("utf-8")
            clean = pattern.sub(strip, raw)
            if clean != raw:
                descriptor, temporary = tempfile.mkstemp(prefix=".agent-meta-", dir=base)
                try:
                    with os.fdopen(descriptor, "wb") as output:
                        output.write(clean)
                        output.flush()
                        os.fsync(output.fileno())
                        os.fchmod(output.fileno(), stat.S_IMODE(info.st_mode))
                    os.replace(temporary, path)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
def sanitize(repo, mutable=True):
    # Config has no operational data. Sanitize URL userinfo without ever emitting
    # values; unsupported credential mechanisms block checkpointing explicitly.
    config = repo / ".git" / "config"
    info = config.lstat()
    if config.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        fail()
    raw = run(repo, ["config", "--local", "--null", "--list"])
    urls = {}
    for pair in raw.split(b"\0"):
        if not pair:
            continue
        key, _, value = pair.decode("utf-8").partition("\n")
        lower = key.lower()
        if (lower.startswith(("include.", "includeif.", "credential."))
                or "extraheader" in lower or lower == "extensions.worktreeconfig"):
            fail()
        if lower.startswith("remote.") and lower.endswith((".url", ".pushurl")):
            if not re.fullmatch(r"remote\.[A-Za-z0-9_.-]+\.(?:url|pushurl)", key):
                fail()
            parsed = urlsplit(value)
            if parsed.query or parsed.fragment:
                fail()
            safe = clean_url(value) if parsed.username is not None or parsed.password is not None else value
            urls.setdefault(key, []).append((value, safe))
        elif "@" in key or ("url." in lower and "@" in value):
            fail()
    for key, values in urls.items():
        if any(old != safe for old, safe in values):
            if not mutable:
                fail()
            # Never pass an old credential-bearing value even as a match pattern.
            run(repo, ["config", "--local", "--unset-all", key])
            for _, safe in values:
                run(repo, ["config", "--local", "--add", key, safe])
    fetch = repo / ".git" / "FETCH_HEAD"
    if fetch.is_symlink() or (fetch.exists() and not fetch.is_file()):
        fail()
    if fetch.exists() and mutable:
        fetch.unlink()
    metadata_guard(repo, mutable)

try:
    raw = sys.stdin.buffer.read(262145)
    if len(raw) > 262144:
        fail()
    data = json.loads(raw)
    apps, credentials = data["apps"], data["credentials"]
    if not isinstance(apps, list) or not 1 <= len(apps) <= 64 or not isinstance(credentials, dict):
        fail()
    if ROOT.resolve() != ROOT:
        fail()
    STAGE = "metadata"
    # All application Git metadata enters the checkpoint, not just the updated app.
    repos = [repo_path(p.name) for p in ROOT.iterdir() if p.is_dir() and (p / ".git").exists()]
    targets = {app["app"] for app in apps}
    for repo in repos:
        sanitize(repo, repo.name in targets)
    STAGE = "fetch"
    diff = {}
    for app in apps:
        repo = repo_path(app["app"])
        revision = app["hash"]
        if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
            fail()
        url = app["url"]
        if clean_url(url) != url or not url.startswith("https://"):
            fail()
        auth = credentials[app["app"]]
        if (set(auth) != {"username", "password"} or any(not isinstance(v, str)
                or any(c in v for c in "\x00\r\n") for v in auth.values())):
            fail()
        old = run(repo, ["rev-parse", "HEAD"]).decode().strip()
        if not re.fullmatch(r"[a-f0-9]{40}", old):
            fail()
        if old == revision:
            continue
        TMP = tempfile.mkdtemp(prefix=".agent-git-", dir="/tmp")
        os.chmod(TMP, 0o700)
        credential_file = pathlib.Path(TMP) / "auth.json"
        fd = os.open(credential_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as target:
            json.dump(auth, target)
        askpass = pathlib.Path(TMP) / "askpass"
        fd = os.open(askpass, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        with os.fdopen(fd, "w") as target:
            target.write('#!/usr/bin/env python3\nimport json, pathlib, sys\n'
                'a=json.loads((pathlib.Path(__file__).parent/"auth.json").read_text())\n'
                'print(a["username"] if "username" in sys.argv[1].lower() else a["password"])\n')
        env = dict(ENV, GIT_ASKPASS=str(askpass), GIT_ASKPASS_REQUIRE="force")
        try:
            # The URL supplied to git is public metadata, including on failure.
            run(repo, ["-c", "credential.helper=", "fetch", "--no-write-fetch-head",
                "--depth", "1", url, revision], env)
            changed = run(repo, ["diff", "--name-only", "-z", old, revision]).decode("utf-8").split("\0")
            files = [p for p in changed if p]
            if any(p.startswith("/") or ".." in pathlib.PurePosixPath(p).parts
                    or any(ord(c) < 32 for c in p) for p in files):
                fail()
            run(repo, ["reset", "--hard", old])
            run(repo, ["clean", "-fd"])
            run(repo, ["checkout", revision])
            diff[app["app"]] = files
        finally:
            shutil.rmtree(TMP)
            TMP = None
            sanitize(repo)
    STAGE = "verify"
    for repo in repos:
        sanitize(repo, repo.name in targets)
    print(json.dumps({"ok": True, "diff": diff, "metadata_sanitized": True}))
except BaseException:
    # Never print exception strings, Git output, payloads or traceback locals.
    print(json.dumps({"ok": False, "stage": STAGE}))
    sys.exit(1)
finally:
    if TMP:
        shutil.rmtree(TMP)
"""


def _validated_diff(data, apps):
    if (
        not isinstance(data, dict)
        or data.get("ok") is not True
        or data.get("metadata_sanitized") is not True
        or not isinstance(data.get("diff"), dict)
    ):
        raise ValueError
    if set(data["diff"]) - {a["app"] for a in apps}:
        raise ValueError
    for files in data["diff"].values():
        if not isinstance(files, list) or len(files) != len(set(files)):
            raise ValueError
        for path in files:
            if (
                not isinstance(path, str)
                or not path
                or len(path) > 4096
                or path.startswith("/")
                or ".." in path.split("/")
                or any(ord(c) < 32 for c in path)
            ):
                raise ValueError
    return data["diff"]


def pull_in_container(bench, apps, credentials):
    """Capture-and-discard all native subprocess diagnostics, including timeouts."""
    if not bench.bench_config.get("single_container") or not NAME.fullmatch(bench.name):
        raise GitAuthError("Secure in-place Git requires a single native container")
    command = [
        "docker",
        "exec",
        "-i",
        "-w",
        "/home/frappe/frappe-bench",
        bench.name,
        "python3",
        "-I",
        "-S",
        "-B",
        "-c",
        CONTAINER_PROGRAM,
    ]
    try:
        result = subprocess.run(
            command,
            input=json.dumps({"apps": apps, "credentials": credentials}),
            text=True,
            capture_output=True,
            timeout=660,
            cwd=bench.directory,
        )
        if result.returncode or len(result.stdout) > 1048576:
            raise ValueError
        if any(a.get("password") and a["password"] in result.stdout for a in credentials.values()):
            raise ValueError
        return _validated_diff(json.loads(result.stdout), apps)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, UnicodeError):
        raise GitAuthError("Secure in-place Git failed; checkpoint not permitted") from None
