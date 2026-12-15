"""Registry auth references cross the job boundary; passwords are worker-local."""

import base64
import json
import os
import re
import stat
from contextlib import suppress
from pathlib import Path
from urllib.parse import quote

REFERENCE = "press-default"
REGISTRY_FIELDS = ("registry", "registry_settings")
MASK = "[redacted]"
AUTH_KEYS = {"password", "authorization", "x-registry-auth", "identitytoken", "registrytoken"}
URL = re.compile(r"(?:https?://)?[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?/?\Z")
SHELL_WORD = r"""(?:'[^']*'|"[^"\\]*(?:\\.[^"\\]*)*"|\\.|[^\s'"\\])+"""
LOGIN_PASSWORD = re.compile(r"(\bdocker\s+login\b[^\r\n]*?\s(?:-p|--password)(?:=|\s+))(" + SHELL_WORD + ")")


# Error messages may include returned auth headers or signed URLs as well as
# the credential supplied to Docker. Drop the whole URL, including its query.
ERROR_URL = re.compile(r"""https?://[^\s<>"'\\]+""", re.IGNORECASE)
ERROR_QUERY = re.compile(r"""(?<=\S)\?[^\s<>"']+""")
ERROR_HEADER = re.compile(r"(?i)\b(?:basic|bearer)\s+[A-Za-z0-9._~+/=-]{8,}")
ERROR_SECRET = re.compile(
    r"""(?i)(["']?(?:x-registry-auth|authorization|identitytoken|registrytoken|"""
    r"""access[_-]?token|token|password|passwd|secret|signature)["']?\s*[:=]\s*)"""
    r"""(?:\[[^\]\r\n]*\]|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|"""
    r"""(?:basic|bearer)\s+[^\s,;]+|[^\s,;}]+)"""
)
ERROR_TOKEN = re.compile(r"(?i)\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_.-]{15,}")
MAX_PUSH_ERROR = 512
MAX_PUSH_ERROR_INPUT = 65536


def redact_push_error(message, registry):
    if not isinstance(message, str):
        return ""
    if len(message) > MAX_PUSH_ERROR_INPUT:
        return "oversized Docker error detail omitted"
    message = redact_output(message, credential_patterns(registry))
    username = registry.get("username")
    if isinstance(username, str) and username:
        message = re.sub(r"(?<![\w.-])" + re.escape(username) + r"(?![\w.-])", MASK, message)
    message = ERROR_URL.sub("[redacted URL]", message.replace(r"\/", "/"))
    message = ERROR_QUERY.sub("?[redacted]", message)
    message = ERROR_SECRET.sub(lambda match: match[1] + MASK, message)
    message = ERROR_HEADER.sub(MASK, message)
    message = ERROR_TOKEN.sub(MASK, message)
    message = "".join(ch if ch.isprintable() else " " for ch in message)
    return " ".join(message.split())[:MAX_PUSH_ERROR]


def registry_reference(value):
    if (
        not isinstance(value, dict)
        or set(value) != {"credential_ref", "url"}
        or value["credential_ref"] != REFERENCE
        or not isinstance(value["url"], str)
        or not URL.fullmatch(value["url"])
    ):
        raise ValueError("Invalid registry credential reference")
    return dict(value)


def load_credentials(directory):
    path = Path(directory) / "registry-credentials.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or not 0 < info.st_size <= 65536
            ):
                raise ValueError
            record = json.loads(stream.read(65537))[REFERENCE]
            if set(record) != {"urls", "username", "password"} or not isinstance(record["urls"], list):
                raise ValueError
            if not all(isinstance(item, str) and URL.fullmatch(item) for item in record["urls"]):
                raise ValueError
            if any(
                not isinstance(record[key], str)
                or not record[key]
                or any(ch in record[key] for ch in ("\r", "\n", "\x00"))
                for key in ("username", "password")
            ):
                raise ValueError
        return record
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("Registry credentials unavailable or unsafe") from None


def resolve_registry(reference, directory):
    reference = registry_reference(reference)
    record = load_credentials(directory)
    url = reference["url"]
    if url not in record["urls"]:
        raise ValueError("Registry endpoint is not configured for this credential")
    return {"url": url, "username": record["username"], "password": record["password"]}


def credential_patterns(registry):
    if not isinstance(registry, dict):
        return set()
    password = registry.get("password")
    if not isinstance(password, str) or not password or password == MASK:
        return set()
    username = registry.get("username", "")
    patterns = {password, quote(password, safe=""), json.dumps(password, ensure_ascii=True)[1:-1]}
    for data in (password, f"{username}:{password}"):
        patterns.add(base64.b64encode(data.encode()).decode())
        patterns.add(base64.urlsafe_b64encode(data.encode()).decode().rstrip("="))
    return patterns


def redact_output(value, patterns, *, strip_auth=True):
    if isinstance(value, dict):
        return {
            key: MASK
            if strip_auth and isinstance(key, str) and key.lower() in AUTH_KEYS
            else redact_output(item, patterns, strip_auth=strip_auth or key in REGISTRY_FIELDS)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_output(item, patterns, strip_auth=strip_auth) for item in value]
    if isinstance(value, str):
        for secret in sorted(patterns, key=len, reverse=True):
            value = value.replace(secret, MASK)
        return LOGIN_PASSWORD.sub(lambda match: match[1] + MASK, value)
    return value


def historical_patterns(value):
    patterns = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in REGISTRY_FIELDS:
                patterns.update(credential_patterns(item))
            patterns.update(historical_patterns(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            patterns.update(historical_patterns(item))
    return patterns


def scrub_job_response(value, directory="."):
    patterns = historical_patterns(value)
    # Historical structured credentials and command arguments are still removed
    # if the new local credential has not been provisioned.
    with suppress(ValueError):
        patterns.update(credential_patterns(load_credentials(directory)))
    return redact_output(value, patterns, strip_auth=False)
