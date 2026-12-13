"""Keep credential-bearing operations out of exception telemetry.

Safe error messages do not make traceback locals or HTTP request bodies safe.
Unrelated Agent events retain the native SDK behavior.
"""

from urllib.parse import urlsplit

PROTECTED_FUNCTIONS = frozenset(
    {
        "push_docker_images_to_registry",
        "pull_docker_images",
        "update_inplace",
        "push_images_to_registry",
        "_push_images_to_registry_job",
        "_push_images_to_registry",
        "_pull_docker_images_job",
        "_pull_docker_images",
        "_registry_image_command",
        "docker_login",
        "_update_inplace_job",
        "pull_app_changes",
        "new_bench",
        "_new_bench_job",
        "bench_init",
        "establish_connection_with_registry",
        "new_site",
        "_new_site_job",
        "new_site_from_backup",
        "_new_site_from_backup_job",
        "restore_site",
        "_restore_site_job",
        "backup_site",
        "_backup_site_job",
        "recover_update_inplace",
        "proxy_add_host",
        "add_host_job",
        "add_host",
    }
)
PROTECTED_MODULES = frozenset({"agent.registry_credentials", "agent.git_auth"})


def _protected_path(value):
    if not isinstance(value, str):
        return False
    try:
        path = urlsplit(value).path
    except ValueError:
        return False
    if path in ("/server/push-images", "/server/pull-images", "/benches", "/proxy/hosts"):
        return True
    parts = path.strip("/").split("/")
    if len(parts) >= 3 and parts[0] == "benches" and parts[2] == "sites":
        if len(parts) == 3 or (len(parts) == 4 and parts[3] == "restore"):
            return True
        if len(parts) == 5 and parts[4] in {"restore", "backup"}:
            return True
    return path.startswith("/benches/") and path.endswith(("/update_inplace", "/recover_update_inplace"))


def _protected_frame(frame):
    module = frame.get("module", "")
    filename = (frame.get("filename") or "").replace("\\", "/")
    if module in PROTECTED_MODULES or filename.endswith(
        ("/agent/registry_credentials.py", "/agent/git_auth.py")
    ):
        return True
    return (
        module in ("agent.web", "agent.server", "agent.bench", "agent.site", "agent.proxy")
        and frame.get("function") in PROTECTED_FUNCTIONS
    )


def _protected_transaction(transaction):
    if not isinstance(transaction, str):
        return False
    if transaction in {
        "push_docker_images_to_registry",
        "pull_docker_images",
        "update_inplace",
        "new_bench",
        "new_site",
        "new_site_from_backup",
        "restore_site",
        "backup_site",
        "recover_update_inplace",
        "_new_bench_job",
        "_new_site_job",
        "_new_site_from_backup_job",
        "_restore_site_job",
        "_backup_site_job",
        "proxy_add_host",
        "add_host_job",
        "add_host",
    }:
        return True
    return transaction.startswith(
        ("agent.server.", "agent.bench.", "agent.web.", "agent.site.", "agent.proxy.")
    ) and (transaction.rsplit(".", 1)[-1] in PROTECTED_FUNCTIONS)


def _event_stacks(event):
    stacks = [event.get("stacktrace") or {}]
    for value in (event.get("exception") or {}).get("values", []):
        stacks.append(value.get("stacktrace") or {})
    for thread in (event.get("threads") or {}).get("values", []):
        stacks.append(thread.get("stacktrace") or {})
    return stacks


def credential_before_send(event, hint):
    """Discard whole protected events before SDK serialization/transport."""
    if not isinstance(event, dict):
        return None
    if _protected_path((event.get("request") or {}).get("url")) or _protected_transaction(
        event.get("transaction")
    ):
        return None
    for stack in _event_stacks(event):
        for frame in stack.get("frames", []):
            if _protected_frame(frame):
                return None
    return event
