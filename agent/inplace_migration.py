"""Read-only migration decision, executed with the guarded bench's Python."""

import json
import os
import sys
from contextlib import redirect_stdout
from pathlib import Path, PurePosixPath


def is_sync_path(path, modules, importable, app_rooted=(), modern=False):
    """Paths are relative to the Frappe app package, including deletions."""
    parts = PurePosixPath(path).parts
    if parts in {("hooks.py",), ("patches.txt",), ("modules.txt",)}:
        return True
    if not parts or not parts[-1].endswith(".json"):
        return False
    if len(parts) == 2 and parts[0] == "fixtures":
        return True
    if len(parts) == 3 and parts[0] in app_rooted and parts[2] == f"{parts[1]}.json":
        return True
    if modern and parts[0] == "desktop_icon":
        return True
    if parts[0] not in modules:
        return False

    return _is_module_sync_path(parts[0], parts[1:], importable, modern)


def _is_module_sync_path(module, relative, importable, modern):
    if len(relative) == 3:
        folder, name, filename = relative
        dashboard_types = {"dashboard_chart", "number_card", f"{module}_dashboard"}
        if folder in importable or folder in dashboard_types:
            return filename == f"{name}.json"
    if len(relative) == 2:
        if relative[0] == "custom":
            return True
        if modern and relative[0] == "doctype_settings_map":
            return True
    return (
        modern
        and len(relative) == 4
        and relative[0] == "doctype"
        and relative[2] in {"kanban_board", "list_filter"}
    )


def _sync_changes(frappe, sync, diff, apps_root, modern):
    importable = {folder for _, folder in sync.IMPORTABLE_DOCTYPES}
    app_rooted = {folder for _, folder in getattr(sync, "APP_ROOTED_DOCTYPES", ())}
    if modern:
        importable.update(
            frappe.scrub(name)
            for app in frappe.get_installed_apps()
            for name in frappe.get_hooks("importable_doctypes", app_name=app)
        )
    for app, files in diff.items():
        # Frappe itself includes framework schema, patch and sync implementation.
        if app == "frappe":
            return True
        app_root = apps_root / app
        package = Path(frappe.get_app_path(app)).resolve().relative_to(app_root)
        modules = {frappe.scrub(name) for name in frappe.get_module_list(app)}
        for file in files:
            path = PurePosixPath(file)
            if package not in path.parents:
                continue
            relative = path.relative_to(package)
            if is_sync_path(relative, modules, importable, app_rooted, modern) and _sync_enabled(
                app_root / path, relative, modules
            ):
                return True
    return False


def _sync_enabled(filename, relative, modules):
    # Standard records and fixtures are unconditionally imported. Module
    # customizations are opt-in, per Frappe's sync_customizations().
    if len(relative.parts) != 3 or relative.parts[0] not in modules or relative.parts[1] != "custom":
        return True
    if not filename.is_file():
        return True  # The old side of a deletion may have opted in.
    return bool(json.loads(filename.read_text(encoding="utf-8")).get("sync_on_migrate"))


def _has_migration_hook(frappe):
    # A hook can load code or data through imports, DB configuration, or
    # dynamic paths. A Git diff alone cannot establish its dependencies.
    return any(
        frappe.get_hooks(name, app_name=app)
        for app in frappe.get_installed_apps()
        for name in ("before_migrate", "after_migrate")
    )


def _walk_failed(error):
    raise error


def _has_app_aliases(frappe, apps_root):
    # Frappe may follow aliases in sync inputs (including fixtures) from
    # another package. Skip only when all installed package trees are plain.
    for app in frappe.get_installed_apps():
        package = Path(frappe.get_app_path(app))
        if package.resolve(strict=True) != package or apps_root / app not in package.parents:
            return True
        for root, dirs, files in os.walk(package, onerror=_walk_failed, followlinks=False):
            if any((Path(root) / name).is_symlink() for name in dirs):
                return True
            for name in files:
                path = Path(root) / name
                if path.is_symlink() or path.stat().st_nlink != 1:
                    return True
    return False


def _pending_patches(frappe, handler):
    expected = {
        patch for phase in handler.PatchType for patch in handler.get_all_patches(patch_type=phase) if patch
    }
    applied = set(frappe.get_all("Patch Log", filters={"skipped": 0}, pluck="patch"))
    return bool(expected - applied)


def check(sites, diff):
    import frappe
    from frappe.model import sync
    from frappe.modules import patch_handler

    major = int(frappe.__version__.split(".", 1)[0])
    if major not in {15, 16}:
        return "unavailable"

    apps_root = (Path.cwd().parent / "apps").resolve(strict=True)
    for site in sites:
        try:
            frappe.init(site=site)
            frappe.connect(set_admin_as_user=False)
            frappe.flags.read_only = True
            if frappe.db.db_type == "postgres":
                frappe.db.sql("SET TRANSACTION READ ONLY")
            else:
                frappe.db.sql("START TRANSACTION READ ONLY")
            if diff:
                if _sync_changes(frappe, sync, diff, apps_root, major == 16):
                    return "sync_input_changed"
                if _has_migration_hook(frappe) or _has_app_aliases(frappe, apps_root):
                    return "unproven_migration_dependencies"
            if _pending_patches(frappe, patch_handler):
                return "pending_patches"
        finally:
            frappe.destroy()
    return "clean"


if __name__ == "__main__":
    request = json.load(sys.stdin)
    with redirect_stdout(sys.stderr):
        result = check(**request)
    print(json.dumps(result))
