"""In-place migration must have a complete rollback before changing any site."""

from __future__ import annotations

import copy
import gzip
import io
import json
import os
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, PropertyMock, patch

from agent.base import AgentException
from agent.bench import Bench
from agent.registry_credentials import RegistryCredentialError
from agent.site import Site


class TestInplaceMigrationOrdering(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.events = []
        self.sites = {}
        for name in ("first", "second"):
            directory = Path(self.temporary.name) / name
            directory.mkdir()
            site = SimpleNamespace(backup_directory=str(directory))
            for method in (
                "enable_maintenance_mode",
                "wait_till_ready",
                "clear_backup_directory",
                "tablewise_backup",
                "_disable_maintenance_mode",
            ):
                setattr(site, method, Mock(side_effect=self.event(name, method)))
            site._migrate = Mock(side_effect=self.event(name, "migrate", {"output": "migrated"}))
            self.sites[name] = site
        self.bench = object.__new__(Bench)
        self.bench.name = "synthetic-bench"
        self.bench.directory = self.temporary.name
        self.bench.config_file = str(Path(self.temporary.name) / "config.json")
        Path(self.bench.config_file).write_text(json.dumps({"docker_image": "synthetic:previous"}))
        self.bench.pull_app_changes = Mock(return_value={"diff": {"synthetic": ["hooks.py"]}})
        self.bench.commit_container_changes = Mock(side_effect=self.event("bench", "commit"))
        self.bench.restart = Mock(side_effect=self.event("bench", "restart"))
        self.bench.migrate_sites = lambda *args: Bench.migrate_sites.__wrapped__(self.bench, *args)
        self.bench._update_config = Mock()
        self.bench.deploy = Mock()
        self.bench.setup_nginx = Mock()
        self.bench.enable_maintenance_mode = Mock()
        self.bench.recover_sites = Mock()

    def event(self, name, method, result=None):
        def record(*args, **kwargs):
            self.events.append((name, method))
            return result

        return record

    def run_update(self, site_names=None):
        with ExitStack() as stack:
            stack.enter_context(
                patch.object(Bench, "sites", new_callable=PropertyMock, return_value=self.sites)
            )
            stack.enter_context(patch("agent.bench.prepare_apps", return_value=([], None)))
            stack.enter_context(patch("agent.bench.job_binding"))
            store = stack.enter_context(patch("agent.bench.RegistryCredentialStore"))
            self.bench.server = SimpleNamespace(
                directory=self.temporary.name, job_record=SimpleNamespace(model=SimpleNamespace(id=123))
            )
            store.return_value.consume_auth.return_value = {}
            names = list(self.sites) if site_names is None else site_names
            self.bench._update_inplace_job.__wrapped__(names, "synthetic:next", [], "reference")

    def run_recovery(self, site_names=None):
        names = list(self.sites) if site_names is None else site_names
        with patch("agent.bench.Site", side_effect=lambda name, bench: self.sites[name]):
            self.bench.recover_update_inplace.__wrapped__(names, "synthetic:previous")

    def recovery_state(self, phase):
        return {
            "version": 1,
            "job_id": 123,
            "sites": sorted(self.sites),
            "rollback_image": "synthetic:previous",
            "phase": phase,
        }

    def test_duplicate_site_scope_is_rejected_before_pull(self):
        with self.assertRaises(AgentException):
            self.run_update(["first", "first"])
        self.bench.pull_app_changes.assert_not_called()
        self.assertFalse(self.bench.inplace_recovery_file.exists())

    def test_later_activation_failure_is_committed_and_cannot_restore_old_sql(self):
        self.sites["second"]._disable_maintenance_mode.side_effect = RuntimeError(
            "synthetic activation failure"
        )
        with self.assertRaises(RuntimeError):
            self.run_update()
        self.sites["first"]._disable_maintenance_mode.assert_called_once()
        self.assertEqual(json.loads(self.bench.inplace_recovery_file.read_text())["phase"], "committed")
        with self.assertRaises(AgentException):
            self.run_recovery()
        self.bench._update_config.assert_not_called()
        self.bench.deploy.assert_not_called()
        self.bench.recover_sites.assert_not_called()

    def test_later_recovery_activation_failure_is_restored_and_cannot_repeat_sql(self):
        self.bench._write_inplace_recovery_state(self.recovery_state("migrating"))
        self.sites["second"]._disable_maintenance_mode.side_effect = RuntimeError(
            "synthetic activation failure"
        )
        with self.assertRaises(RuntimeError):
            self.run_recovery()
        self.assertEqual(json.loads(self.bench.inplace_recovery_file.read_text())["phase"], "restored")
        self.bench.recover_sites.assert_called_once()
        self.sites["first"]._disable_maintenance_mode.assert_called_once()
        with self.assertRaises(AgentException):
            self.run_recovery()
        self.bench.recover_sites.assert_called_once()
        self.bench.deploy.assert_called_once()

    def test_preparing_and_ready_recovery_never_uses_old_sql_snapshots(self):
        for phase in ("preparing", "ready"):
            with self.subTest(phase=phase):
                self.bench._write_inplace_recovery_state(self.recovery_state(phase))
                self.run_recovery()
                self.bench.recover_sites.assert_not_called()
                self.assertEqual(
                    json.loads(self.bench.inplace_recovery_file.read_text())["phase"], "recovered"
                )

    def test_missing_unknown_and_terminal_manifest_deny_before_deploy(self):
        with self.assertRaises(FileNotFoundError):
            self.run_recovery()
        for state in (
            {},
            self.recovery_state("unknown"),
            self.recovery_state("complete"),
            self.recovery_state("committed"),
            self.recovery_state("restored"),
        ):
            self.bench._write_inplace_recovery_state(state)
            with self.assertRaises(AgentException):
                self.run_recovery()
        self.bench._update_config.assert_not_called()
        self.bench.deploy.assert_not_called()
        self.bench.recover_sites.assert_not_called()

    def test_empty_image_only_recovery_does_not_require_or_create_sql_manifest(self):
        self.run_recovery([])
        self.bench.deploy.assert_called_once()
        self.bench.recover_sites.assert_not_called()
        self.assertFalse(self.bench.inplace_recovery_file.exists())

    def test_all_snapshots_precede_any_migration_and_activation_follows_commit_and_restart(self):
        self.run_update()
        self.assertEqual(
            self.events,
            [
                (name, method)
                for method in ("enable_maintenance_mode", "wait_till_ready")
                for name in self.sites
            ]
            + [
                (name, method)
                for name in self.sites
                for method in ("clear_backup_directory", "tablewise_backup")
            ]
            + [(name, "migrate") for name in self.sites]
            + [("bench", "commit"), ("bench", "restart")]
            + [(name, "_disable_maintenance_mode") for name in self.sites],
        )
        if os.name != "nt":
            for site in self.sites.values():
                self.assertEqual(os.stat(site.backup_directory).st_mode & 0o777, 0o700)

    def test_preparation_failure_never_migrates_or_activates_any_site(self):
        for method in ("wait_till_ready", "tablewise_backup"):
            with self.subTest(method=method):
                self.bench.inplace_recovery_file.unlink(missing_ok=True)
                failing = getattr(self.sites["second"], method)
                failing.side_effect = RuntimeError("synthetic snapshot preparation failure")
                with self.assertRaises(RuntimeError):
                    self.run_update()
                self.bench.commit_container_changes.assert_not_called()
                self.bench.restart.assert_not_called()
                for site in self.sites.values():
                    site._migrate.assert_not_called()
                    site._disable_maintenance_mode.assert_not_called()
                failing.side_effect = self.event("second", method)

    def test_migration_commit_or_restart_failure_keeps_every_site_in_maintenance(self):
        boundaries = (
            self.sites["second"]._migrate,
            self.bench.commit_container_changes,
            self.bench.restart,
        )
        for boundary in boundaries:
            with self.subTest(boundary=boundary):
                self.bench.inplace_recovery_file.unlink(missing_ok=True)
                original = boundary.side_effect
                boundary.side_effect = RuntimeError("synthetic update failure")
                with self.assertRaises(RuntimeError):
                    self.run_update()
                for site in self.sites.values():
                    site._disable_maintenance_mode.assert_not_called()
                boundary.side_effect = original

    def test_no_schema_change_does_not_snapshot_or_change_site_maintenance(self):
        self.bench.pull_app_changes.return_value = {"diff": {"synthetic": ["ordinary.py"]}}
        self.run_update()
        self.assertEqual(self.events, [("bench", "commit"), ("bench", "restart")])

    def test_preparation_failure_has_current_non_migrating_marker_not_stale_snapshots(self):
        self.bench._write_inplace_recovery_state({"phase": "complete", "job_id": 1})
        self.sites["second"].wait_till_ready.side_effect = RuntimeError("synthetic readiness failure")
        with self.assertRaises(RuntimeError):
            self.run_update()
        state = self.bench._inplace_recovery_state(list(self.sites), "synthetic:previous")
        self.assertEqual(state["phase"], "preparing")
        self.assertEqual(state["job_id"], 123)

    def test_migration_marker_is_written_before_first_migration(self):
        def first_migration(*args):
            state = self.bench._inplace_recovery_state(list(self.sites), "synthetic:previous")
            self.assertEqual(state["phase"], "migrating")
            raise RuntimeError("synthetic migration failure")

        self.sites["first"]._migrate.side_effect = first_migration
        with self.assertRaises(RuntimeError):
            self.run_update()

    def test_active_recovery_cannot_be_overwritten_by_another_update(self):
        self.bench._write_inplace_recovery_state({"phase": "migrating", "job_id": 1})
        original = self.bench.inplace_recovery_file.read_bytes()
        with self.assertRaises(AgentException):
            self.run_update()
        self.assertEqual(self.bench.inplace_recovery_file.read_bytes(), original)
        self.bench.pull_app_changes.assert_not_called()

    def test_unknown_terminal_or_mismatched_recovery_is_rejected(self):
        self.run_update()
        state = json.loads(self.bench.inplace_recovery_file.read_text())
        self.assertEqual(state["phase"], "complete")
        for change in (
            {},
            {"phase": "migrating", "sites": []},
            {"phase": "migrating", "rollback_image": "other"},
        ):
            self.bench._write_inplace_recovery_state({**state, **change})
            with self.assertRaises(AgentException):
                self.bench._inplace_recovery_state(list(self.sites), "synthetic:previous")


class TestInplaceRecovery(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.site = object.__new__(Site)
        self.site.previous_tables_file = str(root / "previous_tables.json")
        self.site.backup_directory = str(root / ".migrate")
        Path(self.site.backup_directory).mkdir()
        self.inventory = ["tabSynthetic Ledger", "tabSynthetic Patch State"]
        Path(self.site.previous_tables_file).write_text(json.dumps(self.inventory))
        for table in self.inventory:
            self.snapshot(table).write_bytes(gzip.compress(b"-- synthetic SQL snapshot\n"))
        self.site.execute_db_client = Mock(return_value={"output": ""})
        self.site.host, self.site.db_port = "synthetic-db.invalid", 3306
        self.site.user = self.site.database = "synthetic_database"

    def snapshot(self, table):
        return Path(self.site.backup_directory) / f"{table}.sql.gz"

    def test_real_gzip_inventory_validation(self):
        self.assertEqual(self.site.validate_inplace_backup(), self.inventory)
        self.site.execute_db_client.assert_not_called()

    def test_missing_corrupt_or_empty_snapshot_denies_before_sql(self):
        target = self.snapshot(self.inventory[-1])
        original = target.read_bytes()
        for content in (None, b"invalid gzip", original[:-5], gzip.compress(b"")):
            with self.subTest(content=content):
                if content is None:
                    target.unlink()
                else:
                    target.write_bytes(content)
                with self.assertRaises((AgentException, OSError, EOFError)):
                    self.site.validate_inplace_backup()
                self.site.execute_db_client.assert_not_called()
                target.write_bytes(original)

    def test_invalid_inventory_is_rejected_without_sql(self):
        for inventory in (
            [],
            {},
            ["../unsafe"],
            ["tab`unsafe"],
            ["tab'x"],
            ["--no-data"],
            [""],
            [1],
            ["x", "x"],
        ):
            with self.subTest(inventory=inventory):
                Path(self.site.previous_tables_file).write_text(json.dumps(inventory))
                with self.assertRaises(AgentException):
                    self.site.validate_inplace_backup()
                self.site.execute_db_client.assert_not_called()

    def test_backup_rejects_option_like_table_before_dump_or_inventory_write(self):
        original = Path(self.site.previous_tables_file).read_bytes()
        with patch.object(
            Site, "tables", new_callable=PropertyMock, return_value=["--no-data"]
        ), self.assertRaises(AgentException):
            self.site.tablewise_backup.__wrapped__()
        self.assertEqual(Path(self.site.previous_tables_file).read_bytes(), original)
        self.site.execute_db_client.assert_not_called()

    def test_recovery_restores_every_original_table_before_dropping_only_new_tables(self):
        inventory = self.site.validate_inplace_backup()
        with patch.object(
            Site, "tables", new_callable=PropertyMock, return_value=[*inventory, "tabSynthetic New"]
        ):
            data = self.site._restore_inplace_backup(inventory)
        self.assertEqual(set(data["restored"]), set(inventory))
        self.assertEqual(set(data["dropped"]), {"tabSynthetic New"})
        commands = [call.args[0] for call in self.site.execute_db_client.call_args_list]
        self.assertIn("tabSynthetic Ledger.sql.gz", commands[0])
        self.assertIn("tabSynthetic Patch State.sql.gz", commands[1])
        self.assertIn("DROP TABLE `tabSynthetic New`", commands[2])

    def test_restore_command_failure_prevents_drop(self):
        self.site.execute_db_client.side_effect = RuntimeError("synthetic restore failure")
        with patch.object(
            Site, "tables", new_callable=PropertyMock, return_value=self.inventory
        ), self.assertRaises(RuntimeError):
            self.site._restore_inplace_backup(self.inventory)
        self.assertEqual(self.site.execute_db_client.call_count, 1)

    def test_reflected_sql_failure_uses_actual_private_Base_execution(self):
        del self.site.execute_db_client  # Exercise native Site password-env and Base execution.
        self.site.directory = self.temporary.name
        self.site.password = "SYNTHETIC_PASSWORD_NEVER_LOG"
        self.site.bench = SimpleNamespace(server=SimpleNamespace(job_record=None, step_record=None))
        records = []
        self.site.update_redis = lambda: records.append(copy.deepcopy(self.site.data))
        process = Mock(returncode=7)
        process.communicate.return_value = (b"SYNTHETIC_SQL_ROW_NEVER_LOG", None)
        process.poll.return_value = 7
        output = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(
                patch.object(Site, "tables", new_callable=PropertyMock, return_value=self.inventory)
            )
            spawned = stack.enter_context(patch("agent.base.subprocess.Popen", return_value=process))
            stack.enter_context(redirect_stdout(output))
            with self.assertRaises(RegistryCredentialError) as caught:
                self.site._restore_inplace_backup(self.inventory)
        self.assertEqual(spawned.call_count, 1)
        for value in (repr(records), output.getvalue(), str(caught.exception)):
            self.assertNotIn("SYNTHETIC_SQL_ROW_NEVER_LOG", value)
            self.assertNotIn("SYNTHETIC_PASSWORD_NEVER_LOG", value)
        self.assertEqual(records[-1]["status"], "Failure")

    def test_invalid_last_site_blocks_recovery_sql_for_all_sites(self):
        first = Mock()
        first.validate_inplace_backup.return_value = self.inventory
        self.snapshot(self.inventory[-1]).unlink()
        bench = object.__new__(Bench)
        with self.assertRaises(AgentException):
            bench.recover_sites.__wrapped__([first, self.site])
        first._restore_inplace_backup.assert_not_called()
        first._disable_maintenance_mode.assert_not_called()
        self.site.execute_db_client.assert_not_called()

    def test_later_restore_failure_does_not_reactivate_an_earlier_site(self):
        sites = [Mock(), Mock()]
        for site in sites:
            site.validate_inplace_backup.return_value = self.inventory
        sites[-1]._restore_inplace_backup.side_effect = RuntimeError("synthetic restore failure")
        bench = object.__new__(Bench)
        with self.assertRaises(RuntimeError):
            bench.recover_sites.__wrapped__(sites)
        for site in sites:
            site._disable_maintenance_mode.assert_not_called()
