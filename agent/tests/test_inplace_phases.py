import unittest

from agent.bench import get_should_run_update_phase


class InplacePhaseTests(unittest.TestCase):
    def test_default_preserves_existing_decisions(self):
        result = get_should_run_update_phase({"portal": ["frontend/package.json"]})
        self.assertEqual(
            result,
            {
                "setup_requirements_node": True,
                "setup_requirements_python": False,
                "rebuild_frontend": True,
                "migrate_sites": True,
            },
        )
        self.assertTrue(get_should_run_update_phase({"portal": ["frontend/README.md"]})["rebuild_frontend"])
        for invalid in ("false", 1, None):
            self.assertEqual(
                get_should_run_update_phase({"portal": ["frontend/package.json"]}, optimize_frontend=invalid),
                result,
            )

    def test_known_frontend_metadata_only_skips_migration(self):
        for filename in ("package.json", "package-lock.json", "tsconfig.json", "tsconfig.node.json"):
            diff = {"portal": ["frontend/" + filename]}
            expected = dict(get_should_run_update_phase(diff), migrate_sites=False)
            with self.subTest(filename=filename):
                self.assertEqual(get_should_run_update_phase(diff, optimize_frontend=True), expected)
                self.assertTrue(expected["rebuild_frontend"])

    def test_only_documentation_and_test_snapshots_can_skip_frontend_build(self):
        diff = {
            "portal": [
                "frontend/README.md",
                "frontend/CONTRIBUTING.md",
                "frontend/src/layouts/__snapshots__/AppShell.inventory.test.tsx.snap",
            ]
        }
        self.assertFalse(any(get_should_run_update_phase(diff, optimize_frontend=True).values()))

    def test_unrecognized_paths_and_runtime_assets_keep_their_gates(self):
        for path in (
            "frontend/i18n/ar.json",
            "frontend/src/Unknown.json",
            "frontend/src/README.md",
            "frontend/src/Widget.test.tsx",
            "frontend/src/__snapshots__/Widget.test.js",
            "frontend/src/public/__snapshots__/Widget.test.js.snap",
            "frontend/src/assets/icon.svg",
            "frontend/public/README.md",
            "frontend/config/package.json",
            "frontend/tsconfig.unknown.json",
            "frontend/patches/package.json",
            "frontend/../frontend/package.json",
            "other/frontend/package.json",
            "app/public/frontend/README.md",
            "app/doctype/entity/entity.json",
            "app/fixtures/custom_field.json",
            "app/hooks.py",
            "app/patches.txt",
            "app/patches/v1/change.py",
            "package.json",
            "requirements.txt",
            "pyproject.toml",
        ):
            diff = {"app": [path]}
            with self.subTest(path=path):
                self.assertEqual(
                    get_should_run_update_phase(diff, optimize_frontend=True),
                    get_should_run_update_phase(diff),
                )

    def test_portal_and_bridge_together_still_migrate_setup_node_and_build(self):
        diff = {
            "portal": ["frontend/package.json", "frontend/src/main.tsx"],
            "bridge": ["bridge/hooks.py", "bridge/fixtures/custom_field.json", "bridge/public/js/app.js"],
        }
        self.assertEqual(
            get_should_run_update_phase(diff, optimize_frontend=True),
            {
                "setup_requirements_node": True,
                "setup_requirements_python": False,
                "rebuild_frontend": True,
                "migrate_sites": True,
            },
        )

    def test_other_apps_build_and_migrate_even_with_exclusions(self):
        for paths in (["frontend/README.md"], ["frontend/tsconfig.json"]):
            diff = {"portal": paths, "bridge": ["bridge/hooks.py", "bridge/public/img/logo.svg"]}
            for order in (diff, dict(reversed(list(diff.items())))):
                result = get_should_run_update_phase(order, optimize_frontend=True)
                self.assertTrue(result["rebuild_frontend"])
                self.assertTrue(result["migrate_sites"])
