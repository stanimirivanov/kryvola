import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools import checks


class CheckSelectionTests(unittest.TestCase):
    def test_dependency_matrix(self):
        cases = {
            "README.md": {"entrypoint"},
            "ml/src/kryvola_ml/sdk/lifecycle.py": {"entrypoint", "ml", "platform"},
            "fabric/crates/control-core/migrations/next.sql": {
                "entrypoint",
                "fabric",
                "platform",
            },
            "fabric/crates/control-core/src/authorization.rs": {
                "entrypoint",
                "fabric",
                "platform",
            },
            "spec/generated/manifest.json": set(checks.CORE),
            "engines/experiments/sp1/guest/src/main.rs": {
                "entrypoint",
                "engines",
                *checks.SP1,
            },
            "engines/rust-toolchain.toml": {
                "entrypoint",
                "engines",
                "platform",
                *checks.SP1,
            },
            "unknown/path": {*checks.CORE, *checks.SP1},
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(set(checks.select([path])), expected)
        self.assertEqual(set(checks.select(None)), {*checks.CORE, *checks.SP1})

    def test_rename_checks_deleted_and_added_paths_and_local_untracked(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def git(*args):
                return subprocess.check_output(
                    ["git", *args], cwd=root, text=True
                ).strip()

            git("init", "-q")
            sql = root / "fabric/old.sql"
            sql.parent.mkdir()
            sql.write_text("SELECT 1;\n")
            git("add", ".")
            git(
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.test",
                "commit",
                "-qm",
                "base",
            )
            base = git("rev-parse", "HEAD")
            git("mv", "fabric/old.sql", "README.md")
            (root / "ml").mkdir()
            (root / "ml/new.py").touch()
            paths = checks.changed_paths(root, base, worktree=True)
            self.assertEqual(set(paths), {"fabric/old.sql", "README.md", "ml/new.py"})
            self.assertEqual(
                set(checks.select(paths)), {"entrypoint", "fabric", "ml", "platform"}
            )
            self.assertIsNone(checks.changed_paths(root, "missing-ref", worktree=True))

    def test_missing_failed_cancelled_or_stale_reports_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = "a" * 40
            names = ("entrypoint", "ml")
            jobs = {"plan": {"result": "success"}, "checks": {"result": "success"}}
            for name in names:
                (root / f"{name}.json").write_text(
                    json.dumps(checks.result(name, source))
                )
            checks.verify(root, names, source, jobs, {"plan", "checks"})
            for state in ("failure", "cancelled", "skipped"):
                with self.subTest(state=state), self.assertRaises(ValueError):
                    checks.verify(
                        root,
                        names,
                        source,
                        jobs | {"checks": {"result": state}},
                        set(jobs),
                    )
            row = root / "ml.json"
            row.write_text(json.dumps(checks.result("ml", "b" * 40)))
            with self.assertRaises(ValueError):
                checks.verify(root, names, source, jobs, set(jobs))
            row.unlink()
            with self.assertRaises(ValueError):
                checks.verify(root, names, source, jobs, set(jobs))
