import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import checks


class CheckSelectionTests(unittest.TestCase):
    def test_rust_selection_matches_reference(self):
        subprocess.run(["cargo", "build", "--locked", "-p", "xtask"], check=True, cwd=checks.ROOT)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def git(*args):
                subprocess.run(
                    ["git", "-c", "user.name=Test", "-c", "user.email=test@example.test", *args],
                    check=True, cwd=root,
                )

            def compare(base):
                for action in ("local", "plan"):
                    paths = checks.changed_paths(root, base, worktree=action == "local")
                    output = subprocess.check_output(
                        [checks.ROOT / "target/debug/xtask", "check", action, "--base", base],
                        cwd=root,
                        env={k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")},
                    )
                    self.assertEqual(json.loads(output), list(checks.select(paths)), paths)

            git("init", "-q")
            git("commit", "-qm", "empty", "--allow-empty")
            compare("HEAD")
            compare("missing")
            for name in ("fabric/old.sql", "engines/tools/sp1_test.py", "docs/new path"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
                compare("HEAD")
                git("add", ".")
                git("commit", "-qm", "add")
                compare("HEAD^")
                git("mv", name, "README.md")
                git("commit", "-qm", "rename")
                compare("HEAD^")
                git("rm", "-q", "README.md")
                git("commit", "-qm", "delete")
                compare("HEAD^")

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
            settings = root / ".codex/agents/pstack-poteto-agent.toml"
            settings.parent.mkdir(parents=True)
            settings.touch()
            paths = checks.changed_paths(root, base, worktree=True)
            self.assertEqual(set(paths), {"fabric/old.sql", "README.md", "ml/new.py"})
            self.assertEqual(
                set(checks.select(paths)), {"entrypoint", "fabric", "ml", "platform"}
            )
            for name in (".codex/other.py", ".codex/agents/extra.toml"):
                path = root / name
                path.touch()
                self.assertEqual(
                    checks.select(checks.changed_paths(root, base, worktree=True)),
                    checks.ALL,
                )
                path.unlink()
            git("add", ".codex")
            self.assertIn(
                settings.relative_to(root).as_posix(),
                checks.changed_paths(root, base, worktree=True),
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


class FullGateTests(unittest.TestCase):
    def invoke(self, *args, fail=None):
        root = checks.ROOT
        calls = []

        def record(command, *, cwd, check, **kwargs):
            self.assertTrue(check)
            row = (Path(cwd).name, *command)
            if row[0] == "platform":
                env = kwargs["env"]
                self.assertEqual(env["KRYVOLA_M1_SEPARATE_JOB"], "1")
                self.assertNotIn("KRYVOLA_M1_DISCLOSURE_GROUP", env)
                self.assertNotIn("KRYVOLA_M1_RECOVERY_CASE", env)
            calls.append(row)
            if fail and fail in row:
                raise subprocess.CalledProcessError(17, command)

        with (
            patch.dict(
                os.environ,
                KRYVOLA_M1_DISCLOSURE_GROUP="partial",
                KRYVOLA_M1_RECOVERY_CASE="partial",
            ),
            patch("builtins.print"),
            patch.object(sys, "argv", ["kryvola", "check", *args]),
            patch("shutil.which", return_value=None),
            patch("subprocess.run", side_effect=record),
            self.assertRaises(SystemExit) as result,
        ):
            runpy.run_path(str(root / "tools/checkout.py"), run_name="__main__")
        self.assertEqual(result.exception.code, 17 if fail else 0)
        return calls

    def test_all_restores_full_commands_once(self):
        calls = self.invoke("--all")
        self.assertEqual(len(calls), len(set(calls)))
        self.assertEqual(
            [row[2] for row in calls if row[0] == "spec"],
            ["check", "inspect", "check:canonical", "native:check"],
        )
        self.assertEqual(
            [row[-1] for row in calls if row[-2] == "native"],
            [
                "foundation",
                "owner",
                "tfhe",
                "fake-evaluator",
                "cpu-evaluator",
                "owner-fixture",
                "native-reproduction",
            ],
        )
        self.assertEqual(
            [row[-2:] for row in calls if "sp1-local" in row], [("proof", "sp1-local")]
        )
        for component in ("fabric", "ml", "platform"):
            runs = [r for r in calls if r[0] == component and "tools/verify.py" in r]
            self.assertEqual([r[-1] for r in runs], ["full"])
            self.assertEqual("--extra" in runs[0], component != "ml")
        for tool in ("install_temporal", "install_spire", "install_release"):
            self.assertTrue(
                any(f"tools/{tool}.py" in r and r[0] == "fabric" for r in calls)
            )

    def test_proof_shards_share_the_pinned_guest(self):
        workflow = (checks.ROOT / ".github/workflows/check.yml").read_text()
        self.assertIn("xtask -- proof sp1-guests", workflow)
        self.assertIn('xtask -- proof "$SP1_STAGE" "$GUEST_MANIFEST_SHA256"', workflow)
        self.assertIn("stage: [sp1-measurements, sp1-qualification]", workflow)
        self.assertIn("artifact-ids: ${{ needs.sp1-build.outputs.artifact_id }}", workflow)
        self.assertIn("GUEST_MANIFEST_SHA256: ${{ needs.sp1-build.outputs.manifest_sha256 }}", workflow)

    def test_native_gate_parity(self):
        baseline = runpy.run_path(str(checks.ROOT / "engines/tools/ci.py"))
        for stage, rows in baseline["COMMANDS"].items():
            result = subprocess.check_output(
                ["cargo", "run", "--quiet", "--locked", "-p", "xtask", "--", "native", "plan", stage],
                cwd=checks.ROOT,
            )
            expected = [
                ["python" if arg == baseline["PYTHON"] else arg for arg in row]
                for row in rows
            ]
            self.assertEqual(json.loads(result), expected)
        calls = self.invoke("--gate", "engines-owner-fixture", fail="native")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][-2:], ("native", "owner-fixture"))

    def test_gate_is_selectable_and_stops_on_failure(self):
        calls = self.invoke("--gate", "ml-full", fail="tools/verify.py")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][-2:], ("tools/verify.py", "full"))
        self.assertEqual(
            self.invoke("--all", fail="check:canonical")[-1][-1], "check:canonical"
        )

    def test_platform_live_suites_have_prerequisites_and_full_case_sets(self):
        for gate, expected in {
            "platform-m1": ["live_m1_identity.py", "live_m1_inference.py"],
            "platform-recovery": ["live_m1_recovery.py"],
            "platform-disclosure": [
                "live_m1_disclosure.py",
                "live_m1_disclosure_followups.py",
            ],
            "platform-worker-isolation": ["tools/m1_isolation_cluster.py"],
        }.items():
            with self.subTest(gate=gate):
                calls = self.invoke("--gate", gate)
                self.assertEqual(calls[0][-1], "tools/install_release.py")
                self.assertEqual(calls[1][-2:], ("tools/m1.py", "install"))
                for target in expected:
                    self.assertEqual(sum(target in row for row in calls), 1)

    def test_fast_check_does_not_run_full_gate(self):
        self.assertEqual(
            [row[-2:] for row in self.invoke("ml")],
            [("tools/verify.py", "fast")],
        )


class HostedInventoryTests(unittest.TestCase):
    def invoke(self, *args, **env):
        return subprocess.run(
            [sys.executable, "tools/checks.py", *args],
            cwd=checks.ROOT,
            check=False,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "GITHUB_OUTPUT": "",
                "GITHUB_RUN_ID": "123",
                "GITHUB_RUN_ATTEMPT": "2",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                **env,
            },
        )

    def test_manual_inventory_cannot_be_narrowed_by_base(self):
        plan = self.invoke("plan", "--base", "HEAD")
        self.assertEqual(plan.returncode, 0, plan.stderr)
        self.assertEqual(
            json.loads(plan.stdout), ["entrypoint", *checks.FULL_GATES, *checks.SP1]
        )

    def test_full_summary_rejects_incomplete_or_foreign_evidence(self):
        expected = ["entrypoint", *checks.FULL_GATES, *checks.SP1]
        jobs = {
            name: {"result": "success"}
            for name in ("plan", "checks", "sp1-build", "sp1-host", "installed")
        }
        with tempfile.TemporaryDirectory() as folder:
            for name in expected:
                report = self.invoke("report", name, folder)
                self.assertEqual(report.returncode, 0, report.stderr)

            def verify(names=expected):
                return self.invoke(
                    "verify",
                    folder,
                    EXPECTED_CHECKS=json.dumps(names),
                    NEEDS_JSON=json.dumps(jobs),
                )

            good = verify()
            self.assertEqual(good.returncode, 0, good.stderr)
            for failure in ("cancelled", "failure", "skipped"):
                jobs["installed"]["result"] = failure
                self.assertNotEqual(verify().returncode, 0)
                jobs["installed"]["result"] = "success"
                jobs["checks"]["result"] = failure
                self.assertNotEqual(verify().returncode, 0)
            jobs["checks"]["result"] = "success"
            target = Path(folder) / "ml-full.json"
            saved = json.loads(target.read_text())
            for key, wrong in (
                ("source", "b" * 40),
                ("attempt", "1"),
                ("run_id", "124"),
            ):
                target.write_text(json.dumps(saved | {key: wrong}))
                self.assertNotEqual(verify().returncode, 0)
            target.unlink()
            self.assertNotEqual(verify().returncode, 0)
            self.assertNotEqual(
                verify([n for n in expected if n != "ml-full"]).returncode, 0
            )


class ProductWorkspaceTests(unittest.TestCase):
    def test_workspace_gates(self):
        for args in (
            ("fmt", "--all", "--", "--check"),
            (
                "clippy",
                "--locked",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ),
            ("test", "--locked", "--workspace"),
        ):
            subprocess.run(["cargo", *args], cwd=checks.ROOT, check=True, timeout=600)

    def test_worker_containment_always_checks_the_evaluator_and_platform(self):
        for path in (
            "crates/worker/src/main.rs",
            "deploy/local/kryvola-worker@.service",
            ".github/workflows/worker.yml",
        ):
            self.assertEqual(
                checks.select([path]), ("entrypoint", "engines", "platform")
            )

    def test_daemon_runs_with_control_and_platform(self):
        self.assertEqual(
            checks.select(["crates/daemon/src/peer.rs"]),
            ("entrypoint", "fabric", "platform"),
        )

    def test_sdk_runs_all_reference_components(self):
        sdk = "crates/sdk/src/lib.rs"
        self.assertEqual(checks.select([sdk]), checks.CORE)
        self.assertEqual(checks.select([sdk, "engines/Cargo.lock"]), checks.ALL)

    def test_owner_runs_with_native_and_custody_references(self):
        self.assertEqual(
            checks.select(["crates/owner/src/main.rs"]),
            ("entrypoint", "engines", "fabric", "platform"),
        )

    def test_fixed_plan_runs_with_its_references(self):
        self.assertEqual(
            checks.select(["crates/plan/src/lib.rs"]),
            ("entrypoint", "spec", "ml", "platform"),
        )

    def test_oracle_runs_with_spec(self):
        self.assertEqual(
            checks.select(["crates/oracle/src/lib.rs"]), ("entrypoint", "spec")
        )

    def test_protocol_runs_with_spec(self):
        self.assertEqual(
            checks.select(["crates/protocol/src/lib.rs"]), ("entrypoint", "spec")
        )

    def test_product_inputs_run_entrypoint(self):
        for path in ("Cargo.toml", "Cargo.lock", "crates/xtask/src/main.rs"):
            self.assertEqual(checks.select([path]), ("entrypoint",))
