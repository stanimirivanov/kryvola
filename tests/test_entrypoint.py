import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class EntrypointTests(unittest.TestCase):
    def invoke(self, *args, fail="", expected=0, unsupported=False):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            for name in ("pnpm", "uv", "uvx", "cargo"):
                script = path / name
                script.write_text(
                    "#!/bin/sh\n"
                    'if [ "$*" = --version ]; then echo "uv 0.12.5"; exit; fi\n'
                    'printf "%s %s %s\\n" "${PWD##*/}" "${0##*/}" "$*" >> "$CALLS"\n'
                    'test "${PWD##*/}" != "$FAIL_COMPONENT"\n'
                )
                script.chmod(0o755)
            if unsupported:
                host = path / "uname"
                host.write_text("#!/bin/sh\necho unsupported\n")
                host.chmod(0o755)
            calls = path / "calls"
            result = subprocess.run(
                [ROOT / "kryvola", *args],
                cwd=path,
                env={
                    **os.environ,
                    "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                    "CALLS": str(calls),
                    "FAIL_COMPONENT": fail,
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, expected, result.stderr)
            return calls.read_text().splitlines() if calls.exists() else []

    def test_local_default_never_falls_back(self):
        for command, args in [
            (["setup"], "dev setup"),
            (["contracts"], "contracts --write"),
            (["candidate", "dst", "1000"], "package dst 1000"),
            (["dev", "infer", "dst", "pin"], "dev infer dst pin"),
        ]:
            for fail in ("", ROOT.name):
                self.assertEqual(
                    self.invoke(*command, fail=fail, expected=int(bool(fail))),
                    [f"{ROOT.name} cargo run --locked -q -p xtask -- {args}"],
                )
        self.assertEqual(self.invoke("setup", unsupported=True, expected=1), [])
        self.assertEqual(self.invoke("dev", "infer", "--warm", expected=2), [])

    def test_setup_resolves_workdirs_and_conformance_extras(self):
        self.assertEqual(
            self.invoke("setup", "spec", "fabric", "platform"),
            [
                "spec pnpm install --frozen-lockfile",
                "fabric uv sync --locked --extra conformance",
                "platform uv sync --locked --extra conformance",
            ],
        )

    def test_check_runs_spec_full_and_selected_python_fast(self):
        self.assertEqual(
            self.invoke("check", "spec", "ml"),
            ["spec pnpm check", "ml uv run --locked python tools/verify.py fast"],
        )

    def test_failed_check_stops_following_commands(self):
        self.assertEqual(
            self.invoke("check", "fabric", "platform", fail="fabric", expected=1),
            ["fabric uv run --locked --extra conformance python tools/verify.py fast"],
        )


if __name__ == "__main__":
    unittest.main()
