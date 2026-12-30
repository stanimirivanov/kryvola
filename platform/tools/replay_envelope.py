"""Check the frozen envelope against its original committed Platform harness."""

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = "cf7a6979c8be008bf46a9bab9f37a4f529e3ba1c"
REPORT = Path("evidence/m1-supported-envelope.json")


def replay():
    # The historical validator compares both the harness files and git show HEAD.
    with tempfile.TemporaryDirectory() as folder:
        fixture = Path(folder) / "reference"
        subprocess.run(
            ["git", "worktree", "add", "--detach", fixture, REFERENCE], cwd=ROOT, check=True
        )
        try:
            if (fixture / REPORT).read_bytes() != (ROOT / REPORT).read_bytes():
                raise ValueError("HISTORICAL_ENVELOPE_CHANGED")
            subprocess.run(
                [sys.executable, "-B", "-m", "tools.m1_envelope", "check", REPORT],
                cwd=fixture,
                check=True,
            )
        finally:
            subprocess.run(["git", "worktree", "remove", fixture], cwd=ROOT, check=True)


if __name__ == "__main__":
    replay()
