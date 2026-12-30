"""Replay published fixtures with their original Platform lock and harness."""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = "cf7a6979c8be008bf46a9bab9f37a4f529e3ba1c"
REPORT = Path("evidence/m1-supported-envelope.json")


def integration(fixture):
    for item in (".tools/cosign", "build/release-conformance/spec-evidence.json"):
        (fixture / item).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / item, fixture / item)
    assets = "build/workflow-assets"
    shutil.copytree(ROOT / assets, fixture / assets)
    env = os.environ.copy()
    for name in ("VIRTUAL_ENV", "UV_PROJECT_ENVIRONMENT", "PYTHONPATH", "GH_TOKEN"):
        env.pop(name, None)
    subprocess.run(
        ["uv", "run", "--locked", "--extra", "conformance", "python", "tools/integration.py", "ci"],
        cwd=fixture,
        env=env,
        check=True,
    )


def replay(*, m0=False):
    # The historical validator compares both the harness files and git show HEAD.
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as folder:
        fixture = Path(folder) / "reference"
        subprocess.run(
            ["git", "worktree", "add", "--detach", fixture, REFERENCE], cwd=ROOT, check=True
        )
        try:
            if m0:
                integration(fixture)
                return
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--m0", action="store_true")
    replay(m0=parser.parse_args().m0)
