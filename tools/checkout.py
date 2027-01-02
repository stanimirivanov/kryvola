#!/usr/bin/env python3
"""Run existing Kryvola component tools from any working directory."""

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from tools import checks

ROOT = Path(__file__).resolve().parents[1]
COMPONENTS = checks.COMPONENTS
WHEEL_COMPONENTS = ("fabric", "ml")
UV_VERSION = "0.12.5"


def uv_command():
    if shutil.which("uv"):
        version = subprocess.check_output(["uv", "--version"], text=True).split()
        if version[:2] == ["uv", UV_VERSION]:
            return ["uv"]
    return ["uvx", "--from", f"uv=={UV_VERSION}", "uv"]


def run(action, component):
    if component == "spec":
        command = (
            ["pnpm", "install", "--frozen-lockfile"] if action == "setup" else ["pnpm", "check"]
        )
    else:
        extras = ["--extra", "conformance"] if component in {"fabric", "platform"} else []
        if action == "setup":
            operation = ["sync", "--locked", *extras]
        else:
            operation = [
                "run",
                "--locked",
                *extras,
                "python",
                "tools/verify.py",
                "fast",
            ]
        command = [*uv_command(), *operation]
    print(f"{component} > {shlex.join(command)}", flush=True)
    subprocess.run(command, cwd=ROOT / component, check=True)


def check_wheel(component):
    root = ROOT / component
    uv = uv_command()
    extras = ["--extra", "conformance"] if component == "fabric" else []
    with TemporaryDirectory(prefix="kryvola-wheel-") as stage:
        subprocess.run(
            [*uv, "build", "--no-build-isolation", "--wheel", "--out-dir", stage],
            cwd=root,
            check=True,
        )
        (wheel,) = Path(stage).glob("*.whl")
        subprocess.run(
            [
                *uv,
                "run",
                "--locked",
                *extras,
                "python",
                "tools/check_wheel.py",
                "--wheel",
                wheel,
            ],
            cwd=root,
            check=True,
        )


def run_gate(name, installed):
    component = name.partition("-")[0]
    env = os.environ.copy()
    if component == "spec":
        prefix = ["pnpm"]
    elif component == "engines":
        prefix = [
            *uv_command(), "run", "--locked", "cargo", "run", "--quiet",
            "--locked", "--manifest-path", "../Cargo.toml", "-p", "xtask", "--",
        ]
    else:
        prefix = [*uv_command(), "run", "--locked"]
        if component in {"fabric", "platform"}:
            prefix.extend(["--extra", "conformance"])
        prefix.append("python")
    if component == "platform":
        # Run the live suites separately, always with their complete case set.
        env["KRYVOLA_M1_SEPARATE_JOB"] = "1"
        for suite in ("RECOVERY", "DISCLOSURE"):
            for selector in ("CASE", "GROUP"):
                env.pop(f"KRYVOLA_M1_{suite}_{selector}", None)
    for args in checks.PREREQUISITES.get(name, ()):
        if args not in installed:
            subprocess.run([*prefix, *args], cwd=ROOT / component, env=env, check=True)
            installed.add(args)
    for args in checks.FULL_GATES[name]:
        command = [*prefix, *args]
        print(f"{name} > {shlex.join(command)}", flush=True)
        subprocess.run(command, cwd=ROOT / component, env=env, check=True)


def check_checkout(jobs):
    if "entrypoint" in jobs:
        subprocess.run(["git", "diff", "--check", "HEAD"], cwd=ROOT, check=True)
        subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
            cwd=ROOT,
            check=True,
        )
    for component in COMPONENTS:
        if component in jobs:
            run("check", component)
    if set(jobs) & set(checks.SP1):
        subprocess.run(
            [
                *uv_command(), "run", "--locked", "cargo", "run", "--locked",
                "--manifest-path", "../Cargo.toml", "-p", "xtask", "--", "proof", "sp1-local",
            ],
            cwd=ROOT / "engines",
            check=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=("setup", "check", "wheels", "candidate")
    )
    parser.add_argument("components", metavar="COMPONENT", nargs="*", help=", ".join(COMPONENTS))
    parser.add_argument("--gate", choices=checks.FULL_GATES, help="run one full checkout gate")
    parser.add_argument("--all", action="store_true", help="run all checkout gates, including SP1")
    parser.add_argument(
        "--base", metavar="REVISION", help="compare check inputs with this revision"
    )
    args = parser.parse_args()
    if args.gate and (args.action != "check" or args.components or args.all or args.base):
        parser.error("--gate requires check without components, --base or --all")
    if (args.all or args.base) and (args.action != "check" or args.components):
        parser.error("--all and --base apply to check without component arguments")
    if args.all and args.base:
        parser.error("--all and --base are mutually exclusive")
    available = WHEEL_COMPONENTS if args.action == "wheels" else COMPONENTS
    components = tuple(dict.fromkeys(args.components)) or available
    unknown = set(components) - set(available)
    if unknown:
        parser.error(f"unknown component: {', '.join(sorted(unknown))}")
    try:
        if args.action == "check" and not args.components:
            if args.gate:
                run_gate(args.gate, set())
                return 0
            if args.all:
                check_checkout(("entrypoint",))
                installed = set()
                for name in checks.FULL_GATES:
                    run_gate(name, installed)
                check_checkout(checks.SP1)
                return 0
            selected = json.loads(
                subprocess.check_output(
                    checks.command("local", "--base", args.base or "origin/main"), cwd=ROOT
                )
            )
            print("Checks: " + ", ".join(selected), flush=True)
            check_checkout(selected)
            return 0
        if args.action == "candidate":
            if args.components:
                parser.error("candidate builds the complete M1 package set")
            subprocess.run(
                [
                    *uv_command(),
                    "run",
                    "--locked",
                    "--extra",
                    "conformance",
                    "python",
                    "tools/m1_candidate.py",
                    "build",
                ],
                cwd=ROOT / "platform",
                check=True,
            )
            return 0
        for component in components:
            if args.action == "wheels":
                check_wheel(component)
            else:
                run(args.action, component)
    except subprocess.CalledProcessError as error:
        return error.returncode if error.returncode > 0 else 128 - error.returncode
    except FileNotFoundError as error:
        print(f"Required tool unavailable: {error.filename}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
