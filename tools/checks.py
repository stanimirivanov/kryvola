"""Select checkout gates and verify that every selected job tested the expected revision."""

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPONENTS = ("spec", "engines", "fabric", "ml", "platform")
CORE = ("entrypoint", *COMPONENTS)
SP1 = ("sp1-build", "sp1-measurements", "sp1-qualification")
ALL = (*CORE, *SP1)
# Component-relative arguments to pnpm (Spec) or locked Python (other roles).
# Keep expensive checkout verification independent of affected fast checks.
FULL_GATES = {
    "spec-full": (("check",), ("inspect",)),
    "spec-canonical": (("check:canonical",),),
    "spec-native": (("native:check",),),
    **{
        f"engines-{stage}": (("tools/ci.py", stage),)
        for stage in ("foundation", "owner", "tfhe")
    },
    **{
        f"engines-{role}": (("tools/ci.py", "qualification", "--role", role),)
        for role in ("fake-evaluator", "cpu-evaluator", "owner-fixture")
    },
    "engines-native-reproduction": (("tools/ci.py", "native-reproduction"),),
    "fabric-full": (
        ("tools/install_temporal.py",),
        ("tools/install_release.py",),
        ("tools/install_spire.py",),
        ("tools/verify.py", "full"),
        ("-m", "kryvola_fabric"),
    ),
    "ml-full": (("tools/verify.py", "full"), ("-m", "kryvola_ml")),
    "platform-full": (
        ("tools/install_cosign.py",),
        ("tools/release_conformance.py", "fetch"),
        ("tools/workflow_assets.py", "install"),
        ("tools/verify.py", "full"),
        ("-m", "kryvola_platform", "config/foundation.json"),
    ),
    # Published M1 reference checks. Same-checkout candidate admission remains
    # a separate workflow with its own inputs and qualification report.
    "platform-m1": (
        ("tools/replay_reference.py",),
        (
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "live_m1_identity.py",
            "-v",
        ),
        ("tools/m1.py", "ci"),
        (
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "live_m1_inference.py",
            "-v",
        ),
        (
            "-m",
            "tools.m1_envelope",
            "measure",
            "build/m1-supported-envelope.json",
            "--pairs",
            "1",
        ),
        ("tools/m1_isolation_local.py",),
    ),
    "platform-cluster": (("tools/m1_cluster.py", "ci"),),
    "platform-worker-isolation": (
        ("tools/m1_live_infra.py",),
        ("tools/m1_isolation_cluster.py",),
    ),
    "platform-recovery": (
        (
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "live_m1_recovery.py",
            "-v",
        ),
    ),
    "platform-disclosure": (
        ("tools/m1_disclosure.py", "install"),
        (
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "live_m1_disclosure.py",
            "-v",
        ),
        (
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "live_m1_disclosure_followups.py",
            "-v",
        ),
    ),
}
FULL = ("entrypoint", *FULL_GATES, *SP1)
REPORT_NAMES = tuple(dict.fromkeys((*ALL, *FULL_GATES)))
DEPENDENTS = {
    "engines": {"engines", "platform"},
    "fabric": {"fabric", "platform"},
    "ml": {"ml", "platform"},
    "platform": {"platform"},
}
PROOF_INPUTS = (
    ".github/workflows/check.yml",
    "engines/.github/workflows/",
    "engines/experiments/sp1/",
    "engines/config/dependency-evidence/sp1-sdk/",
    "engines/config/dependency-policy.json",
    "engines/docs/sp1-relation.md",
    "engines/tools/sp1_",
    "engines/tools/proof_modes.py",
    "engines/tools/ci.py",
    "engines/tools/dependency_policy.py",
    "engines/tools/qualification.py",
    "engines/tools/qualify_release.py",
    "engines/tools/release.py",
    "engines/tests/test_sp1_",
    "engines/rust-toolchain.toml",
    "engines/Cargo.lock",
    "engines/Cargo.toml",
    "engines/uv.lock",
    "engines/pyproject.toml",
    "engines/.python-version",
)


M1_INSTALL = (("tools/install_release.py",), ("tools/m1.py", "install"))
CLUSTER_INSTALL = (("tools/m1_cluster.py", "install"),)
PREREQUISITES = {
    "platform-m1": M1_INSTALL,
    "platform-cluster": CLUSTER_INSTALL,
    "platform-worker-isolation": M1_INSTALL + CLUSTER_INSTALL,
    "platform-recovery": M1_INSTALL,
    "platform-disclosure": M1_INSTALL,
}


def select(paths):
    if paths is None:
        return ALL
    jobs = {"entrypoint"}
    for path in paths:
        component = path.partition("/")[0]
        if path.startswith(PROOF_INPUTS):
            jobs.update((*SP1, "engines"))
        if (
            path.startswith(("crates/worker/", "deploy/local/"))
            or path == ".github/workflows/worker.yml"
        ):
            jobs.update(DEPENDENTS["engines"])
            continue
        if path.startswith("crates/daemon/"):
            jobs.update(DEPENDENTS["fabric"])
            continue
        if path.startswith("crates/sdk/"):
            jobs.update(CORE)
            continue
        if path.startswith("crates/owner/"):
            jobs.update({*DEPENDENTS["engines"], *DEPENDENTS["fabric"]})
            continue
        if path.startswith("crates/plan/"):
            jobs.update({"spec", *DEPENDENTS["ml"]})
            continue
        if path.startswith(("crates/protocol/", "crates/oracle/")):
            jobs.add("spec")
            continue
        if path in {"Cargo.toml", "Cargo.lock"} or path.startswith("crates/xtask/"):
            continue
        if path == "README.md" or (
            path.startswith("docs/migration/") and path.endswith(".md")
        ):
            continue
        if path.startswith(
            (
                "engines/experiments/sp1/",
                "engines/tools/sp1_",
                "engines/tests/test_sp1_",
            )
        ):
            continue
        if component in DEPENDENTS:
            jobs.update(DEPENDENTS[component])
        elif component in {"spec", "tools", "tests"} or path in {
            "kryvola",
            "AGENTS.md",
            ".github/workflows/check.yml",
        }:
            jobs.update(CORE)
        else:
            return ALL
    return tuple(job for job in ALL if job in jobs)


def git(root, *args):
    return subprocess.check_output(
        ["git", *args], cwd=root, stderr=subprocess.DEVNULL, timeout=30
    )


LOCAL_SETTINGS = {
    b".codex/agents/pstack-poteto-agent.toml",
    b".codex/agents/pstack-comment-sicko.toml",
    b".codex/pstack-for-codex-agent-receipt.json",
}


def changed_paths(root, base, *, worktree=False):
    if not base:
        return None
    try:
        base = (
            git(root, "rev-parse", "--verify", "--end-of-options", base + "^{commit}")
            .decode()
            .strip()
        )
        common = git(root, "merge-base", base, "HEAD").decode().strip()
        if not worktree and common != base:
            return None
        raw = git(
            root,
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            common,
            *([] if worktree else ["HEAD"]),
            "--",
        )
        if worktree:
            others = git(root, "ls-files", "--others", "--exclude-standard", "-z")
            raw += b"\0".join(p for p in others.split(b"\0") if p not in LOCAL_SETTINGS)
    except (OSError, subprocess.SubprocessError):
        return None
    return tuple(os.fsdecode(path) for path in raw.split(b"\0") if path)


def result(name, source):
    if name not in REPORT_NAMES or not re.fullmatch("[0-9a-f]{40}", source):
        raise ValueError("Invalid checkout check identity")
    return {
        "job": name,
        "source": source,
        "result": "success",
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
    }


def verify(folder, expected, source, jobs, required):
    if not required <= jobs.keys() or any(
        value["result"] != ("success" if name in required else "skipped")
        for name, value in jobs.items()
    ):
        raise ValueError("Required GitHub jobs did not succeed")
    if "entrypoint" not in expected or len(set(expected)) != len(expected):
        raise ValueError("Invalid checkout check inventory")
    if {path.name for path in folder.iterdir()} != {
        f"{name}.json" for name in expected
    }:
        raise ValueError("Missing or unexpected check reports")
    for name in expected:
        wanted = result(name, source)
        path = folder / f"{name}.json"
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024:
            raise ValueError(f"Invalid check report for {name}")
        if json.loads(path.read_bytes()) != wanted:
            raise ValueError(f"Failed or stale check report for {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="action", required=True)
    plan = subcommands.add_parser("plan")
    plan.add_argument("--base")
    report = subcommands.add_parser("report")
    report.add_argument("name", choices=REPORT_NAMES)
    report.add_argument("folder", type=Path)
    summary = subcommands.add_parser("verify")
    summary.add_argument("folder", type=Path)
    args = parser.parse_args()
    source = git(ROOT, "rev-parse", "HEAD").decode().strip()
    if source != os.environ.get("GITHUB_SHA", source):
        raise ValueError("Check checkout differs from the event revision")
    full = os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
    if args.action == "plan":
        jobs = FULL if full else select(changed_paths(ROOT, args.base))
        proof = bool(set(jobs) & set(SP1))
        components = [name for name in jobs if name not in SP1]
        output = {
            "components": json.dumps(components),
            "proof": json.dumps(proof),
            "expected": json.dumps(jobs),
        }
        if path := os.environ.get("GITHUB_OUTPUT"):
            with Path(path).open("a") as stream:
                stream.writelines(f"{name}={value}\n" for name, value in output.items())
        print(json.dumps(jobs))
    elif args.action == "report":
        args.folder.mkdir(parents=True, exist_ok=True)
        (args.folder / f"{args.name}.json").write_text(
            json.dumps(result(args.name, source))
        )
    else:
        expected = json.loads(os.environ["EXPECTED_CHECKS"])
        if full and expected != list(FULL):
            raise ValueError("Incomplete full checkout inventory")
        jobs = json.loads(os.environ["NEEDS_JSON"])
        required = {"plan", "checks"}
        if set(expected) & set(SP1):
            if not set(SP1) <= set(expected):
                raise ValueError("Incomplete SP1 gate inventory")
            required.update(("sp1-build", "sp1-host"))
        if set(jobs) != {"plan", "checks", "sp1-build", "sp1-host"}:
            raise ValueError("Invalid GitHub job inventory")
        verify(args.folder, expected, source, jobs, required)
        print(f"Verified {', '.join(expected)} at {source}")


if __name__ == "__main__":
    main()
