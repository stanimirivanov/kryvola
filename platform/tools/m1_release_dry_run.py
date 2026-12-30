"""Qualify and select one coordinated M1 manifest without publishing packages."""

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

REPOSITORY = "stanimirivanov/kryvola"
REPOSITORY_ID = 1479863941
OWNER = "stanimirivanov"
OWNER_ID = 9111727
WORKFLOW = ".github/workflows/m1-release-dry-run.yml"
SCHEMA = "kryvola-m1-release-dry-run-v1"
ARCHIVE_LIMIT = 1 << 20
POLICY = {"distribution": "DENY", "production_ready": False}
DISPATCH_ORIGIN = {
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_REPOSITORY": REPOSITORY,
    "GITHUB_REPOSITORY_ID": str(REPOSITORY_ID),
    "GITHUB_ACTOR": OWNER,
    "GITHUB_ACTOR_ID": str(OWNER_ID),
    "GITHUB_TRIGGERING_ACTOR": OWNER,
    "GITHUB_WORKFLOW_REF": f"{REPOSITORY}/{WORKFLOW}@refs/heads/main",
}


def require(condition, reason):
    if not condition:
        raise ValueError(f"M1 release dry run: {reason}")


def check_dispatch(env):
    require(
        all(env.get(name) == value for name, value in DISPATCH_ORIGIN.items()), "dispatch origin"
    )


def publisher(run_id, attempt):
    return {"repository": REPOSITORY, "workflow": WORKFLOW, "run_id": run_id, "attempt": attempt}


def artifact_name(run_id, attempt):
    return f"m1-coordinated-{run_id}-{attempt}"


def check_run(run, run_id):
    expected = {
        "id": run_id,
        "path": WORKFLOW,
        "head_branch": "main",
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
    }
    require(
        all(run.get(key) == value for key, value in expected.items())
        and type(run.get("run_attempt")) is int
        and run["run_attempt"] > 0
        and re.fullmatch(r"[0-9a-f]{40}", run.get("head_sha", ""))
        and all(
            run[field]["id"] == OWNER_ID and run[field]["login"] == OWNER
            for field in ("actor", "triggering_actor")
        )
        and all(
            run[field]["id"] == REPOSITORY_ID and run[field]["full_name"] == REPOSITORY
            for field in ("repository", "head_repository")
        ),
        "run origin",
    )


def check_artifact(artifact, run):
    binding = {
        "id": run["id"],
        "repository_id": REPOSITORY_ID,
        "head_repository_id": REPOSITORY_ID,
        "head_branch": "main",
        "head_sha": run["head_sha"],
    }
    require(
        artifact.get("name") == artifact_name(run["id"], run["run_attempt"])
        and artifact.get("expired") is False
        and type(artifact.get("id")) is int
        and artifact["id"] > 0
        and type(artifact.get("size_in_bytes")) is int
        and 0 < artifact["size_in_bytes"] <= ARCHIVE_LIMIT
        and all(artifact["workflow_run"].get(key) == value for key, value in binding.items()),
        "artifact origin",
    )


def select(run, artifact, raw, run_id, manifest_sha256):
    check_run(run, run_id)
    check_artifact(artifact, run)
    require(
        len(raw) == artifact["size_in_bytes"]
        and artifact.get("digest") == "sha256:" + hashlib.sha256(raw).hexdigest(),
        "archive digest",
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(archive.namelist() == ["coordinated.json"], "archive inventory")
        require(archive.getinfo("coordinated.json").file_size <= ARCHIVE_LIMIT, "manifest size")
        manifest_bytes = archive.read("coordinated.json")
    require(hashlib.sha256(manifest_bytes).hexdigest() == manifest_sha256, "owner selection")
    manifest = json.loads(manifest_bytes)
    origin = publisher(run_id, run["run_attempt"])
    candidate = manifest["candidate"]
    require(
        manifest.get("schema_version") == SCHEMA
        and manifest.get("publisher") == origin
        and candidate.get("source") == run["head_sha"]
        and "working_sha256" not in candidate
        and "admission_eligible" not in candidate
        and all(
            value.get("distribution") == "DENY" and value.get("production_ready") is False
            for value in (manifest, candidate)
        ),
        "manifest identity or policy",
    )
    return origin | {
        "source": run["head_sha"],
        "artifact_id": artifact["id"],
        "manifest_sha256": manifest_sha256,
        **POLICY,
    }


def prepare(output):
    from . import m1_candidate as candidate
    from . import m1_dev, m1_qualify

    inputs = candidate.source_identity()
    folder = candidate.build(inputs)
    local = candidate.load(folder)
    evidence = m1_dev.infer(folder, warm=True)
    m1_qualify.validate_suite("inference", evidence, local)
    require(candidate.source_identity() == inputs, "source changed during qualification")
    record = candidate.verify(folder, inputs)
    require(candidate.sha(folder / "candidate.json") == local.manifest_sha256, "candidate changed")
    candidate.verified_image(record)
    output.mkdir(parents=True, exist_ok=True)
    manifest = output / "coordinated.json"
    m1_qualify.write(
        manifest,
        {
            "schema_version": SCHEMA,
            "publisher": publisher(
                int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"])
            ),
            "candidate": record,
            "candidate_manifest_sha256": local.manifest_sha256,
            "subjects": {
                role: candidate.read(folder / role / "manifest.json")["subjects"]
                for role in candidate.FORMATS
            },
            "profile": "CPU_TFHE_LOCAL_DEVELOPMENT",
            "toolchains": {
                "platform_python": sys.version.split()[0],
                "fabric_rustc": subprocess.check_output(
                    ["rustc", "--version"], cwd=candidate.ROOT / "fabric", text=True, timeout=30
                ).strip(),
                "uv": subprocess.check_output(["uv", "--version"], text=True, timeout=10).strip(),
            },
            "installed_inference": evidence,
            **POLICY,
        },
    )
    print(f"Manifest SHA-256 {candidate.sha(manifest)}")


def github(path):
    return subprocess.check_output(
        ["gh", "api", "--hostname", "github.com", f"repos/{REPOSITORY}/actions/{path}"],
        timeout=60,
    )


def select_from_github(run_id, manifest_sha256):
    require(run_id > 0 and re.fullmatch(r"[0-9a-f]{64}", manifest_sha256), "selection inputs")
    run = json.loads(github(f"runs/{run_id}"))
    check_run(run, run_id)
    name = artifact_name(run_id, run["run_attempt"])
    result = json.loads(github(f"runs/{run_id}/artifacts?name={name}"))
    require(result["total_count"] == 1, "prepare artifact inventory")
    (artifact,) = result["artifacts"]
    check_artifact(artifact, run)
    raw = github(f"artifacts/{artifact['id']}/zip")
    return select(run, artifact, raw, run_id, manifest_sha256)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="action", required=True)
    subcommands.add_parser("admit")
    subcommands.add_parser("prepare").add_argument("output", type=Path)
    approval = subcommands.add_parser("select")
    approval.add_argument("run_id", type=int)
    approval.add_argument("manifest_sha256")
    args = parser.parse_args()
    check_dispatch(os.environ)
    if args.action == "prepare":
        prepare(args.output)
    elif args.action == "select":
        selection = select_from_github(args.run_id, args.manifest_sha256)
        selection["selection_run_id"] = int(os.environ["GITHUB_RUN_ID"])
        selection["selected_by"] = OWNER
        print(json.dumps(selection, sort_keys=True))


if __name__ == "__main__":
    main()
