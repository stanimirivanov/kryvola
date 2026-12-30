"""Run real encrypted inference from a same-checkout development candidate."""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import m1, m1_candidate
from . import m1_inference as inference
from .m1_campaign import processes

# Only source-like additions under build inputs may enter the disposable repository.
ROLES = {"engines", "fabric", "ml", "platform", "spec", "tools"}
EXTENSIONS = {
    ".py",
    ".pyi",
    ".rs",
    ".toml",
    ".lock",
    ".json",
    ".sql",
    ".ts",
    ".proto",
    ".yaml",
    ".yml",
    ".sh",
    ".Dockerfile",
    ".wit",
}


def digest(destination=None, *, source=None):
    root = source or m1_candidate.ROOT

    def names(*args):
        raw = subprocess.check_output(["git", "ls-files", "-z", *args], cwd=root, timeout=30)
        return {Path(os.fsdecode(path)) for path in raw.split(b"\0") if path}

    tracked = names("--cached")
    additions = names("--others", "--exclude-standard")
    files = []
    for path in sorted(tracked | additions):
        if path.parts[0] not in ROLES and str(path) not in {".gitignore", "kryvola"}:
            continue
        if path not in tracked and path.suffix not in EXTENSIONS:
            continue
        item = root / path
        m1_candidate.require(item.resolve() == item, "unsafe source path")
        if not item.exists():
            continue
        m1_candidate.require(item.is_file(), "unsafe source type")
        if destination is not None:
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(item, target)
            item = target
        files.append((str(path), bool(item.stat().st_mode & 0o100), m1_candidate.sha(item)))
    return hashlib.sha256(json.dumps(files, separators=(",", ":")).encode()).hexdigest()


def snapshot(root):
    working = digest(root)

    # The existing packagers require a clean Git tree and enumerate tracked files.
    # Use deterministic local metadata and no refs or objects from the caller.
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, timeout=30, text=True).strip()

    git("init", "-q")
    (root / ".git/m1-development").touch()
    git("add", "-f", ".")
    env = os.environ | {
        "GIT_AUTHOR_DATE": "2001-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2001-01-01T00:00:00Z",
    }
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Local",
            "-c",
            "user.email=dev@localhost",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "Development snapshot " + working,
        ],
        cwd=root,
        env=env,
        check=True,
        timeout=30,
    )
    return {
        "source": git("rev-parse", "HEAD"),
        "tree": git("rev-parse", "HEAD^{tree}"),
        "inputs": {name: m1_candidate.sha(root / name) for name in m1_candidate.INPUTS},
        "working_sha256": working,
        "admission_eligible": False,
    }


def run(*, warm):
    parent = m1_candidate.OUTPUT.parent
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dev-", dir=parent) as tmp:
        root = Path(tmp)
        inputs = snapshot(root)
        folder = m1_candidate.build(inputs, root=root)
        m1_candidate.require(
            digest(source=root) == inputs["working_sha256"] == digest(),
            "inputs changed during build",
        )
    result = infer(folder, warm=warm, development=inputs)
    m1_candidate.require(digest() == inputs["working_sha256"], "inputs changed during inference")
    return result | {"admission_eligible": False, "working_sha256": inputs["working_sha256"]}


def infer(candidate, *, warm=False, development=None):
    stack = m1.Stack(
        "kryvola-m1-" + secrets.token_hex(6), candidate=candidate, development=development
    )
    try:
        stack.start()
        startup = stack.verify()
        services = processes(stack) if warm else None
        first = inference.qualify(stack=stack, request_id=secrets.token_hex(8))
        requests = [first]
        if warm:
            inference.require(processes(stack) == services, "M1_LOCAL_SERVICE_RESTARTED")
            second = inference.qualify(stack=stack, request_id=secrets.token_hex(8))
            inference.require(processes(stack) == services, "M1_LOCAL_SERVICE_RESTARTED")
            inference.require(
                all(value != second["execution"][key] for key, value in first["execution"].items()),
                "M1_LOCAL_REQUEST_REUSED",
            )
            requests.append(second)
    finally:
        stack.close()
    return {
        "startup": startup,
        "requests": requests,
        "distribution": "DENY",
        "production_ready": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warm", action="store_true", help="repeat on the same services")
    args = parser.parse_args()
    print(json.dumps(run(warm=args.warm), sort_keys=True))


if __name__ == "__main__":
    main()
