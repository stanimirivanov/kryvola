"""Build and validate a development candidate from the current clean checkout."""

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

if __package__:
    from .m1_assets import sha
    from .m1_images import image_config
else:
    from m1_assets import sha
    from m1_images import image_config

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "platform/build/m1-candidates"
NATIVE_BUILD = OUTPUT.parent / "m1-native-work"
ENGINE_BUILDER_TAG = "kryvola-cpu-engine:local"
FORMATS = {
    "engines": "engines-m1-v1",
    "fabric": "fabric-m1-publication-v1",
    "ml": "ml-publication-v1",
}
BUILDERS = {
    "engines": ("tools.m1_release", "prepare", ("tools/release.py", "install")),
    "fabric": ("tools.runtime_release", "build", ("tools/install_release.py",)),
    "ml": ("tools.release", "build", ("tools/install_release.py",)),
}
INPUTS = (
    "spec/generated/manifest.json",
    "spec/bindings/manifest.json",
    "engines/Cargo.lock",
    "engines/crates/owner-crypto/Cargo.lock",
    "engines/crates/cpu-evaluator/Cargo.lock",
    "engines/containers/Native-Build.Dockerfile",
    "fabric/Cargo.lock",
    "fabric/uv.lock",
    "ml/uv.lock",
    "platform/config/m1.lock.json",
)


@dataclass(frozen=True)
class LocalCandidate:
    source: str
    manifest_sha256: str
    components: dict[str, str]
    engine_config_sha256: str
    image: str
    spec_manifest_sha256: str

    def evidence(self):
        return {
            "source": self.source,
            "candidate_manifest_sha256": self.manifest_sha256,
            "component_manifests": self.components,
        }


def require(condition, reason):
    if not condition:
        raise ValueError(f"Local candidate {reason}")


def git(*args):
    return subprocess.check_output(["git", "-C", ROOT, *args], text=True, timeout=30).strip()


def source_identity():
    require(not (ROOT / ".git/m1-development").exists(), "development snapshot")
    require(not git("status", "--porcelain"), "requires a clean committed source tree")
    source = git("rev-parse", "HEAD")
    require(os.environ.get("GITHUB_SHA", source) == source, "source disagrees with GitHub")
    return {
        "source": source,
        "tree": git("rev-parse", "HEAD^{tree}"),
        "inputs": {name: sha(ROOT / name) for name in INPUTS},
    }


def read(path):
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= 1 << 20,
        f"metadata missing or invalid at {path.name}",
    )
    return json.loads(path.read_bytes())


def required_files(role, source):
    version = f"0.1.0.dev0+g{source}"
    if role == "engines":
        return {"cpu-runtime.tar", "image-subject.json", "contracts.tar", "provenance.json"}
    if role == "fabric":
        return {
            "projection.json",
            "provenance.json",
            f"runtime-{source}.tar",
            f"owner-{source}.tar",
            f"kryvola_fabric_ray-{version}-py3-none-any.whl",
            f"kryvola_fabric_workflow-{version}-py3-none-any.whl",
            "ray.Dockerfile",
            "ray.lock",
            "workflow.lock",
        }
    return {f"kryvola_ml-{version}-py3-none-any.whl", "uv.lock", "provenance.json"}


def check_installed(role, path, source):
    # Reuse the package owner's offline validator on every admission, including cache hits.
    # Run in the component directory so no sibling implementation enters Platform.
    module = BUILDERS[role][0]
    try:
        subprocess.run(
            [
                sys.executable,
                "-c",
                "import importlib, pathlib, sys; "
                "module = importlib.import_module(sys.argv[1]); "
                "module.validate(pathlib.Path(sys.argv[2]), sys.argv[3])",
                module,
                path.resolve(),
                source,
            ],
            cwd=ROOT / role,
            timeout=60,
            check=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Local candidate installed {role} package mismatch") from error


def projection(inputs):
    return {
        "schema_version": "kryvola-projection-v1",
        "contract_version": read(ROOT / "spec/generated/manifest.json")["contract_version"],
        "manifest_sha256": inputs["spec/generated/manifest.json"],
        "native_manifest_sha256": inputs["spec/bindings/manifest.json"],
    }


def compose(folder, inputs):
    source = inputs["source"]
    components = {}
    spec = projection(inputs["inputs"])
    for role, format_id in FORMATS.items():
        path = folder / role
        require(path.is_dir() and not path.is_symlink(), f"role {role} is missing")
        manifest = read(path / "manifest.json")
        require(manifest["schema_version"] == format_id, f"role {role} format mismatch")
        require(manifest["source"] == source, f"source mismatch for {role}")
        require(manifest["production_ready"] is False, f"role {role} production flag")
        require(manifest.get("spec") == spec, f"role {role} projection mismatch")
        subjects = manifest["subjects"]
        require(
            required_files(role, source) <= subjects.keys()
            and {p.name for p in path.iterdir()} == set(subjects) | {"manifest.json"},
            f"role {role} asset inventory mismatch",
        )
        if role == "engines":
            require(
                manifest["distribution"] == "DENY"
                and len([n for n in subjects if re.fullmatch(r"kryvola_owner-.+\.whl", n)]) == 1,
                "role engines must contain one owner wheel and deny distribution",
            )
        for name, digest in subjects.items():
            require(
                re.fullmatch(r"[a-zA-Z0-9_.+\-]+", name)
                and name not in {".", "..", "manifest.json"}
                and sha(path / name) == digest,
                f"subject mismatch for {role}/{name}",
            )
        check_installed(role, path, source)
        components[role] = sha(path / "manifest.json")
    engine = read(folder / "engines/image-subject.json")
    require(
        set(engine) == {"source", "cpu_sha256", "config_sha256"}
        and engine["source"] == source
        and re.fullmatch(r"[a-f0-9]{64}", engine["config_sha256"])
        and sha(folder / "engines/cpu-runtime.tar") == engine["cpu_sha256"],
        "engine source or configuration mismatch",
    )
    return {
        "schema_version": "kryvola-local-m1-v1",
        "distribution": "DENY",
        "production_ready": False,
        **inputs,
        "components": components,
        "spec": spec,
        "engine_config_sha256": engine["config_sha256"],
    }


def verify(folder, inputs=None):
    if inputs is None:
        inputs = source_identity()
    require(
        folder.is_dir()
        and not folder.is_symlink()
        and {p.name for p in folder.iterdir()} == set(FORMATS) | {"candidate.json"},
        "role inventory mismatch",
    )
    saved = read(folder / "candidate.json")
    require(saved.get("production_ready") is False, "production flag must be false")
    require(saved == compose(folder, inputs), "manifest source or digest mismatch")
    return saved


def engine_tag(source):
    require(re.fullmatch(r"[a-f0-9]{40}", source), "invalid image source")
    return f"kryvola-m1-candidate:{source}"


def verified_image(record):
    image = engine_tag(record["source"])
    require(image_config(image) == record["engine_config_sha256"], "local image mismatch")
    return image


def load(folder, *, development=None):
    record = verify(folder, development)
    return LocalCandidate(
        source=record["source"],
        manifest_sha256=sha(folder / "candidate.json"),
        components=record["components"],
        engine_config_sha256=record["engine_config_sha256"],
        image=verified_image(record),
        spec_manifest_sha256=record["inputs"]["spec/generated/manifest.json"],
    )


def run_builder(role, path, scratch, root):
    component = root / role
    module, function, installer = BUILDERS[role]
    uv = ["uv", "run", "--locked"]
    if role == "fabric":
        uv += ["--extra", "conformance"]
    env = os.environ | {"TMPDIR": str(scratch), "CARGO_BUILD_JOBS": "2"}
    cached = ROOT / role / "build/release-tools/syft"
    if root != ROOT and cached.is_file():
        # Package builders verify this tool against their pinned executable digest.
        target = component / "build/release-tools/syft"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(cached, target)
    if not (component / "build/release-tools/syft").is_file():
        subprocess.run([*uv, "python", *installer], cwd=component, env=env, check=True, timeout=300)
    build_dir = [str(NATIVE_BUILD)] if role == "engines" else []
    subprocess.run(
        [
            *uv,
            "python",
            "-c",
            "from importlib import import_module\n"
            "from pathlib import Path\n"
            "import sys\n"
            "builder = import_module(sys.argv[1])\n"
            "builder.OUTPUT = Path(sys.argv[3])\n"
            "options = {'build_dir': Path(sys.argv[4])} if len(sys.argv) > 4 else {}\n"
            "getattr(builder, sys.argv[2])(**options)",
            module,
            function,
            str(path),
            *build_dir,
        ],
        cwd=component,
        env=env,
        check=True,
        timeout=3600,
    )


def build(inputs, *, root=None):
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with (OUTPUT.parent / "m1-candidate.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return build_locked(inputs, root)


def build_locked(inputs, root):
    destination = OUTPUT / inputs["source"]
    if destination.exists():
        verify(destination, inputs)
        return destination
    subprocess.run(["python3", (root or ROOT) / "tools/contracts.py"], check=True, timeout=30)
    with tempfile.TemporaryDirectory(prefix="candidate-", dir=OUTPUT) as temporary:
        work = Path(temporary)
        candidate, scratch = work / "out", work / "scratch"
        candidate.mkdir()
        scratch.mkdir()
        for role in BUILDERS:
            run_builder(role, candidate / role, scratch, root or ROOT)
        record = compose(candidate, inputs)
        if root is None:
            require(source_identity() == inputs, "source changed during build")
        else:
            require(inputs["admission_eligible"] is False, "development only")
            require(
                not subprocess.check_output(["git", "status", "--porcelain"], cwd=root, timeout=30),
                "snapshot changed during build",
            )
        raw = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        (candidate / "candidate.json").write_text(raw)
        subprocess.run(
            ["docker", "image", "tag", ENGINE_BUILDER_TAG, engine_tag(record["source"])],
            check=True,
            timeout=30,
        )
        verified_image(record)
        candidate.rename(destination)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "check"))
    args = parser.parse_args()
    inputs = source_identity()
    folder = build(inputs) if args.command == "build" else OUTPUT / inputs["source"]
    manifest = verify(folder, inputs)
    verified_image(manifest)
    print(json.dumps({"candidate": str(folder), "sha256": sha(folder / "candidate.json")}))


if __name__ == "__main__":
    main()
