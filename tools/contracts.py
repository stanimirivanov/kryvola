"""Stage exact copies of the contract projections into component packages."""

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCATIONS = {
    "engines": {"contracts/spec": "generated", "contracts/native": "bindings"},
    "fabric": {
        "contracts/spec": "generated",
        "contracts/native": "bindings",
        "src/kryvola_fabric/_spec": "runtime",
    },
    "ml": {"src/kryvola_ml/_spec": "generated", "src/kryvola_ml/_wire": "bindings"},
    "platform": {"src/kryvola_platform/_spec": "generated"},
}
RUNTIME_SCHEMAS = (
    "OperationResponse",
    "EnsureAttemptRequest",
    "EnsureAttemptResponse",
    "RegisterExecutionRequest",
    "SelectResultRequest",
    "SelectResultResponse",
    "CancelOperationRequest",
    "CancellationPending",
    "Cancelled",
    "FenceRecoveryRequest",
    "RecoveryFenceResponse",
)


def files(folder):
    if folder.is_symlink() or folder.resolve() != folder.absolute():
        raise ValueError(f"{folder}: projection must be a real directory")
    result = {}
    for path in folder.rglob("*"):
        relative = path.relative_to(folder)
        if "__pycache__" in relative.parts:
            continue
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError(f"{path}: unsupported projection entry")
        if path.is_file():
            result[relative.as_posix()] = path.read_bytes()
    return result


def digests(contents):
    return {name: hashlib.sha256(raw).hexdigest() for name, raw in contents.items()}


def verified_bundle(folder):
    contents = files(folder)
    if "manifest.json" not in contents:
        raise ValueError(f"{folder}: missing manifest.json")
    raw = contents.pop("manifest.json")
    manifest = json.loads(raw)
    expected = manifest["files"]
    actual = digests(contents)
    if expected != actual:
        drift = sorted(
            name
            for name in expected.keys() | actual.keys()
            if expected.get(name) != actual.get(name)
        )
        raise ValueError(f"{folder}: manifest drift: {', '.join(drift)}")
    return contents | {"manifest.json": raw}


def update_projection(folder, wanted, *, write):
    existing = files(folder)
    owned = (
        set(json.loads(existing["manifest.json"])["files"])
        if "manifest.json" in existing
        else set()
    )
    unexpected = existing.keys() - wanted.keys() - owned
    if unexpected:
        raise ValueError(f"{folder}: unlisted content: {', '.join(sorted(unexpected))}")
    obsolete = existing.keys() - wanted.keys()
    changed = {name: raw for name, raw in wanted.items() if existing.get(name) != raw}
    if not write:
        if obsolete or changed:
            drift = sorted(obsolete | changed.keys())
            raise ValueError(f"{folder}: stale projection: {', '.join(drift)}")
        return
    for name in sorted(obsolete):
        (folder / name).unlink()
    for name, raw in sorted(changed.items()):
        destination = folder / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)


def project(root, components, *, write):
    spec = root / "spec"
    generated = verified_bundle(spec / "generated")
    bindings = verified_bundle(spec / "bindings")
    native = json.loads(bindings["manifest.json"])
    version = json.loads(generated["manifest.json"])["contract_version"]
    if native["contract_version"] != version:
        raise ValueError("Native bindings do not match the generated contract version")
    if {
        name: digest
        for name, digest in native["sources"].items()
        if name.startswith("generated/")
    } != {f"generated/{name}": digest for name, digest in digests(generated).items()}:
        raise ValueError("Native bindings do not match the generated Spec input")
    runtime = {name: bindings[name] for name in ("descriptor.bin", "schemas.json")}
    for name in (
        "limits.json",
        "notifications/v2/Notification.schema.json",
        *(f"runtime/{schema}.schema.json" for schema in RUNTIME_SCHEMAS),
    ):
        runtime[name] = generated[name]
    contents = {"generated": generated, "bindings": bindings, "runtime": runtime}
    for component in components:
        for location, source in LOCATIONS[component].items():
            update_projection(
                root / component / location, contents[source], write=write
            )
    return {
        "schema_version": "kryvola-projection-v1",
        "contract_version": version,
        "manifest_sha256": hashlib.sha256(generated["manifest.json"]).hexdigest(),
        "native_manifest_sha256": hashlib.sha256(bindings["manifest.json"]).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--identity", action="store_true", help="Print verified contract identity"
    )
    parser.add_argument(
        "--write", action="store_true", help="Refresh generated copies in place"
    )
    parser.add_argument("components", nargs="*", metavar="COMPONENT")
    args = parser.parse_args()
    components = args.components or LOCATIONS
    if set(components) - LOCATIONS.keys():
        parser.error("Unknown contract consumer")
    try:
        identity = project(ROOT, components, write=args.write)
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"{error}\nRun ./kryvola contracts to regenerate the inputs.\n")
    if args.identity:
        print(json.dumps(identity, sort_keys=True))
        return
    print(
        "Same-checkout contract projections verified"
        if not args.write
        else "Contract projections staged"
    )


if __name__ == "__main__":
    main()
