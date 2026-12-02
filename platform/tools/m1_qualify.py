"""Requalify the clean same-checkout M1 package set and bind its live reports."""

import argparse
import json
from pathlib import Path

from . import (
    m1,
    m1_assets,
    m1_candidate,
    m1_cluster,
    m1_dev,
    m1_disclosure,
    m1_inference,
    m1_isolation,
    m1_isolation_cluster,
    m1_isolation_local,
    m1_live_infra,
    m1_recovery,
)

SUITES = ("inference", "recovery", "disclosure", "local-isolation", "cluster-isolation")
POLICY = (
    "compose.m1.yaml",
    "config/m1.lock.json",
    "config/isolation/infra.lock.json",
    "config/isolation/m1_master.toml",
    "deploy/m1/boundaries.json",
)


def validate_suite(name, value, local):
    require = m1_inference.require
    if name == "inference":
        require(value["distribution"] == "DENY" and value["production_ready"] is False)
        first, second = value["requests"]
        locked = m1_assets.load()
        for request in (first, second):
            m1_inference.validate_report(request, locked, local=local)
        require(first["invocation"] == second["invocation"] and first["images"] == second["images"])
        require(all(item != second["execution"][key] for key, item in first["execution"].items()))
    elif name == "recovery":
        m1_recovery.validate_report(value, local=local)
    elif name == "disclosure":
        m1_disclosure.validate_report(value, local=local)
        require(
            value["qualified"] is True and set(value["requested_cases"]) == set(m1_disclosure.CASES)
        )
    else:
        fixture = "local" if name == "local-isolation" else "cluster"
        require(value["fixture"] == fixture and value["working_tree_clean"] is True)
        require(
            value["source"] == local.source and value["production_threat_model_qualified"] is False
        )
        require(all(value["boundaries"].get(k) == v for k, v in local.evidence().items()))
        m1_isolation.validate(
            value["evidence"],
            database="CREDENTIAL_REQUIRED"
            if fixture == "local"
            else "NETWORK_DENIED_HEALTHY_TARGET",
        )


def inventory(folder, local):
    binding = local.evidence()
    subjects = {}
    for name in SUITES:
        path = folder / f"{name}.json"
        value = m1_candidate.read(path)
        if value.get("suite") != name or any(value.get(k) != v for k, v in binding.items()):
            raise ValueError("M1_QUALIFICATION_CANDIDATE")
        validate_suite(name, value["evidence"], local)
        subjects[name] = m1_candidate.sha(path)
    return subjects


def run_suite(name, candidate, pending):
    if name == "inference":
        return m1_dev.infer(candidate, warm=True)
    if name == "recovery":
        return m1_recovery.campaign(candidate=candidate, output=pending)
    if name == "disclosure":
        return m1_disclosure.campaign(candidate=candidate, output=pending)
    if name == "local-isolation":
        return m1_isolation_local.qualify(candidate=candidate, output=pending)
    m1_cluster.install()
    m1_live_infra.install()
    return m1_isolation_cluster.qualify(candidate=candidate, output=pending)


def write(path, value):
    pending = path.with_suffix(".pending")
    pending.write_bytes(m1_inference.canonical(value) + b"\n")
    pending.replace(path)


def qualify(candidate, output, suites):
    inputs = m1_candidate.source_identity()
    local = m1_candidate.load(candidate)
    output.mkdir(parents=True, exist_ok=True)
    for name in suites:
        print("M1_QUALIFICATION:START:" + name, flush=True)
        pending = output / f".{name}-progress.json"
        evidence = run_suite(name, candidate, pending)
        validate_suite(name, evidence, local)
        m1_inference.require(m1_candidate.source_identity() == inputs, "M1_QUALIFICATION_SOURCE")
        write(output / f"{name}.json", local.evidence() | {"suite": name, "evidence": evidence})
        pending.unlink(missing_ok=True)
        print("M1_QUALIFICATION:PASS:" + name, flush=True)
    if all((output / f"{name}.json").is_file() for name in SUITES):
        write(
            output / "qualification.json",
            local.evidence()
            | {
                "schema_version": "kryvola-m1-qualification-v1",
                "tree": inputs["tree"],
                "engine_config_sha256": local.engine_config_sha256,
                "distribution": "DENY",
                "production_ready": False,
                "reports": inventory(output, local),
                "policy": {path: m1_candidate.sha(m1.ROOT / path) for path in POLICY},
            },
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", action="append", choices=SUITES)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    inputs = m1_candidate.source_identity()
    candidate = m1_candidate.build(inputs)
    output = args.output or m1.ROOT / "build/m1-qualification" / inputs["source"]
    qualify(candidate, output, tuple(dict.fromkeys(args.suite)) if args.suite else SUITES)
    print(json.dumps({"reports": str(output), "source": inputs["source"]}))


if __name__ == "__main__":
    main()
