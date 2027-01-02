//! Offline historical consistency. Never authenticate a new approval or enable a profile.
use super::contracts::{real, sha};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    path::Path,
};

const LIMIT: u64 = 131072;
type Records = BTreeMap<String, Vec<u8>>;

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("M0 evidence rejected"))
    }
}

fn bounded(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(LIMIT + 1).read_to_end(&mut bytes)?;
    require(bytes.len() as u64 <= LIMIT)?;
    Ok(bytes)
}

fn records() -> io::Result<Records> {
    let pins: BTreeMap<String, String> = serde_json::from_str(include_str!("../m0.json"))?;
    let mut files = Records::new();
    for (name, expected) in pins {
        let path = Path::new(&name);
        real(path)?;
        require(path.is_file())?;
        let bytes = bounded(fs::File::open(path)?)?;
        require(sha(&bytes) == expected)?;
        files.insert(name, bytes);
    }
    Ok(files)
}

fn read(bytes: &[u8]) -> io::Result<Value> {
    Ok(serde_json::from_slice(bytes)?)
}

fn release(model: &[u8], measurement: &[u8], candidate: &[u8]) -> io::Result<()> {
    let c = read(candidate)?;
    let m = read(measurement)?;
    require(
        c["stage"] == "M0_CONTRACT_CANDIDATE"
            && c["qualification"] == "UNQUALIFIED"
            && c["production_ready"] == false
            && c["profile_enabled"] == false
            && c["legal"]["disposition"] == "UNRESOLVED"
            && c["workload"]["profile_id"] == "FHE-Q1"
            && c["workload"] == read(model)?["workload"]
            && c["workload"] == m["workload"]
            && c["evidence"] == m["evidence"]
            && c["model_descriptor_sha256"] == sha(model)
            && m["model_descriptor_sha256"] == sha(model)
            && c["measurement_report_sha256"] == sha(measurement),
    )
}

fn composition(files: &Records, decision: &Value) -> io::Result<Value> {
    let ledger = read(&files["spec/docs/m0-composition-qualification.json"])?;
    let id = ledger["report_sha256"].as_str().unwrap();
    let raw = &files[&format!("spec/evidence/m0/composition/{id}/evidence.tar")];
    require(
        ledger["evidence"]["archive_sha256"] == sha(raw)
            && decision["composition_sha256"] == id
            && ledger["candidate_sha256"] == decision["candidate_sha256"],
    )?;
    let mut archive = tar::Archive::new(raw.as_slice());
    let mut entries = Records::new();
    for item in archive.entries()? {
        let entry = item?;
        require(entry.header().entry_type().is_file())?;
        let name = entry.path()?.to_string_lossy().into_owned();
        require(entries.insert(name, bounded(entry)?).is_none())?;
    }
    let report = read(&entries["report.json"])?;
    require(
        sha(&entries["report.json"]) == id
            && report["kind"] == "EXACT_NONPRODUCTION_FIXTURE_COMPOSITION_TESTED"
            && report["cleanup_verified"] == true
            && report["production_ready"] == false
            && report["components"] == ledger["components"]
            && report["candidate_sha256"] == ledger["candidate_sha256"]
            && report["input_lock_sha256"] == ledger["input_lock_sha256"],
    )?;
    let subjects = report["subjects"].as_object().unwrap();
    require(subjects.len() == 10 && entries.len() == 11)?;
    for (path, expected) in subjects {
        require(expected == &sha(&entries[path]))?;
    }
    require(
        subjects["candidate/candidate.json"] == decision["candidate_sha256"]
            && subjects["candidate/selection.json"] == decision["selection_sha256"]
            && subjects["candidate/lock.json"] == ledger["input_lock_sha256"],
    )?;
    release(
        &entries["candidate/model.json"],
        &entries["candidate/measurement.json"],
        &entries["candidate/candidate.json"],
    )?;
    let conformance = read(&entries["live/release-conformance-report.json"])?;
    let checks = &conformance["spec_checks"];
    require(
        conformance["production_ready"] == false
            && conformance["platform_commit"] == report["platform_source"]
            && checks["source"] == decision["contract_revision"]
            && checks["source"] == ledger["components"]["spec"]["source_revision"]
            && checks["run_id"] == 40484284554u64
            && checks["jobs"]["native"] == "Run pnpm native:check"
            && checks["jobs"]["canonical"] == "Run pnpm check:canonical",
    )?;
    let fake = read(&entries["live/fake-workflow-report.json"])?;
    let network = read(&entries["live/network-report.json"])?;
    let isolation = read(&entries["live/isolation-report.json"])?;
    require(
        fake["kind"] == "PUBLIC_FAKE_ENGINE_SELFTEST"
            && fake["production_ready"] == false
            && fake["profile_enabled"] == false
            && fake["driver_commit"] == report["platform_source"]
            && fake["releases"] == conformance["packages"]
            && network["kind"] == "PUBLIC_HTTP_FIXTURE_ONLY"
            && network["production_qualified"] == false
            && network["source_commit"] == report["platform_source"]
            && isolation["kind"] == "LOCAL_SYNTHETIC_ISOLATION_ONLY"
            && isolation["owner_positive_control"] == true
            && isolation["production_qualified"] == false
            && isolation["canary_type"] == "SYNTHETIC_NON_KEY"
            && conformance["negative_controls"]
                .as_array()
                .is_some_and(|rows| rows.len() == 10 && rows.iter().all(|r| r["exit_code"] == 1)),
    )?;
    for (name, count) in [("ray", 5), ("redpanda", 3), ("temporal", 3)] {
        let probe = &isolation["probes"][name];
        require(
            probe["positive_control"] == true
                && probe["denials"].as_array().is_some_and(|rows| {
                    rows.len() == count && rows.iter().all(|r| r["denied"] == true)
                }),
        )?;
    }
    Ok(checks.clone())
}

fn ratification(files: &Records) -> io::Result<Value> {
    let record = read(&files["spec/docs/m0-ratification-approved.json"])?;
    let bound = |field: &str, path: &str| -> io::Result<&[u8]> {
        let bytes = &files[&format!("spec/docs/{path}")];
        require(record[field] == sha(bytes))?;
        Ok(bytes)
    };
    bound("predecessor_sha256", "m0-ratification-decision.md")?;
    bound("proposal_sha256", "m0-ratification-proposal.json")?;
    bound(
        "governance_adr_sha256",
        "adr/0004-solo-owner-agentic-review.md",
    )?;
    let subject = read(bound("subject_sha256", "m0-solo-review/solo-subject.json")?)?;
    let report = read(bound(
        "agentic_review_sha256",
        "m0-solo-review/agentic-review.json",
    )?)?;
    let approval = read(bound(
        "approval_sha256",
        "m0-ratification-approved.approval.json",
    )?)?;
    let result = read(bound(
        "verification_sha256",
        "m0-ratification-approved.verification.json",
    )?)?;
    require(
        record["version"] == 2
            && record["governance"] == "SOLO_OWNER_AGENTIC_V1"
            && record["status"] == "RATIFIED_FOR_M0_NONPRODUCTION"
            && record["m0_ratified"] == true
            && report["blockers"] == json!([])
            && report["subject_sha256"] == record["subject_sha256"]
            && result["owner_approved"] == true
            && result["eligible_for_m0_ratification"] == true,
    )?;
    for flag in [
        "production_ready",
        "profile_enabled",
        "m0_accepted",
        "m1_admitted",
        "deployment_authorized",
    ] {
        require(record[flag] == false && result[flag] == false)?;
    }
    for key in [
        "candidate_sha256",
        "composition_sha256",
        "selection_sha256",
        "intended_use",
        "scope",
        "exclusions",
        "governance",
    ] {
        require(record[key] == subject[key])?;
    }
    let lines = approval["body"]
        .as_str()
        .unwrap()
        .lines()
        .collect::<Vec<_>>();
    require(
        approval["owner_login"] == "stanimirivanov" && lines[0] == "KRYVOLA_SOLO_OWNER_APPROVAL_V1",
    )?;
    for field in [
        "subject_sha256",
        "agentic_review_sha256",
        "reviewed_revision",
        "intended_use",
    ] {
        let expected = format!("{field}={}", record[field].as_str().unwrap());
        require(lines.contains(&expected.as_str()))?;
    }
    for key in ["subject_sha256", "agentic_review_sha256", "governance"] {
        require(result[key] == record[key])?;
    }
    // Pinned UTC timestamps use the same fixed-width ISO representation.
    let verified = record["verification"]["verified_at"].as_str().unwrap();
    require(
        approval["updated_at"].as_str().unwrap() <= verified
            && verified
                < record["verification"]["policy_valid_until"]
                    .as_str()
                    .unwrap(),
    )?;
    Ok(record)
}

pub fn history() -> io::Result<Value> {
    let files = records()?;
    let inventory = read(&files["spec/generated/foundation-inventory.schema.json"])?;
    let props = &inventory["properties"];
    let profile = &props["profiles"]["items"]["properties"];
    require(
        props["production_ready"]["enum"] == json!([false])
            && profile["profile_id"]["enum"] == json!(["FHE-Q1"])
            && profile["enabled"]["enum"] == json!([false])
            && profile["qualification"]["enum"] == json!(["unqualified"]),
    )?;
    let decision = ratification(&files)?;
    let checks = composition(&files, &decision)?;
    let policy = read(&files["platform/config/m0-acceptance.json"])?;
    for key in ["ratification", "crypto", "ml"] {
        let pin = &policy[key];
        let name = format!("platform/{}", pin["file"].as_str().unwrap());
        require(pin["sha256"] == sha(&files[&name]))?;
    }
    release(
        &files["spec/generated/fixtures/profiles/model.json"],
        &files["spec/generated/fixtures/profiles/measurement.json"],
        &files["spec/generated/fixtures/profiles/release.json"],
    )?;
    let successors = json!({
        "verify":"xtask contracts",
        "platform_inputs":"PINNED_HISTORICAL_INPUTS",
        "ratification":"OFFLINE_CONSISTENCY_ONLY",
        "release":"DISABLED_FIXTURE_ONLY",
        "canonical":"FROZEN_CROSS_LANGUAGE_EVIDENCE",
        "native":"FROZEN_CROSS_LANGUAGE_EVIDENCE",
        "composition":"HISTORICAL_FAKE_ONLY",
        "state":"kryvola-oracle"
    });
    require(
        checks["jobs"]
            .as_object()
            .unwrap()
            .keys()
            .all(|gate| successors[gate].is_string()),
    )?;
    Ok(json!({
        "status":"CONSISTENT_HISTORICAL_SOLO_RATIFICATION",
        "spec_checks":checks,"candidate_sha256":decision["candidate_sha256"],
        "composition_sha256":decision["composition_sha256"],
        "authenticated":false,"production_ready":false,"distribution":"DENY",
        "profile_enabled":false,"deployment_authorized":false,
        "successors":successors
    }))
}
pub fn verify() -> io::Result<()> {
    println!("{}", history()?);
    Ok(())
}
