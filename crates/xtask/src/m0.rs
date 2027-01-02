//! Current M0 functional obligations and strictly separate archival observations.
use super::{
    checks,
    contracts::{real, sha},
    envelope, foundation,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Error},
    path::Path,
    process::Command,
};

fn require(valid: bool) -> io::Result<()> {
    if valid {
        Ok(())
    } else {
        Err(Error::other("M0 parity blocked"))
    }
}
fn pinned(name: &str, pin: &str) -> io::Result<Vec<u8>> {
    real(Path::new(name))?;
    let data = fs::read(name)?;
    if sha(&data) != pin {
        return Err(Error::other(format!("stale M0 reference: {name}")));
    }
    Ok(data)
}
fn policy(foundation: &Value, dependencies: &Value) -> io::Result<()> {
    require(
        *foundation
            == json!({"schema_version":"1","stage":"foundation","production_ready":false,
       "profiles":[{"profile_id":"FHE-Q1","enabled":false,"qualification":"unqualified"}]}),
    )?;
    let rows = dependencies["candidates"]
        .as_array()
        .ok_or_else(|| Error::other("missing dependencies"))?;
    require(rows.len() == 2)?;
    for name in ["sp1-sdk", "tfhe"] {
        require(rows.iter().any(|row|row["name"]==name && row["permissions"]==json!({
            "local_research":"RESEARCH_ONLY","artifact_distribution":"DENY","commercial_service":"DENY"
        })))?;
    }
    Ok(())
}

fn mapping(name: &str) -> io::Result<(&'static str, &'static str)> {
    Ok(match name {
        "entrypoint" => ("CURRENT", "workspace"),
        "spec-full" | "spec-native" | "spec-canonical" => {
            ("CURRENT", "contracts and protocol vectors")
        }
        "engines-foundation"
        | "engines-owner"
        | "engines-tfhe"
        | "engines-fake-evaluator"
        | "engines-cpu-evaluator"
        | "engines-owner-fixture"
        | "engines-native-reproduction" => ("SEPARATE_NATIVE", "xtask native"),
        "sp1-build" | "sp1-measurements" | "sp1-qualification" => {
            ("SEPARATE_RESEARCH", "xtask proof")
        }
        "ml-full" => ("CURRENT", "public_reference_vectors"),
        "platform-cluster" => ("HISTORICAL_TOPOLOGY", "ADR 0006, PR #76"),
        "fabric-full" | "platform-full" | "platform-m1" => {
            ("INSTALLED", "worker and verified envelope")
        }
        "platform-worker-isolation" => ("INSTALLED", "installed isolation"),
        "platform-recovery" => ("INSTALLED", "recovery_start and recovery_finish"),
        "platform-disclosure" => ("INSTALLED", "cancel and disclose"),
        _ => return Err(Error::other(format!("blocking unmapped gate: {name}"))),
    })
}
fn gates(index: &Value) -> io::Result<BTreeMap<String, Value>> {
    let mut result = BTreeMap::new();
    let cases = index["cases"]
        .as_array()
        .ok_or_else(|| Error::other("missing baseline"))?;
    for row in cases {
        if let Some(name) = row["id"].as_str().and_then(|id| id.strip_prefix("gate/")) {
            let (scope, runner) = mapping(name)?;
            require(row["outcome"] == "PASSED" && !result.contains_key(name))?;
            result.insert(
                name.to_owned(),
                json!({"scope":scope,"runner":runner,"historical_sha256":row["sha256"]}),
            );
        }
    }
    for name in checks::FULL {
        if !result.contains_key(*name) {
            return Err(Error::other(format!("blocking missing gate: {name}")));
        }
    }
    require(result.len() == checks::FULL.len())?;
    Ok(result)
}

fn current() -> io::Result<Value> {
    let deps = pinned(
        "engines/config/dependency-policy.json",
        "3a6c7bf328b5adbd34202d21a486e1ea623225d4e19bc2e26707daa187e6d4bc",
    )?;
    policy(
        &serde_json::from_slice(&fs::read("platform/config/foundation.json")?)?,
        &serde_json::from_slice(&deps)?,
    )?;
    let local = pinned(
        "deploy/local/policy.json",
        "96b72aa93eb99feee363fcee8e33bec4e2b3e81b008d8050cda7dcd66bb19095",
    )?;
    let workload = pinned(
        "ml/fixtures/fhe-q1/manifest.json",
        "16268b514e2d8618113d439052975909dd8642bb3c374c1e6bf53a2d477bac21",
    )?;
    let manifest: Value = serde_json::from_slice(&workload)?;
    for (path, pin) in manifest["files"].as_object().unwrap() {
        pinned(&format!("ml/fixtures/fhe-q1/{path}"), pin.as_str().unwrap())?;
    }
    let checks = Command::new(std::env::current_exe()?)
        .arg("contracts")
        .output()?;
    require(checks.status.success())?;
    let tests = Command::new(env!("CARGO"))
        .env("RUSTUP_TOOLCHAIN", "1.98.1")
        .stderr(std::process::Stdio::inherit())
        .args([
            "test",
            "--frozen",
            "-p",
            "kryvola-protocol",
            "-p",
            "kryvola-plan",
            "-p",
            "kryvola-oracle",
            "--lib",
            "--tests",
            "--",
            "--format",
            "pretty",
        ])
        .output()?;
    if !tests.status.success() {
        return Err(Error::other("M0 reference test failure"));
    }
    let log = String::from_utf8_lossy(&tests.stdout);
    let required = [
        "descriptors_and_http_tags",
        "errors_and_oracle_outcomes",
        "frozen_rejections_have_positive_controls",
        "signed_approval_bytes",
        "release_identity_and_signature",
        "original_traces_and_mutations",
        "public_reference_vectors",
    ];
    for name in required {
        require(log.lines().any(|line| {
            line.strip_prefix("test ")
                .and_then(|s| s.strip_suffix(" ... ok"))
                .and_then(|s| s.rsplit("::").next())
                == Some(name)
        }))?;
    }
    Ok(
        json!({"contracts":sha(&checks.stdout),"policy":sha(&local),"dependencies":sha(&deps),"workload":sha(&workload),"tests":required}),
    )
}

pub fn run(installed: Option<(&Path, &str)>) -> io::Result<()> {
    let history = foundation::history()?;
    let reference = pinned(
        "tests/m15_cases.json",
        "90dad6bc311bc3a07c73fabfac1f7ed80d791aa4a1b6b15aecc401d66a53128e",
    )?;
    let index: Value = serde_json::from_slice(&reference)?;
    let gates = gates(&index)?;
    for (path, pin) in index["inputs"].as_object().unwrap() {
        pinned(&format!("spec/generated/{path}"), pin.as_str().unwrap())?;
    }
    let research: Value = serde_json::from_slice(&pinned(
        "platform/evidence/feasibility/fhe-q1/summary.json",
        "5f7ed5054ffb5c6c462743650632b804a76ff6372de136608b0684b8590535d3",
    )?)?;
    require(
        research["qualification"] == "INCONCLUSIVE"
            && research["profile_enabled"] == false
            && research["production_qualified"] == false,
    )?;
    let current = current()?;
    let installed = if let Some((path, pin)) = installed {
        envelope::verify(path, pin)?;
        let data: Value = serde_json::from_slice(&pinned(
            path.to_str()
                .ok_or_else(|| Error::other("invalid envelope path"))?,
            pin,
        )?)?;
        json!({"binding":data["binding"],"envelope_sha256":pin,"matched":data["report"]["matched"]})
    } else {
        Value::Null
    };
    let roadmap = json!({
        "KRY-001":"historical ratification and current contract inventory",
        "KRY-002":"disabled profile and release policy",
        "KRY-003":"current wire and error tests",
        "KRY-004":"current signed vectors and historical cross-language checks",
        "KRY-005":"current independent state traces",
        "KRY-006":"historical network and measurement records",
        "KRY-007":"historical packages and current dependency denials",
        "KRY-008":"historical feasibility remains inconclusive",
        "KRY-009":"current plaintext reference",
        "KRY-010":"historical fake integration only"
    });
    println!(
        "{}",
        json!({"history":history,"reference_sha256":sha(&reference),"gates":gates,"roadmap":roadmap,"current":current,"installed":installed,"production":false,"distribution":false,"admission":false})
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unmapped_and_missing_block() {
        let mut index: Value =
            serde_json::from_str(include_str!("../../../tests/m15_cases.json")).unwrap();
        gates(&index).unwrap();
        let row = index["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| row["id"] == "gate/sp1-build")
            .unwrap();
        row["id"] = json!("gate/unknown");
        assert!(gates(&index).unwrap_err().to_string().contains("unknown"));
        index["cases"]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["id"] != "gate/unknown");
        assert!(gates(&index).unwrap_err().to_string().contains("sp1-build"));
    }
    #[test]
    fn stale_reference_and_enabled_policy_block() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let text = |path: &str| {
            serde_json::from_slice::<Value>(&fs::read(root.join(path)).unwrap()).unwrap()
        };
        let mut profile = text("platform/config/foundation.json");
        let mut deps = text("engines/config/dependency-policy.json");
        policy(&profile, &deps).unwrap();
        profile["profiles"][0]["enabled"] = json!(true);
        assert!(policy(&profile, &deps).is_err());
        profile["profiles"][0]["enabled"] = json!(false);
        deps["candidates"][0]["permissions"]["artifact_distribution"] = json!("ALLOW");
        assert!(policy(&profile, &deps).is_err());
        assert!(
            pinned(
                root.join("tests/m15_cases.json").to_str().unwrap(),
                &"0".repeat(64)
            )
            .is_err()
        );
    }
}
