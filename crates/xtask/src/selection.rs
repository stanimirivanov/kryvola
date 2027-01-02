//! Recheck public metadata only. GitHub supplies the run record to the owner workflow.
use super::{contracts::sha, development, envelope, package, qualify};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Error},
    path::Path,
};

fn denied() -> Error {
    Error::other("release evidence rejected")
}
fn require(ok: bool) -> io::Result<()> {
    ok.then_some(()).ok_or_else(denied)
}

fn origin(run: &Value, id: &Value, source: &str) -> bool {
    run["repository"]["id"] == 1479863941
        && run["head_repository"]["id"] == 1479863941
        && run["repository"]["full_name"] == "stanimirivanov/kryvola"
        && run["path"] == ".github/workflows/worker.yml"
        && run["event"] == "push"
        && run["head_branch"] == "main"
        && run["head_sha"] == source
        && id["source"] == source
        && run["status"] == "completed"
        && run["conclusion"] == "success"
        && [("id", "run"), ("run_attempt", "attempt")]
            .into_iter()
            .all(|(field, key)| {
                run[field].as_u64().is_some_and(|n| {
                    n > 0 && id[key].as_str().and_then(|v| v.parse::<u64>().ok()) == Some(n)
                })
            })
}

fn subjects(manifest: &Value, id: &Value) -> io::Result<Value> {
    let files = &manifest["files"];
    require(
        manifest["schema"] == "local-candidate-v1"
            && id["schema"] == manifest["schema"]
            && manifest["revision"] == id["source"]
            && manifest["production"] == false
            && manifest["distribution"] == false
            && id["candidate"] == sha(&serde_json::to_vec(manifest)?)
            && files == &id["files"]
            && files
                .as_object()
                .is_some_and(|f| f.len() == package::FILES.len()),
    )?;
    for name in package::FILES {
        require(
            files[name]
                .as_str()
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
        )?;
    }
    let mut roles = json!({});
    for (role, path) in package::BINARIES {
        roles[role] = files[path].clone();
    }
    Ok(roles)
}

fn load(path: &Path, pin: &Value) -> io::Result<Value> {
    require(path.symlink_metadata()?.is_file() && path.metadata()?.len() <= 1024 * 1024)?;
    let bytes = fs::read(path)?;
    require(sha(&bytes) == *pin)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn run(dir: &Path, pin: &str) -> io::Result<()> {
    let source = package::source()?;
    let q = load(&dir.join("qualification.json"), &json!(pin))?;
    let id = &q["binding"];
    require(
        q["schema"] == "m15-qualification-v1"
            && q["production"] == false
            && q["distribution"] == false
            && q["assurance"] == "CONFIDENTIALITY_ONLY"
            && q["computation_integrity"] == "UNPROVEN"
            && id["source"] == source
            && id["tests"] == development::snapshot(Path::new("."), None)?
            && id["policy"] == id["files"]["policy.json"]
            && id["policy"] == sha(include_bytes!("../../../deploy/local/policy.json")),
    )?;
    qualify::complete(q["segments"].as_array().ok_or_else(denied)?, id)?;
    let roles = subjects(&load(&dir.join("manifest.json"), &id["candidate"])?, id)?;
    let env_report = load(&dir.join("m15-envelope.json"), &q["envelope_sha256"])?;
    let m0 = load(&dir.join("m15-m0.json"), &q["m0_sha256"])?;
    require(
        env_report["binding"] == json!({"candidate":id["candidate"],"source":source})
            && envelope::check(&env_report["report"])
            && m0["installed"]["binding"] == env_report["binding"]
            && m0["installed"]["matched"] == 2
            && m0["installed"]["envelope_sha256"] == q["envelope_sha256"]
            && m0["distribution"] == false
            && m0["production"] == false
            && m0["admission"] == false,
    )?;
    let mut result = json!({"schema":"local-dry-run-v1","production":false,"distribution":false,
        "qualification_sha256":pin,"candidate":id["candidate"],"source":source,"roles":roles,
        "selected":false});
    if let Some(record) = env::var_os("KRYVOLA_SELECTION_RUN") {
        let run: Value = serde_json::from_slice(&fs::read(record)?)?;
        require(
            origin(&run, id, &source)
                && env::var("GITHUB_SHA").as_deref() == Ok(source.as_str())
                && env::var("GITHUB_WORKFLOW_REF").as_deref()
                    == Ok(
                        "stanimirivanov/kryvola/.github/workflows/m1-release-dry-run.yml@refs/heads/main",
                    )
                && env::var("GITHUB_EVENT_NAME").as_deref() == Ok("workflow_dispatch")
                && env::var("GITHUB_ACTOR_ID").as_deref() == Ok("9111727")
                && env::var("GITHUB_TRIGGERING_ACTOR").as_deref() == Ok("stanimirivanov"),
        )?;
        result["selected"] = json!(true);
        result["worker_run"] = run["id"].clone();
        result["attempt"] = run["run_attempt"].clone();
        result["selection_run"] = json!(env::var("GITHUB_RUN_ID").map_err(|_| denied())?);
    }
    println!("{result}");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_successful_worker_push_on_same_main() {
        let run = json!({"repository":{"id":1479863941,"full_name":"stanimirivanov/kryvola"},
            "head_repository":{"id":1479863941},"path":".github/workflows/worker.yml",
            "event":"push","head_branch":"main","head_sha":"abc","status":"completed",
            "conclusion":"success","id":123,"run_attempt":1});
        let id = json!({"source":"abc","run":"123","attempt":"1"});
        assert!(origin(&run, &id, "abc"));
        for (field, wrong) in [
            ("path", json!("other")),
            ("event", json!("pull_request")),
            ("head_branch", json!("feature")),
            ("run_attempt", json!(2)),
            ("id", json!(124)),
            ("conclusion", json!("failure")),
            ("head_repository", json!({"id":456})),
        ] {
            let mut other = run.clone();
            other[field] = wrong;
            assert!(!origin(&other, &id, "abc"));
        }
        assert!(!origin(&run, &id, "old"));
    }

    #[test]
    fn role_change_or_development_candidate_denied() {
        let mut files = json!({});
        for name in package::FILES {
            files[name] = json!(sha(name.as_bytes()));
        }
        let mut manifest = json!({"schema":"local-candidate-v1","files":files,
            "revision":"abc","production":false,"distribution":false});
        let mut id = json!({"source":"abc","schema":"local-candidate-v1","files":files,
            "candidate":sha(&serde_json::to_vec(&manifest).unwrap())});
        assert!(subjects(&manifest, &id).is_ok());
        id["files"]["worker/worker"] = json!("0".repeat(64));
        assert!(subjects(&manifest, &id).is_err());
        id["files"] = files;
        manifest["schema"] = json!("working-development-v1");
        id["schema"] = manifest["schema"].clone();
        id["candidate"] = json!(sha(&serde_json::to_vec(&manifest).unwrap()));
        assert!(subjects(&manifest, &id).is_err());
    }
}
