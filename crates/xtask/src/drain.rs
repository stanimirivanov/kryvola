//! Rehearsal only. No path here can switch admission, import state or retire a volume.
use super::contracts::sha;
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    path::Path,
    process::Command,
};

fn named(v: &Value, prefix: &str, n: usize) -> bool {
    v.as_str()
        .and_then(|s| s.strip_prefix(prefix))
        .is_some_and(|s| {
            s.len() == n
                && s.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                && s.bytes().any(|b| b != b'0')
        })
}

fn ready(v: &Value) -> bool {
    let b = &v["before"];
    v.as_object().is_some_and(|o| o.len() == 10)
        && v["continuity"] == "DISPOSABLE_ONLY"
        && v["history"] == "RELEASED"
        && v["running"] == 0
        && v["reference"] == true
        && v["stopped"] == true
        && named(&v["candidate"], "", 64)
        && named(&v["old"], "kryvola-m1-", 12)
        && named(&v["new"], "rust-", 12)
        && named(&b["operation"], "m1-inference-", 16)
        && named(&b["snapshot"], "", 64)
        && *b == v["after"]
        && b.as_object().is_some_and(|o| o.len() == 13)
        && [
            "operations",
            "admissions",
            "keys",
            "decisions",
            "matched_results",
        ]
        .iter()
        .all(|k| b[*k] == 1)
        && b["artifacts"] == 3
        && b["pins"] == 2
        && b["matched_pins"] == 2
        && ["unfinished", "unpublished", "tombstones"]
            .iter()
            .all(|k| b[*k] == 0)
}

pub fn rehearse(path: &Path, pin: &str) -> io::Result<()> {
    let deny = || io::Error::other("TRANSITION_BLOCKED");
    if !path.symlink_metadata()?.is_file() {
        return Err(deny());
    }
    let mut raw = Vec::new();
    std::fs::File::open(path)?
        .take(8193)
        .read_to_end(&mut raw)?;
    if raw.len() > 8192 || sha(&raw) != pin {
        return Err(deny());
    }
    let evidence: Value = serde_json::from_slice(&raw).map_err(|_| deny())?;
    if serde_json::to_vec(&evidence)? != raw || !ready(&evidence) {
        return Err(deny());
    }
    let result = Command::new(env!("CARGO"))
        .args([
            "test",
            "--locked",
            "-p",
            "kryvola-daemon",
            "--lib",
            "offline_namespace_refuses_old_operation",
            "--",
            "--nocapture",
        ])
        .env(
            "M15_CLOSED_OPERATION",
            evidence["before"]["operation"].as_str().ok_or_else(deny)?,
        )
        .env(
            "M15_NEW_NAMESPACE",
            evidence["new"].as_str().ok_or_else(deny)?,
        )
        .output()?;
    if !result.status.success()
        || !String::from_utf8_lossy(&result.stdout)
            .lines()
            .any(|line| line == "EMPTY_NAMESPACE_OLD_HANDLE_DENIED")
    {
        return Err(deny());
    }
    println!(
        "{}",
        json!({"schema":"m15-disposable-rehearsal-v1","evidence_sha256":pin,
        "query_sha256":sha(include_bytes!("drain.sql")),"old_handle":"DENIED","fresh_registry":"EMPTY",
        "default_changed":false,"live_switch_authorized":false,"production":false,"distribution":false})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retained_inventory_and_query_match_the_rehearsal() {
        let data = include_bytes!("../tests/fixtures/disposable-drain.json");
        assert_eq!(
            sha(data),
            "81c505ae3894b00499d20444687ff57de91fe9dad4cab0827675d618ec9e2470"
        );
        assert_eq!(
            sha(include_bytes!("drain.sql")),
            "4b265ecce244bd8bf055097c928481a9b418090ee9ba4845aed948cdec78910f"
        );
        let value: Value = serde_json::from_slice(data).unwrap();
        assert_eq!(serde_json::to_vec(&value).unwrap(), data);
        assert!(ready(&value));
    }
    fn fixture() -> Value {
        let inventory = json!({"operations":1,"admissions":1,"decisions":1,"keys":1,"pins":2,"matched_pins":2,
            "artifacts":3,"matched_results":1,"unpublished":0,"unfinished":0,"tombstones":0,
            "snapshot":"a".repeat(64),"operation":"m1-inference-0123456789abcdef"});
        json!({"continuity":"DISPOSABLE_ONLY","before":inventory,"after":inventory,
            "history":"RELEASED","running":0,"stopped":true,"reference":true,
            "old":"kryvola-m1-0123456789ab","new":"rust-0123456789ab",
            "candidate":"b".repeat(64)})
    }
    #[test]
    fn unsettled_or_live_environments_stay_blocked() {
        let mut v = fixture();
        assert!(ready(&v));
        for (k, bad) in [
            ("history", json!("RUNNING")),
            ("running", json!(1)),
            ("continuity", json!("IMPORT_REQUIRED")),
            ("continuity", Value::Null),
            ("new", v["old"].clone()),
            ("stopped", json!(false)),
        ] {
            let old = std::mem::replace(&mut v[k], bad);
            assert!(!ready(&v), "{k}");
            v[k] = old;
        }
    }
    #[test]
    fn reject_unaccounted_pin_and_pending_cleanup() {
        for (k, bad) in [
            ("pins", 3),
            ("matched_pins", 1),
            ("unfinished", 1),
            ("tombstones", 1),
            ("keys", 0),
            ("matched_results", 0),
        ] {
            let mut v = fixture();
            v["before"][k] = json!(bad);
            v["after"][k] = json!(bad);
            assert!(!ready(&v), "{k}");
        }
        let mut v = fixture();
        v["after"]["snapshot"] = json!("c".repeat(64));
        assert!(!ready(&v));
    }
}
