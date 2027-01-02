//! Controlled local measurements. A sample is emitted only after verified opening.
use super::{contracts::sha, package};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    path::Path,
    process::Command,
    time::Instant,
};

const STAGES: [&str; 8] = [
    "keygen", "encrypt", "approve", "submit", "select", "release", "fetch", "open",
];
fn identity() -> Value {
    let mut files = json!({});
    macro_rules! bind { ($($path:literal),*) => { $(files[$path]=json!(sha(include_bytes!(concat!("../../../",$path))));)* }; }
    bind!(
        "crates/sdk/src/serial.rs",
        "crates/sdk/src/submission_tests.rs",
        "crates/owner/tests/support/keyring.rs",
        "crates/xtask/src/envelope.rs",
        ".github/workflows/worker.yml",
        "Cargo.lock",
        "spec/generated/fixtures/fhe-q1-consent.json",
        "ml/fixtures/fhe-q1/program.txt"
    );
    json!({"harness":files,"policy":sha(include_bytes!("../../../deploy/local/policy.json")),
        "cold_target_ns":15_000_000_000u64,"warm_target_ns":5_000_000_000u64})
}

fn pair(samples: &[Value], success: bool) -> Value {
    let failed = json!({"outcome":"FAILED"});
    match samples {
        [a, b] if success => json!([a, b]),
        [a] | [a, _] => json!([a, failed]),
        _ => json!([failed,{"outcome":"NOT_RUN"}]),
    }
}

fn positive(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n > 0)
}

fn summary(mut times: Vec<u64>, target: u64, complete: bool) -> Value {
    times.sort_unstable();
    let p95 = (complete && times.len() >= 20).then(|| times[(times.len() * 95).div_ceil(100) - 1]);
    let status = match p95 {
        None => "INCONCLUSIVE",
        Some(n) if n <= target => "OBJECTIVE_MET",
        Some(_) => "OBJECTIVE_MISSED",
    };
    json!({"successes":times.len(),"p95_ns":p95,"status":status,"objective_ns":target,
        "exceedances":times.iter().filter(|&&n|n>target).count()})
}

fn report(raw: &Value) -> Option<Value> {
    let policy = identity();
    let pairs = raw["pairs"].as_array()?;
    let wall = positive(&raw["wall_ns"])?;
    if raw.as_object()?.len() != 3 || raw["identity"] != policy || !(1..=20).contains(&pairs.len())
    {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut times = [Vec::new(), Vec::new()];
    let mut total = 0u64;
    let mut passed = 0u64;
    for pair in pairs {
        let [a, b] = pair.as_array()?.as_slice() else {
            return None;
        };
        if a == &json!({"outcome":"FAILED"}) {
            if b != &json!({"outcome":"NOT_RUN"}) {
                return None;
            }
            continue;
        }
        let mut bytes = 0;
        for (i, s) in [a, b].into_iter().enumerate() {
            if i == 1 && s == &json!({"outcome":"FAILED"}) {
                continue;
            }
            let stages = &s["stages_ns"];
            let ns = positive(&s["request_ns"])?;
            if s.as_object()?.len() != 10
                || s["request"] != i + 1
                || s["matched"] != true
                || positive(&s["peak_kib"])? > 1 << 32
                || stages.as_object()?.len() != STAGES.len()
                || STAGES
                    .iter()
                    .try_fold(0u64, |sum, k| sum.checked_add(positive(&stages[*k])?))?
                    != ns
            {
                return None;
            }
            for (name, len) in [("instance", 32), ("key", 64), ("plan", 64)] {
                let id = s[name].as_str()?;
                if id.len() != len
                    || !id
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                    || !seen.insert(id)
                {
                    return None;
                }
            }
            let input = positive(&s["input_bytes"])?;
            let output = positive(&s["output_bytes"])?;
            if input > (64 << 20) + 2097168 || output > 2097168 {
                return None;
            }
            bytes += input + output;
            times[i].push(ns);
            total = total.checked_add(ns)?;
            passed += 1;
        }
        if bytes > 128 << 20 {
            return None;
        }
    }
    if total > wall {
        return None;
    }
    let complete = passed as usize == pairs.len() * 2;
    let [cold, warm] = times;
    Some(
        json!({"schema":"m15-serial-v1","raw":raw,"complete":complete,
        "cold":summary(cold,policy["cold_target_ns"].as_u64()?,complete),
        "warm":summary(warm,policy["warm_target_ns"].as_u64()?,complete),
        "matched":passed,"requests_per_hour_milli":passed*3_600_000_000_000_000/wall,
        "memory_scope":"SDK_PROCESS_LIFETIME_HWM","bytes":"SERIALIZED_ARTIFACTS",
        "os_cache":"UNCONTROLLED","engine_key_cache":"UNKNOWN",
        "scope":"ASYNC_LOCAL_ONLY","assurance":"CONFIDENTIALITY_ONLY",
        "production":false,"distribution":false}),
    )
}

pub(super) fn check(v: &Value) -> bool {
    v["complete"] == true && report(&v["raw"]).as_ref() == Some(v)
}
fn invalid() -> io::Error {
    io::Error::other("invalid or incomplete envelope")
}

fn binding() -> io::Result<Value> {
    let root = std::env::var_os("PROBE_ROOT").ok_or_else(invalid)?;
    let pin = std::env::var("PROBE_PIN").map_err(|_| invalid())?;
    let root = Path::new(&root);
    if std::env::var("KRYVOLA_CLEAN_INSTALL").as_deref() == Ok("1") {
        package::verify(root, &pin)?;
    } else {
        package::verify_as(root, &pin, package::Kind::Probe)?;
    }
    let source = package::source()?;
    let manifest: Value = serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
    let id = identity();
    if manifest["revision"] != source || sha(&fs::read(root.join("policy.json"))?) != id["policy"] {
        return Err(invalid());
    }
    for (name, expected) in id["harness"].as_object().unwrap() {
        if sha(&fs::read(name)?) != *expected {
            return Err(invalid());
        }
    }
    Ok(json!({"source":source,"candidate":pin}))
}

pub fn verify(dest: &Path, pin: &str) -> io::Result<()> {
    if fs::metadata(dest)?.len() > 128 * 1024 {
        return Err(invalid());
    }
    let bytes = fs::read(dest)?;
    if sha(&bytes) != pin {
        return Err(invalid());
    }
    let doc: Value = serde_json::from_slice(&bytes)?;
    if doc.as_object().is_none_or(|o| o.len() != 2)
        || doc["binding"] != binding()?
        || !check(&doc["report"])
        || serde_json::to_vec(&doc)? != bytes
    {
        return Err(invalid());
    }
    Ok(())
}

pub fn run(dest: &Path, count: &str) -> io::Result<()> {
    let n = count
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=20).contains(n))
        .ok_or_else(invalid)?;
    let inputs = binding()?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dest)?;
    let start = Instant::now();
    let mut pairs = Vec::new();
    for _ in 0..n {
        let out = Command::new("/usr/bin/timeout")
            .args([
                "--kill-after=5",
                "420",
                env!("CARGO"),
                "test",
                "--locked",
                "--profile",
                "owner",
                "-p",
                "kryvola-sdk",
                "--lib",
                "installed_pair",
                "--",
                "--ignored",
                "--nocapture",
            ])
            .env("KRYVOLA_DISPOSABLE_PAIR", "1")
            .output()?;
        let rows: Vec<Value> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| line.strip_prefix("M15_SAMPLE "))
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        let observed = pair(&rows, out.status.success());
        if !out.status.success() {
            eprintln!(
                "installed pair {} failed with {}",
                pairs.len() + 1,
                out.status
            );
        }
        pairs.push(observed);
    }
    let raw =
        json!({"identity":identity(),"wall_ns":start.elapsed().as_nanos() as u64,"pairs":pairs});
    let measured = report(&raw).ok_or_else(invalid)?;
    let doc = json!({"binding":inputs,"report":measured});
    let bytes = serde_json::to_vec(&doc)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    let pin = sha(&bytes);
    println!("{pin}");
    verify(dest, &pin)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(i: u8) -> Value {
        json!({"request":i,"plan":(i+2).to_string().repeat(64),"key":i.to_string().repeat(64),"instance":i.to_string().repeat(32),
        "stages_ns":{"keygen":1,"encrypt":2,"approve":3,"submit":4,"select":5,"release":6,"fetch":7,"open":8},
        "request_ns":36,"input_bytes":100,"output_bytes":50,"peak_kib":200,"matched":true})
    }
    fn data() -> Value {
        json!({"pairs":[[sample(1),sample(2)]],"wall_ns":100,"identity":identity()})
    }
    #[test]
    fn nearest_rank_threshold_and_failure() {
        let mut times = vec![10; 18];
        assert_eq!(summary(times.clone(), 10, true)["status"], "INCONCLUSIVE");
        times.extend([11, 12]);
        assert_eq!(
            summary(times.clone(), 10, true)["status"],
            "OBJECTIVE_MISSED"
        );
        assert_eq!(summary(times.clone(), 11, true)["status"], "OBJECTIVE_MET");
        assert_eq!(summary(times, 11, false)["status"], "INCONCLUSIVE");
    }
    #[test]
    fn one_pair_is_not_a_latency_claim() {
        let mut v = report(&data()).unwrap();
        assert_eq!(v["cold"]["status"], "INCONCLUSIVE");
        assert_eq!(v["warm"]["status"], "INCONCLUSIVE");
        assert!(check(&v));
        v["warm"]["status"] = json!("OBJECTIVE_MET");
        assert!(!check(&v));
    }
    #[test]
    fn reject_drift_or_missing_observations() {
        for path in [
            "/pairs/0/1/stages_ns/open",
            "/pairs/0/1/request",
            "/pairs/0/1/key",
            "/pairs/0/0/matched",
            "/identity/harness",
            "/identity/policy",
            "/wall_ns",
        ] {
            let mut raw = data();
            *raw.pointer_mut(path).unwrap() = match path {
                "/pairs/0/1/request" => json!(1),
                "/pairs/0/1/key" => sample(1)["key"].clone(),
                _ => Value::Null,
            };
            assert!(report(&raw).is_none(), "{path}");
        }
    }
    #[test]
    fn interrupted_pair_cannot_pass() {
        let mut raw = data();
        raw["pairs"][0] = pair(&[], false);
        let v = report(&raw).unwrap();
        assert_eq!(v["raw"]["pairs"][0][0]["outcome"], "FAILED");
        assert_eq!(v["raw"]["pairs"][0][1]["outcome"], "NOT_RUN");
        assert!(!check(&v));
        assert_ne!(pair(&[sample(1), sample(2)], false)[1], sample(2));
    }
}
