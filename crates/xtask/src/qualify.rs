//! Only this process collects the live results. No report import or resume.
use super::{
    contracts::{real, sha},
    development, envelope, package,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Error, Write},
    path::Path,
    process::{Command, Stdio},
};

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::other("incomplete or mixed local qualification"))
    }
}
fn variable(key: &str) -> io::Result<String> {
    env::var(key).map_err(|_| Error::other(format!("missing {key}")))
}
// Nested Cargo tests can replace target/debug/xtask while qualification runs.
// Linux keeps the original executable available for the runner's lifetime.
pub(super) fn runner() -> String {
    format!("/proc/{}/exe", std::process::id())
}
fn binding() -> io::Result<Value> {
    let dir = variable("PROBE_ROOT")?;
    let root = Path::new(&dir);
    let pin = variable("PROBE_PIN")?;
    package::verify(root, &pin)?;
    let source = package::source()?;
    let manifest: Value = serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
    require(
        variable("GITHUB_SHA")? == source
            && manifest["revision"] == source
            && variable("KRYVOLA_CLEAN_INSTALL")? == "1",
    )?;
    for (name, path) in [
        ("worker/worker", "/var/lib/kryvola-workers/image/worker"),
        (
            "worker/daemon.uid",
            "/var/lib/kryvola-workers/image/daemon.uid",
        ),
        (
            "units/kryvola-worker@.service",
            "/run/systemd/system/kryvola-worker@.service",
        ),
    ] {
        require(manifest["files"][name] == sha(&fs::read(path)?))?;
    }
    Ok(
        json!({"source":source,"candidate":pin,"files":manifest["files"],"policy":manifest["files"]["policy.json"],
        "tests":development::snapshot(Path::new("."),None)?,"run":variable("GITHUB_RUN_ID")?,
        "attempt":variable("GITHUB_RUN_ATTEMPT")?,"schema":manifest["schema"]}),
    )
}

const SUITES: [(&str, &str, &str, u32); 8] = [
    ("kryvola-daemon", "installed", "installed_status", 600),
    ("kryvola-worker", "service", "isolated_service", 60),
    (
        "kryvola-owner",
        "worker",
        "installed_worker_candidate",
        1100,
    ),
    ("xtask", "recovery_start", "qualify_start", 600),
    ("xtask", "recovery_finish", "qualify_finish", 600),
    ("xtask", "cancel", "cancellations", 600),
    ("xtask", "disclose", "disclosure", 600),
    ("kryvola-owner", "authorized", "owner_reconnect", 300),
];

fn observe(pkg: &str, suite: &str, test: &str, limit: u32) -> io::Result<Value> {
    let root = variable("PROBE_ROOT")?;
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args([
        "--kill-after=5",
        &limit.to_string(),
        env!("CARGO"),
        "test",
        "--frozen",
        "-p",
        pkg,
        "--test",
        suite,
    ])
    .env("RUSTUP_TOOLCHAIN", "1.98.1")
    .env("PROBE_VERIFIER", runner())
    .env(
        "KRYVOLA_OWNER_TEST",
        Path::new(&root).join("owner/kryvola-owner"),
    )
    .env(
        "KRYVOLA_SDK_TEST",
        Path::new(&root).join("owner/kryvola-sdk"),
    );
    if pkg == "xtask" {
        cmd.args(["--", "--include-ignored", "--show-output"]);
    } else {
        cmd.args([
            "--profile",
            "owner",
            "--",
            "--ignored",
            "--exact",
            test,
            "--show-output",
        ]);
    }
    eprintln!("Running {suite} / {test}");
    let result = cmd.stderr(Stdio::inherit()).output()?;
    let log = std::str::from_utf8(&result.stdout).map_err(Error::other)?;
    if !result.status.success()
        || log
            .lines()
            .filter(|l| *l == format!("test {test} ... ok"))
            .count()
            != 1
    {
        return Err(Error::other(format!(
            "failed or absent {suite}/{test}: {}",
            result.status
        )));
    }
    let mut cases = BTreeMap::new();
    if pkg == "xtask" {
        for line in log.lines().filter(|line| line.starts_with('{')) {
            let row: Value = serde_json::from_str(line)?;
            let name = row["case"]
                .as_str()
                .ok_or_else(|| Error::other("missing case"))?;
            require(
                cases
                    .insert(name.to_owned(), sha(line.as_bytes()))
                    .is_none(),
            )?;
        }
    }
    if suite == "service" {
        fs::remove_file("/run/kryvola-ipc/qualify")?;
    }
    Ok(json!({"suite":suite,"test":test,"cases":cases,"stdout_sha256":sha(&result.stdout)}))
}

pub(super) fn complete(segments: &[Value], identity: &Value) -> io::Result<()> {
    require(identity["schema"] == "local-candidate-v1" && segments.len() == SUITES.len())?;
    let reference: Value = serde_json::from_str(include_str!("../../../tests/m15_cases.json"))?;
    let mut expected: BTreeSet<_> = reference["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str())
        .filter(|id| id.starts_with("recovery/") || id.starts_with("disclosure/"))
        .collect();
    require(expected.len() == 26)?;
    for (segment, (pkg, suite, test, _)) in segments.iter().zip(SUITES) {
        require(
            segment["binding"] == *identity && segment["suite"] == suite && segment["test"] == test,
        )?;
        let rows = segment["cases"]
            .as_object()
            .ok_or_else(|| Error::other("incomplete suite"))?;
        let recovery = suite.starts_with("recovery");
        let (prefix, n) = if recovery {
            ("recovery", 8)
        } else if pkg == "xtask" {
            ("disclosure", 5)
        } else {
            ("", 0)
        };
        require(rows.len() == n)?;
        for name in rows.keys() {
            require(expected.remove(format!("{prefix}/{name}").as_str()))?;
        }
    }
    require(expected.is_empty())
}

pub fn run(dir: &Path) -> io::Result<()> {
    let identity = binding()?;
    real(dir)?;
    fs::create_dir(dir)?;
    let mut segments = Vec::new();
    for (pkg, suite, test, limit) in SUITES {
        let mut row = observe(pkg, suite, test, limit)?;
        row["binding"] = binding()?;
        require(row["binding"] == identity)?;
        segments.push(row);
    }
    complete(&segments, &identity)?;
    let report = dir.join("m15-envelope.json");
    let exe = runner();
    let measurement = Command::new(&exe)
        .arg("envelope")
        .arg(&report)
        .arg("1")
        .stderr(Stdio::inherit())
        .output()?;
    require(measurement.status.success())?;
    let pin = std::str::from_utf8(&measurement.stdout)
        .map_err(Error::other)?
        .trim();
    envelope::verify(&report, pin)?;
    let m0 = Command::new(exe)
        .arg("m0")
        .arg(&report)
        .arg(pin)
        .stderr(Stdio::inherit())
        .output()?;
    require(m0.status.success() && binding()? == identity)?;
    let summary: Value = serde_json::from_slice(&m0.stdout)?;
    require(
        summary["installed"]["binding"]
            == json!({"source":identity["source"],"candidate":identity["candidate"]})
            && summary["installed"]["matched"] == 2,
    )?;
    fs::write(dir.join("m15-m0.json"), &m0.stdout)?;
    fs::copy(
        Path::new(&variable("PROBE_ROOT")?).join("manifest.json"),
        dir.join("manifest.json"),
    )?;
    let bytes = serde_json::to_vec(&json!({"schema":"m15-qualification-v1","binding":identity,
        "segments":segments,"m0_sha256":sha(&m0.stdout),"envelope_sha256":pin,
        "assurance":"CONFIDENTIALITY_ONLY","computation_integrity":"UNPROVEN",
        "production":false,"distribution":false}))?;
    let draft = dir.join("index.partial");
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&draft)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::hard_link(&draft, dir.join("qualification.json"))?;
    fs::remove_file(draft)?;
    println!("{}", sha(&bytes));
    Ok(())
}

#[test]
fn completeness_rejects_missing_duplicate_historical_and_mixed() {
    let reference: Value =
        serde_json::from_str(include_str!("../../../tests/m15_cases.json")).unwrap();
    let identity = json!({"schema":"local-candidate-v1","source":"test","candidate":"one"});
    let cases = |prefix: &str| {
        reference["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str()?.strip_prefix(prefix))
            .collect::<Vec<_>>()
    };
    let recovery = cases("recovery/");
    let disclosure = cases("disclosure/");
    let mut segments = Vec::new();
    for (_, suite, test, _) in SUITES {
        let names = match suite {
            "recovery_start" => &recovery[..8],
            "recovery_finish" => &recovery[8..],
            "cancel" => &disclosure[..5],
            "disclose" => &disclosure[5..],
            _ => &[][..],
        };
        let mut cases = json!({});
        for name in names {
            cases[*name] = json!("digest")
        }
        segments.push(json!({"suite":suite,"test":test,"cases":cases,"binding":identity}));
    }
    complete(&segments, &identity).unwrap();
    let mut bad = segments.clone();
    bad[3]["cases"].as_object_mut().unwrap().remove(recovery[0]);
    assert!(complete(&bad, &identity).is_err());
    bad = segments.clone();
    bad[4] = bad[3].clone();
    assert!(complete(&bad, &identity).is_err());
    bad = segments.clone();
    bad[2]["binding"]["candidate"] = json!("two");
    assert!(complete(&bad, &identity).is_err());
    assert!(complete(&segments, &json!({"schema":"historical-m1"})).is_err());
}

#[test]
fn runner_survives_cargo_relink() {
    const CHILD: &str = "KRYVOLA_RELINK_FIXTURE";
    let args = ["--exact", "qualify::runner_survives_cargo_relink"];
    if let Some(path) = env::var_os(CHILD) {
        // Only the disposable copy created by the parent can take this path.
        let exe = env::current_exe().unwrap();
        assert_eq!(exe, Path::new(&path));
        assert_eq!(exe.file_name().unwrap(), "disposable-xtask");
        fs::remove_file(exe).unwrap();
        assert!(
            Command::new(runner())
                .arg("--list")
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    let dir = env::temp_dir().join(format!("relink-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let copy = dir.join("disposable-xtask");
    fs::copy(env::current_exe().unwrap(), &copy).unwrap();
    let result = Command::new(&copy)
        .args(args)
        .env(CHILD, &copy)
        .status()
        .unwrap();
    fs::remove_dir(dir).unwrap();
    assert!(result.success());
}
