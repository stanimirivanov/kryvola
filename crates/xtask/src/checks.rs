//! Shared affected-path planning and revision-bound hosted summaries.
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    env, fs,
    io::{self, Error, Write},
    path::Path,
    process::Command,
};
const CORE: &[&str] = &["entrypoint", "spec", "engines", "fabric", "ml", "platform"];
const SP1: &[&str] = &["sp1-build", "sp1-measurements", "sp1-qualification"];
pub(super) const FULL: &[&str] = &[
    "entrypoint",
    "spec-full",
    "spec-canonical",
    "spec-native",
    "engines-foundation",
    "engines-owner",
    "engines-tfhe",
    "engines-fake-evaluator",
    "engines-cpu-evaluator",
    "engines-owner-fixture",
    "engines-native-reproduction",
    "fabric-full",
    "ml-full",
    "platform-full",
    "platform-m1",
    "platform-cluster",
    "platform-worker-isolation",
    "platform-recovery",
    "platform-disclosure",
    "sp1-build",
    "sp1-measurements",
    "sp1-qualification",
];
const PROOF_INPUTS: &[&str] = &[
    "crates/xtask/src/proof.rs",
    ".github/workflows/check.yml",
    "engines/.github/workflows/",
    "engines/experiments/sp1/",
    "engines/config/dependency-evidence/sp1-sdk/",
    "engines/config/dependency-policy.json",
    "engines/docs/sp1-relation.md",
    "engines/tools/sp1_",
    "engines/tools/proof_modes.py",
    "engines/tools/ci.py",
    "engines/tools/dependency_policy.py",
    "engines/tools/qualification.py",
    "engines/tools/qualify_release.py",
    "engines/tools/release.py",
    "engines/tests/test_sp1_",
    "engines/rust-toolchain.toml",
    "engines/Cargo.lock",
    "engines/Cargo.toml",
    "engines/uv.lock",
    "engines/pyproject.toml",
    "engines/.python-version",
];
const SETTINGS: &[&str] = &[
    ".codex/agents/pstack-comment-sicko.toml",
    ".codex/agents/pstack-poteto-agent.toml",
    ".codex/pstack-for-codex-agent-receipt.json",
];

fn git(args: &[&str]) -> io::Result<String> {
    let output = Command::new("timeout")
        .args(["30", "git"])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(Error::other("git failed"));
    }
    String::from_utf8(output.stdout).map_err(Error::other)
}

fn changes(base: &str, local: bool) -> io::Result<Vec<String>> {
    if base.is_empty() {
        return Err(Error::other("missing base"));
    }
    let rev = git(&[
        "rev-parse",
        "--verify",
        "--end-of-options",
        &format!("{base}^{{commit}}"),
    ])?;
    let common = git(&["merge-base", rev.trim(), "HEAD"])?;
    if !local && common != rev {
        return Err(Error::other("unrelated base"));
    }
    let mut args = vec!["diff", "--name-only", "--no-renames", "-z", common.trim()];
    if !local {
        args.push("HEAD")
    }
    args.push("--");
    let mut paths: Vec<_> = git(&args)?
        .split_terminator('\0')
        .map(String::from)
        .collect();
    if local {
        let others = git(&["ls-files", "--others", "--exclude-standard", "-z"])?;
        paths.extend(
            others
                .split_terminator('\0')
                .filter(|p| !SETTINGS.contains(p))
                .map(String::from),
        );
    }
    Ok(paths)
}

fn select(paths: io::Result<Vec<String>>) -> Vec<&'static str> {
    let all = || CORE.iter().chain(SP1).copied();
    let Ok(paths) = paths else {
        return all().collect();
    };
    let mut jobs = BTreeSet::from(["entrypoint"]);
    for p in &paths {
        if PROOF_INPUTS.iter().any(|prefix| p.starts_with(prefix)) {
            jobs.extend(SP1);
            jobs.insert("engines");
        }
        let component = p.split('/').next().unwrap_or_default();
        let add: &[&str] = match p.as_str() {
            "README.md" | "Cargo.toml" | "Cargo.lock" => continue,
            "kryvola" | "AGENTS.md" | ".github/workflows/check.yml" => CORE,
            ".github/workflows/worker.yml" => &["engines", "platform"],
            _ if p.starts_with("docs/migration/") && p.ends_with(".md") => continue,
            _ if p.starts_with("crates/xtask/") => continue,
            _ if p.starts_with("crates/worker/") || p.starts_with("deploy/local/") => {
                &["engines", "platform"]
            }
            _ if p.starts_with("crates/daemon/") => &["fabric", "platform"],
            _ if p.starts_with("crates/sdk/") => CORE,
            _ if p.starts_with("crates/owner/") => &["engines", "fabric", "platform"],
            _ if p.starts_with("crates/plan/") => &["spec", "ml", "platform"],
            _ if p.starts_with("crates/protocol/") || p.starts_with("crates/oracle/") => &["spec"],
            _ if [
                "engines/experiments/sp1/",
                "engines/tools/sp1_",
                "engines/tests/test_sp1_",
            ]
            .iter()
            .any(|prefix| p.starts_with(prefix)) =>
            {
                continue;
            }
            _ => match component {
                "spec" | "tools" | "tests" => CORE,
                "engines" => &["engines", "platform"],
                "fabric" => &["fabric", "platform"],
                "ml" => &["ml", "platform"],
                "platform" => &["platform"],
                _ => return all().collect(),
            },
        };
        jobs.extend(add);
    }
    all().filter(|name| jobs.contains(name)).collect()
}

fn plan(base: &str, local: bool, full: bool) -> io::Result<()> {
    let paths = changes(base, local);
    let installed = full
        || !paths.as_ref().is_ok_and(|files| {
            !files.is_empty()
                && files.iter().all(|p| {
                    p == "README.md" || (p.starts_with("docs/migration/") && p.ends_with(".md"))
                })
        });
    let jobs = if full { FULL.to_vec() } else { select(paths) };
    let components: Vec<_> = jobs.iter().filter(|name| !SP1.contains(name)).collect();
    if !local && let Some(path) = env::var_os("GITHUB_OUTPUT").filter(|p| !p.is_empty()) {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(
            file,
            "installed={installed}\ncomponents={}\nproof={}\nexpected={}",
            json!(components),
            components.len() != jobs.len(),
            json!(jobs)
        )?;
    }
    println!("{}", json!(jobs));
    Ok(())
}

fn report(name: &str, source: &str) -> io::Result<Value> {
    if !CORE.contains(&name) && !FULL.contains(&name) {
        return Err(Error::other("unknown check"));
    }
    Ok(
        json!({"job":name,"source":source,"result":"success","run_id":env::var("GITHUB_RUN_ID").ok(),"attempt":env::var("GITHUB_RUN_ATTEMPT").ok()}),
    )
}

fn verify(folder: &Path, source: &str, full: bool) -> io::Result<()> {
    let expected: Vec<String> =
        serde_json::from_str(&env::var("EXPECTED_CHECKS").map_err(Error::other)?)?;
    let names: BTreeSet<_> = expected.iter().map(String::as_str).collect();
    let proof = SP1.iter().any(|n| names.contains(n));
    if (full && expected != FULL)
        || !names.contains("entrypoint")
        || names.len() != expected.len()
        || (proof && !SP1.iter().all(|n| names.contains(n)))
    {
        return Err(Error::other("invalid check inventory"));
    }
    let jobs: serde_json::Map<String, Value> =
        serde_json::from_str(&env::var("NEEDS_JSON").map_err(Error::other)?)?;
    let required = ["plan", "checks", "sp1-build", "sp1-host", "installed"];
    if jobs.len() != required.len()
        || required.iter().any(|name| {
            let status = if *name == "installed"
                && !full
                && expected == ["entrypoint"]
                && env::var("INSTALL_REQUIRED").as_deref() == Ok("false")
            {
                "skipped"
            } else if proof || !name.starts_with("sp1-") {
                "success"
            } else {
                "skipped"
            };
            jobs.get(*name).is_none_or(|job| job["result"] != status)
        })
    {
        return Err(Error::other("invalid job results"));
    }
    if fs::read_dir(folder)?.count() != names.len() {
        return Err(Error::other("wrong report count"));
    }
    for name in &expected {
        let wanted = report(name, source)?;
        let path = folder.join(format!("{name}.json"));
        let meta = path.symlink_metadata()?;
        if !meta.is_file()
            || meta.len() > 1024
            || serde_json::from_slice::<Value>(&fs::read(path)?)? != wanted
        {
            return Err(Error::other(format!("invalid report for {name}")));
        }
    }
    println!("Verified {} at {source}", expected.join(", "));
    Ok(())
}

pub fn run(args: &[String]) -> io::Result<()> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if let ["local", "--base", base] = args.as_slice() {
        return plan(base, true, false);
    }
    let head = git(&["rev-parse", "HEAD"])?;
    let source = head.trim();
    if source.len() != 40
        || !source.bytes().all(|b| b.is_ascii_hexdigit())
        || env::var("GITHUB_SHA").is_ok_and(|s| s != source)
    {
        return Err(Error::other("checkout differs from event revision"));
    }
    let full = env::var("GITHUB_EVENT_NAME").as_deref() == Ok("workflow_dispatch");
    match args.as_slice() {
        ["plan"] => plan("", false, full),
        ["plan", "--base", base] => plan(base, false, full),
        ["report", name, folder] => {
            let value = report(name, source)?;
            fs::create_dir_all(folder)?;
            fs::write(
                Path::new(folder).join(format!("{name}.json")),
                value.to_string(),
            )
        }
        ["verify", folder] => verify(Path::new(folder), source, full),
        _ => Err(Error::other("invalid check command")),
    }
}
