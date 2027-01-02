//! Disposable development only. No path from a working digest to admission.
use super::{
    contracts::{real, sha},
    package::{self, Kind},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Error},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
};

fn require(value: bool) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(Error::other("invalid or stale development inputs"))
    }
}

pub(super) fn snapshot(root: &Path, dest: Option<&Path>) -> io::Result<String> {
    let out = Command::new("git")
        .current_dir(root)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "crates",
            "deploy/local",
            "spec",
            "ml/fixtures",
            "engines/crates",
            "fabric/crates",
            "engines/contracts",
            "fabric/contracts",
            "fabric/src/kryvola_fabric/_spec",
            "ml/src/kryvola_ml/_spec",
            "ml/src/kryvola_ml/_wire",
            "platform/src/kryvola_platform/_spec",
            ".github/workflows/worker.yml",
            ".github/workflows/check.yml",
            "kryvola",
            "tests/m15_cases.json",
        ])
        .output()?;
    require(out.status.success())?;
    let paths = std::str::from_utf8(&out.stdout)
        .map_err(Error::other)?
        .split_terminator('\0')
        .collect::<BTreeSet<_>>();
    let mut files = Vec::new();
    for path in paths {
        let src = root.join(path);
        real(&src)?;
        if !src.try_exists()? {
            continue;
        }
        let meta = src.symlink_metadata()?;
        require(meta.is_file())?;
        let data = fs::read(src)?;
        files.push((path, meta.permissions().mode() & 0o111, sha(&data)));
        if let Some(dir) = dest {
            let target = dir.join(path);
            fs::create_dir_all(target.parent().unwrap())?;
            fs::write(&target, data)?;
            fs::set_permissions(target, meta.permissions())?;
        }
    }
    require(!files.is_empty())?;
    Ok(sha(&serde_json::to_vec(&files)?))
}

pub(super) fn unchanged(root: &Path, expected: &str) -> io::Result<()> {
    require(snapshot(root, None)? == expected)
}

pub(super) fn harness(cargo: &mut Command, src: &Path, target: &Path) -> io::Result<Vec<u8>> {
    let out = cargo
        .current_dir(src)
        .args([
            "test",
            "--frozen",
            "--profile",
            "owner",
            "-p",
            "kryvola-sdk",
            "--lib",
            "--no-run",
            "--message-format=json-render-diagnostics",
            "--target-dir",
        ])
        .arg(target)
        .stderr(std::process::Stdio::inherit())
        .output()?;
    require(out.status.success())?;
    let mut paths = Vec::new();
    for line in out.stdout.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let row: Value = serde_json::from_slice(line)?;
        if row["reason"] == "compiler-artifact"
            && row["profile"]["test"] == true
            && row["target"]["name"] == "kryvola_sdk"
        {
            paths.push(
                row["executable"]
                    .as_str()
                    .ok_or_else(|| Error::other("missing fixture"))?
                    .to_owned(),
            );
        }
    }
    require(paths.len() == 1)?;
    fs::read(&paths[0])
}

fn validate(root: &Path, pin: &str) -> io::Result<String> {
    package::verify_as(root, pin, Kind::Development)?;
    let v: Value = serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
    let digest = v["revision"]
        .as_str()
        .ok_or_else(|| Error::other("missing digest"))?;
    unchanged(Path::new("."), digest)?;
    Ok(digest.into())
}

fn infer(root: &Path, pin: &str) -> io::Result<()> {
    let digest = validate(root, pin)?;
    require(std::env::var("KRYVOLA_DISPOSABLE_PAIR").as_deref() == Ok("1"))?;
    let root = root.canonicalize()?;
    for (name, installed) in [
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
        require(fs::read(root.join(name))? == fs::read(installed)?)?;
    }
    let out = Command::new("timeout")
        .args(["--kill-after=5", "420"])
        .arg(root.join("fixture"))
        .args(["--ignored", "installed_pair", "--nocapture"])
        .env("PROBE_ROOT", &root)
        .output()?;
    let rows: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix("M15_SAMPLE "))
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    require(
        out.status.success()
            && rows.len() == 2
            && rows
                .iter()
                .enumerate()
                .all(|(i, row)| row["request"] == i + 1 && row["matched"] == true),
    )?;
    require(validate(&root, pin)? == digest)?;
    println!(
        "{}",
        json!({"working_sha256":digest,"manifest_sha256":pin,"matched":2,"qualified":false,"production":false,"distribution":false})
    );
    Ok(())
}

pub fn run(args: &[String]) -> io::Result<()> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["digest"] => println!("{}", snapshot(Path::new("."), None)?),
        ["setup"] => {
            require(
                Command::new(env!("CARGO"))
                    .args(["fetch", "--locked"])
                    .status()?
                    .success(),
            )?;
            super::roles().map_err(Error::other)?;
            super::contracts::contracts(false)?;
        }
        ["build", root, uid] => return package::build(Kind::Development, Path::new(root), uid),
        ["verify", root, pin] => println!("{}", validate(Path::new(root), pin)?),
        ["infer", root, pin] => return infer(Path::new(root), pin),
        _ => {
            return Err(Error::other(
                "dev setup | digest | build DEST UID | verify ROOT PIN | infer ROOT PIN",
            ));
        }
    }
    Ok(())
}

#[test]
fn changed_during_build_rejects_snapshot() {
    let root = std::env::temp_dir().join(format!("source-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap()
            .success()
    );
    let path = root.join("Cargo.toml");
    fs::write(&path, "old").unwrap();
    let dest = root.join("copy");
    let prior = snapshot(&root, Some(&dest)).unwrap();
    unchanged(&root, &prior).unwrap();
    fs::write(&path, "new").unwrap();
    assert!(unchanged(&root, &prior).is_err());
    assert_eq!(fs::read(dest.join("Cargo.toml")).unwrap(), b"old");
    fs::remove_dir_all(root).unwrap();
}
