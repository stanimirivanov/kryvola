//! Research-only proof partitions. The two hosts consume one pinned guest pair.
use super::contracts::{real, sha};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Error, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const CLI: &str = "0eb8a2b3eef9b498443a338a545422a7acd37ee08d17d784a9c16f4c0bfb975b";
const IMAGE: &str = "ghcr.io/succinctlabs/sp1@sha256:6d90b1692f07519817533bafeefd6ea3d1c4c0d1cd7cffe9844d2ae37d034b08";
const PROFILE: &str = "e52231b02ab2884847d890a03ed4d3744edf49ea062e271400cbff722a1a64b8";

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::other("invalid research proof evidence"))
    }
}
fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    real(path)?;
    let meta = path.symlink_metadata()?;
    require(meta.is_file() && (1..=limit).contains(&meta.len()))?;
    fs::read(path)
}
fn verify(dir: &Path, revision: &str, pin: &str) -> io::Result<String> {
    require(fs::read_dir(dir)?.count() == 3)?;
    let manifest = read(&dir.join("manifest.json"), 8192)?;
    require(sha(&manifest) == pin)?;
    let main = read(&dir.join("metadata.elf"), 64 << 20)?;
    let other = read(&dir.join("alternate.elf"), 64 << 20)?;
    let expected = json!({"version":1,"source_revision":revision,"cli_sha256":CLI,"image":IMAGE,
        "profile_sha256":PROFILE,"files":{"metadata.elf":sha(&main),"alternate.elf":sha(&other)}});
    require(main != other && manifest == serde_json::to_vec(&expected)?)?;
    Ok(blake3::hash(&main).to_hex().to_string())
}

fn samples(report: &Value, guest: &str) -> io::Result<()> {
    let rows = report["samples"]
        .as_array()
        .ok_or_else(|| Error::other("missing proof measurements"))?;
    require(
        report["profile_sha256"] == PROFILE
            && report["production_qualified"] == false
            && report["experiment"] == "proof-modes"
            && rows.len() == 2,
    )?;
    for (index, row) in rows.iter().enumerate() {
        let native = &row["native"];
        require(
            row["index"] == index
                && native["elf_blake3"] == guest
                && native["mode"] == "CORE_CPU"
                && native["outcome"] == 0
                && native["negative_cases"] == 7,
        )?;
    }
    Ok(())
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Run {
    root: PathBuf,
    dir: PathBuf,
    revision: String,
}
impl Run {
    fn command(&self, stage: &str) -> Command {
        let mut cmd = Command::new("python");
        cmd.current_dir(&self.root)
            .args(["tools/ci.py", stage])
            .env("KRYVOLA_LOCAL_GUEST_DIR", &self.dir)
            .env_remove("GITHUB_OUTPUT");
        cmd
    }
    fn build(&self, tmp: &Path) -> io::Result<String> {
        let file = tmp.join("digest");
        require(
            self.command("sp1-guests")
                .env("GITHUB_OUTPUT", &file)
                .status()?
                .success(),
        )?;
        let line = fs::read_to_string(file)?;
        let pin = line
            .trim()
            .strip_prefix("manifest_sha256=")
            .ok_or_else(|| Error::other("missing guest pin"))?;
        verify(&self.dir, &self.revision, pin)?;
        Ok(pin.to_owned())
    }
    fn host(&self, stage: &str, pin: &str) -> io::Result<()> {
        let guest = verify(&self.dir, &self.revision, pin)?;
        let mut cmd = self.command(stage);
        cmd.args(["--manifest-sha256", pin]);
        if stage == "sp1-measurements" {
            let out = cmd.stderr(Stdio::inherit()).output()?;
            require(out.status.success() && out.stdout.len() <= 1 << 20)?;
            let report: Value = serde_json::from_slice(&out.stdout)?;
            samples(&report, &guest)?;
            println!("{report}");
        } else {
            require(stage == "sp1-qualification" && cmd.status()?.success())?;
        }
        require(verify(&self.dir, &self.revision, pin)? == guest)?;
        println!(
            "{}",
            json!({"stage":stage,"guest_manifest_sha256":pin,"revision":self.revision,"production_qualified":false,"m1_assurance":false})
        );
        Ok(())
    }
}
pub fn run(args: &[String]) -> io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../engines")
        .canonicalize()?;
    let head = Command::new("git")
        .current_dir(&root)
        .args(["rev-parse", "HEAD"])
        .output()?;
    require(head.status.success())?;
    let revision = String::from_utf8(head.stdout)
        .map_err(Error::other)?
        .trim()
        .to_owned();
    require(
        revision.len() == 40
            && env::var("GITHUB_SHA")
                .ok()
                .is_none_or(|sha| sha == revision),
    )?;
    let path = env::temp_dir().join(format!("kryvola-proof-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let tmp = Temp(path.canonicalize()?);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let dir = if args == ["sp1-local"] {
        tmp.0.join("elf")
    } else {
        root.join("build/sp1/elf")
    };
    let run = Run {
        root,
        dir,
        revision,
    };
    match args.as_slice() {
        ["sp1-guests"] => {
            let out = env::var_os("GITHUB_OUTPUT").ok_or_else(|| Error::other("missing output"))?;
            let pin = run.build(&tmp.0)?;
            writeln!(
                fs::OpenOptions::new().create(true).append(true).open(out)?,
                "manifest_sha256={pin}"
            )
        }
        ["sp1-local"] => {
            let pin = run.build(&tmp.0)?;
            run.host("sp1-measurements", &pin)?;
            run.host("sp1-qualification", &pin)
        }
        [stage @ ("sp1-measurements" | "sp1-qualification"), pin] => run.host(stage, pin),
        _ => Err(Error::other("unknown proof stage or missing guest digest")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_hosts_require_the_same_complete_guest_set() {
        let path = env::temp_dir().join(format!("guests-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let dir = Temp(path);
        let rev = "a".repeat(40);
        let names = ["metadata.elf", "alternate.elf"];
        for name in names {
            fs::write(dir.0.join(name), name).unwrap()
        }
        let manifest = json!({"version":1,"source_revision":rev,"cli_sha256":CLI,"image":IMAGE,
            "profile_sha256":PROFILE,"files":{"metadata.elf":sha(names[0].as_bytes()),"alternate.elf":sha(names[1].as_bytes())}});
        let data = serde_json::to_vec(&manifest).unwrap();
        let pin = sha(&data);
        fs::write(dir.0.join("manifest.json"), &data).unwrap();
        assert_eq!(
            verify(&dir.0, &rev, &pin).unwrap(),
            blake3::hash(names[0].as_bytes()).to_hex().to_string()
        );
        assert!(verify(&dir.0, &"b".repeat(40), &pin).is_err());
        assert!(verify(&dir.0, &rev, &"0".repeat(64)).is_err());
        for name in names {
            let path = dir.0.join(name);
            fs::write(&path, "changed").unwrap();
            assert!(verify(&dir.0, &rev, &pin).is_err());
            fs::write(&path, name).unwrap();
        }
        fs::write(dir.0.join("extra"), "extra").unwrap();
        assert!(verify(&dir.0, &rev, &pin).is_err());
    }

    #[test]
    fn missing_sample_stale_guest_and_unapproved_mode_fail() {
        let guest = "a".repeat(64);
        let native = json!({"mode":"CORE_CPU","outcome":0,"negative_cases":7,"elf_blake3":guest});
        let valid = json!({"experiment":"proof-modes","profile_sha256":PROFILE,"production_qualified":false,
            "samples":[{"index":0,"native":native},{"index":1,"native":native}]});
        samples(&valid, &guest).unwrap();
        for field in ["mode", "elf_blake3", "negative_cases", "outcome"] {
            let mut bad = valid.clone();
            bad["samples"][1]["native"][field] = json!("COMPRESSED");
            assert!(samples(&bad, &guest).is_err());
        }
        let mut bad = valid.clone();
        bad["production_qualified"] = json!(true);
        assert!(samples(&bad, &guest).is_err());
        let mut bad = valid;
        bad["samples"].as_array_mut().unwrap().pop();
        assert!(samples(&bad, &guest).is_err());
    }
}
