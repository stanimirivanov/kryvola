//! Native partitions during parity. Rust chooses each command, while the
//! original leaf tools retain policy, signing controls and isolated builds.
use super::contracts::{real, sha};
use serde_json::Value;
use std::{
    fs,
    io::{self, Error},
    path::Path,
    process::Command,
};

type Steps = Vec<&'static [&'static str]>;
const RECIPE: &str = "c87e7ccdc65519db3a73e0651102ccfa53faa01a2330c531c87e6eb833078888";
const TOOLS: [(&str, &str); 2] = [
    (
        "cosign",
        "4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71",
    ),
    (
        "syft",
        "64c9631c3560336c55c549df0de08cd577d02399c9de807ac390960a4ed5c351",
    ),
];

fn plan(stage: &str) -> io::Result<Steps> {
    Ok(match stage {
        "foundation" => vec![
            &["python", "tools/verify.py", "fast"],
            &["python", "-m", "unittest", "discover", "-s", "tests", "-v"],
            &["cargo", "test", "--locked", "--workspace"],
            &[
                "cargo",
                "run",
                "--locked",
                "-p",
                "kryvola-fake-engine",
                "--",
                "conformance",
            ],
            &[
                "cmake",
                "-S",
                "cpp",
                "-B",
                "build/cpp",
                "-G",
                "Ninja",
                "-DCMAKE_BUILD_TYPE=Debug",
            ],
            &["cmake", "--build", "build/cpp"],
            &["ctest", "--test-dir", "build/cpp", "--output-on-failure"],
            &[
                "cargo",
                "run",
                "--locked",
                "-p",
                "kryvola-engine-api",
                "--example",
                "inspect",
            ],
            &["./build/cpp/engine_foundation"],
        ],
        "owner" => vec![
            &[
                "cargo",
                "test",
                "--release",
                "--locked",
                "--manifest-path",
                "crates/owner-crypto/Cargo.toml",
            ],
            &["python", "tools/owner_wheel.py"],
        ],
        "tfhe" => vec![
            &["python", "tools/feasibility.py", "tfhe-codec"],
            &["python", "tools/feasibility.py", "tfhe-eval"],
            &["python", "tools/feasibility.py", "tfhe-compact"],
            &[
                "cargo",
                "test",
                "--release",
                "--locked",
                "--manifest-path",
                "crates/cpu-evaluator/Cargo.toml",
            ],
            &["python", "tools/cpu_boundary.py"],
        ],
        "native-reproduction" => vec![&["python", "tools/native_build.py", "qualify"]],
        "fake-evaluator" => vec![&[
            "python",
            "tools/ci.py",
            "qualification",
            "--role",
            "fake-evaluator",
        ]],
        "cpu-evaluator" => vec![&[
            "python",
            "tools/ci.py",
            "qualification",
            "--role",
            "cpu-evaluator",
        ]],
        "owner-fixture" => vec![&[
            "python",
            "tools/ci.py",
            "qualification",
            "--role",
            "owner-fixture",
        ]],
        _ => return Err(Error::other("unknown native stage")),
    })
}

fn pinned(path: &Path, pin: &str) -> io::Result<()> {
    real(path)?;
    if !path.is_file() || sha(&fs::read(path)?) != pin {
        return Err(Error::other("native input changed"));
    }
    Ok(())
}

fn reproduced(first: &Path, second: &Path, manifest: &Value, role: &str) -> io::Result<()> {
    real(first)?;
    let bytes = fs::read(first)?;
    if bytes.is_empty()
        || manifest["role"] != role
        || manifest["distribution"]
            != if role == "fake-evaluator" {
                "FAKE_ONLY_EXPERIMENTAL"
            } else {
                "DENY"
            }
    {
        return Err(Error::other("unexpected native qualification"));
    }
    pinned(second, &sha(&bytes))
}

fn qualification(build: &Path, role: &str) -> io::Result<()> {
    let binary = match role {
        "fake-evaluator" => "kryvola-fake-engine",
        "cpu-evaluator" | "owner-fixture" => "kryvola-tfhe-codec-experiment",
        _ => return Err(Error::other("unapproved role")),
    };
    for (name, pin) in TOOLS {
        pinned(&build.join("release-tools").join(name), pin)?
    }
    let path = build.join("packages").join(role).join("manifest.json");
    real(&path)?;
    reproduced(
        &build.join(format!("{role}-first")),
        &build.join(format!("repro-{role}/release/{binary}")),
        &serde_json::from_slice(&fs::read(path)?)?,
        role,
    )
}

pub fn run(args: &[String]) -> io::Result<()> {
    let stage = match args {
        [action, stage] if action == "plan" => {
            println!("{}", serde_json::to_string(&plan(stage)?)?);
            return Ok(());
        }
        [stage] => stage,
        _ => return Err(Error::other("native [plan] STAGE")),
    };
    let steps = plan(stage)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../engines")
        .canonicalize()?;
    if stage == "native-reproduction" {
        pinned(&root.join("containers/Native-Build.Dockerfile"), RECIPE)?
    }
    for step in steps {
        println!("+ {}", step.join(" "));
        let status = Command::new(step[0])
            .args(&step[1..])
            .current_dir(&root)
            .env("RUSTUP_TOOLCHAIN", "1.98.1")
            .status()?;
        if !status.success() {
            return Err(Error::other(format!("{stage} failed: {status}")));
        }
    }
    if matches!(
        stage.as_str(),
        "fake-evaluator" | "cpu-evaluator" | "owner-fixture"
    ) {
        qualification(&root.join("build"), stage)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_only() {
        for name in ["local-prover", "qualification", "../owner", "publish"] {
            assert!(plan(name).is_err());
        }
        for role in ["cpu-evaluator", "fake-evaluator", "owner-fixture"] {
            assert_eq!(
                plan(role).unwrap()[0],
                ["python", "tools/ci.py", "qualification", "--role", role]
            );
        }
    }

    #[test]
    fn altered_tool_or_reproduction_fails() {
        let dir = std::env::temp_dir().join(format!("native-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let first = dir.join("first");
        let second = dir.join("second");
        let manifest = serde_json::json!({"role":"cpu-evaluator","distribution":"DENY"});
        fs::write(&first, b"valid").unwrap();
        fs::write(&second, b"valid").unwrap();
        let check = || reproduced(&first, &second, &manifest, "cpu-evaluator");
        check().unwrap();
        assert!(reproduced(&first, &second, &manifest, "owner-fixture").is_err());
        fs::write(&second, b"other").unwrap();
        assert!(check().is_err());
        pinned(&first, &sha(b"valid")).unwrap();
        fs::write(&first, b"altered").unwrap();
        assert!(pinned(&first, &sha(b"valid")).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
