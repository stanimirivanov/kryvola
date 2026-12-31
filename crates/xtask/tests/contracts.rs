use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(root: &Path, write: bool) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xtask"));
    cmd.current_dir(root).arg("contracts");
    if write {
        cmd.arg("--write");
    }
    cmd.output().unwrap()
}

#[test]
fn current_packages_match() {
    let output = run(&source(), false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn copy(root: &Path, file: &Path) {
    let target = root.join("spec").join(file);
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::copy(source().join("spec").join(file), target).unwrap();
}

#[test]
fn reproduce_and_refuse_drift() {
    let root = std::env::temp_dir().join(format!("contracts-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for path in ["openapi/status.yaml", "buf.yaml", "redocly.yaml"] {
        copy(&root, Path::new(path));
    }
    for dir in ["generated", "bindings"] {
        let file = Path::new(dir).join("manifest.json");
        copy(&root, &file);
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("spec").join(file)).unwrap()).unwrap();
        for path in manifest["files"].as_object().unwrap().keys() {
            copy(&root, &Path::new(dir).join(path));
        }
        for path in manifest["sources"].as_object().unwrap().keys() {
            copy(&root, Path::new(path));
        }
    }
    let first = run(&root, true);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    for again in [run(&root, true), run(&root, false)] {
        assert!(again.status.success());
        assert_eq!(first.stdout, again.stdout);
    }
    for (name, from, to) in [
        ("openapi/status.yaml", "/v1/jobs/{job_id}:", "/other:"),
        ("openapi/runtime.yaml", "/v1/compute-approvals:", "/other:"),
        (
            "generated/proto/kryvola/spec/v1/artifact_ref.proto",
            "tenant_scope = 2",
            "tenant_scope = 42",
        ),
    ] {
        let path = root.join("spec").join(name);
        let original = fs::read_to_string(&path).unwrap();
        let changed = original.replace(from, to);
        assert_ne!(original, changed);
        fs::write(&path, changed).unwrap();
        assert!(!run(&root, true).status.success());
        fs::write(&path, original).unwrap();
    }
    let extra = root.join("spec/openapi/unknown.yaml");
    fs::write(&extra, "openapi: 3.1.0").unwrap();
    let accepted = run(&root, false).status.success();
    fs::remove_file(extra).unwrap();
    let package = root.join("fabric/src/kryvola_fabric/_spec");
    fs::write(package.join("limits.json"), "stale").unwrap();
    assert!(!run(&root, false).status.success());
    assert!(run(&root, true).status.success());
    fs::write(package.join("unlisted"), "preserve").unwrap();
    assert!(!run(&root, true).status.success());
    assert_eq!(
        fs::read_to_string(package.join("unlisted")).unwrap(),
        "preserve"
    );
    fs::remove_dir_all(root).unwrap();
    assert!(!accepted);
}
