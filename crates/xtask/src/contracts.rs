//! Reproduce frozen external projections without a schema compiler.
//! These pins cover already-linted data. Any change requires a new compatibility review.
use ring::digest::{SHA256, digest};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

type Files = BTreeMap<PathBuf, Vec<u8>>;
const GENERATED: &str = "f6cd03c7a99f84252c7e437359c1348a5781859496b071e1113f7275e7877c26";
const NATIVE: &str = "cd39e62b128523a494a2f29c3c146948d7e9cb80c141d5ec6f3be28dc1124f17";
const EXTERNAL: [(&str, &str); 3] = [
    (
        "openapi/status.yaml",
        "57a46ab75cb7a94bd9aaa3f99b3821fc64f33adb3725b64dfe094023b38e4c00",
    ),
    (
        "redocly.yaml",
        "3f2f220dff2b51fdd8ced6e053589a6b74b9bd9b6b1a2961cd74738131b8eeb0",
    ),
    (
        "buf.yaml",
        "b8004552a15d882fe4a55d813f23306e8405438d32ea568b1f9edf1938e49172",
    ),
];

pub(super) fn sha(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes))
}

pub(super) fn real(path: &Path) -> io::Result<()> {
    for part in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match part.symlink_metadata() {
            Ok(meta) if meta.is_symlink() => return Err(io::Error::other("linked projection")),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

fn read_tree(root: &Path, relative: &Path, files: &mut Files) -> io::Result<()> {
    for entry in fs::read_dir(root.join(relative))? {
        let entry = entry?;
        let path = relative.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_file() {
            files.insert(path, fs::read(entry.path())?);
        } else if kind.is_dir() {
            if entry.file_name() != "__pycache__" {
                read_tree(root, &path, files)?;
            }
        } else {
            return Err(io::Error::other("invalid projection entry"));
        }
    }
    Ok(())
}

fn tree(root: &Path) -> io::Result<Files> {
    real(root)?;
    let mut files = Files::new();
    if root.try_exists()? {
        read_tree(root, Path::new(""), &mut files)?;
    }
    Ok(files)
}

fn pinned(path: &Path, expected: &str) -> io::Result<Vec<u8>> {
    real(path)?;
    let bytes = fs::read(path)?;
    if sha(&bytes) != expected {
        return Err(io::Error::other(format!(
            "frozen contract changed: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

fn bundle(dir: &str, pin: &str) -> io::Result<Files> {
    let spec = Path::new("spec");
    let root = spec.join(dir);
    let bytes = pinned(&root.join("manifest.json"), pin)?;
    // Only the pinned inventory may supply relative paths.
    let manifest: Value = serde_json::from_slice(&bytes)?;
    let inventory = manifest["files"].as_object().unwrap();
    let files = tree(&root)?;
    if files.len() != inventory.len() + 1 {
        return Err(io::Error::other("unexpected inventory"));
    }
    for (name, expected) in inventory {
        if files
            .get(Path::new(name))
            .is_none_or(|bytes| sha(bytes) != *expected)
        {
            return Err(io::Error::other(format!("incompatible {dir}/{name}")));
        }
    }
    for (name, expected) in manifest["sources"].as_object().unwrap() {
        pinned(&spec.join(name), expected.as_str().unwrap())?;
    }
    Ok(files)
}

fn replace(root: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::create_dir_all(path.parent().unwrap())?;
    let tmp = root
        .parent()
        .unwrap()
        .join(format!(".contract-stage-{}", std::process::id()));
    let mut file = fs::File::create_new(&tmp)?;
    let result = file.write_all(bytes).and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub fn contracts(write: bool) -> io::Result<()> {
    for (path, pin) in EXTERNAL {
        pinned(&Path::new("spec").join(path), pin)?;
    }
    // Runtime YAML and schema digests are part of the generated manifest.
    // Reject extra documents that would otherwise escape both manifests.
    if tree(Path::new("spec/openapi"))?.len() != 3 {
        return Err(io::Error::other("unexpected OpenAPI inventory"));
    }
    let generated = bundle("generated", GENERATED)?;
    let native = bundle("bindings", NATIVE)?;
    let mut runtime = Files::new();
    for name in ["descriptor.bin", "schemas.json"] {
        runtime.insert(name.into(), native[Path::new(name)].clone());
    }
    for name in [
        "limits.json",
        "notifications/v2/Notification.schema.json",
        "runtime/OperationResponse.schema.json",
        "runtime/EnsureAttemptRequest.schema.json",
        "runtime/EnsureAttemptResponse.schema.json",
        "runtime/RegisterExecutionRequest.schema.json",
        "runtime/SelectResultRequest.schema.json",
        "runtime/SelectResultResponse.schema.json",
        "runtime/CancelOperationRequest.schema.json",
        "runtime/CancellationPending.schema.json",
        "runtime/Cancelled.schema.json",
        "runtime/FenceRecoveryRequest.schema.json",
        "runtime/RecoveryFenceResponse.schema.json",
    ] {
        runtime.insert(name.into(), generated[Path::new(name)].clone());
    }

    let packages = [
        ("engines/contracts/spec", &generated),
        ("engines/contracts/native", &native),
        ("fabric/contracts/spec", &generated),
        ("fabric/contracts/native", &native),
        ("fabric/src/kryvola_fabric/_spec", &runtime),
        ("ml/src/kryvola_ml/_spec", &generated),
        ("ml/src/kryvola_ml/_wire", &native),
        ("platform/src/kryvola_platform/_spec", &generated),
    ];
    let mut inventory = BTreeMap::new();
    let mut updates = Vec::new();
    for (dir, wanted) in packages {
        let root = Path::new(dir);
        let current = tree(root)?;
        if current.keys().any(|name| !wanted.contains_key(name)) {
            return Err(io::Error::other(format!("unlisted file in {dir}")));
        }
        for (name, bytes) in wanted {
            let path = root.join(name);
            if current.get(name) != Some(bytes) {
                if !write {
                    return Err(io::Error::other(format!("stale {}", path.display())));
                }
                updates.push((root, path.clone(), bytes));
            }
            inventory.insert(path, sha(bytes));
        }
    }
    for (root, path, bytes) in updates {
        replace(root, &path, bytes)?;
    }
    println!("{}", serde_json::to_string(&inventory)?);
    Ok(())
}
