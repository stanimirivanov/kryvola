use std::fs;
use std::path::Path;
use std::process::Command;

fn check(root: &Path) -> bool {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .current_dir(root)
        .env("CARGO_NET_OFFLINE", "true")
        .arg("roles")
        .status()
        .unwrap()
        .success()
}

#[test]
fn product_graph() {
    assert!(check(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
    ));
}

fn package(root: &Path, name: &str, extra: &str) {
    let dir = root.join(name);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "").unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2024'\n{extra}\n"),
    )
    .unwrap();
}

fn fixture(extra: &str, lock: bool) -> bool {
    let dir = std::env::temp_dir().join(format!(
        "xtask-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap()
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nresolver='3'\nmembers=['worker','owner']\nexclude=['protocol','kryvola-oracle']\n",
    )
    .unwrap();
    package(
        &dir,
        "worker",
        "[dependencies]\nprotocol={path='../protocol'}",
    );
    package(&dir, "protocol", extra);
    package(&dir, "owner", "");
    package(&dir, "kryvola-oracle", "");
    if lock {
        assert!(
            Command::new(env!("CARGO"))
                .current_dir(&dir)
                .args(["generate-lockfile", "--offline"])
                .status()
                .unwrap()
                .success()
        );
    }
    let passed = check(&dir);
    assert_eq!(dir.join("Cargo.lock").exists(), lock);
    fs::remove_dir_all(dir).unwrap();
    passed
}

#[test]
fn separate_owner_is_allowed() {
    assert!(fixture("", true));
}

#[test]
fn reject_transitive_owner() {
    assert!(!fixture(
        "[build-dependencies]\nalias={package='owner',path='../owner'}",
        true
    ));
}

#[test]
fn reject_unexpected_feature() {
    assert!(!fixture("[features]\ndefault=['extra']\nextra=[]", true));
}

#[test]
fn reject_missing_lock() {
    assert!(!fixture("", false));
}

#[test]
fn allow_test_only_owner_fixture() {
    assert!(fixture("[dev-dependencies]\nowner={path='../owner'}", true));
}

#[test]
fn no_runtime_oracle_edge() {
    assert!(!fixture(
        "[dependencies]\nmodel={package='kryvola-oracle',path='../kryvola-oracle'}",
        true
    ));
}
