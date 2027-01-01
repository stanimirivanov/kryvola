use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
};
// Never use a desktop session or its key store for qualification.
pub struct Keyring {
    bus: std::process::Child,
    daemon: Option<std::process::Child>,
    _home: tempfile::TempDir,
}

impl Drop for Keyring {
    fn drop(&mut self) {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = self.bus.kill();
        let _ = self.bus.wait();
    }
}

impl Keyring {
    pub fn start(mode: &str, sdk: &mut Command) -> Self {
        use std::io::BufRead;
        let home = tempfile::tempdir().unwrap();
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let bus_path = format!("unix:path={}", home.path().join("bus").display());
        let command = |name: &str| {
            let mut cmd = Command::new(name);
            cmd.env_clear()
                .env("PATH", "/usr/bin")
                .env("HOME", home.path())
                .env("XDG_RUNTIME_DIR", home.path())
                .env("DBUS_SESSION_BUS_ADDRESS", &bus_path);
            cmd
        };
        let mut bus = command("/usr/bin/dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .arg(format!("--address={bus_path}"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufReader::new(bus.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.starts_with(&bus_path));
        let mut daemon = command("/usr/bin/gnome-keyring-daemon")
            .args(["--unlock", "--foreground", "--components=secrets"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        daemon
            .stdin
            .take()
            .unwrap()
            .write_all(b"disposable")
            .unwrap();
        assert!(
            command("/usr/bin/gdbus")
                .args([
                    "wait",
                    "--session",
                    "--timeout",
                    "10",
                    "org.freedesktop.secrets"
                ])
                .status()
                .unwrap()
                .success()
        );
        let value = match mode {
            "malformed" => "not-hex".into(),
            "substituted" => "04".repeat(32),
            _ => "03".repeat(32),
        };
        let mut put = command("/usr/bin/secret-tool")
            .args([
                "store",
                "--label=disposable",
                "application",
                "kryvola-owner-v1",
                "slot",
                "test",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        put.stdin
            .take()
            .unwrap()
            .write_all(value.as_bytes())
            .unwrap();
        assert!(put.wait().unwrap().success());
        sdk.env("DBUS_SESSION_BUS_ADDRESS", &bus_path);
        let mut keyring = Self {
            bus,
            daemon: Some(daemon),
            _home: home,
        };
        if mode == "unavailable" {
            let mut child = keyring.daemon.take().unwrap();
            child.kill().unwrap();
            child.wait().unwrap();
            keyring.bus.kill().unwrap();
            keyring.bus.wait().unwrap();
        }
        keyring
    }
}
