use kryvola_sdk::{Client, Handle, RuntimeCode};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::unix::net::UnixListener,
    process::Command,
    time::Duration,
};

fn handle() -> Handle {
    Handle {
        tenant_scope: "tenant-fixture".into(),
        operation_id: "operation-1".into(),
        workflow_epoch: 0,
    }
}
fn response(state: &str, status: Value) -> Value {
    let control: Value = serde_json::from_str(include_str!(
        "../../../spec/generated/fixtures/control.json"
    ))
    .unwrap();
    json!({"schema_version":"1","waiting_attempt":null,"state":state,
        "response":{"schema_version":"1","public_status":status,"operation":control["Operation"]}})
}
fn exchange(action: u8, reply: Value, check: impl FnOnce(&Client)) {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = Client {
        socket,
        daemon_uid: rustix::process::geteuid().as_raw(),
    };
    std::thread::scope(|s| {
        s.spawn(|| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut socket = loop {
                if let Ok((socket, _)) = listener.accept() {
                    break socket;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            };
            let mut expected = vec![7, action, 14];
            expected.extend(b"tenant-fixture\x0boperation-1");
            expected.extend(0u64.to_le_bytes());
            let mut header = vec![0; expected.len()];
            socket.read_exact(&mut header).unwrap();
            assert_eq!(header, expected);
            socket.write_all(&[9; 32]).unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).unwrap();
            assert_eq!(request, [&[action][..], &[9; 32]].concat());
            socket.write_all(reply.to_string().as_bytes()).unwrap();
        });
        check(&client);
    });
}

#[test]
fn cli_reconnects_and_redacts() {
    for (action, reply, label) in [
        (
            "status",
            response("RELEASE", json!("COMPUTE_SELECTED")),
            "COMPUTE_SELECTED",
        ),
        ("wait", response("RELEASED", json!("RELEASED")), "RELEASED"),
        (
            "cancel",
            json!({"schema_version":"1","outcome":"CANCELLED","fence":"7"}),
            "CANCELLED 7",
        ),
    ] {
        exchange(if action == "cancel" { 2 } else { 1 }, reply, |client| {
            let output = Command::new(env!("CARGO_BIN_EXE_kryvola-sdk"))
                .arg(action)
                .arg(&client.socket)
                .arg(client.daemon_uid.to_string())
                .args(["tenant-fixture", "operation-1", "0"])
                .output()
                .unwrap();
            assert!(output.status.success());
            assert!(output.stderr.is_empty());
            assert_eq!(output.stdout, format!("{label}\n").as_bytes());
        });
    }
}
#[test]
fn no_early_ack_and_no_foreign_status() {
    for reply in [
        json!({"schema_version":"1","outcome":"CANCELLATION_PENDING"}),
        json!({"schema_version":"1","outcome":"CANCELLED","fence":"0"}),
    ] {
        exchange(2, reply, |client| {
            assert!(client.cancel(&handle()).is_err())
        });
    }
    let mut foreign = response("RELEASED", json!("RELEASED"));
    foreign["response"]["operation"]["operation_id"] = json!("foreign");
    exchange(1, foreign, |client| {
        assert_eq!(client.status(&handle()), Err(RuntimeCode::InvalidRequest))
    });
    exchange(1, RuntimeCode::Forbidden.body(), |client| {
        assert_eq!(client.status(&handle()), Err(RuntimeCode::Forbidden))
    });
}

#[test]
fn wait_timeout_preserves_the_operation() {
    exchange(
        1,
        response("RELEASE", json!("COMPUTE_SELECTED")),
        |client| {
            assert_eq!(client.wait(&handle(), Duration::from_millis(200)), Ok(None));
        },
    );
}

#[test]
fn invalid_os_argument_is_redacted() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let out = Command::new(env!("CARGO_BIN_EXE_kryvola-sdk"))
        .arg(OsStr::from_bytes(b"private\xff"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(
        out.stderr,
        format!("{}\n", RuntimeCode::InvalidRequest.body()).as_bytes()
    );
}
