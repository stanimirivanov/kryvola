//! kryvola-sdk status|wait|cancel SOCKET DAEMON_UID TENANT OPERATION EPOCH [WAIT_MS]
use kryvola_sdk::{Client, Handle, RuntimeCode};
use std::{
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    process::ExitCode,
    time::Duration,
};

fn save(path: &str, bytes: &[u8]) -> Result<(), RuntimeCode> {
    let mut out = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| RuntimeCode::Unavailable)?;
    out.write_all(bytes)
        .and_then(|_| out.sync_all())
        .map_err(|_| RuntimeCode::Unavailable)
}

fn run() -> Result<String, RuntimeCode> {
    let invalid = RuntimeCode::InvalidRequest;
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| invalid))
        .collect::<Result<_, _>>()?;
    let [action, socket, uid, tenant, operation, epoch, rest @ ..] = args.as_slice() else {
        return Err(invalid);
    };
    let client = Client {
        socket: socket.into(),
        daemon_uid: uid.parse().map_err(|_| invalid)?,
    };
    let handle = Handle {
        tenant_scope: tenant.clone(),
        operation_id: operation.clone(),
        workflow_epoch: epoch.parse().map_err(|_| invalid)?,
    };
    match (action.as_str(), rest) {
        ("release" | "fetch", [pin, output]) | ("open", [pin, _, _, _, output]) => {
            let key = blake3::Hash::from_hex(pin).map_err(|_| invalid)?;
            let mut packet = Vec::new();
            std::io::stdin()
                .take(65537)
                .read_to_end(&mut packet)
                .map_err(|_| RuntimeCode::Unavailable)?;
            if action == "release" {
                save(output, &client.release(&handle, &packet, key.as_bytes())?)?;
                return Ok("RELEASED".into());
            }
            let fetched = client.fetch(&handle, &packet, key.as_bytes())?;
            if action == "fetch" {
                save(output, fetched.ciphertext())?;
                Ok("FETCHED".into())
            } else {
                let result = client.open(&fetched, rest[1].as_ref(), rest[2].as_ref(), &rest[3])?;
                save(output, &result)?;
                Ok("OPENED".into())
            }
        }
        #[cfg(feature = "status-probe")]
        ("status-probe", []) => client.status_probe(&handle),
        ("status", []) => Ok(client.status(&handle)?.label().to_owned()),
        ("cancel", []) => Ok(format!("CANCELLED {}", client.cancel(&handle)?)),
        ("wait", [] | [_]) => {
            let ms = rest
                .first()
                .map(|x| x.parse())
                .transpose()
                .map_err(|_| invalid)?
                .unwrap_or(30000);
            Ok(client
                .wait(&handle, Duration::from_millis(ms))?
                .map_or("WAIT_TIMEOUT", |s| s.label())
                .to_owned())
        }
        _ => Err(invalid),
    }
}
fn main() -> ExitCode {
    match run() {
        Ok(label) => {
            println!("{label}");
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("{}", code.body());
            ExitCode::FAILURE
        }
    }
}

#[test]
fn result_never_overwrites_a_prior_file_or_follows_a_link() {
    use std::{fs, os::unix::fs::symlink};
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("first");
    let link = root.path().join("second");
    save(file.to_str().unwrap(), b"first").unwrap();
    symlink(&file, &link).unwrap();
    for path in [&file, &link] {
        assert!(save(path.to_str().unwrap(), b"second").is_err());
    }
    assert_eq!(fs::read(file).unwrap(), b"first");
}
