//! kryvola-sdk status|wait|cancel SOCKET DAEMON_UID TENANT OPERATION EPOCH [WAIT_MS]
use kryvola_sdk::{Client, Handle, RuntimeCode};
use std::{process::ExitCode, time::Duration};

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
