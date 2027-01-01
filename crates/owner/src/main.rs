//! Local owner binary. Only the private codec child handles the native client key.
mod codec;
mod custody;
mod disclosure;
use std::{
    io::{Read, Write},
    process::{Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, ()>;

fn capture(
    mut command: Command,
    input: &[&[u8]],
    limit: usize,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    let start = Instant::now();
    let mut child = command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())?;
    let mut writer = child.stdin.take().ok_or(())?;
    let reader = child.stdout.take().ok_or(())?;
    // Neither pipe can block the supervising thread, even if the child
    // stops reading before it has consumed a complete envelope.
    thread::scope(|scope| {
        let send = scope.spawn(move || input.iter().try_for_each(|part| writer.write_all(part)));
        let receive = scope.spawn(move || {
            let mut output = Zeroizing::new(Vec::with_capacity(limit.min(128)));
            reader
                .take(limit as u64 + 1)
                .read_to_end(&mut output)
                .map_err(|_| ())?;
            if output.len() > limit {
                return Err(());
            }
            Ok(output)
        });
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break,
                Ok(Some(_)) => return Err(()),
                Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(5)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(());
                }
            }
        }
        send.join().map_err(|_| ())?.map_err(|_| ())?;
        receive.join().map_err(|_| ())?
    })
}

fn invoke(operation: &str, input: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let mut command = Command::new("/proc/self/exe");
    command.args(["--codec", operation]);
    let limit = match operation {
        "init" | "backup" | "restore" => codec::MAX_ENVELOPE,
        "encrypt" => codec::MAX_EXPORT,
        "check" => 0,
        "open-result" => 2,
        _ => return Err(()),
    };
    let output = capture(command, input, limit, Duration::from_secs(60))?;
    if (limit == codec::MAX_ENVELOPE && output.is_empty()) || (limit == 2 && output.len() != 2) {
        return Err(());
    }
    Ok(output)
}

fn self_test() -> Result<()> {
    let mut random = std::fs::File::open("/dev/urandom").map_err(|_| ())?;
    let mut header = Zeroizing::new([0; 128]);
    random.read_exact(&mut *header).map_err(|_| ())?;
    let sealed = invoke("init", &[&*header])?;
    invoke("check", &[&*header, &sealed])?;
    let backup = invoke("backup", &[&*header, &sealed])?;
    random.read_exact(&mut header[..32]).map_err(|_| ())?;
    let restored = invoke("restore", &[&*header, &backup])?;
    invoke("check", &[&*header, &restored])?;
    println!("OWNER_CODEC_OK");
    Ok(())
}

fn run() -> std::result::Result<(), &'static str> {
    kryvola_owner_agent::protect()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, op] if mode == "--codec" => {
            codec::run(op.to_str().ok_or("OWNER_ARGUMENT")?).map_err(|_| "OWNER_CODEC_FAILED")
        }
        [mode] if mode == "self-test" => self_test().map_err(|_| "OWNER_CODEC_FAILED"),
        [action, root, slot] if action == "open-result" || action == "open-fetched" => {
            disclosure::open(
                root.as_ref(),
                slot.to_str().ok_or("OWNER_SLOT")?,
                action == "open-fetched",
            )
            .map_err(|_| "OWNER_OPEN_REJECTED")
        }
        [action, root, slot]
            if matches!(
                action.to_str(),
                Some("approve" | "verify-approval" | "revoke-approval")
            ) =>
        {
            disclosure::approval_command(
                action.to_str().ok_or("OWNER_ARGUMENT")?,
                root.as_ref(),
                slot.to_str().ok_or("OWNER_SLOT")?,
            )
        }
        [action, root, slot] => custody::run(action, root.as_ref(), slot),
        _ => Err("OWNER_ARGUMENT"),
    }
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    if let Err(code) = run() {
        eprintln!("{code}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_covers_blocked_input_and_reaps() {
        let start = std::time::Instant::now();
        let mut command = Command::new("/usr/bin/sleep");
        command.arg("30");
        assert!(
            capture(
                command,
                &[&vec![42; 1 << 20]],
                0,
                Duration::from_millis(100)
            )
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn rejects_partial_or_excess_output() {
        for script in ["printf abc", "printf ab && exit 1"] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            assert!(capture(command, &[], 2, Duration::from_secs(2)).is_err());
        }
    }
}
