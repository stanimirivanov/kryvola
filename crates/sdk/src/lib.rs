//! Owner-side Rust client for the local development profile.
use std::{
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
};

pub struct Encrypted {
    evaluation: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn read_frame(mut input: impl Read) -> io::Result<Encrypted> {
    let mut header = [0; 8];
    input.read_exact(&mut header)?;
    let size = |i| u32::from_le_bytes(header[i..i + 4].try_into().unwrap()) as usize;
    let (a, b) = (size(0), size(4));
    if !(1..=64 << 20).contains(&a) || !(1..=2097168).contains(&b) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut evaluation = vec![0; a];
    let mut ciphertext = vec![0; b];
    input.read_exact(&mut evaluation)?;
    input.read_exact(&mut ciphertext)?;
    if input.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Encrypted {
        evaluation,
        ciphertext,
    })
}

impl Encrypted {
    /// Use a trusted absolute path to the installed owner binary. Only the
    /// session bus address is forwarded. The pair travels over stdin.
    pub fn encrypt(owner: &Path, root: &Path, slot: &str, pair: [u8; 2]) -> io::Result<Self> {
        if !owner.is_absolute() || !root.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let bus =
            std::env::var_os("DBUS_SESSION_BUS_ADDRESS").ok_or(io::ErrorKind::PermissionDenied)?;
        let mut cmd = Command::new("/usr/bin/timeout");
        cmd.env_clear()
            .env("DBUS_SESSION_BUS_ADDRESS", bus)
            .args(["--kill-after=2s", "80s"])
            .arg(owner)
            .arg("encrypt")
            .arg(root)
            .arg(slot);
        run(cmd, pair)
    }
    pub fn evaluation_key(&self) -> &[u8] {
        &self.evaluation
    }
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

fn run(mut cmd: Command, pair: [u8; 2]) -> io::Result<Encrypted> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = child.stdin.take().unwrap().write_all(&pair);
    let response = result.and_then(|_| read_frame(child.stdout.take().unwrap()));
    if !child.wait()?.success() {
        return Err(io::Error::other("owner encryption failed"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn child_must_succeed_even_after_complete_frame() {
        for status in [0, 1] {
            let mut cmd = Command::new("/bin/sh");
            cmd.args([
                "-c",
                &format!(
                    r"cat >/dev/null; printf '\001\000\000\000\001\000\000\000ab'; exit {status}"
                ),
            ]);
            assert_eq!(run(cmd, [1, 2]).is_ok(), status == 0);
        }
    }

    #[test]
    fn exact_frame_only() {
        let frame = [2, 0, 0, 0, 1, 0, 0, 0, 11, 22, 33];
        for i in 0..frame.len() {
            assert!(read_frame(&frame[..i]).is_err());
        }
        for (i, len) in [(0, 0u32), (4, 0), (0, (64 << 20) + 1), (4, 2097169)] {
            let mut bad = frame;
            bad[i..i + 4].copy_from_slice(&len.to_le_bytes());
            assert!(read_frame(&bad[..]).is_err());
        }
        assert!(read_frame((&frame[..]).chain(&[9][..])).is_err());
        let value = read_frame(&frame[..]).unwrap();
        assert_eq!(value.evaluation, [11, 22]);
        assert_eq!(value.ciphertext, [33]);
    }
}

#[cfg(test)]
mod submission_tests;

mod submit;
pub use kryvola_protocol::runtime::RuntimeCode;
pub use submit::{Client, Handle, Prepared, Submission};
pub fn digest(domain: &str, data: &[u8]) -> String {
    blake3::Hasher::new()
        .update(format!("kryvola/{domain}\0").as_bytes())
        .update(data)
        .finalize()
        .to_hex()
        .to_string()
}

mod lifecycle;
pub use lifecycle::State;

mod result;
pub use result::Fetched;
