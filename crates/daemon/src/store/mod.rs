//! Linux staging on a private, service-managed local filesystem. Nothing
//! acquires a name or becomes readable through the store during upload.
pub mod inputs;
mod publication;
pub mod retention;
pub use publication::Verified;
use rustix::{
    fs::{self, CWD, Mode, OFlags, ResolveFlags},
    process::geteuid,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_BYTES: u64 = 1 << 30;
const MAX_CHUNK: u64 = 4 << 20;
const MAX_CHUNKS: u64 = 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

pub struct Store {
    path: PathBuf,
    root: File,
    free: Mutex<u64>,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub(crate) fn directory(path: &Path) -> io::Result<File> {
    let dir = File::from(fs::openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?);
    let meta = dir.metadata()?;
    if !path.is_absolute() || meta.uid() != geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // ext4, XFS and btrfs.
    if !matches!(
        fs::fstatfs(&dir)?.f_type as u64,
        0xef53 | 0x58465342 | 0x9123683e
    ) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(dir)
}

impl Store {
    /// quota is the staging budget, independent of published content.
    pub fn open(path: &Path, quota: u64) -> io::Result<Self> {
        let root = directory(path)?;
        root.try_lock().map_err(io::Error::from)?;
        Ok(Self {
            root,
            path: path.into(),
            free: Mutex::new(quota),
        })
    }

    fn check_root(&self) -> io::Result<()> {
        let now = directory(&self.path)?.metadata()?;
        let pinned = self.root.metadata()?;
        if (now.dev(), now.ino()) != (pinned.dev(), pinned.ino()) {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn reserve(&self, length: u64) -> io::Result<Upload<'_>> {
        if !(1..=MAX_BYTES).contains(&length) {
            return Err(invalid());
        }
        self.check_root()?;
        let mut free = self.free.lock().map_err(|_| invalid())?;
        *free = free.checked_sub(length).ok_or(io::ErrorKind::StorageFull)?;
        drop(free);
        let reservation = Reservation {
            store: self,
            length,
        };
        let file = File::from(fs::openat(
            &self.root,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        Ok(Upload {
            file,
            reservation,
            written: 0,
            lengths: Vec::new(),
        })
    }
}

struct Reservation<'a> {
    store: &'a Store,
    length: u64,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Ok(mut free) = self.store.free.lock() {
            *free += self.length;
        }
    }
}

pub struct Upload<'a> {
    file: File,
    reservation: Reservation<'a>,
    written: u64,
    lengths: Vec<u64>,
}

/// Opaque handoff to publication. Retains the descriptor and quota together.
pub struct Staged<'a> {
    upload: Upload<'a>,
}

impl<'a> Upload<'a> {
    /// One half-closed socket per chunk. An error consumes the whole upload.
    pub fn chunk(self, length: u64, expected: [u8; 32], body: UnixStream) -> io::Result<Self> {
        self.checked_chunk(length, expected, body, true, || Ok(IO_TIMEOUT))
    }

    pub(crate) fn checked_chunk(
        mut self,
        length: u64,
        expected: [u8; 32],
        mut body: UnixStream,
        last: bool,
        mut check: impl FnMut() -> io::Result<Duration>,
    ) -> io::Result<Self> {
        if self.lengths.len() as u64 >= MAX_CHUNKS
            || !(1..=MAX_CHUNK).contains(&length)
            || length > self.reservation.length - self.written
        {
            return Err(invalid());
        }
        let deadline = Instant::now() + IO_TIMEOUT;
        let mut hash = blake3::Hasher::new();
        hash.update(b"kryvola/chunk/v1\0")
            .update(&(self.lengths.len() as u64).to_le_bytes())
            .update(&length.to_le_bytes());
        let mut buf = [0; 65536];
        let mut left = length as usize;
        loop {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .min(check()?);
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            body.set_read_timeout(Some(remaining))?;
            let limit = left.clamp(1, buf.len());
            let n = body.read(&mut buf[..limit])?;
            check()?;
            if n == 0 {
                break;
            }
            if n > left {
                return Err(invalid());
            }
            hash.update(&buf[..n]);
            self.file.write_all(&buf[..n])?;
            left -= n;
            if !last && left == 0 {
                break;
            }
        }
        if Instant::now() >= deadline || left != 0 || hash.finalize().as_bytes() != &expected {
            return Err(invalid());
        }
        self.written += length;
        self.lengths.push(length);
        Ok(self)
    }

    pub fn finish(self) -> io::Result<Staged<'a>> {
        self.reservation.store.check_root()?;
        if self.written != self.reservation.length {
            return Err(invalid());
        }
        Ok(Staged { upload: self })
    }
}
