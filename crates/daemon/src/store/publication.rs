use super::*;
use rustix::fs::AtFlags;
use serde_json::Value;
use std::{
    io::Seek,
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
};

/// Read-only descriptor for verified bytes. Registry admission is separate.
pub struct Verified {
    file: File,
    digest: String,
}
impl Verified {
    pub fn digest(&self) -> &str {
        &self.digest
    }
}
impl Read for Verified {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

fn number(v: &Value) -> io::Result<u64> {
    v.as_str().and_then(|s| s.parse().ok()).ok_or_else(invalid)
}

struct Manifest(Value);
impl Manifest {
    fn parse(id: &str, bytes: &[u8]) -> io::Result<Self> {
        let v = kryvola_protocol::parse_manifest(bytes).map_err(|_| invalid())?;
        let digest = blake3::Hasher::new()
            .update(b"kryvola/manifest/v2\0")
            .update(bytes)
            .finalize();
        let params = &v["parameters"];
        let count = v["shape"]
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .try_fold(1u64, |n, d| n.checked_mul(number(d)?).ok_or_else(invalid))?;
        let size = number(&v["serialized_bytes"])?;
        let expanded = number(&v["max_expanded_bytes"])?;
        if id != digest.to_hex().as_str()
            || !(1..=MAX_BYTES).contains(&size)
            || !(size..=MAX_BYTES).contains(&expanded)
            || !(1..=1048576).contains(&count)
            || number(&params["message_modulus"])? == 0
            || number(&params["carry_modulus"])? == 0
            || params["radix_bits"].as_str()
                != v["precision"]["dtype"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("uint"))
        {
            return Err(invalid());
        }
        Ok(Self(v))
    }

    fn verify(&self, file: &mut File, staged: Option<&[u64]>) -> io::Result<()> {
        let chunks = self.0["ordered_chunk_entries"]
            .as_array()
            .ok_or_else(invalid)?;
        let size = number(&self.0["serialized_bytes"])?;
        if file.metadata()?.len() != size || staged.is_some_and(|s| s.len() != chunks.len()) {
            return Err(invalid());
        }
        file.rewind()?;
        let mut blob = blake3::Hasher::new();
        blob.update(b"kryvola/blob/v1\0");
        let mut offset = 0;
        let mut buffer = [0; 65536];
        for (i, c) in chunks.iter().enumerate() {
            let len = number(&c["byte_length"])?;
            if !(1..=MAX_CHUNK).contains(&len)
                || len > size - offset
                || number(&c["index"])? != i as u64
                || number(&c["byte_offset"])? != offset
                || staged.is_some_and(|s| s[i] != len)
            {
                return Err(invalid());
            }
            let mut hash = blake3::Hasher::new();
            hash.update(b"kryvola/chunk/v1\0")
                .update(&(i as u64).to_le_bytes())
                .update(&len.to_le_bytes());
            let mut left = len as usize;
            while left > 0 {
                let n = left.min(buffer.len());
                file.read_exact(&mut buffer[..n])?;
                blob.update(&buffer[..n]);
                hash.update(&buffer[..n]);
                left -= n;
            }
            if c["chunk_digest"] != hash.finalize().to_hex().as_str() {
                return Err(invalid());
            }
            offset += len;
        }
        if offset != size || self.0["full_blob_digest"] != blob.finalize().to_hex().as_str() {
            return Err(invalid());
        }
        file.rewind()
    }
}

impl Staged<'_> {
    pub fn publish(self, id: &str, bytes: &[u8]) -> io::Result<Verified> {
        self.publish_with(id, bytes, File::sync_all)
    }
    fn publish_with(
        mut self,
        id: &str,
        bytes: &[u8],
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<Verified> {
        let manifest = Manifest::parse(id, bytes)?;
        let store = self.upload.reservation.store;
        store.check_root()?;
        let file = &mut self.upload.file;
        manifest.verify(file, Some(&self.upload.lengths))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
        file.sync_all()?;
        // Link the daemon's own unnamed inode. The kernel cannot replace a winner.
        let source = format!("/proc/self/fd/{}", file.as_raw_fd());
        match fs::linkat(CWD, source, &store.root, id, AtFlags::SYMLINK_FOLLOW) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => (),
            Err(e) => return Err(e.into()),
        }
        drop(self);
        store.reopen(id, manifest, sync)
    }
}

impl Store {
    pub fn recover(&self, id: &str, bytes: &[u8]) -> io::Result<Verified> {
        self.reopen(id, Manifest::parse(id, bytes)?, File::sync_all)
    }
    fn reopen(
        &self,
        id: &str,
        manifest: Manifest,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<Verified> {
        self.check_root()?;
        let mut file = File::from(fs::openat(
            &self.root,
            id,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let m = file.metadata()?;
        if !m.is_file()
            || m.uid() != geteuid().as_raw()
            || m.nlink() != 1
            || m.mode() & 0o7777 != 0o400
            || m.dev() != self.root.metadata()?.dev()
        {
            return Err(invalid());
        }
        manifest.verify(&mut file, None)?;
        file.sync_all()?;
        sync(&self.root)?;
        self.check_root()?;
        Ok(Verified {
            file,
            digest: id.into(),
        })
    }
}

impl Verified {
    /// Recover verified the entire file before any response. Check each
    /// bounded chunk again on the same descriptor immediately before use.
    pub(crate) fn checked_chunk(
        &mut self,
        manifest: &Value,
        index: usize,
    ) -> io::Result<Option<Vec<u8>>> {
        let size = number(&manifest["serialized_bytes"])?;
        if self.file.metadata()?.len() != size {
            return Err(invalid());
        }
        let entries = manifest["ordered_chunk_entries"]
            .as_array()
            .ok_or_else(invalid)?;
        let Some(entry) = entries.get(index) else {
            if index != entries.len() || self.file.stream_position()? != size {
                return Err(invalid());
            }
            return Ok(None);
        };
        let len = number(&entry["byte_length"])?;
        if !(1..=MAX_CHUNK).contains(&len)
            || self.file.stream_position()? != number(&entry["byte_offset"])?
        {
            return Err(invalid());
        }
        let mut data = vec![0; len as usize];
        self.file.read_exact(&mut data)?;
        let hash = blake3::Hasher::new()
            .update(b"kryvola/chunk/v1\0")
            .update(&(index as u64).to_le_bytes())
            .update(&len.to_le_bytes())
            .update(&data)
            .finalize();
        if entry["chunk_digest"] != hash.to_hex().as_str() || self.file.metadata()?.len() != size {
            return Err(invalid());
        }
        Ok(Some(data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_file_and_failed_directory_sync_never_return_a_handle() {
        let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open(dir.path(), 4).unwrap();
        let mut fixture: Value = serde_json::from_str(include_str!(
            "../../../../spec/fixtures/canonical/modular-v2.json"
        ))
        .unwrap();
        let v = &mut fixture["objects"][0]["value"];
        let mut blob = blake3::Hasher::new();
        blob.update(b"kryvola/blob/v1\0data");
        v["full_blob_digest"] = Value::from(blob.finalize().to_hex().as_str());
        v["ordered_chunk_entries"] = serde_json::json!([]);
        let mut upload = store.reserve(4).unwrap();
        for (i, piece) in [b"da", b"ta"].into_iter().enumerate() {
            let digest = blake3::Hasher::new()
                .update(b"kryvola/chunk/v1\0")
                .update(&(i as u64).to_le_bytes())
                .update(&2u64.to_le_bytes())
                .update(piece)
                .finalize();
            v["ordered_chunk_entries"].as_array_mut().unwrap().insert(i,serde_json::json!({"index":i.to_string(),"byte_length":"2","byte_offset":(2*i).to_string(),"chunk_digest":digest.to_hex().as_str()}));
            let (mut writer, reader) = UnixStream::pair().unwrap();
            writer.write_all(piece).unwrap();
            drop(writer);
            upload = upload.chunk(2, *digest.as_bytes(), reader).unwrap();
        }
        let bytes = serde_json::to_vec(v).unwrap();
        let id = blake3::Hasher::new()
            .update(b"kryvola/manifest/v2\0")
            .update(&bytes)
            .finalize()
            .to_hex()
            .to_string();
        let mut staged = upload.finish().unwrap();
        staged.upload.file.set_len(3).unwrap();
        assert!(
            Manifest::parse(&id, &bytes)
                .unwrap()
                .verify(&mut staged.upload.file, None)
                .is_err()
        );
        staged.upload.file.seek(io::SeekFrom::End(0)).unwrap();
        staged.upload.file.write_all(b"a").unwrap();
        let result = staged.publish_with(&id, &bytes, |dir| {
            assert!(dir.metadata()?.is_dir());
            Err(io::ErrorKind::StorageFull.into())
        });
        assert!(matches!(result,Err(e) if e.kind()==io::ErrorKind::StorageFull));
        let mut file = store.recover(&id, &bytes).unwrap();
        assert_eq!(file.digest(), id);
        assert_eq!(file.checked_chunk(v, 0).unwrap().unwrap(), b"da");
        assert_eq!(file.checked_chunk(v, 1).unwrap().unwrap(), b"ta");
        assert!(file.checked_chunk(v, 2).unwrap().is_none());
    }
}
