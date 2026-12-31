//! Private one-shot pipe protocol, compatible with Fabric's owner_codec.py.
use super::Result;
use kryvola_owner_crypto::{OpenBinding, OwnerKey};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

pub const MAX_ENVELOPE: usize = (65 << 20) + 40;
const MAX_PAIR: usize = 2 * ((1 << 20) + 8);

fn bounded(input: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() > max {
        return Err(());
    }
    Ok(bytes)
}

pub fn run(op: &str) -> Result<()> {
    // Read exactly four fields. In open-result the last two are authorized
    // evaluation and result digests, never inferred from the received blobs.
    let mut input = io::stdin().lock();
    let mut fields = Zeroizing::new([[0; 32]; 4]);
    for field in fields.iter_mut() {
        input.read_exact(field).map_err(|_| ())?;
    }
    let [local, context, recovery, backup_context] = &*fields;
    let mut output = io::stdout().lock();
    if op == "open-result" {
        let mut size = [0; 8];
        input.read_exact(&mut size).map_err(|_| ())?;
        let size = usize::try_from(u64::from_le_bytes(size)).map_err(|_| ())?;
        if !(1..=MAX_ENVELOPE).contains(&size) {
            return Err(());
        }
        let mut sealed = vec![0; size];
        input.read_exact(&mut sealed).map_err(|_| ())?;
        let pair = bounded(input, MAX_PAIR)?;
        let key = OwnerKey::restore(local, context, &sealed).map_err(|_| ())?;
        let binding = OpenBinding {
            evaluation_key_digest: *recovery,
            result_blob_digest: *backup_context,
        };
        let result = Zeroizing::new(key.open_result(binding, &pair).map_err(|_| ())?);
        return output.write_all(&*result).map_err(|_| ());
    }

    let sealed = bounded(input, if op == "init" { 0 } else { MAX_ENVELOPE })?;
    let result = match op {
        "init" => OwnerKey::generate().and_then(|key| key.seal(local, context)),
        "check" => {
            return OwnerKey::restore(local, context, &sealed)
                .map(drop)
                .map_err(|_| ());
        }
        "backup" | "restore" if local != recovery && *recovery != [0; 32] => {
            if op == "backup" {
                OwnerKey::restore(local, context, &sealed)
                    .and_then(|key| key.seal(recovery, backup_context))
            } else {
                OwnerKey::restore(recovery, backup_context, &sealed)
                    .and_then(|key| key.seal(local, context))
            }
        }
        _ => return Err(()),
    }
    .map_err(|_| ())?;
    if !(1..=MAX_ENVELOPE).contains(&result.len()) {
        return Err(());
    }
    output.write_all(&result).map_err(|_| ())
}
