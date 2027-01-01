//! All persistence and session checks use the same owner store as Fabric.
use kryvola_owner_agent::{Action, Store, execute_with_codec, lookup, validate_slot};
use std::{
    ffi::OsStr,
    io::{self, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

fn recovery(mut input: impl Read) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut key = Zeroizing::new([0; 32]);
    input.read_exact(&mut *key).map_err(|_| "OWNER_RECOVERY")?;
    if input.read(&mut [0]).map_err(|_| "OWNER_RECOVERY")? != 0 {
        return Err("OWNER_RECOVERY");
    }
    Ok(key)
}

pub fn run(action: &OsStr, root: &Path, slot: &OsStr) -> Result<(), &'static str> {
    let slot = slot.to_str().ok_or("OWNER_SLOT")?;
    validate_slot(slot)?;
    let encrypt = action == "encrypt";
    let action = match action.to_str() {
        Some("init") => Action::Init,
        Some("check" | "encrypt") => Action::Check,
        Some("backup") => Action::Backup,
        Some("restore") => Action::Restore,
        _ => return Err("OWNER_ARGUMENT"),
    };
    let store = Store::open(root)?;
    let local = lookup(Path::new("/usr/bin/secret-tool"), slot)?;
    let backup = match action {
        Action::Backup | Action::Restore => Some(recovery(io::stdin().lock())?),
        _ => None,
    };
    execute_with_codec(
        &store,
        action,
        slot,
        &local,
        backup.as_deref(),
        |op, input| {
            if !encrypt {
                return super::invoke(op, input).map_err(|_| "OWNER_CODEC_FAILED");
            }
            // Check supplies the slot-bound envelope without mutating custody.
            let [local, context, recovery, backup, sealed] = input else {
                return Err("OWNER_CODEC_FAILED");
            };
            let mut pair = Zeroizing::new([0; 2]);
            let mut stdin = io::stdin().lock();
            stdin.read_exact(&mut *pair).map_err(|_| "OWNER_ARGUMENT")?;
            if stdin.read(&mut [0]).map_err(|_| "OWNER_ARGUMENT")? != 0 {
                return Err("OWNER_ARGUMENT");
            }
            let frame = super::invoke(
                "encrypt",
                &[local, context, recovery, backup, &*pair, sealed],
            )
            .map_err(|_| "OWNER_CODEC_FAILED")?;
            io::stdout()
                .lock()
                .write_all(&frame)
                .map_err(|_| "OWNER_CODEC_FAILED")?;
            Ok(Zeroizing::new(Vec::new()))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_recovery_material_only() {
        for n in [0, 31, 32, 33, 64] {
            assert_eq!(recovery(&vec![7; n][..]).is_ok(), n == 32);
        }
    }
}
