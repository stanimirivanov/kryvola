//! All persistence and session checks use the same owner store as Fabric.
use kryvola_owner_agent::{Action, Store, execute_with_codec, lookup, validate_slot};
use std::{
    ffi::OsStr,
    io::{self, Read},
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
    let action = match action.to_str() {
        Some("init") => Action::Init,
        Some("check") => Action::Check,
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
        |op, input| super::invoke(op, input).map_err(|_| "OWNER_CODEC_FAILED"),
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
