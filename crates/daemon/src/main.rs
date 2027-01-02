//! Development-only coordinator. A trusted launcher supplies a private state
//! directory and bounded policy on stdin. No key material in argv or logs.
use kryvola_daemon::{
    db::Database,
    peer::{Accounts, Listener},
    runner::Runtime,
    store::{Store, inputs::ComputePolicy},
};
use kryvola_protocol::Trust;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::{
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

fn run() -> Option<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [mode, root] = args.as_slice() else {
        return None;
    };
    if mode != "run-local" || rustix::process::geteuid().as_raw() == 0 {
        return None;
    }
    let mut raw = Vec::new();
    io::stdin().take(4097).read_to_end(&mut raw).ok()?;
    if raw.len() > 4096 {
        return None;
    }
    let config: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let text = |k: &str| config[k].as_str();
    let key = |k: &str| Some(*blake3::Hash::from_hex(text(k)?).ok()?.as_bytes());
    if config.as_object()?.len() != 16 + usize::from(config.get("release_seed").is_some())
        || text("profile")? != "local-development"
    {
        return None;
    }
    let owner = key("owner_public")?;
    let release = key("release_public")?;
    let engine = key("engine_root")?;
    if owner == release
        || engine == owner
        || engine == release
        || [owner, release, engine].contains(&[0; 32])
    {
        return None;
    }
    let signer = if config.get("release_seed").is_some() {
        let seed = key("release_seed")?;
        if [engine, owner, release, [0; 32]].contains(&seed) {
            return None;
        }
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).ok()?;
        if pair.public_key().as_ref() != release {
            return None;
        }
        Some(pair)
    } else {
        None
    };
    let runtime = Runtime {
        compute: ComputePolicy {
            trust: Trust {
                key: &owner,
                signer: text("owner")?,
                key_id: text("key_id")?,
                key_epoch: text("key_epoch")?,
            },
            policy_digest: text("policy_digest")?,
            policy_epoch: text("policy_epoch")?,
            engine_digest: text("engine_digest")?,
            session_epoch: "0",
        },
        capability: text("capability")?,
        release_key: &release,
        engine_root: &engine,
    };
    let uid = |k: &str| u32::try_from(config[k].as_u64()?).ok();
    let accounts = Accounts {
        daemon: rustix::process::geteuid().as_raw(),
        group: rustix::process::getegid().as_raw(),
        owner: uid("owner_uid")?,
        worker: uid("worker_uid")?,
        admin: uid("admin_uid")?,
    };
    let tenant = text("tenant")?.to_owned();
    let audit = cfg!(feature = "status-probe")
        || std::env::var("KRYVOLA_LOCAL_DENIAL_AUDIT").as_deref() == Ok("1");

    let root = Path::new(root);
    let store = Store::open(root, 1 << 30).ok()?;
    let mut db = Database::open(root).ok()?;
    let mut controls = Database::open(root).ok()?;
    let listener = Listener::bind(Path::new(text("control")?), accounts).ok()?;
    std::thread::scope(|scope| {
        let store_ref = &store;
        let authority = &runtime;
        std::thread::Builder::new()
            .name("control".into())
            .spawn_scoped(scope, move || {
                loop {
                    match listener.accept() {
                        Ok(peer) => {
                            let role = peer.role();
                            let _result = authority.serve(
                                &mut controls,
                                peer,
                                &tenant,
                                store_ref,
                                signer.as_ref(),
                            );
                            if audit && let Err(error) = _result {
                                eprintln!("ISOLATION {role:?} {:?}", error.kind());
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::PermissionDenied | io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => std::process::exit(1),
                    }
                }
            })
            .ok()?;
        // The listener must never outlive a failed coordinator.
        let _ = runtime.run(&mut db, &store);
        std::process::exit(1)
    })
}

fn main() -> ExitCode {
    match run() {
        Some(()) => ExitCode::SUCCESS,
        None => ExitCode::FAILURE,
    }
}
