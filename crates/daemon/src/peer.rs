//! Linux-only local transport. Trusted configuration, never request fields,
//! maps distinct OS accounts to roles. The service manager owns the ancestors.
use rustix::{
    net::sockopt::socket_peercred,
    process::{getegid, geteuid},
};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Read},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const NAME: &str = "control.sock";
const MAX_GRANTS: usize = 256;
const MAX_TTL_MS: u64 = 60_000;

#[derive(Clone, Copy)]
pub struct Accounts {
    pub daemon: u32,
    pub group: u32,
    pub owner: u32,
    pub worker: u32,
    pub admin: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Owner,
    Worker,
    Admin,
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

pub struct Listener {
    socket: UnixListener,
    ids: Accounts,
}

pub struct Peer {
    role: Role,
    stream: UnixStream,
}

impl Peer {
    pub(crate) fn worker(stream: UnixStream, pid: u32) -> io::Result<Self> {
        let who = socket_peercred(&stream)?;
        if who.pid.as_raw_pid() as u32 != pid || who.uid.as_raw() == 0 || who.uid == geteuid() {
            return Err(denied());
        }
        Ok(Self {
            role: Role::Worker,
            stream: bounded(stream)?,
        })
    }
    #[cfg(test)]
    pub(crate) fn fixture(role: Role) -> (Self, UnixStream) {
        let (stream, remote) = UnixStream::pair().unwrap();
        (Self { role, stream }, remote)
    }
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }
    pub fn role(&self) -> Role {
        self.role
    }
}

fn bounded(stream: UnixStream) -> io::Result<UnixStream> {
    let deadline = Some(Duration::from_secs(5));
    stream.set_read_timeout(deadline)?;
    stream.set_write_timeout(deadline)?;
    Ok(stream)
}

/// Bind once in a fresh daemon-owned runtime directory. Stale paths
/// require service-manager cleanup. Never unlink an existing listener.
impl Listener {
    pub fn bind(root: &Path, ids: Accounts) -> io::Result<Self> {
        let mut uids = [ids.daemon, ids.owner, ids.worker, ids.admin];
        uids.sort_unstable();
        let meta = fs::symlink_metadata(root)?;
        if !root.is_absolute()
            || root.canonicalize()? != root
            || !meta.is_dir()
            || meta.uid() != ids.daemon
            || meta.gid() != ids.group
            || meta.mode() & 0o7777 != 0o750
            || ids.daemon != geteuid().as_raw()
            || ids.group != getegid().as_raw()
            || ids.group == 0
            || uids[0] == 0
            || uids[3] == u32::MAX
            || uids.windows(2).any(|p| p[0] == p[1])
        {
            return Err(denied());
        }
        let path = root.join(NAME);
        let socket = UnixListener::bind(&path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        Ok(Self { socket, ids })
    }

    pub fn accept(&self) -> io::Result<Peer> {
        let (stream, _) = self.socket.accept()?;
        let uid = socket_peercred(&stream)?.uid.as_raw();
        let role = if uid == self.ids.owner {
            Role::Owner
        } else if uid == self.ids.worker {
            Role::Worker
        } else if uid == self.ids.admin {
            Role::Admin
        } else {
            return Err(denied());
        };
        Ok(Peer {
            role,
            stream: bounded(stream)?,
        })
    }
}

/// Check the server UID before releasing any request bytes.
pub fn connect(root: &Path, daemon: u32) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(root.join(NAME))?;
    if daemon == 0 || daemon == u32::MAX || socket_peercred(&stream)?.uid.as_raw() != daemon {
        return Err(denied());
    }
    bounded(stream)
}

#[derive(Clone, PartialEq, Eq)]
pub struct Attempt {
    pub epoch: u64,
    pub fence: u64,
    pub execution: String,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    Admit,
    Status,
    Cancel,
    Recover,
    ComputeRead {
        attempt: Attempt,
        manifest: [u8; 32],
    },
    ComputeWrite {
        attempt: Attempt,
        upload: String,
    },
    ReadResult {
        recipient: String,
        disclosure: [u8; 32],
        manifest: [u8; 32],
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    pub tenant: String,
    pub operation: String,
    pub workflow: u64,
    pub action: Action,
}

pub(crate) fn identifier(value: &str) -> bool {
    value.len() <= 128
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

impl Scope {
    fn role(&self) -> Option<Role> {
        if !identifier(&self.tenant) || !identifier(&self.operation) {
            return None;
        }
        match &self.action {
            Action::Admit | Action::Status | Action::Cancel => Some(Role::Owner),
            Action::Recover => Some(Role::Admin),
            Action::ReadResult { recipient, .. } => identifier(recipient).then_some(Role::Owner),
            Action::ComputeWrite { upload, .. } if !identifier(upload) => None,
            Action::ComputeRead { attempt, .. } | Action::ComputeWrite { attempt, .. } => {
                identifier(&attempt.execution).then_some(Role::Worker)
            }
        }
    }
}

/// One table per daemon. A restart discards all outstanding grants.
/// Keep only commitments to random one-use credentials. Successful
/// redemption removes an entry, and callers cannot reissue an old token.
#[derive(Default)]
pub struct Grants {
    entries: HashMap<blake3::Hash, (Scope, u64)>,
    high_water: u64,
}

pub(crate) fn clock() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

impl Grants {
    pub(crate) fn scope(&self, token: &[u8; 32]) -> Option<Scope> {
        Some(self.entries.get(&blake3::hash(token))?.0.clone())
    }
    fn observe(&mut self, now: u64) -> bool {
        if now < self.high_water {
            return false;
        }
        self.high_water = now;
        self.entries.retain(|_, (_, expiry)| *expiry > now);
        true
    }

    /// The coordinator supplies a trusted scope after checking policy.
    pub fn issue(&mut self, scope: Scope, expires_ms: u64) -> Option<[u8; 32]> {
        self.issue_at(scope, expires_ms, clock()?)
    }

    fn issue_at(&mut self, scope: Scope, expiry: u64, now: u64) -> Option<[u8; 32]> {
        scope.role()?;
        if !self.observe(now)
            || !(1..=MAX_TTL_MS).contains(&expiry.checked_sub(now)?)
            || self.entries.len() >= MAX_GRANTS
        {
            return None;
        }
        let mut token = [0; 32];
        File::open("/dev/urandom")
            .ok()?
            .read_exact(&mut token)
            .ok()?;
        let hash = blake3::hash(&token);
        if self.entries.contains_key(&hash) {
            return None;
        }
        self.entries.insert(hash, (scope, expiry));
        Some(token)
    }

    /// Call with the actual operation and current fence before any effect.
    pub fn redeem(&mut self, peer: &Peer, token: &[u8; 32], scope: &Scope) -> bool {
        clock().is_some_and(|now| self.redeem_at(peer.role, token, scope, now))
    }

    pub(crate) fn consume(&mut self, peer: &Peer, token: &[u8; 32], scope: &Scope) -> Option<u64> {
        let expiry = self.entries.get(&blake3::hash(token))?.1;
        self.redeem(peer, token, scope).then_some(expiry)
    }

    fn redeem_at(&mut self, role: Role, token: &[u8; 32], scope: &Scope, now: u64) -> bool {
        let hash = blake3::hash(token);
        if !self.observe(now)
            || scope.role() != Some(role)
            || self
                .entries
                .get(&hash)
                .is_none_or(|(issued, _)| issued != scope)
        {
            return false;
        }
        self.entries.remove(&hash).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> Scope {
        Scope {
            tenant: "tenant".into(),
            operation: "operation".into(),
            workflow: 1,
            action: Action::ReadResult {
                recipient: "alice".into(),
                disclosure: [3; 32],
                manifest: [4; 32],
            },
        }
    }

    #[test]
    fn exact_grants_expire_and_cannot_replay() {
        let mut grants = Grants::default();
        let expected = scope();
        let token = grants.issue_at(expected.clone(), 150, 100).unwrap();
        let mut wrong = expected.clone();
        wrong.tenant = "other".into();
        assert!(!grants.redeem_at(Role::Owner, &token, &wrong, 110));
        assert!(!grants.redeem_at(Role::Worker, &token, &expected, 110));
        assert!(grants.redeem_at(Role::Owner, &token, &expected, 111));
        assert!(!grants.redeem_at(Role::Owner, &token, &expected, 111));
        let token = grants.issue_at(expected.clone(), 150, 120).unwrap();
        assert!(!grants.redeem_at(Role::Owner, &token, &expected, 150));
        assert!(!grants.redeem_at(Role::Owner, &token, &expected, 149));
    }

    #[test]
    fn only_expiry_releases_capacity_without_redemption() {
        let mut g = Grants::default();
        assert!(g.issue_at(scope(), 100, 100).is_none());
        assert!(g.issue_at(scope(), 60101, 100).is_none());
        let first = g.issue_at(scope(), 200, 100).unwrap();
        for _ in 1..MAX_GRANTS {
            g.issue_at(scope(), 200, 100).unwrap();
        }
        assert!(g.issue_at(scope(), 300, 101).is_none());
        assert!(!g.redeem_at(Role::Owner, &first, &scope(), 99));
        assert!(g.redeem_at(Role::Owner, &first, &scope(), 101));
        assert!(g.issue_at(scope(), 300, 200).is_some());
        assert_eq!(g.entries.len(), 1);
    }

    #[test]
    fn binds_purpose_recipient_and_current_fence() {
        let mut g = Grants::default();
        let expected = scope();
        let token = g.issue_at(expected.clone(), 200, 100).unwrap();
        let mut other = expected.clone();
        if let Action::ReadResult { recipient, .. } = &mut other.action {
            *recipient = "mallory".into();
        }
        assert!(!g.redeem_at(Role::Owner, &token, &other, 100));
        other.action = Action::Cancel;
        assert!(!g.redeem_at(Role::Owner, &token, &other, 100));
        let compute = |fence| Scope {
            action: Action::ComputeRead {
                attempt: Attempt {
                    epoch: 1,
                    fence,
                    execution: "run".into(),
                },
                manifest: [4; 32],
            },
            ..scope()
        };
        let token = g.issue_at(compute(1), 200, 100).unwrap();
        assert!(!g.redeem_at(Role::Worker, &token, &compute(2), 100));
        assert!(g.redeem_at(Role::Worker, &token, &compute(1), 100));
    }
}
