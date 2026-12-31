use kryvola_daemon::peer::{Accounts, Action, Grants, Listener, Scope, connect};
use rustix::process::{getegid, geteuid};
use std::{
    fs,
    io::{Read, Write},
    os::{
        fd::OwnedFd,
        unix::{fs::PermissionsExt, net::UnixStream, process::CommandExt},
    },
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

fn policy() -> Accounts {
    let daemon = geteuid().as_raw();
    Accounts {
        daemon,
        group: getegid().as_raw(),
        worker: daemon + 1,
        owner: daemon + 2,
        admin: daemon + 3,
    }
}

#[test]
fn rejects_shared_identities_public_directories_and_wrong_server() {
    let root = tempfile::tempdir().unwrap();
    let mut ids = policy();
    let mode = |bits| fs::set_permissions(root.path(), fs::Permissions::from_mode(bits)).unwrap();
    mode(0o777);
    assert!(Listener::bind(root.path(), ids).is_err());
    mode(0o750);
    ids.worker = ids.owner;
    assert!(Listener::bind(root.path(), ids).is_err());
    let server = Listener::bind(root.path(), policy()).unwrap();
    assert!(Listener::bind(root.path(), policy()).is_err());
    assert!(connect(root.path(), policy().owner).is_err());
    assert!(server.accept().is_err());
    let _client = connect(root.path(), policy().daemon).unwrap();
    assert!(
        server.accept().is_err(),
        "daemon cannot impersonate a client"
    );
}

const ROOT: &str = "/tmp/test-peers";

#[test]
#[ignore = "client subprocess of distinct_accounts"]
fn isolated_client() {
    let mut socket = connect(ROOT.as_ref(), 3001).unwrap();
    let mut request = [0; 32];
    std::io::stdin().read_exact(&mut request).unwrap();
    socket.write_all(&request).unwrap();
}

#[test]
#[ignore = "server subprocess of distinct_accounts"]
fn isolated_server() {
    fs::create_dir(ROOT).unwrap();
    fs::set_permissions(ROOT, fs::Permissions::from_mode(0o750)).unwrap();
    let server = Listener::bind(ROOT.as_ref(), policy()).unwrap();
    let mut grants = Grants::default();
    let request = Scope {
        tenant: "tenant".into(),
        operation: "operation".into(),
        workflow: 1,
        action: Action::Status,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let token = grants.issue(request.clone(), now + 60000).unwrap();
    let mut control = UnixStream::from(rustix::io::dup(std::io::stdin()).unwrap());
    control.write_all(&token).unwrap();
    for allowed in [false, true, false] {
        let peer = server.accept().unwrap();
        let mut received = [0; 32];
        peer.stream().read_exact(&mut received).unwrap();
        assert!(received == token);
        assert_eq!(grants.redeem(&peer, &received, &request), allowed);
    }
}

#[test]
#[ignore = "run only inside the disposable Linux UID fixture"]
fn distinct_accounts() {
    let launch = |uid, name: &str| {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.uid(uid).args(["--ignored", "--exact", name]);
        cmd
    };
    let (mut control, child) = UnixStream::pair().unwrap();
    let mut server = launch(3001, "isolated_server")
        .stdin(OwnedFd::from(child))
        .spawn()
        .unwrap();
    let mut token = [0; 32];
    control.read_exact(&mut token).unwrap();
    for uid in [3002, 3003, 3003] {
        let mut client = launch(uid, "isolated_client")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        client.stdin.take().unwrap().write_all(&token).unwrap();
        assert!(client.wait().unwrap().success());
    }
    assert!(server.wait().unwrap().success());
}
