//! Inspect production edges per package, without unifying workspace test features.
mod checks;
mod contracts;
mod development;
mod drain;
mod envelope;
mod foundation;
mod m0;
mod native;
mod package;
mod proof;
mod qualify;
mod selection;
use std::process::{Command, ExitCode};

fn tree(scope: &[&str]) -> Result<String, &'static str> {
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--color",
            "never",
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ])
        .args(scope)
        .output()
        .map_err(|_| "cannot start cargo tree")?;
    if !output.status.success() {
        return Err("cannot resolve locked role graph");
    }
    String::from_utf8(output.stdout).map_err(|_| "invalid cargo tree encoding")
}

fn rows(graph: &str) -> impl Iterator<Item = &str> {
    graph.lines().filter(|line| !line.is_empty())
}

fn package(row: &str) -> Result<(&str, &str), &'static str> {
    let (id, features) = row.rsplit_once('|').ok_or("missing feature list")?;
    let (name, _) = id.split_once(' ').ok_or("missing package version")?;
    Ok((name, features.strip_suffix(" (*)").unwrap_or(features)))
}

fn owner(name: &str) -> bool {
    let name = name.strip_prefix("kryvola-").unwrap_or(name);
    matches!(name, "owner" | "sdk" | "kryvola") || name.starts_with("owner-")
}

fn check_role(role: &str) -> Result<(), &'static str> {
    let graph = tree(&["--package", role])?;
    if rows(&graph).next().map(package).transpose()?.map(|p| p.0) != Some(role) {
        return Err("missing role root");
    }
    let mut resolved = std::collections::BTreeSet::new();
    for row in rows(&graph) {
        let (name, features) = package(row)?;
        if name == "kryvola-oracle" && role != name {
            return Err("test oracle in runtime graph");
        }
        if role == "kryvola-oracle" && name != role && name.starts_with("kryvola-") {
            return Err("product dependency in test oracle");
        }
        if !owner(role) && owner(name) {
            return Err("owner dependency outside owner role");
        }
        if !features.is_empty() {
            resolved.insert(row.trim_end_matches(" (*)"));
        }
    }
    let approved = match role {
        "xtask" => include_str!("../xtask.features"),
        "kryvola-oracle" => include_str!("../oracle.features"),
        "kryvola-plan" => include_str!("../plan.features"),
        "kryvola-sdk" => include_str!("../sdk.features"),
        "kryvola-owner" => include_str!("../owner.features"),
        "kryvola-daemon" => include_str!("../daemon.features"),
        "kryvola-worker" => include_str!("../worker.features"),
        "kryvola-protocol" => include_str!("../protocol.features"),
        _ => "",
    };
    if resolved != approved.lines().collect() {
        return Err("unapproved role features");
    }
    Ok(())
}

fn roles() -> Result<(), &'static str> {
    let members = tree(&["--workspace", "--depth", "0"])?;
    if rows(&members).next().is_none() {
        return Err("empty workspace");
    }
    for row in rows(&members) {
        let (role, _) = package(row)?;
        check_role(role)?;
        println!("verified locked graph for {role}");
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = if let [action, rest @ ..] = args.as_slice()
        && action == "check"
    {
        checks::run(rest)
    } else if let [action, rest @ ..] = args.as_slice()
        && action == "dev"
    {
        development::run(rest)
    } else if let [action, rest @ ..] = args.as_slice()
        && action == "native"
    {
        native::run(rest)
    } else if let [action, rest @ ..] = args.as_slice()
        && action == "proof"
    {
        proof::run(rest)
    } else if let [action, folder] = args.as_slice()
        && action == "qualify"
    {
        qualify::run(folder.as_ref())
    } else if let [action, folder, pin] = args.as_slice()
        && action == "dry-run"
    {
        selection::run(folder.as_ref(), pin)
    } else if args == ["m0"] {
        m0::run(None)
    } else if args == ["roles"] {
        roles().map_err(std::io::Error::other)
    } else if let [action, root, value] = args.as_slice() {
        match action.as_str() {
            "m0" => m0::run(Some((root.as_ref(), value))),
            "drain" => drain::rehearse(root.as_ref(), value),
            "envelope" => envelope::run(root.as_ref(), value),
            "check-envelope" => envelope::verify(root.as_ref(), value),
            "package" => package::build(package::Kind::Local, root.as_ref(), value),
            "package-probe" => package::build(package::Kind::Probe, root.as_ref(), value),
            "verify-probe" => package::verify_as(root.as_ref(), value, package::Kind::Probe),
            "verify-installed" => package::verify(root.as_ref(), value),
            _ => Err(std::io::Error::other("unknown command")),
        }
    } else if let [action, rev] = args.as_slice()
        && action == "observe-probe"
    {
        package::observation(rev)
    } else if args == ["foundation"] {
        foundation::verify()
    } else if args == ["contracts"] || args == ["contracts", "--write"] {
        contracts::contracts(args.len() == 2)
    } else {
        Err(std::io::Error::other(
            "usage: xtask roles | foundation | contracts [--write] | package DEST DAEMON_UID | verify-installed ROOT SHA256",
        ))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{reason}");
            ExitCode::FAILURE
        }
    }
}
