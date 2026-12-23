//! The owner and mode of the data directory and of the files warden keeps.

use std::io;
use std::path::Path;

use warden_broker_proto::doctor::Check;

use super::{Environment, PathFacts, directories};
use crate::config::Config;
use crate::private_files;

/// Which bits a path must not have, and what it holds.
struct PathRule<'a> {
    name: &'a str,
    path: &'a Path,
    is_dir: bool,
    forbidden_mode: u32,
    /// Whether starting the server removes those bits.
    server_corrects: bool,
}

pub(super) async fn data_checks(config: &Config, env: &dyn Environment, checks: &mut Vec<Check>) {
    // These are what the server creates and keeps: everything private to its
    // user. Doctor changes nothing, so it reports a loose mode the server would
    // correct at its next start, and a directory the server could not correct.
    directories::checks(config, env, checks).await;
    let mut rules = vec![PathRule {
        name: "data.directory",
        path: private_files::directory_of(&config.db_path),
        is_dir: true,
        forbidden_mode: 0o077,
        server_corrects: true,
    }];
    let files = [
        ("data.database", config.db_path.as_path()),
        ("data.audit-log", config.audit_path.as_path()),
        ("data.audience", config.audience_path.as_path()),
    ];
    for (name, path) in files {
        rules.push(PathRule {
            name,
            path,
            is_dir: false,
            forbidden_mode: 0o077,
            server_corrects: true,
        });
    }
    if config.relay.public_addr.is_some() {
        rules.push(PathRule {
            name: "data.relay-host-key",
            path: &config.relay.host_key_path,
            is_dir: false,
            forbidden_mode: 0o077,
            server_corrects: false,
        });
    }
    for rule in rules {
        let facts = env.path_facts(rule.path).await;
        checks.push(path_check(&rule, facts, env.euid()));
    }
    // These come and go with the database, so only one that exists is checked.
    for (name, suffix) in [("data.database-wal", "-wal"), ("data.database-shm", "-shm")] {
        let mut path = config.db_path.clone().into_os_string();
        path.push(suffix);
        let path = Path::new(&path);
        let facts = env.path_facts(path).await;
        if matches!(&facts, Err(e) if e.kind() == io::ErrorKind::NotFound) {
            continue;
        }
        let rule = PathRule {
            name,
            path,
            is_dir: false,
            forbidden_mode: 0o077,
            server_corrects: true,
        };
        checks.push(path_check(&rule, facts, env.euid()));
    }
}

fn path_check(rule: &PathRule<'_>, facts: io::Result<PathFacts>, euid: u32) -> Check {
    let shown = rule.path.display();
    let name = rule.name;
    let facts = match facts {
        Ok(facts) => facts,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Check::fail(
                name,
                format!("{shown} does not exist."),
                "Create the data directory (section 5 of docs/deployment.md) and start the \
                 server, which creates the files. Doctor creates nothing.",
            );
        }
        Err(e) => {
            return Check::could_not_check(
                name,
                format!("Cannot read {shown}: {e}"),
                "Run doctor as the broker's user, inside its container.",
            );
        }
    };
    let right_kind = if rule.is_dir {
        facts.is_dir
    } else {
        facts.is_file
    };
    if !right_kind {
        let wanted = if rule.is_dir {
            "a directory"
        } else {
            "a regular file (not a symbolic link)"
        };
        return Check::fail(
            name,
            format!("{shown} is not {wanted}."),
            format!("Replace it with {wanted}."),
        );
    }
    if facts.uid != euid {
        return Check::fail(
            name,
            format!(
                "{shown} belongs to uid {}, and doctor runs as uid {euid}.",
                facts.uid
            ),
            "Run doctor as the broker's user. If that is who ran it, chown the path to that user.",
        );
    }
    let mode = facts.mode & 0o777;
    let extra = mode & rule.forbidden_mode;
    if extra != 0 {
        return Check::fail(
            name,
            format!("{shown} has mode {mode:04o}; the bits {extra:03o} must be off."),
            if rule.server_corrects {
                format!(
                    "Start the server, which corrects this when it can, or run chmod {:04o} on \
                     the path as its owner.",
                    mode & !rule.forbidden_mode
                )
            } else {
                format!("chmod {:04o} {shown}", mode & !rule.forbidden_mode)
            },
        );
    }
    Check::pass(
        name,
        format!("{shown}: owner and mode {mode:04o} are right."),
    )
}
