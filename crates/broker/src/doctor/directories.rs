//! The directories of warden's files other than the database's: the server
//! refuses to start on the ones this fails.

use std::io;
use std::path::Path;

use warden_broker_proto::doctor::Check;

use super::{Environment, PathFacts};
use crate::config::Config;
use crate::private_files::{directory_of, others_can_replace_files, owner_can_replace_files};

/// Check each directory that is not the database's, once.
pub(super) async fn checks(config: &Config, env: &dyn Environment, checks: &mut Vec<Check>) {
    let mut files = vec![
        ("data.audit-log-directory", config.audit_path.as_path()),
        ("data.audience-directory", config.audience_path.as_path()),
    ];
    if config.relay.public_addr.is_some() {
        files.push((
            "data.relay-host-key-directory",
            config.relay.host_key_path.as_path(),
        ));
    }
    let mut seen = vec![directory_of(&config.db_path)];
    for (name, file) in files {
        let directory = directory_of(file);
        if seen.contains(&directory) {
            continue;
        }
        seen.push(directory);
        // The final dot follows a link to a directory, as the server does.
        let facts = env.path_facts(&directory.join(".")).await;
        checks.push(check(name, directory, facts, env.euid()));
    }
}

fn check(name: &str, directory: &Path, facts: io::Result<PathFacts>, euid: u32) -> Check {
    let shown = directory.display();
    let facts = match facts {
        Ok(facts) => facts,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Check::fail(
                name,
                format!("{shown} does not exist."),
                "Create it, owned by the broker's user with mode 0700.",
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
    let mode = facts.mode & 0o7777;
    if owner_can_replace_files(facts.uid, euid) {
        return Check::fail(
            name,
            format!(
                "{shown} belongs to uid {}, who can replace warden's files in it, and doctor \
                 runs as uid {euid}. The server refuses to start.",
                facts.uid
            ),
            "Run doctor as the broker's user. If that is who ran it, chown the directory to that \
             user.",
        );
    }
    if others_can_replace_files(mode) {
        return Check::fail(
            name,
            format!(
                "{shown} has mode {mode:04o}, so others can replace warden's files in it. The \
                 server refuses to start."
            ),
            "Use a directory only the broker's user can write to, such as the database's.",
        );
    }
    Check::pass(
        name,
        format!("{shown}: only the broker's user and root can replace its files."),
    )
}
