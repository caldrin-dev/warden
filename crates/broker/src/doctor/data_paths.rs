//! The owner and mode of the one file warden keeps, the relay's host key, and of its
//! directory: the server refuses to start on a directory this fails.

use std::io;
use std::path::Path;

use warden_broker_proto::doctor::Check;

use super::{Environment, PathFacts};
use crate::config::Config;
use crate::private_files::{directory_of, others_can_replace_files, owner_can_replace_files};

/// The bits the host key's file must not have.
const FORBIDDEN_MODE: u32 = 0o077;

pub(super) async fn data_checks(config: &Config, env: &dyn Environment, checks: &mut Vec<Check>) {
    if config.relay.public_addr.is_none() {
        return;
    }
    let file = config.relay.host_key_path.as_path();
    let directory = directory_of(file);
    // The final dot follows a link to a directory, as the server does.
    let facts = env.path_facts(&directory.join(".")).await;
    checks.push(directory_check(directory, facts, env.euid()));
    checks.push(file_check(file, env.path_facts(file).await, env.euid()));
}

fn directory_check(directory: &Path, facts: io::Result<PathFacts>, euid: u32) -> Check {
    const NAME: &str = "data.relay-host-key-directory";
    let shown = directory.display();
    let facts = match facts {
        Ok(facts) => facts,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Check::fail(
                NAME,
                format!("{shown} does not exist."),
                "Create it, owned by the broker's user with mode 0700.",
            );
        }
        Err(e) => return unreadable(NAME, directory, &e),
    };
    let mode = facts.mode & 0o7777;
    if owner_can_replace_files(facts.uid, euid) {
        return Check::fail(
            NAME,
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
            NAME,
            format!(
                "{shown} has mode {mode:04o}, so others can replace warden's files in it. The \
                 server refuses to start."
            ),
            "Use a directory only the broker's user can write to: mode 0700, owned by that user.",
        );
    }
    Check::pass(
        NAME,
        format!("{shown}: only the broker's user and root can replace its files."),
    )
}

fn file_check(file: &Path, facts: io::Result<PathFacts>, euid: u32) -> Check {
    const NAME: &str = "data.relay-host-key";
    let shown = file.display();
    let facts = match facts {
        Ok(facts) => facts,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Check::fail(
                NAME,
                format!("{shown} does not exist."),
                "Start the server, which creates it. Doctor creates nothing.",
            );
        }
        Err(e) => return unreadable(NAME, file, &e),
    };
    if !facts.is_file {
        return Check::fail(
            NAME,
            format!("{shown} is not a regular file (not a symbolic link)."),
            "Replace it with a regular file (not a symbolic link).",
        );
    }
    if facts.uid != euid {
        return Check::fail(
            NAME,
            format!(
                "{shown} belongs to uid {}, and doctor runs as uid {euid}.",
                facts.uid
            ),
            "Run doctor as the broker's user. If that is who ran it, chown the path to that user.",
        );
    }
    let mode = facts.mode & 0o777;
    let extra = mode & FORBIDDEN_MODE;
    if extra != 0 {
        return Check::fail(
            NAME,
            format!("{shown} has mode {mode:04o}; the bits {extra:03o} must be off."),
            format!("chmod {:04o} {shown}", mode & !FORBIDDEN_MODE),
        );
    }
    Check::pass(
        NAME,
        format!("{shown}: owner and mode {mode:04o} are right."),
    )
}

fn unreadable(name: &str, path: &Path, e: &io::Error) -> Check {
    Check::could_not_check(
        name,
        format!("Cannot read {}: {e}", path.display()),
        "Run doctor as the broker's user, inside its container.",
    )
}
