//! Operator commands to add, configure, list and revoke controllers.

use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::Subcommand;
use sqlx::SqlitePool;
use warden_broker_proto::DelegateName;
use warden_broker_proto::output::{eprintln, println};

use crate::requests::{Clock as _, SystemClock};
use crate::server_cli::{open_audit, record_revocation};

/// The `delegate` subcommands.
#[derive(Debug, Subcommand)]
pub enum DelegateCommand {
    /// Enroll a controller. Read the lowercase SHA-256 digest of its
    /// locally generated bearer from standard input, optionally followed by LF.
    Add {
        /// The delegate's name.
        name: DelegateName,
    },
    /// List delegates and whether they are active.
    List,
    /// Replace one delegate's ceiling with a JSON array on stdin. Existing
    /// approvals stop working. Use [] to remove all access.
    Configure {
        /// The delegate's name.
        name: DelegateName,
    },
    /// Revoke a delegate: its token stops working at once.
    Revoke {
        /// The delegate's name.
        name: DelegateName,
    },
}

/// Run `command` against the database `pool` and the audit log at
/// `audit_path`.
///
/// # Errors
/// The command failed; nothing changed, except as its message says.
pub async fn run(
    command: DelegateCommand,
    pool: &SqlitePool,
    audit_path: Result<PathBuf>,
) -> Result<()> {
    let now = SystemClock.now();
    match command {
        DelegateCommand::Add { name } => {
            use std::io::Read as _;
            let mut input = Vec::new();
            std::io::stdin().lock().take(66).read_to_end(&mut input)?;
            let digest = std::str::from_utf8(input.strip_suffix(b"\n").unwrap_or(&input))
                .map_err(|_| super::DelegateError::InvalidDigest)?;
            let audit = open_audit(&audit_path?, pool).await?;
            super::add_audited(pool, &audit, &name, digest, now)
                .await
                .with_context(|| format!("adding delegate {name}"))?;
            eprintln!("delegate {name} added");
        }
        DelegateCommand::Configure { name } => {
            use std::io::Read as _;
            let mut input = Vec::new();
            std::io::stdin()
                .lock()
                .take(256 * 1024 + 1)
                .read_to_end(&mut input)?;
            super::limit::configure_local(pool, audit_path, &name, &input, now).await?;
            eprintln!("delegate {name} configured");
        }
        DelegateCommand::List => {
            for delegate in super::list(pool).await? {
                let state = delegate
                    .revoked
                    .map_or_else(|| "active".to_owned(), |t| format!("revoked@{t}"));
                println!("{}\tcreated@{}\t{state}", delegate.name, delegate.created);
            }
        }
        DelegateCommand::Revoke { name } => {
            // Stop access first: nothing about the audit log can prevent this.
            let entries = super::revoke(pool, &name, now)
                .await
                .with_context(|| format!("revoking delegate {name}"))?;
            eprintln!("delegate {name} revoked");
            record_revocation(pool, audit_path, &entries, &format!("delegate {name}")).await;
        }
    }
    Ok(())
}
