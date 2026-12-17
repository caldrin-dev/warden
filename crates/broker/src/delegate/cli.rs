//! `warden-server delegate …`: add, list and revoke delegate approvers.

use std::path::Path;

use anyhow::{Context as _, Result};
use clap::Subcommand;
use sqlx::SqlitePool;
use warden_broker_proto::DelegateName;

use crate::requests::{Clock as _, SystemClock};
use crate::server_cli::{open_audit, record_revocation};

/// The `delegate` subcommands.
#[derive(Debug, Subcommand)]
pub enum DelegateCommand {
    /// Create a delegate approver and print its token once, on stdout. Give
    /// the token to the app only: whoever holds it can decide the requests a
    /// delegate may decide.
    Add {
        /// The delegate's name.
        name: DelegateName,
    },
    /// List delegates and whether they are active.
    List,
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
pub async fn run(command: DelegateCommand, pool: &SqlitePool, audit_path: &Path) -> Result<()> {
    let now = SystemClock.now();
    match command {
        DelegateCommand::Add { name } => {
            let audit = open_audit(audit_path).await?;
            let token = super::add_audited(pool, &audit, &name, now)
                .await
                .with_context(|| format!("adding delegate {name}"))?;
            eprintln!("warning: this token is shown once and cannot be recovered; store it now.");
            println!("{}", token.expose());
            eprintln!("delegate {name} added");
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
            super::revoke(pool, &name, now)
                .await
                .with_context(|| format!("revoking delegate {name}"))?;
            eprintln!("delegate {name} revoked");
            record_revocation(pool, audit_path, &format!("delegate {name}")).await;
        }
    }
    Ok(())
}
