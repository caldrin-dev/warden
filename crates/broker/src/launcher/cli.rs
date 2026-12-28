//! The operator's command that says what a launcher may ask for.

use std::io::Read as _;

use anyhow::{Context as _, Result};
use clap::Subcommand;
use sqlx::PgPool;
use warden_broker_proto::AppName;
use warden_broker_proto::output::eprintln;

use super::enrolment::{MAX_INPUT, configure_local};
use crate::requests::SystemClock;

/// The `launcher` subcommands.
#[derive(Debug, Subcommand)]
pub enum LauncherCommand {
    /// Replace all that a launcher may ask for with a JSON array on stdin: projects, and the
    /// permissions of each. docs/trusted-apps.md in warden's repository describes the format. No
    /// call uses the list yet. Once one does, whatever is not in it will be refused without
    /// asking the owner. The app needs the role launcher now. Use [] to end all of it, which
    /// works after the role ended too: what is left would count again once the app gets the
    /// role again.
    Configure {
        /// The name of the trusted app, as `app list` shows it.
        app: AppName,
    },
}

/// Run `command` against the database `pool`.
///
/// # Errors
/// The command failed and nothing changed, unless the database did not confirm the commit: the
/// error then says so, and the change may have been made.
pub async fn run(command: LauncherCommand, pool: &PgPool) -> Result<()> {
    match command {
        LauncherCommand::Configure { app } => {
            let mut input = Vec::new();
            // One byte more than is allowed, so that what is cut off is refused.
            let most = u64::try_from(MAX_INPUT)?.saturating_add(1);
            std::io::stdin()
                .lock()
                .take(most)
                .read_to_end(&mut input)
                .context("reading the enrolment from standard input")?;
            let entries = configure_local(pool, &app, &input, &SystemClock)
                .await
                .with_context(|| format!("configuring the launcher {app}"))?;
            eprintln!("launcher {app} configured: {entries} permission(s)");
        }
    }
    Ok(())
}
