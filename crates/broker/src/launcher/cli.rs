//! The operator's command that says what a launcher may ask for.

use std::io::Read as _;

use anyhow::{Context as _, Result};
use clap::Subcommand;
use sqlx::PgPool;
use warden_broker_proto::output::{eprintln, print};
use warden_broker_proto::{AppName, DelegateName};

use super::enrolment::{MAX_INPUT, configure_local, listing};
use super::{LeftOut, from_delegate, show};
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
    /// Print all that a launcher may ask for, as the JSON array that `launcher configure` reads.
    /// It works after the role ended too, and changes nothing.
    Show {
        /// The name of the trusted app, as `app list` shows it.
        app: AppName,
    },
    /// Print the ceiling of a controller as the JSON array that `launcher configure` reads. What
    /// a launcher cannot be enrolled for is left out, and named on stderr with the reason. It
    /// changes nothing: neither the controller nor a launcher.
    FromDelegate {
        /// The name of the controller, as `delegate list` shows it.
        delegate: DelegateName,
    },
}

/// Run `command` against the database `pool`.
///
/// # Errors
/// The command failed and nothing changed, unless the database did not confirm the commit: the
/// error then says so, and the change may have been made.
pub async fn run(command: LauncherCommand, pool: &PgPool) -> Result<()> {
    match command {
        LauncherCommand::Show { app } => {
            let entries = show(pool, &app)
                .await
                .with_context(|| format!("reading what the launcher {app} may ask for"))?;
            print!("{}", listing(&entries)?);
        }
        LauncherCommand::FromDelegate { delegate } => {
            let (entries, left_out) = from_delegate(pool, &delegate)
                .await
                .with_context(|| format!("converting the ceiling of {delegate}"))?;
            print!("{}", listing(&entries)?);
            for LeftOut { entry, why } in left_out {
                eprintln!("left out: {entry}: {why}");
            }
        }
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
