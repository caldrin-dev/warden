//! `warden-server standalone`: the commands of the standalone mode.

use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use clap::Subcommand;
use warden_broker::standalone::check_offered;
use warden_broker::store::standalone::prepare::{Prepared, prepare};
use warden_broker::store::standalone::{Found, RoleName, look};
use warden_broker_proto::output;

#[derive(Subcommand)]
pub(crate) enum StandaloneCommand {
    /// Make or update the database, and set what the service's role may do on it. Run it as
    /// the owner of the database, at each install and update.
    PrepareDatabase {
        /// The PostgreSQL role that the service logs in as. It must exist.
        #[arg(long, value_name = "ROLE")]
        service_role: RoleName,
    },
}

pub(crate) async fn run(command: StandaloneCommand) -> Result<()> {
    check_offered()?;
    match command {
        StandaloneCommand::PrepareDatabase { service_role } => {
            prepare_database(&service_role).await
        }
    }
}

async fn prepare_database(role: &RoleName) -> Result<()> {
    ensure!(
        std::env::var_os("PGHOST").is_some_and(|host| Path::new(&host).is_absolute()),
        "PGHOST must be the absolute path of the directory of the database's socket: this \
         command runs on the host of the database"
    );
    let prepared = prepare(role).await?;
    let Found::Current(deployment) = look().await? else {
        anyhow::bail!("the database was prepared, but it is not found as it was made");
    };
    let id = deployment.id();
    let line = match prepared {
        Prepared::Made => format!("made: the database is new, with deployment {id}"),
        Prepared::UpToDate => {
            format!("up to date: the database has deployment {id}, and its grants are set")
        }
        Prepared::Migrated { from, to } if from == to => format!(
            "updated: the policy catalog of the database with deployment {id}, which is at \
             version {to}, and its grants are set"
        ),
        Prepared::Migrated { from, to } => format!(
            "updated: the database with deployment {id} went from version {from} to {to}, and \
             its grants are set"
        ),
    };
    output::result(format_args!("{line}")).context("writing the result")
}
