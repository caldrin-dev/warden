//! `warden-server standalone`: the commands of the standalone mode.

use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use clap::Subcommand;
use warden_broker::standalone::administrator::{Administrator, Word};
use warden_broker::standalone::check_offered;
use warden_broker::standalone::client::status;
use warden_broker::store::standalone::prepare::{Prepared, prepare};
use warden_broker::store::standalone::start_over::{start_over, what_is_forgotten};
use warden_broker::store::standalone::{Found, RoleName, look};
use warden_broker_proto::output::{self, eprintln};
use warden_broker_proto::{Id, ParseError};

#[derive(Subcommand)]
pub(crate) enum StandaloneCommand {
    /// Make or update the database, and set what the service's role may do on it. Run it as
    /// the owner of the database, at each install and update.
    PrepareDatabase {
        /// The PostgreSQL role that the service logs in as. It must exist.
        #[arg(long, value_name = "ROLE")]
        service_role: RoleName,
        /// Who may start over and link the first phone: `root`, or the public key of the root
        /// helper that the Warden app installs. Needed when the database is made. It is stored
        /// then, and no command changes it.
        #[arg(long, value_name = "root|KEY")]
        administrator: Option<Administrator>,
    },
    /// Delete the deployment and begin a new one in the same database. Every phone, agent, rule
    /// and grant is forgotten, and the audit log is kept. What else in the database depends on
    /// what is deleted, such as a view of yours over warden's requests, goes too. Stop the
    /// service first, and run this as the owner of the database. Without --confirm it changes
    /// nothing and says what would be forgotten.
    StartOver {
        /// The PostgreSQL role that the service logs in as.
        #[arg(long, value_name = "ROLE")]
        service_role: RoleName,
        /// The ID of the deployment to delete, as this command shows it without this option.
        #[arg(long, value_name = "ID", value_parser = parse_id)]
        confirm: Option<Id>,
        /// The ID of a deployment whose database is lost, as the service's log gives it. The
        /// service then deletes the keys of that one too, at its next start.
        #[arg(long, value_name = "ID", value_parser = parse_id)]
        also_forget: Option<Id>,
        /// When the root helper signed for this, in Unix seconds. Only a database that was
        /// prepared with the key of a helper needs this, and the helper gives it.
        #[arg(long, value_name = "UNIX TIME", requires = "signature")]
        signed_at: Option<i64>,
        /// The signature of the root helper, in base64. It is good for 2 minutes.
        #[arg(
            long,
            value_name = "BASE64",
            requires = "signed_at",
            requires = "confirm"
        )]
        signature: Option<String>,
    },
    /// Ask the service on its control socket, `WARDEN_CONTROL_SOCKET`, whether it runs and what
    /// this warden still needs. Exits with 0 if the service runs and its audit log takes entries,
    /// and with 1 otherwise.
    Status {
        /// Print the JSON of the service's answer.
        #[arg(long)]
        json: bool,
    },
}

fn parse_id(id: &str) -> Result<Id, ParseError> {
    Id::try_from(id.to_owned())
}

/// Runs `command` and gives the code to exit with.
pub(crate) async fn run(command: StandaloneCommand) -> Result<u8> {
    check_offered()?;
    match command {
        StandaloneCommand::Status { json } => {
            let socket = std::env::var_os("WARDEN_CONTROL_SOCKET")
                .context("WARDEN_CONTROL_SOCKET must name the control socket of the service")?;
            return status(Path::new(&socket), json).await;
        }
        StandaloneCommand::PrepareDatabase {
            service_role,
            administrator,
        } => {
            check_database_host()?;
            prepare_database(&service_role, administrator.as_ref()).await?;
        }
        StandaloneCommand::StartOver {
            service_role,
            confirm: Some(id),
            also_forget,
            signed_at,
            signature,
        } => {
            check_database_host()?;
            let word = signed_at.zip(signature).map(|(signed_at, signature)| Word {
                signed_at,
                signature,
            });
            begin_again(&id, &service_role, word.as_ref(), also_forget.as_ref()).await?;
        }
        StandaloneCommand::StartOver {
            service_role,
            confirm: None,
            also_forget,
            ..
        } => {
            check_database_host()?;
            say_what_is_forgotten(&service_role, also_forget.as_ref()).await?;
        }
    }
    Ok(0)
}

/// The commands of the database's owner run on its host.
fn check_database_host() -> Result<()> {
    ensure!(
        std::env::var_os("PGHOST").is_some_and(|host| Path::new(&host).is_absolute()),
        "PGHOST must be the absolute path of the directory of the database's socket: this \
         command runs on the host of the database"
    );
    Ok(())
}

async fn begin_again(
    confirmed: &Id,
    role: &RoleName,
    word: Option<&Word>,
    also_forget: Option<&Id>,
) -> Result<()> {
    let (deployment, forgotten) = start_over(confirmed, role, word, also_forget).await?;
    eprintln!(
        "start the service now: the old keys stay on the disk until it runs, and only then is \
         this done."
    );
    eprintln!(
        "certificates and tokens that were already handed out work until they end. If warden had \
         a 1Password token, revoke the 1Password token on 1Password's website."
    );
    let other = also_forget.map_or_else(String::new, |lost| {
        format!(". The lost deployment {lost} is forgotten too")
    });
    output::result(format_args!(
        "started over: {forgotten} of deployment {confirmed} are forgotten, and the new \
         deployment is {}, which has the audit log{other}",
        deployment.id()
    ))
    .context("warden was started over, but the result could not be written")
}

async fn say_what_is_forgotten(role: &RoleName, also_forget: Option<&Id>) -> Result<()> {
    let (deployment, forgotten, administrator) = what_is_forgotten(also_forget).await?;
    let id = deployment.id();
    let (also, other) = also_forget.map_or_else(Default::default, |lost| {
        (
            format!(" --also-forget {lost}"),
            format!(
                " With `--also-forget` the service also deletes the keys of the deployment \
                 {lost}, at its next start: its phones then need the new ones, also if its \
                 database turns up again."
            ),
        )
    });
    let how = match administrator {
        Administrator::Root => format!(
            "The database stores `--administrator root`. If it was prepared with the key of a \
             helper, another role changed that since: do not go on with it, and restore the \
             database from a backup. Otherwise, to do it, stop the service and run \
             `warden-server standalone start-over --service-role {role} --confirm {id}{also}`, \
             which is refused if another administrator is stored by then"
        ),
        Administrator::Helper(_) => "It needs the word of the Mac's administrator: do it in the \
             Warden app, where the system asks for a password or Touch ID"
            .to_owned(),
    };
    bail!(
        "nothing was changed. To start over deletes deployment {id}, with {forgotten}, and keeps \
         only its audit log. What else in the database depends on what is deleted, such as a \
         view of yours over warden's requests, goes too.{other} That cannot be undone. {how}"
    )
}

async fn prepare_database(role: &RoleName, administrator: Option<&Administrator>) -> Result<()> {
    let prepared = prepare(role, administrator).await?;
    if administrator == Some(&Administrator::Root) {
        eprintln!(
            "with `--administrator root` no prompt is promised before warden is started over or \
             a first phone is linked: whatever can use `sudo` without asking passes. That is \
             acceptable on a host that is dedicated to warden, where no agent runs and nobody \
             else has a login."
        );
    }
    let Found::Current(deployment) = look().await? else {
        bail!("the database was prepared, but it is not found as it was made");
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
