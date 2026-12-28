//! `warden-server` binary.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use sqlx::PgPool;
use tokio::runtime::Runtime;
use url::Url;
use warden_broker::approval::passkeys::{self, Passkeys};
use warden_broker::approver;
use warden_broker::apps::{self, RoleState};
use warden_broker::audit::AuditLog;
use warden_broker::config::parse_public_url;
use warden_broker::delegate::{self, cli::DelegateCommand};
use warden_broker::launcher::{self, cli::LauncherCommand};
use warden_broker::policy::local::{ACCESS_NOTE, Unverified, seal_policy_file};
use warden_broker::requests::{self, Clock, RequestError, SystemClock};
use warden_broker::shutdown::run_server;
use warden_broker::store::Deployment;
use warden_broker::{agents, audit, enrollment, store};
use warden_broker::{doctor, health, server_cli};
use warden_broker_proto::output::{self, eprintln, print, println};
use warden_broker_proto::{AgentName, AppName, AppRole, Id};

// Under `main/`, so that the binary's module is not mistaken for one of the library's.
#[path = "main/startup.rs"]
mod startup;

#[derive(Parser)]
#[command(
    name = "warden-server",
    version,
    about = "warden approval broker server"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize PostgreSQL and print the setting that names the new deployment.
    InitDatabase,
    /// Validate shared Connect items and stage a PostgreSQL policy catalog.
    StageCatalog {
        /// Verify a staged revision using only its bound credential IDs.
        #[arg(long, conflicts_with_all = ["commit", "from"])]
        verify: Option<String>,
        /// Export the verified metadata only to a new private JSON file.
        #[arg(long, requires = "verify")]
        export: Option<PathBuf>,
        /// Read a complete versioned catalog instead of discovering legacy tags.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Replace an existing deployment's policy only at this approved digest.
        #[arg(long, requires = "from")]
        replace: Option<String>,
        /// Add Nomad management targets, the issuer or Tailscale targets to the catalog approved
        /// at this digest. Grants and rules stay.
        #[arg(long, requires = "from", conflicts_with = "replace")]
        extend: Option<String>,
        /// Commit the verified catalog. The default rolls the import back.
        #[arg(long)]
        commit: bool,
    },
    /// Run the agent API and approval UI.
    Serve,
    /// Print a new SSH host key for the relay on stdout, to store as the secret file
    /// that `WARDEN_RELAY_HOST_KEY_FILE` names, and its fingerprint on stderr. Needs
    /// no setting.
    RelayKey,
    /// Print a new receipt key for approver devices on stdout, to store as the secret file
    /// that `WARDEN_RECEIPT_KEY_FILE` names, and its fingerprint on stderr. Needs no
    /// setting.
    ReceiptKey,
    /// Publish warden's own signing identity.
    #[command(subcommand)]
    Issuer(IssuerCommand),
    /// Manage agent API keys.
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Manage delegate approvers, apps that may decide some requests.
    #[command(subcommand)]
    Delegate(DelegateCommand),
    /// List or remove trusted apps. An agent asks for one, and a passkey approves it.
    #[command(subcommand)]
    App(AppCommand),
    /// Set or show what a launcher, a trusted app with the role launcher, may ask for.
    #[command(subcommand)]
    Launcher(LauncherCommand),
    /// List or remove approver devices, phones that may answer requests. A trusted app enrolls
    /// one, and a passkey confirms it.
    #[command(subcommand)]
    ApproverDevice(ApproverDeviceCommand),
    /// Verify, import or export the audit log, or start another one.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Check the configuration and say what to fix. Read-only unless
    /// --send-test-notification is given. Exits 1 when a check failed, otherwise
    /// 0, listing what could not be checked and how to check it by hand.
    Doctor {
        /// Send a test notification through every channel: it reaches the
        /// owner's phone.
        #[arg(long)]
        send_test_notification: bool,
        /// Ask GitHub whether it accepts the Apps, what their installations
        /// cover, and whether the release repositories are set up. Reads only.
        #[arg(long)]
        check_github: bool,
        /// Exit 7 when nothing failed but some check could not run.
        #[arg(long)]
        strict: bool,
    },
    /// Print a one-time code (valid 10 minutes) for enrolling a passkey.
    Enroll,
    /// Probe the agent API's /healthz (for container health checks); exits 0
    /// when healthy, 1 otherwise.
    Healthcheck,
    /// Manage enrolled passkeys.
    #[command(subcommand)]
    Passkey(PasskeyCommand),
    /// With the local backend: end a finished policy file with its digest, and
    /// replace it in one step. Needs no other setting.
    SealPolicy {
        /// The policy file, which warden reads.
        file: PathBuf,
        /// Take the content from this draft, rather than from the file itself.
        #[arg(long, value_name = "DRAFT")]
        from: Option<PathBuf>,
        /// Seal the file itself although its digest does not match. It may be a mix
        /// of two versions: run without this first, and read what it would allow.
        #[arg(long, conflicts_with = "from")]
        accept_unverified: bool,
    },
}

#[derive(Subcommand)]
enum IssuerCommand {
    /// Write the issuer's two public files under a directory, to publish at its URL,
    /// which this prints. Replaces those that are there.
    Files {
        /// The directory. The files go to `.well-known` in it.
        dir: PathBuf,
        /// Also list this RSA public key, a PEM file, so that a new key is published
        /// before it signs.
        #[arg(long, value_name = "PUBLIC_KEY_PEM")]
        also: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ApproverDeviceCommand {
    /// List the approver devices that the owner enrolled, with what each is called and the
    /// receipt key that it learned.
    List,
    /// Remove an approver device, which can then answer nothing. Warden never trusts its key
    /// again. This does not stop the rules that it saved, and lists those that still approve
    /// requests.
    Remove {
        /// The ID of the approver device, as `approver-device list` shows it.
        id: Id,
    },
}

#[derive(Subcommand)]
enum AppCommand {
    /// List the apps that the owner trusts or trusted, with their keys and roles.
    List,
    /// Remove a trusted app, which can then sign no more calls, or one of its roles.
    /// Warden never trusts the key of a removed app again.
    Remove {
        /// The name of the app, as `app list` shows it.
        name: AppName,
        /// Remove only this role: `launcher` or `approval_screen`.
        #[arg(long)]
        role: Option<AppRole>,
    },
}

#[derive(Subcommand)]
enum PasskeyCommand {
    /// List enrolled passkeys.
    List,
    /// Remove an enrolled passkey.
    Remove { id: String },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Verify the audit log's hash chain, and that it ends with the last entry
    /// warden recorded. Prints how many entries it has and the hash of the last.
    Verify {
        /// Verify this file, an export or the log of an earlier version, and not
        /// the database.
        #[arg(long, value_name = "FILE")]
        from: Option<PathBuf>,
    },
    /// Move the log that an earlier version kept in a file into the database,
    /// which must have none. Stop warden first. The file is not changed.
    Import {
        /// The log: what `WARDEN_AUDIT_PATH` named.
        file: PathBuf,
    },
    /// Write the log to standard output as JSON lines, verifying it on the way.
    Export,
    /// Start a new log in place of one that does not verify, which is kept in a
    /// table of its own. Stop warden first. Without --last-entry it changes nothing
    /// and says what is wrong.
    Accept {
        /// The number of the last entry recorded, as this command shows it without
        /// this option: confirms that you know what is missing.
        #[arg(long, value_name = "NUMBER")]
        last_entry: Option<u64>,
    },
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Trust the Serve app capability for this agent. Only behind a trusted
    /// Serve listener with a device-specific grant. See docs/deployment.md.
    AddDevice {
        name: AgentName,
        /// Allow one exact, parameterless GET without a phone prompt. Repeatable.
        #[arg(long, value_name = "SECRET=HTTPS_URL")]
        allow_get: Vec<agents::DeviceRead>,
    },
    /// Create an agent and print the command to run on its machine. With
    /// --public-key it signs its requests with that SSH key and no bearer
    /// key is made; without, its bearer key is printed once, on stdout.
    Add {
        name: AgentName,
        /// The agent API's URL, as agents reach it (not the approval UI's),
        /// to put in the printed command.
        #[arg(long, value_name = "URL", value_parser = enrollment::parse_agent_api_url)]
        server: Option<Url>,
        /// The agent's OpenSSH public key line (ssh-ed25519 or
        /// ecdsa-sha2-nistp256), as in its .pub file.
        #[arg(long)]
        public_key: Option<String>,
    },
    /// Switch an existing agent to signing requests with an SSH key; its
    /// bearer key stops working at once.
    SetKey {
        name: AgentName,
        /// The OpenSSH public key line, as in the .pub file.
        public_key: String,
    },
    /// List agents with their kind of authentication and key fingerprint.
    List,
    /// Revoke an agent's key.
    Revoke { name: AgentName },
}

fn deployment() -> Result<Deployment> {
    match std::env::var(store::DEPLOYMENT) {
        Ok(value) if !value.trim().is_empty() => Deployment::parse(&value).map_err(|reason| {
            anyhow::anyhow!(
                "invalid environment variable {}: {reason}",
                store::DEPLOYMENT
            )
        }),
        _ => bail!(
            "missing required environment variable {}: what `warden-server init-database` \
             printed, or the content of the file that WARDEN_DB_PATH named in an earlier version",
            store::DEPLOYMENT
        ),
    }
}

fn public_url() -> Result<Url> {
    match std::env::var("WARDEN_PUBLIC_URL") {
        Ok(value) if !value.trim().is_empty() => Ok(parse_public_url(&value)?),
        _ => bail!("missing required environment variable WARDEN_PUBLIC_URL"),
    }
}

/// The log, for a command that may change nothing when no entry can be made: it stops
/// here if the log is refused.
async fn open_audit(pool: &PgPool) -> Result<AuditLog> {
    let audit = server_cli::open_audit(pool).await?;
    audit.refuse_if_broken().context("opening the audit log")?;
    Ok(audit)
}

fn main() -> Result<ExitCode> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => return Ok(server_cli::parse_failure_exit(&e)),
    };
    let runtime = Runtime::new().context("starting the async runtime")?;
    let ended = if matches!(cli.command, Command::Serve) {
        run_server(runtime, run(cli.command))
    } else {
        // `serve` does this for itself.
        #[cfg(feature = "testkit")]
        let _sooner = warden_broker::testkit::settle_sooner();
        let ended = runtime.block_on(run(cli.command));
        // Waits for blocking work with no limit: an audit entry a command left behind is
        // still written.
        drop(runtime);
        ended
    };
    Ok(ExitCode::from(output::exit_code(ended?)))
}

async fn catalog_command(
    commit: bool,
    verify: Option<String>,
    export: Option<PathBuf>,
    from: Option<PathBuf>,
    replace: Option<String>,
    extend: Option<String>,
) -> Result<u8> {
    use warden_broker::config::CatalogConfig;
    use warden_broker::policy::OnePasswordConnect;
    let config = CatalogConfig::from_env()?;
    // First: nothing is written to or said of a catalog beside another deployment.
    let beside = match &config.deployment {
        Some(deployment) => server_cli::open_if_there(deployment).await?,
        None => None,
    };
    let settings = config.connect;
    let client = OnePasswordConnect::new(settings.url, settings.token, settings.vault)?;
    if let Some(revision) = verify {
        let checked = client.with_catalog(&revision).await?;
        if let Some(path) = export {
            checked.export_catalog(path).await?;
        }
        println!("verified catalog and credential bindings");
        return Ok(0);
    }
    let (count, digest) = if let Some(file) = from {
        if let Some(pin) = replace.as_ref().or(extend.as_ref()) {
            // A change is of the catalog that a deployment is approved for.
            let pool = match beside {
                Some(pool) => pool,
                None => store::open_existing(&deployment()?).await?,
            };
            if extend.is_some() {
                anyhow::ensure!(
                    settings.revision.as_ref() == Some(pin),
                    "extension requires the configured catalog revision"
                );
                let (count, digest, added) =
                    client.extend_catalog(file, &pool, pin, commit).await?;
                for addition in added {
                    println!("{addition}");
                }
                println!("Every other entry, grant, rule and pending request stays as it is.");
                (count, digest)
            } else {
                client
                    .import_catalog(file, Some((pool, pin.clone())), commit)
                    .await?
            }
        } else {
            client.import_catalog(file, None, commit).await?
        }
    } else {
        client.stage_catalog(commit).await?
    };
    let action = if commit {
        "staged"
    } else {
        "verified and rolled back"
    };
    println!("{action} {count} catalog entries");
    println!("revision {digest}");
    Ok(0)
}

/// Runs `command` and gives the code to exit with.
async fn run(command: Command) -> Result<u8> {
    match command {
        Command::InitDatabase => server_cli::init_database().await?,
        Command::StageCatalog {
            commit,
            verify,
            export,
            from,
            replace,
            extend,
        } => {
            return catalog_command(commit, verify, export, from, replace, extend).await;
        }
        Command::Agent(command) => agent(command).await?,
        Command::Delegate(command) => {
            let deployment = deployment()?;
            let pool = match command {
                // They only read or end access, so no migration may stop them.
                DelegateCommand::List | DelegateCommand::Revoke { .. } => {
                    store::open_existing(&deployment).await?
                }
                DelegateCommand::Add { .. } | DelegateCommand::Configure { .. } => {
                    store::open_migrated(&deployment).await?
                }
            };
            delegate::cli::run(command, &pool).await?;
        }
        Command::App(command) => app(command).await?,
        Command::Launcher(command) => {
            let deployment = deployment()?;
            let pool = match command {
                // It only reads what the first version has, so no migration may stop it.
                LauncherCommand::FromDelegate { .. } => store::open_existing(&deployment).await?,
                // Their columns come with the last migration, also those that `configure` empties.
                LauncherCommand::Configure { .. } | LauncherCommand::Show { .. } => {
                    store::open_migrated(&deployment).await?
                }
            };
            launcher::cli::run(command, &pool).await?;
        }
        Command::ApproverDevice(command) => approver_device(command).await?,
        Command::Audit(command) => audit_command(command).await?,
        Command::Doctor {
            send_test_notification,
            check_github,
            strict,
        } => {
            let report = doctor::live::report(doctor::Asked {
                send_test_notification,
                check_github,
            })
            .await;
            print!("{}", report.render(strict));
            return Ok(report.exit_code(strict));
        }
        Command::Healthcheck => {
            let listen = health::api_listen(|var| std::env::var(var).ok())?;
            health::probe(listen).await?;
        }
        Command::Serve => startup::serve().await?,
        Command::RelayKey => server_cli::relay_key()?,
        Command::ReceiptKey => server_cli::receipt_key()?,
        Command::Issuer(IssuerCommand::Files { dir, also }) => {
            server_cli::issuer_files(dir, also).await?;
        }
        Command::Enroll => enroll().await?,
        Command::Passkey(command) => passkey(command).await?,
        Command::SealPolicy {
            file,
            from,
            accept_unverified,
        } => {
            let unverified = if accept_unverified {
                Unverified::Accept
            } else {
                Unverified::Refuse
            };
            let shown = file.display().to_string();
            let sealed = tokio::task::spawn_blocking(move || {
                seal_policy_file(&file, from.as_deref(), unverified)
            })
            .await
            .context("the seal task failed")?
            .with_context(|| format!("sealing {shown}"))?;
            println!(
                "{shown} sealed: {} target(s), {} API entry(ies). Entries and secrets are not \
                 checked here: run warden-server doctor.",
                sealed.targets, sealed.api_entries
            );
            for line in &sealed.access {
                println!("  {line}");
            }
            println!("{ACCESS_NOTE}");
        }
    }
    Ok(0)
}

/// The database for `command`. No migration may stop one that only reads or ends access.
async fn open_for_agent(command: &AgentCommand) -> Result<PgPool> {
    let deployment = deployment()?;
    match command {
        AgentCommand::List | AgentCommand::Revoke { .. } => store::open_existing(&deployment).await,
        AgentCommand::AddDevice { .. } | AgentCommand::Add { .. } | AgentCommand::SetKey { .. } => {
            store::open_migrated(&deployment).await
        }
    }
}

async fn agent(command: AgentCommand) -> Result<()> {
    let pool = open_for_agent(&command).await?;
    match command {
        AgentCommand::AddDevice { name, allow_get } => {
            let audit = open_audit(&pool).await?;
            agents::add_device_with_reads(&pool, &audit, &name, &allow_get).await?;
            eprintln!(
                "enrolled device {name}; anyone with its Serve capability can act as this agent"
            );
        }
        AgentCommand::Add {
            name,
            server,
            public_key: None,
        } => {
            let audit = open_audit(&pool).await?;
            let key = agents::add_audited(&pool, &audit, &name)
                .await
                .with_context(|| format!("adding agent {name}"))?;
            server_cli::show_key(&name, key.expose())?;
            eprintln!("{}", enrollment::bearer_next_steps(&name, server.as_ref()));
        }
        AgentCommand::Add {
            name,
            server,
            public_key: Some(line),
        } => {
            let key = agents::AgentPublicKey::parse(&line).context("refusing the public key")?;
            let audit = open_audit(&pool).await?;
            agents::add_key_audited(&pool, &audit, &name, &key)
                .await
                .with_context(|| format!("adding agent {name}"))?;
            eprintln!(
                "agent {name} added; it signs requests with key {}",
                key.fingerprint()
            );
            // The agent exists by now: not reading the audience only leaves
            // the pin out of the command.
            let audience = store::audience(&pool)
                .await
                .inspect_err(|e| {
                    eprintln!(
                        "note: the command below does not pin the broker's audience ({e}); \
                         login pins what the broker reports"
                    );
                })
                .ok();
            eprintln!(
                "{}",
                enrollment::key_next_steps(&name, server.as_ref(), audience.as_ref())
            );
        }
        AgentCommand::SetKey { name, public_key } => {
            let key =
                agents::AgentPublicKey::parse(&public_key).context("refusing the public key")?;
            let audit = open_audit(&pool).await?;
            let waiting = agents::set_key_audited(&pool, &audit, &name, &key, SystemClock.now())
                .await
                .with_context(|| format!("setting the key of agent {name}"))?;
            eprintln!(
                "agent {name} now signs requests with key {}; any bearer key it had no longer works",
                key.fingerprint()
            );
            if let Some(why) = waiting {
                eprintln!(
                    "warning: audit entries still wait in the database, such as those of the \
                     rules that the new key stopped: {why}. A running server moves them to the \
                     log once it can"
                );
            }
        }
        AgentCommand::List => {
            for agent in agents::list(&pool).await? {
                let state = agent
                    .revoked_at
                    .map_or_else(|| "active".to_owned(), |t| format!("revoked@{t}"));
                println!(
                    "{}\tcreated@{}\t{state}\t{}\t{}",
                    agent.name,
                    agent.created_at,
                    agent.auth.as_str(),
                    agent.fingerprint.as_deref().unwrap_or("-")
                );
            }
        }
        AgentCommand::Revoke { name } => {
            // Stop access first: nothing about the audit log can prevent this.
            let now = SystemClock.now();
            let revoked = requests::revoke_agent(&pool, &name, now)
                .await
                .with_context(|| format!("revoking agent {name}"))?;
            eprintln!(
                "agent {name} revoked; {} request(s) ended",
                revoked.affected.len()
            );
            server_cli::record_revocation(&pool, &revoked.entries, &format!("agent {name}")).await;
        }
    }
    Ok(())
}

async fn app(command: AppCommand) -> Result<()> {
    // Both only read or end access, so no migration may stop them.
    let pool = store::open_existing(&deployment()?).await?;
    let now = SystemClock.now();
    match command {
        AppCommand::List => {
            for app in apps::list(&pool).await? {
                let state = app
                    .removed_at
                    .map_or_else(|| "trusted".to_owned(), |t| format!("removed@{t}"));
                let roles: Vec<String> = app
                    .roles
                    .iter()
                    .map(|role| {
                        let (how, at) = match role.state_at(now) {
                            RoleState::Held(at) => ("ends", at),
                            RoleState::Ended(at) => ("ended", at),
                            RoleState::Removed(at) => ("removed", at),
                        };
                        format!("{}:{how}@{at}", role.role.as_str())
                    })
                    .collect();
                println!(
                    "{}\tcreated@{}\t{state}\t{}\t{}",
                    app.name,
                    app.created_at,
                    app.key_fingerprint,
                    roles.join(",")
                );
            }
        }
        AppCommand::Remove { name, role } => {
            let subject = match role {
                Some(role) => format!("{} of {name}", role.noun()),
                None => format!("app {name}"),
            };
            // Stop access first: nothing about the audit log can prevent this.
            let entries = requests::remove_app(&pool, &name, role, now)
                .await
                .map_err(|e| match (e, role) {
                    (RequestError::NotFound, None) => {
                        anyhow::anyhow!("no trusted app is named {name}")
                    }
                    (RequestError::NotFound, Some(role)) => {
                        anyhow::anyhow!("no trusted app {name} has {}", role.noun())
                    }
                    (e, _) => anyhow::Error::new(e).context(format!("removing {subject}")),
                })?;
            eprintln!("{subject} removed");
            server_cli::record_revocation(&pool, &entries, &subject).await;
        }
    }
    Ok(())
}

async fn approver_device(command: ApproverDeviceCommand) -> Result<()> {
    // As for apps, no migration may stop them but the one that adds the table.
    let pool = store::open_approver_devices(&deployment()?).await?;
    match command {
        ApproverDeviceCommand::List => {
            for device in approver::list(&pool, None).await? {
                let state = device
                    .removed_at
                    .map_or_else(|| "trusted".to_owned(), |t| format!("removed@{t}"));
                println!(
                    "{}\tcreated@{}\t{state}\t{}\t{}\t{}\t{}",
                    device.id,
                    device.created_at,
                    device.key_sha256,
                    device.receipt_key,
                    device.app,
                    device.label
                );
            }
        }
        ApproverDeviceCommand::Remove { id } => {
            let subject = format!("approver device {id}");
            // Stop access first: nothing about the audit log can prevent this.
            let now = SystemClock.now();
            let entries = requests::remove_approver_device(&pool, &id, now)
                .await
                .map_err(|e| match e {
                    RequestError::NotFound => anyhow::anyhow!("no {subject} is enrolled"),
                    e => anyhow::Error::new(e).context(format!("removing {subject}")),
                })?;
            eprintln!("{subject} removed");
            // Before the entry, as an entry that cannot be written ends the command.
            server_cli::tell_rules_left(&pool, &id, now).await;
            server_cli::record_revocation(&pool, &entries, &subject).await;
        }
    }
    Ok(())
}

async fn audit_command(command: AuditCommand) -> Result<()> {
    match command {
        AuditCommand::Verify { from: Some(file) } => server_cli::verify_audit_file(&file),
        AuditCommand::Verify { from: None } => server_cli::verify_audit(&deployment()?).await,
        AuditCommand::Export => server_cli::export_audit(&deployment()?).await,
        AuditCommand::Import { file } => {
            let pool = store::open_audit_log(&deployment()?, false).await?;
            server_cli::import_audit(&pool, &file).await
        }
        AuditCommand::Accept { last_entry } => {
            let pool = store::open_audit_log(&deployment()?, false).await?;
            server_cli::accept_audit(&pool, last_entry).await
        }
    }
}

async fn enroll() -> Result<()> {
    let public_url = public_url()?;
    let pool = store::open_migrated(&deployment()?).await?;
    let audit = Arc::new(open_audit(&pool).await?);
    let service = Passkeys::new(pool, audit, &public_url, Arc::new(SystemClock))
        .context("configuring WebAuthn for WARDEN_PUBLIC_URL")?;
    let code = service
        .create_enrollment_code()
        .await
        .context("creating an enrollment code")?;
    let page = public_url
        .join("enroll")
        .context("building the enrollment URL")?;
    output::result(format_args!(
        "enrollment code: {code}\nopen {page} on your phone; the code works once, for 10 minutes"
    ))
    .context("cannot write the enrollment code, so run `warden-server enroll` again")?;
    Ok(())
}

async fn passkey(command: PasskeyCommand) -> Result<()> {
    let deployment = deployment()?;
    let pool = match command {
        PasskeyCommand::List => store::open_existing(&deployment).await?,
        // Its removal is committed with its entry, which takes the log of 0008. Nothing
        // waits, so it can do without 0009.
        PasskeyCommand::Remove { .. } => store::open_audit_log(&deployment, false).await?,
    };
    match command {
        PasskeyCommand::List => {
            for passkey in passkeys::list(&pool).await? {
                println!(
                    "{}\t{}\tcreated@{}",
                    passkey.id, passkey.label, passkey.created_at
                );
            }
        }
        PasskeyCommand::Remove { id } => {
            let audit = open_audit(&pool).await?;
            passkeys::remove(&pool, &audit, &id).await.map_err(|e| {
                // Its entry comes first, and the log cannot date one.
                let meanwhile = match &e {
                    passkeys::PasskeyError::Audit(audit::AuditError::Clock) => {
                        "; it approves nothing until the server's clock is right, so set the \
                             clock and remove it then"
                    }
                    _ => "",
                };
                anyhow::Error::new(e).context(format!("passkey {id} was not removed{meanwhile}"))
            })?;
            eprintln!("passkey {id} removed");
        }
    }
    Ok(())
}
