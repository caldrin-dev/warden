//! `warden-server` binary.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use sqlx::PgPool;
use tokio::runtime::Runtime;
use url::Url;
use warden_broker::approval::passkeys::{self, Passkeys};
use warden_broker::audit::AuditLog;
use warden_broker::config::{DEFAULT_AUDIENCE_PATH, parse_public_url};
use warden_broker::delegate::{self, cli::DelegateCommand};
use warden_broker::policy::local::{ACCESS_NOTE, Unverified, seal_policy_file};
use warden_broker::requests::{self, Clock, SystemClock};
use warden_broker::shutdown::run_server;
use warden_broker::{agents, audience, audit, enrollment, store};
use warden_broker::{doctor, health, server_cli};
use warden_broker_proto::AgentName;
use warden_broker_proto::output::{self, eprintln, print, println};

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
    /// Initialize PostgreSQL and write a new private deployment marker.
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
        /// Add one isolated Nomad management target to the pinned deployment.
        #[arg(long, requires = "from", conflicts_with = "replace")]
        extend: Option<String>,
        /// Commit the verified catalog. The default rolls the import back.
        #[arg(long)]
        commit: bool,
    },
    /// Run the agent API and approval UI.
    Serve,
    /// Manage agent API keys.
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Manage delegate approvers, apps that may decide some requests.
    #[command(subcommand)]
    Delegate(DelegateCommand),
    /// Verify the audit log, or accept another one.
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
enum PasskeyCommand {
    /// List enrolled passkeys.
    List,
    /// Remove an enrolled passkey.
    Remove { id: String },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Verify the audit log's hash chain and, with `WARDEN_DB_PATH`, that it
    /// holds the last entry the database knows. Fails if that database cannot be
    /// read.
    Verify,
    /// Accept a log without the last entry the database knows: a new one after
    /// archiving the old, or what is left after a loss. Stop warden first. Without
    /// --last-entry it changes nothing and says what is missing.
    Accept {
        /// The number of that entry, as this command shows it without this
        /// option: confirms that you know what is missing.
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

fn db_path() -> Result<PathBuf> {
    match std::env::var_os("WARDEN_DB_PATH") {
        Some(path) if !path.is_empty() => Ok(path.into()),
        _ => bail!("missing required environment variable WARDEN_DB_PATH"),
    }
}

fn audit_path() -> Result<PathBuf> {
    match std::env::var_os("WARDEN_AUDIT_PATH") {
        Some(path) if !path.is_empty() => Ok(path.into()),
        _ => bail!("missing required environment variable WARDEN_AUDIT_PATH"),
    }
}

fn audience_path() -> PathBuf {
    std::env::var_os("WARDEN_AUDIENCE_PATH")
        .filter(|path| !path.is_empty())
        .map_or_else(|| DEFAULT_AUDIENCE_PATH.into(), PathBuf::from)
}

fn public_url() -> Result<Url> {
    match std::env::var("WARDEN_PUBLIC_URL") {
        Ok(value) if !value.trim().is_empty() => Ok(parse_public_url(&value)?),
        _ => bail!("missing required environment variable WARDEN_PUBLIC_URL"),
    }
}

async fn open_audit(pool: &PgPool) -> Result<AuditLog> {
    server_cli::open_audit(&audit_path()?, pool).await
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
    use warden_broker::config::{BackendSettings, Config};
    use warden_broker::policy::OnePasswordConnect;
    let config = Config::from_env()?;
    let BackendSettings::OnePassword(settings) = config.backend else {
        bail!("catalog import requires Connect");
    };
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
            let path = db_path()?;
            let pool = store::open_existing(&path).await?;
            let marker = std::fs::File::open(&path)?;
            marker
                .try_lock()
                .context("another broker owns this deployment")?;
            if extend.is_some() {
                anyhow::ensure!(
                    settings.revision.as_ref() == Some(pin),
                    "extension requires the configured catalog revision"
                );
                let audience = audience::read_existing(config.audience_path).await?;
                client
                    .extend_catalog(file, &pool, pin, &audience.to_string(), commit)
                    .await?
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
        Command::InitDatabase => store::initialize(&db_path()?).await?.close().await,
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
            let pool = store::open_existing(&db_path()?).await?;
            delegate::cli::run(command, &pool, audit_path()).await?;
        }
        Command::Audit(AuditCommand::Verify) => verify_audit().await?,
        Command::Audit(AuditCommand::Accept { last_entry }) => {
            let pool = store::open_existing(&db_path()?).await?;
            server_cli::accept_audit(&audit_path()?, &pool, last_entry).await?;
        }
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

async fn agent(command: AgentCommand) -> Result<()> {
    let pool = store::open_existing(&db_path()?).await?;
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
            let audience = audience::read_existing(audience_path())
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
            agents::set_key_audited(&pool, &audit, &name, &key)
                .await
                .with_context(|| format!("setting the key of agent {name}"))?;
            eprintln!(
                "agent {name} now signs requests with key {}; any bearer key it had no longer works",
                key.fingerprint()
            );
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
            server_cli::record_revocation(
                &pool,
                audit_path(),
                &revoked.entries,
                &format!("agent {name}"),
            )
            .await;
        }
    }
    Ok(())
}

/// Verify the log and, if the database is configured, that it holds the last entry
/// the database knows, and say if entries are waiting there to be written. A
/// configured database that cannot be read fails the check. The database is not
/// changed.
async fn verify_audit() -> Result<()> {
    let path = audit_path()?;
    let verifying = || format!("verifying {}", path.display());
    let Ok(db) = db_path() else {
        let count = audit::verify_holding(&path, None).with_context(verifying)?;
        println!("audit log ok: {count} entries");
        return Ok(());
    };
    // Read before the log, which a running server may add to meanwhile.
    let known = audit::known_entry_read_only(&db).await;
    // A damaged log is reported even when the database cannot be read.
    let wanted = known.as_ref().ok().and_then(Option::as_ref);
    let count = audit::verify_holding(&path, wanted).with_context(verifying)?;
    let unchecked = |reason| {
        anyhow!(
            "the chain of {count} entries is intact, but it could not be checked against the \
             database {}: {reason}",
            db.display()
        )
    };
    let known = known.map_err(unchecked)?;
    let waiting = requests::revocation::count_waiting_read_only(&db)
        .await
        .map_err(unchecked)?;
    println!("audit log ok: {count} entries");
    if known.is_none() {
        println!("the database knows no entry yet, so a log cut at the end of an entry would pass");
    }
    if waiting > 0 {
        eprintln!(
            "warning: {waiting} entries are waiting in the database and are not in this log yet: \
             a running server writes them once the log works"
        );
    }
    Ok(())
}

async fn enroll() -> Result<()> {
    let public_url = public_url()?;
    let pool = store::open_existing(&db_path()?).await?;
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
    let pool = store::open_existing(&db_path()?).await?;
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
