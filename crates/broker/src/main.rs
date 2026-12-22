//! `warden-server` binary.

use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use url::Url;
use warden_broker::approval::passkeys::{self, Passkeys};
use warden_broker::audit::AuditLog;
use warden_broker::audit_throttle::FlushHeld;
use warden_broker::config::{
    BackendSettings, Config, DEFAULT_AUDIENCE_PATH, UrlTransport, parse_public_url,
};
use warden_broker::delegate::{self, cli::DelegateCommand};
use warden_broker::github_app::GithubApi;
use warden_broker::identity::TailscaleServeIdentity;
use warden_broker::notify::{ChannelSettings, Fallback, Notifier};
use warden_broker::offers_cache::RepositoryOfferCache;
use warden_broker::policy::local::{ACCESS_NOTE, Unverified, seal_policy_file};
use warden_broker::policy::{LocalBackend, OnePasswordConnect, SecretBackend};
use warden_broker::private_files::{self, DirectoryState};
use warden_broker::relay::host_key::RelayHostKey;
use warden_broker::relay::{RelayEndpoint, RelayLimits, RelayServer, host_key};
use warden_broker::requests::{self, Clock, Requests, SystemClock, Teller};
use warden_broker::serve::{self as listen, ServeLimits};
use warden_broker::{AppState, agents, audience, audit, build_routers, enrollment, store};
use warden_broker::{doctor, health, server_cli};
use warden_broker_proto::AgentName;
use warden_broker_proto::output::{self, Stream, eprintln, print, println};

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

async fn open_audit(pool: &SqlitePool) -> Result<AuditLog> {
    server_cli::open_audit(&audit_path()?, pool).await
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => return Ok(parse_failure_exit(&e)),
    };
    let code = run(cli.command).await?;
    Ok(ExitCode::from(output::exit_code(code)))
}

/// Prints what the parser has to say and gives its exit code.
fn parse_failure_exit(e: &clap::Error) -> ExitCode {
    let (stream, code) = if e.use_stderr() {
        (Stream::Stderr, 2)
    } else {
        (Stream::Stdout, 0)
    };
    stream.check(e.print());
    ExitCode::from(output::exit_code(code))
}

/// Runs `command` and gives the code to exit with.
async fn run(command: Command) -> Result<u8> {
    match command {
        Command::Agent(command) => agent(command).await?,
        Command::Delegate(command) => {
            let pool = store::open(&db_path()?).await?;
            delegate::cli::run(command, &pool, audit_path()).await?;
        }
        Command::Audit(AuditCommand::Verify) => verify_audit().await?,
        Command::Audit(AuditCommand::Accept { last_entry }) => {
            let pool = store::open(&db_path()?).await?;
            server_cli::accept_audit(&audit_path()?, &pool, last_entry).await?;
        }
        Command::Doctor {
            send_test_notification,
            strict,
        } => {
            let report = doctor::live::report(send_test_notification).await;
            print!("{}", report.render(strict));
            return Ok(report.exit_code(strict));
        }
        Command::Healthcheck => {
            let listen = health::api_listen(|var| std::env::var(var).ok())?;
            health::probe(listen).await?;
        }
        Command::Serve => serve().await?,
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
    let pool = store::open(&db_path()?).await?;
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
            show_key(&name, key.expose())?;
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
    let pool = store::open(&db_path()?).await?;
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
    let pool = store::open(&db_path()?).await?;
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

/// How often pending requests past their deadline are expired.
const SWEEP_EVERY: Duration = Duration::from_secs(15);

/// How long in-flight requests (long polls) may delay shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// The configured channels in priority order: the first that accepts the
/// notification wins and the rest are fallbacks.
fn build_notifier(config: &Config) -> Result<Arc<dyn Notifier>> {
    let build = |settings: &ChannelSettings| {
        settings
            .build()
            .with_context(|| format!("configuring the {} notifier", settings.kind().name()))
    };
    let primary = build(config.notify.primary())?;
    let fallbacks = config
        .notify
        .fallbacks()
        .iter()
        .map(build)
        .collect::<Result<Vec<_>>>()?;
    Ok(Arc::new(Fallback::new(primary, fallbacks)))
}

/// Say at startup which service URLs send tokens and secrets without TLS. Only
/// the variable, because a URL can hold a secret.
fn log_plain_http(config: &Config) {
    for (variable, transport) in config.plain_http_urls() {
        if transport == UrlTransport::PlainRemote {
            tracing::warn!(
                variable,
                "plain http to a host that is not clearly local or private: tokens and secrets \
                 cross that path in clear"
            );
        } else {
            tracing::info!(variable, "plain http to a local or private host");
        }
    }
}

/// Where agents reach the relay and the relay's host key (loaded, and
/// created on first use), or `None` when `WARDEN_RELAY_PUBLIC_ADDR` is unset.
async fn relay_endpoint(config: &Config) -> Result<Option<(RelayEndpoint, RelayHostKey)>> {
    let Some(addr) = &config.relay.public_addr else {
        tracing::info!("WARDEN_RELAY_PUBLIC_ADDR unset; relay targets cannot be requested");
        return Ok(None);
    };
    let path = &config.relay.host_key_path;
    let key = host_key::load_or_create(path.clone())
        .await
        .with_context(|| format!("loading the relay host key {}", path.display()))?;
    tracing::info!(
        public_addr = %format!("{}:{}", addr.host, addr.port),
        host_key = %key.fingerprint(),
        "relay host key loaded"
    );
    let endpoint = RelayEndpoint::new(addr, &key).context("encoding the relay host key")?;
    Ok(Some((endpoint, key)))
}

/// Bind the relay listener and start serving agents until `stop`.
async fn start_relay(
    config: &Config,
    requests: &Requests,
    backend: Arc<dyn SecretBackend>,
    audit: Arc<AuditLog>,
    key: &RelayHostKey,
    stop: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    let limits = RelayLimits {
        max_sessions: config.relay.max_sessions,
        ..RelayLimits::default()
    };
    let server = RelayServer::new(requests.clone(), backend, audit, key, limits)
        .context("starting the SSH relay")?;
    let listener = TcpListener::bind(config.relay.listen)
        .await
        .with_context(|| format!("binding the SSH relay on {}", config.relay.listen))?;
    let relay = listener
        .local_addr()
        .context("reading the SSH relay's address")?;
    tracing::info!(%relay, max_sessions = limits.max_sessions, "SSH relay listening");
    Ok(tokio::spawn(server.serve(listener, stop)))
}

/// The SIGTERM and Ctrl-C handlers. Installing them before anything else starts means
/// that a signal ends a server that waits to start, and one that arrives once the
/// server accepts connections stops it cleanly instead of killing it.
struct Termination {
    term: Signal,
    interrupt: Signal,
}

impl Termination {
    fn install() -> Result<Self> {
        Ok(Self {
            term: tokio::signal::unix::signal(SignalKind::terminate())
                .context("installing the SIGTERM handler")?,
            interrupt: tokio::signal::unix::signal(SignalKind::interrupt())
                .context("installing the Ctrl-C handler")?,
        })
    }

    /// Resolves on SIGTERM or Ctrl-C, including one received before this is
    /// awaited.
    async fn requested(&mut self) {
        tokio::select! {
            _ = self.term.recv() => {}
            _ = self.interrupt.recv() => {}
        }
    }
}

async fn stopped(mut rx: watch::Receiver<bool>) {
    // Any change, or the sender going away, means stop.
    let _ = rx.changed().await;
}

/// The broker's parts, ready to serve.
struct App {
    api: axum::Router,
    approval: axum::Router,
    requests: Requests,
    backend: Arc<dyn SecretBackend>,
    audit: Arc<AuditLog>,
    /// The relay's host key, when the relay is configured.
    relay_key: Option<RelayHostKey>,
}

/// The configured secret backend. The local one is checked whole first, and
/// an invalid one stops the server. The local one also returns what holds its
/// count of errors not yet audited, for the requests to flush.
async fn secret_backend(
    config: &Config,
    audit: &Arc<AuditLog>,
) -> Result<(Arc<dyn SecretBackend>, Option<Arc<dyn FlushHeld>>)> {
    match &config.backend {
        BackendSettings::OnePassword(connect) => Ok((
            Arc::new(
                OnePasswordConnect::new(
                    connect.url.clone(),
                    connect.token.clone(),
                    connect.vault.clone(),
                )
                .with_requestable_permissions(config.github_request_all.then(GithubApi::public)),
            ),
            None,
        )),
        BackendSettings::Local(settings) => {
            tracing::warn!(
                "secrets come from files on this host: a compromised host gets them, and \
                 1Password stays the recommended backend (docs/local-backend.md)"
            );
            let backend = LocalBackend::open(settings, audit.clone())
                .await
                .context("the local secret backend is not usable")?;
            let throttle = backend.audit_throttle();
            Ok((Arc::new(backend), Some(throttle)))
        }
    }
}

/// Make the data directory private if it is clearly warden's, and say what
/// happened if not. Refuses to go on if someone else can replace the files in it,
/// or in another directory that holds a file warden uses.
async fn check_directories(config: &Config) -> Result<()> {
    let directory = private_files::directory_of(&config.db_path);
    let audit = config.audit_path.as_path();
    let audience = config.audience_path.as_path();
    let relay_key = config.relay.host_key_path.as_path();
    let others = [audit, audience, relay_key];
    let state = private_files::tighten_data_directory(&config.db_path, &others).await?;
    match state {
        DirectoryState::Tightened => {
            tracing::info!(path = %directory.display(), "data directory set to mode 0700");
        }
        DirectoryState::Readable { reason } => tracing::warn!(
            path = %directory.display(),
            %reason,
            "others can list the data directory, and warden did not change it: they can see \
             its files' names and sizes, not their contents. warden-server doctor fails it"
        ),
        DirectoryState::Unchecked { reason } => tracing::warn!(
            path = %directory.display(),
            %reason,
            "warden could not check the data directory's mode"
        ),
        _ => {}
    }
    // The audit log's is checked when the log is opened, so that the owner is told.
    private_files::check_directories(&[audience]).await?;
    if config.relay.public_addr.is_some() {
        private_files::check_directories(&[relay_key]).await?;
    }
    Ok(())
}

async fn build_app(config: &Arc<Config>) -> Result<App> {
    check_directories(config).await?;
    let pool = store::open(&config.db_path).await?;
    let notifier = build_notifier(config)?;
    let teller = Teller {
        notifier: notifier.as_ref(),
        public_url: &config.public_url,
        clock: &SystemClock,
    };
    let pause = |wait: server_cli::Wait| tokio::time::sleep(wait.duration());
    let audit =
        Arc::new(server_cli::open_audit_or_tell(&config.audit_path, &pool, teller, pause).await?);
    let (backend, backend_throttle) = secret_backend(config, &audit).await?;
    let audience = audience::load_or_create(config.audience_path.clone())
        .await
        .with_context(|| format!("loading the audience {}", config.audience_path.display()))?;
    tracing::info!(%audience, "audience loaded");
    let (relay, relay_key) = relay_endpoint(config).await?.unzip();
    let clock = Arc::new(SystemClock);
    let github = GithubApi::public();
    let requests = Requests::new(
        pool.clone(),
        audit.clone(),
        backend.clone(),
        notifier,
        config.public_url.clone(),
        clock.clone(),
        relay,
    )
    .with_limits(config.requests)
    .with_commit_signing_per_day(config.commit_signing_max_per_day)
    .with_proxy_calls_per_day(config.proxy_max_calls_per_day)
    .with_relay_sessions_per_day(config.relay_max_sessions_per_day)
    .with_link_hosts(config.link_hosts.clone())
    .with_call_limits(config.proxy.max_calls_per_agent, config.proxy.max_calls)
    .with_github_api(github.clone());
    let file = std::env::var_os("WARDEN_GITHUB_RULES_FILE").map(std::path::PathBuf::from);
    requests.configure_github_file(file).await?;
    if let Some(throttle) = backend_throttle {
        requests.audit_throttles().register(throttle);
    }
    // GitHub grants are scoped to repositories now; the ones stored before name none.
    let unscoped = requests
        .end_unscoped_github()
        .await
        .context("ending the GitHub token grants and requests that name no repository")?;
    if unscoped > 0 {
        tracing::info!(
            count = unscoped,
            "ended GitHub token grants and requests that name no repository"
        );
    }
    let passkeys = Passkeys::new(
        pool.clone(),
        audit.clone(),
        &config.public_url,
        clock.clone(),
    )
    .context("configuring WebAuthn for WARDEN_PUBLIC_URL")?;
    let state = AppState {
        pool,
        config: config.clone(),
        identity: Arc::new(TailscaleServeIdentity),
        audit: audit.clone(),
        backend: backend.clone(),
        clock,
        requests: requests.clone(),
        passkeys: Arc::new(passkeys),
        audience,
        github,
        repository_offers: Arc::new(RepositoryOfferCache::new()),
    };
    let (api, approval) = build_routers(state);
    Ok(App {
        api,
        approval,
        requests,
        backend,
        audit,
        relay_key,
    })
}

/// [`build_app`], ending the process at once if it is told to stop meanwhile: a server
/// that cannot open its audit log may wait an hour before it exits.
async fn build_app_or_stop(config: &Arc<Config>, termination: &mut Termination) -> Result<App> {
    tokio::select! {
        app = build_app(config) => app,
        () = termination.requested() => {
            tracing::info!("shutdown requested before the server started");
            // Not by returning: the runtime waits for blocking work when it shuts down,
            // and a large audit log may still be being read.
            std::process::exit(0);
        }
    }
}

/// Log the addresses the HTTP listeners bound, which differ from the
/// configured ones for port 0.
fn log_listening(config: &Config, api: &TcpListener, approval: &TcpListener) -> Result<()> {
    let api = api
        .local_addr()
        .context("reading the agent API's address")?;
    let approval = approval
        .local_addr()
        .context("reading the approval UI's address")?;
    match &config.backend {
        BackendSettings::OnePassword(connect) => tracing::info!(
            %api,
            %approval,
            public_url = %config.public_url,
            vault = %connect.vault,
            "warden-server listening"
        ),
        BackendSettings::Local(_) => tracing::info!(
            %api,
            %approval,
            public_url = %config.public_url,
            secret_backend = config.backend.name(),
            "warden-server listening"
        ),
    }
    Ok(())
}

/// Prints the bearer `key` of the new agent `name`, the only time it can be.
fn show_key(name: &AgentName, key: &str) -> Result<()> {
    eprintln!("warning: this key is shown once and cannot be recovered; store it now.");
    output::result(format_args!("{key}")).with_context(|| {
        format!(
            "cannot write the key of agent {name}: the agent exists and its key cannot be shown \
             again, so revoke it with `warden-server agent revoke {name}`"
        )
    })
}

fn start_logging() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        // Colour only for a person at a terminal: under Docker/systemd the
        // lines go to a log pipeline, where escape codes are noise.
        .with_ansi(std::io::stdout().is_terminal())
        // A log reader that left must not end the server.
        .with_writer(|| Stream::Stdout)
        .init();
}

async fn serve() -> Result<()> {
    start_logging();
    // This reads secret files, so it does not run on the async workers.
    let config = tokio::task::spawn_blocking(Config::from_env)
        .await
        .context("reading configuration")?
        .context("reading configuration")?;
    for warning in &config.warnings {
        tracing::warn!("{warning}");
    }
    let config = Arc::new(config);
    let mut termination = Termination::install()?;
    let App {
        api,
        approval,
        requests,
        backend,
        audit,
        relay_key,
    } = build_app_or_stop(&config, &mut termination).await?;
    let api_listener = TcpListener::bind(config.api_listen)
        .await
        .with_context(|| format!("binding the agent API on {}", config.api_listen))?;
    let approval_listener = TcpListener::bind(config.approval_listen)
        .await
        .with_context(|| format!("binding the approval UI on {}", config.approval_listen))?;
    log_plain_http(&config);
    log_listening(&config, &api_listener, &approval_listener)?;

    let (stop, stop_rx) = watch::channel(false);
    let relay = match &relay_key {
        Some(key) => {
            Some(start_relay(&config, &requests, backend, audit, key, stop_rx.clone()).await?)
        }
        None => None,
    };
    // The private key now lives only in the relay's SSH configuration.
    drop(relay_key);
    let sweeper = tokio::spawn(requests::sweep_loop(
        requests.clone(),
        SWEEP_EVERY,
        stop_rx.clone(),
    ));
    let relay_done = async {
        if let Some(relay) = relay {
            // The relay returns once stopped and its sessions are recorded.
            relay.await.context("SSH relay task failed")?;
        }
        Ok::<(), anyhow::Error>(())
    };
    let servers = async {
        tokio::try_join!(
            async {
                listen::serve(
                    "agent API",
                    api_listener,
                    api,
                    ServeLimits::API,
                    stopped(stop_rx.clone()),
                )
                .await;
                Ok(())
            },
            async {
                listen::serve(
                    "approval UI",
                    approval_listener,
                    approval,
                    ServeLimits::APPROVAL,
                    stopped(stop_rx.clone()),
                )
                .await;
                Ok(())
            },
            relay_done,
        )
    };
    let grace = async {
        stopped(stop_rx.clone()).await;
        tokio::time::sleep(SHUTDOWN_GRACE).await;
    };
    let signal = async {
        termination.requested().await;
        tracing::info!("shutdown requested");
        // A send error means every receiver is gone, which is shutdown anyway.
        let _ = stop.send(true);
        std::future::pending::<Result<()>>().await
    };
    tokio::select! {
        result = servers => { result?; }
        result = signal => result?,
        () = grace => tracing::warn!("in-flight requests did not finish in time; exiting"),
    }
    // The sender may already be gone if a listener failed first.
    let _ = stop.send(true);
    if let Err(e) = sweeper.await {
        tracing::error!(error = %e, "sweeper task failed");
    }
    // The servers record refusals while they stop, after the sweeper's last
    // flush may have run: write what they held.
    requests.flush_held_at_shutdown().await;
    Ok(())
}
