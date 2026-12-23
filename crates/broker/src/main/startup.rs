//! `warden-server serve`: build the broker's parts, bind the listeners, start
//! the relay and the sweeper, and serve until told to stop.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind};
use tokio::sync::watch;
use warden_broker::approval::passkeys::Passkeys;
use warden_broker::audit::AuditLog;
use warden_broker::audit_throttle::FlushHeld;
use warden_broker::config::{BackendSettings, Config};
use warden_broker::github_app::GithubApi;
use warden_broker::identity::TailscaleServeIdentity;
use warden_broker::notify::{ChannelSettings, Fallback, Notifier};
use warden_broker::offers_cache::RepositoryOfferCache;
use warden_broker::policy::{LocalBackend, OnePasswordConnect, SecretBackend};
use warden_broker::private_files::{self, DirectoryState};
use warden_broker::relay::host_key::RelayHostKey;
use warden_broker::relay::{RelayEndpoint, RelayLimits, RelayServer, host_key};
use warden_broker::requests::{self, Requests, SystemClock, Teller};
use warden_broker::serve::{self as listen, ServeLimits};
use warden_broker::shutdown::serve_until;
use warden_broker::{AppState, audience, build_routers, server_cli};

/// The log target of these events: the binary's name, not this module's path.
const TARGET: &str = "warden_server";

/// How often pending requests past their deadline are expired.
const SWEEP_EVERY: Duration = Duration::from_secs(15);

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

/// Where agents reach the relay and the relay's host key (loaded, and
/// created on first use), or `None` when `WARDEN_RELAY_PUBLIC_ADDR` is unset.
async fn relay_endpoint(config: &Config) -> Result<Option<(RelayEndpoint, RelayHostKey)>> {
    let Some(addr) = &config.relay.public_addr else {
        tracing::info!(
            target: TARGET,
            "WARDEN_RELAY_PUBLIC_ADDR unset; relay targets cannot be requested"
        );
        return Ok(None);
    };
    let path = &config.relay.host_key_path;
    let key = host_key::load_or_create(path.clone())
        .await
        .with_context(|| format!("loading the relay host key {}", path.display()))?;
    tracing::info!(
        target: TARGET,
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
    let server = RelayServer::new(requests.clone(), backend, audit, key, limits);
    let listener = TcpListener::bind(config.relay.listen)
        .await
        .with_context(|| format!("binding the SSH relay on {}", config.relay.listen))?;
    let relay = listener
        .local_addr()
        .context("reading the SSH relay's address")?;
    tracing::info!(target: TARGET, %relay, max_sessions = limits.max_sessions, "SSH relay listening");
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
                .context("cannot build the client for 1Password Connect")?
                .with_requestable_permissions(config.github_request_all.then(GithubApi::public)),
            ),
            None,
        )),
        BackendSettings::Local(settings) => {
            tracing::warn!(
                target: TARGET,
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
            tracing::info!(target: TARGET, path = %directory.display(), "data directory set to mode 0700");
        }
        DirectoryState::Readable { reason } => tracing::warn!(
            target: TARGET,
            path = %directory.display(),
            %reason,
            "others can list the data directory, and warden did not change it: they can see \
             its files' names and sizes, not their contents. warden-server doctor fails it"
        ),
        DirectoryState::Unchecked { reason } => tracing::warn!(
            target: TARGET,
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
    let notifier = build_notifier(config)?;
    let teller = Teller {
        notifier: notifier.as_ref(),
        public_url: &config.public_url,
        clock: &SystemClock,
    };
    let pause = |wait: server_cli::Wait| tokio::time::sleep(wait.duration());
    let pool = server_cli::open_database_or_tell(&config.db_path, teller, pause).await?;
    let audit =
        Arc::new(server_cli::open_audit_or_tell(&config.audit_path, &pool, teller, pause).await?);
    let (backend, backend_throttle) = secret_backend(config, &audit).await?;
    let audience = audience::load_or_create(config.audience_path.clone())
        .await
        .with_context(|| format!("loading the audience {}", config.audience_path.display()))?;
    tracing::info!(target: TARGET, %audience, "audience loaded");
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
        .context("checking the stored grants and requests")?;
    if unscoped > 0 {
        tracing::info!(
            target: TARGET,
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
            tracing::info!(target: TARGET, "shutdown requested before the server started");
            // Not by returning: `run_server` gives blocking work 2 seconds, and a large
            // audit log may still be being read, which nothing needs any more.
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
            target: TARGET,
            %api,
            %approval,
            public_url = %config.public_url,
            vault = %connect.vault,
            "warden-server listening"
        ),
        BackendSettings::Local(_) => tracing::info!(
            target: TARGET,
            %api,
            %approval,
            public_url = %config.public_url,
            secret_backend = config.backend.name(),
            "warden-server listening"
        ),
    }
    Ok(())
}

pub(super) async fn serve() -> Result<()> {
    server_cli::start_logging();
    // This reads secret files, so it does not run on the async workers.
    let config = tokio::task::spawn_blocking(Config::from_env)
        .await
        .context("reading configuration")?
        .context("reading configuration")?;
    for warning in &config.warnings {
        tracing::warn!(target: TARGET, "{warning}");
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
    server_cli::log_plain_http(&config);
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
    // Once nothing left in the start can fail: a server that cannot start is started over
    // and over, and each start could tell the owner again. The API, which runs the steps of
    // a release, is not served yet.
    requests.report_cut_publishes().await;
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
    serve_until(termination.requested(), &stop, servers, sweeper, &requests).await
}
