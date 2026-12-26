//! `warden-server serve`: build the broker's parts, bind the listeners, start
//! the relay and the sweeper, and serve until told to stop.

use std::sync::Arc;
use std::time::{Duration, Instant};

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
use warden_broker::relay::host_key::RelayHostKey;
use warden_broker::relay::{RelayEndpoint, RelayLimits, RelayServer, host_key};
use warden_broker::requests::{Requests, SystemClock, Teller};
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
    lease: BrokerLease,
    api: axum::Router,
    approval: axum::Router,
    requests: Requests,
    backend: Arc<dyn SecretBackend>,
    audit: Arc<AuditLog>,
    /// The relay's host key, when the relay is configured.
    relay_key: Option<RelayHostKey>,
    /// To close the database at the end.
    pool: sqlx::PgPool,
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
                OnePasswordConnect::configured(connect)
                    .await
                    .context("cannot load approved PostgreSQL credential catalog")?
                    .with_requestable_permissions(
                        config.github_request_all.then(GithubApi::public),
                    ),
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

/// A detached session owns the PostgreSQL advisory lock until process shutdown.
/// A broken session cannot be replaced while in-flight calls still exist.
struct BrokerLease {
    monitor: tokio::task::JoinHandle<()>,
    _marker: std::fs::File,
}

impl Drop for BrokerLease {
    fn drop(&mut self) {
        self.monitor.abort();
    }
}

impl BrokerLease {
    async fn claim(pool: &sqlx::PgPool, config: &Config) -> Result<Self> {
        use sqlx::Connection as _;
        let marker = std::fs::File::open(&config.db_path)?;
        marker
            .try_lock()
            .context("another broker owns this deployment")?;
        let mut conn = pool.acquire().await?.detach();
        let held: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_lock(hashtextextended(current_schema(), 1))",
        )
        .fetch_one(&mut conn)
        .await?;
        anyhow::ensure!(held, "another broker owns this deployment");
        Ok(Self {
            _marker: marker,
            monitor: tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if !matches!(
                        tokio::time::timeout(Duration::from_secs(3), conn.ping()).await,
                        Ok(Ok(()))
                    ) {
                        tracing::error!(target: TARGET, "lost the database session that owns this deployment");
                        std::process::exit(1);
                    }
                }
            }),
        })
    }
}

async fn check_binding<'a>(
    config: &'a Config,
    pool: &sqlx::PgPool,
) -> Result<(warden_broker_proto::signing::Audience, Option<&'a str>)> {
    let catalog = match &config.backend {
        BackendSettings::Local(_) => "local",
        BackendSettings::OnePassword(settings) => settings
            .revision
            .as_deref()
            .context("missing WARDEN_CATALOG_REVISION")?,
    };
    let initialized: bool = sqlx::query_scalar(
        "SELECT audience IS NOT NULL OR current_schema()='warden' FROM broker_identity WHERE version=1"
    ).fetch_one(pool).await?;
    let audience = if initialized {
        audience::read_existing(config.audience_path.clone()).await?
    } else {
        audience::load_or_create(config.audience_path.clone()).await?
    };
    let bound: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM broker_identity WHERE version=1 AND audience=$1 AND catalog=$2)"
    ).bind(audience.to_string()).bind(catalog).fetch_one(pool).await?;
    anyhow::ensure!(
        bound || !initialized,
        "unapproved audience or catalog revision"
    );
    Ok((audience, (!initialized).then_some(catalog)))
}

async fn build_app(config: &Arc<Config>) -> Result<App> {
    let began = Instant::now();
    let notifier = build_notifier(config)?;
    let teller = Teller {
        notifier: notifier.as_ref(),
        public_url: &config.public_url,
        clock: &SystemClock,
    };
    let pause = |wait: server_cli::Wait| tokio::time::sleep(wait.duration());
    let pool = server_cli::open_database_or_tell(config, teller, pause, || began.elapsed()).await?;
    let lease = BrokerLease::claim(&pool, config)
        .await
        .context("could not become the only broker of this deployment")?;
    let (audience, initial_pin) = check_binding(config, &pool)
        .await
        .context("could not check the audience and the catalog of this deployment")?;
    let audit = server_cli::open_audit_or_tell(&pool, teller, pause, || began.elapsed()).await;
    let audit = Arc::new(audit);
    let (backend, backend_throttle) = secret_backend(config, &audit).await?;
    // Bind only after the audit chain was read and the complete credential catalog has passed.
    if let Some(pin) = initial_pin {
        let updated = sqlx::query(
            "UPDATE broker_identity SET audience=$1, catalog=$2 WHERE version=1 AND audience IS NULL AND current_schema() <> 'warden'"
        ).bind(audience.to_string()).bind(pin).execute(&pool).await?;
        anyhow::ensure!(
            updated.rows_affected() == 1,
            "deployment changed during initialization"
        );
    }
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
    .with_github_unused_days(config.github_unused_days)
    .with_link_hosts(config.link_hosts.clone())
    .with_call_limits(config.proxy.max_calls_per_agent, config.proxy.max_calls)
    .with_github_api(github.clone());
    let file = std::env::var_os("WARDEN_GITHUB_RULES_FILE").map(std::path::PathBuf::from);
    requests
        .configure_github_file(file)
        .await
        .context("could not apply the GitHub permission file")?;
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
        pool: pool.clone(),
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
        lease,
        api,
        approval,
        requests,
        backend,
        audit,
        relay_key,
        pool,
    })
}

/// [`build_app`], ending the process at once if it is told to stop meanwhile: a server
/// waits for as long as it cannot open its database or read its audit log.
async fn build_app_or_stop(config: &Arc<Config>, termination: &mut Termination) -> Result<App> {
    tokio::select! {
        app = build_app(config) => app,
        () = termination.requested() => {
            tracing::info!(target: TARGET, "shutdown requested before the server started");
            // Not by returning: `run_server` gives blocking work 2 seconds, which nothing
            // needs any more.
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
        lease: _lease,
        api,
        approval,
        requests,
        backend,
        audit,
        relay_key,
        pool,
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
    // As when the lease is lost, the supervisor starts the broker again.
    let sweeper = requests.start_sweeping(SWEEP_EVERY, &stop_rx, || std::process::exit(1));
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
    let stopped = serve_until(termination.requested(), &stop, servers, sweeper, &requests).await;
    stopped.close(&pool).await
}
