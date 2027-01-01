//! `warden-server serve`: build the broker's parts, bind the listeners, start
//! the relay and the sweeper, and serve until told to stop.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind};
use tokio::sync::watch;
use warden_broker::approval::ApprovalState;
use warden_broker::approval::passkeys::Passkeys;
use warden_broker::approver::ApproverState;
use warden_broker::audit::AuditLog;
use warden_broker::audit_throttle::FlushHeld;
use warden_broker::config::{BackendSettings, Config, Mode, Standalone};
use warden_broker::github_app::GithubApi;
use warden_broker::identity::TailscaleServeIdentity;
use warden_broker::lease::BrokerLease;
use warden_broker::notify::{ChannelSettings, Fallback, Notifier};
use warden_broker::offers_cache::RepositoryOfferCache;
use warden_broker::operation::Ledger;
use warden_broker::policy::{LocalBackend, OnePasswordConnect, SecretBackend};
use warden_broker::relay::host_key::RelayHostKey;
use warden_broker::relay::{RelayEndpoint, RelayLimits, RelayServer, host_key};
use warden_broker::requests::{Requests, SystemClock, Teller};
use warden_broker::serve::{self as listen, ServeLimits};
use warden_broker::shutdown::serve_until;
use warden_broker::standalone::start;
use warden_broker::{AppState, ServingLimits, build_routers, server_cli, store};
use warden_broker_proto::signing::Audience;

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

/// Where agents reach the relay and the relay's host key, or `None` when
/// `WARDEN_RELAY_PUBLIC_ADDR` is unset.
async fn relay_endpoint(config: &Config) -> Result<Option<(RelayEndpoint, RelayHostKey)>> {
    let Some(addr) = &config.relay.public_addr else {
        tracing::info!(
            target: TARGET,
            "WARDEN_RELAY_PUBLIC_ADDR unset; relay targets cannot be requested"
        );
        return Ok(None);
    };
    let path = config
        .relay
        .host_key_file
        .clone()
        .context("missing WARDEN_RELAY_HOST_KEY_FILE")?;
    let key = tokio::task::spawn_blocking(move || host_key::load(&path))
        .await
        .context("reading the relay host key")??;
    tracing::info!(
        target: TARGET,
        public_addr = %format!("{}:{}", addr.host, addr.port),
        host_key = %key.fingerprint(),
        "relay host key loaded"
    );
    let endpoint = RelayEndpoint::new(addr, &key).context("encoding the relay host key")?;
    Ok(Some((endpoint, key)))
}

/// What the broker holds for approver devices, with the receipt key if one is named.
async fn approver_state(config: &Config) -> Result<Arc<ApproverState>> {
    let path = config.receipt_key_file.clone();
    let approver = tokio::task::spawn_blocking(move || ApproverState::load(path.as_deref()))
        .await
        .context("reading the receipt key")??;
    if let Some(fingerprint) = approver.receipt_fingerprint() {
        tracing::info!(target: TARGET, receipt = %fingerprint, "receipt key loaded");
    }
    Ok(Arc::new(approver))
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
                    .context("cannot load approved PostgreSQL credential catalog")?,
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

/// The database session that makes this the broker of its deployment is gone, so another one
/// may start: end now, with whatever is under way.
fn lease_lost() {
    // Whoever reads the log may have stopped, and the next broker does not wait for that. So
    // another thread writes the line, which gets a moment only.
    let (written, is_written) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new().spawn(move || {
        tracing::error!(target: TARGET, "lost the database session that owns this deployment");
        let _ = written.send(());
    });
    let _ = is_written.recv_timeout(Duration::from_millis(200));
    std::process::exit(1);
}

/// The broker's audience, and the catalog to pin if this is the deployment's first start.
async fn check_binding<'a>(
    config: &'a Config,
    pool: &sqlx::PgPool,
) -> Result<(Audience, Option<&'a str>)> {
    let catalog = config
        .backend
        .catalog()
        .context("missing WARDEN_CATALOG_REVISION")?;
    let audience = store::audience(pool).await?;
    let pinned = store::is_catalog_pinned(pool, catalog).await?;
    Ok((audience, (!pinned).then_some(catalog)))
}

/// End what was stored before GitHub grants were scoped to repositories: the grants and
/// requests that name none.
async fn end_unscoped_github(requests: &Requests) -> Result<()> {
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
    Ok(())
}

#[path = "standby.rs"]
mod standby;

async fn acquire_lease(pool: &sqlx::PgPool, activation: Option<&Path>) -> Result<BrokerLease> {
    if let Some(path) = activation {
        let lease = BrokerLease::handover(pool, lease_lost).await?;
        standby::require_active(path).await?;
        return Ok(lease);
    }
    BrokerLease::claim(pool, lease_lost)
        .await
        .context("could not become the only broker of this deployment")
}

async fn build_app(config: &Arc<Config>, activation: Option<&Path>) -> Result<App> {
    // First, as neither the database nor waiting for it can make a refused key right.
    let (relay, relay_key) = relay_endpoint(config).await?.unzip();
    let approver = approver_state(config).await?;
    let notifier = build_notifier(config)?;
    if let Some(path) = activation {
        standby::wait(config, path).await?;
    }
    let began = Instant::now();
    let teller = Teller {
        notifier: notifier.as_ref(),
        public_url: &config.public_url,
        clock: &SystemClock,
    };
    let pause = |wait: server_cli::Wait| tokio::time::sleep(wait.duration());
    let pool = server_cli::open_database_or_tell(config, teller, pause, || began.elapsed()).await?;
    let lease = acquire_lease(&pool, activation).await?;
    let (audience, initial_pin) = check_binding(config, &pool)
        .await
        .context("could not check the audience and the catalog of this deployment")?;
    anyhow::ensure!(
        activation.is_none() || initial_pin.is_none(),
        "scheduler promotion requires an existing catalog pin"
    );
    let audit = server_cli::open_audit_or_tell(&pool, teller, pause, || began.elapsed()).await;
    let audit = Arc::new(audit);
    let (backend, backend_throttle) = secret_backend(config, &audit).await?;
    // Bind only after the audit chain was read and the complete credential catalog has passed.
    if let Some(pin) = initial_pin {
        store::pin_catalog(&pool, pin).await?;
    }
    tracing::info!(target: TARGET, %audience, "audience loaded");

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
    .with_pending_secs(config.request_pending_secs)
    .with_commit_signing_per_day(config.commit_signing_max_per_day)
    .with_proxy_calls_per_day(config.proxy_max_calls_per_day)
    .with_relay_sessions_per_day(config.relay_max_sessions_per_day)
    .with_launch_calls_per_day(config.launch_max_calls_per_day)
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
    end_unscoped_github(&requests).await?;
    let passkeys = Passkeys::new(
        pool.clone(),
        audit.clone(),
        &config.public_url,
        clock.clone(),
    )
    .context("configuring WebAuthn for WARDEN_PUBLIC_URL")?;
    let app = AppState {
        pool: pool.clone(),
        limits: Arc::new(ServingLimits::from(config.as_ref())),
        owner_login: Some(config.owner_login.as_str().into()),
        identity: Arc::new(TailscaleServeIdentity),
        audit: audit.clone(),
        backend: backend.clone(),
        clock,
        requests: requests.clone(),
        audience,
        github,
        repository_offers: Arc::new(RepositoryOfferCache::new()),
        ceilings: requests.ceilings(),
        approver,
    };
    let ended = Ledger::new(&app).end_lost_calls().await;
    ended.context("ending the `warden launch` calls of the last run")?;
    let (api, approval) = build_routers(ApprovalState {
        app,
        config: config.clone(),
        passkeys: Arc::new(passkeys),
    });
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
async fn build_app_or_stop(
    config: &Arc<Config>,
    termination: &mut Termination,
    activation: Option<&Path>,
) -> Result<App> {
    tokio::select! {
        app = build_app(config, activation) => app,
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

/// The service of the standalone mode: nothing of the hosted one runs.
async fn serve_standalone(activation: Option<&Path>) -> Result<()> {
    anyhow::ensure!(
        activation.is_none(),
        "--activation-file has no effect while WARDEN_MODE is standalone: leave it out"
    );
    let settings = Standalone::from_env().context("reading configuration")?;
    for warning in &settings.warnings {
        tracing::warn!(target: TARGET, "{warning}");
    }
    let mut termination = Termination::install()?;
    start::run(settings, lease_lost, termination.requested()).await
}

pub(super) async fn serve(activation: Option<&Path>, mode: Mode) -> Result<()> {
    server_cli::start_logging();
    #[cfg(feature = "testkit")]
    let _sooner = warden_broker::testkit::settle_sooner();
    match mode {
        Mode::Hosted => serve_hosted(activation).await,
        Mode::Standalone => serve_standalone(activation).await,
    }
}

async fn serve_hosted(activation: Option<&Path>) -> Result<()> {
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
    } = build_app_or_stop(&config, &mut termination, activation).await?;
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
