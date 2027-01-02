//! [`TestBroker`], an in-process broker: its state, construction and restart.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use serde_json::Value;
use sqlx::PgPool;
use tempfile::TempDir;
use tokio::task::JoinHandle;
use url::Url;

use super::{
    CapturingNotifier, FakeBackend, ManualClock, RELAY_PUBLIC_HOST, RELAY_PUBLIC_PORT,
    SoftAuthenticator, TEST_ORIGIN, TEST_OWNER, TEST_START, log_in_as,
};
use crate::approval::ApprovalState;
use crate::approval::passkeys::Passkeys;
use crate::approver::ApproverState;
use crate::audit::AuditLog;
use crate::config::Config;
use crate::github_app::GithubApi;
use crate::identity::TailscaleServeIdentity;
use crate::load::ApiLoad;
use crate::offers_cache::RepositoryOfferCache;
use crate::operation::Ledger;
use crate::policy::SecretBackend;
use crate::proxy::ProxyLimits;
use crate::relay::{RelayEndpoint, RelayLimits, host_key};
use crate::requests::{LinkHosts, RequestLimits, RequestOverrides, Requests};
use crate::signed::BodyReadTimeout;
use crate::{AppState, ServingLimits, store};

mod approval;
mod github_rows;
mod inspect;
mod operation;
mod ports;
mod requests;
mod scenes;
mod serve;

pub use inspect::LiveHold;
pub use requests::request_signature;
use scenes::LivePool;
pub use scenes::TestScenes;

/// A response read in full. Must be checked: a test that ignores it
/// silently passes when the call fails.
#[derive(Debug)]
#[must_use]
pub struct TestResponse {
    /// Status code.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// Body as text.
    pub body: String,
}

impl TestResponse {
    /// The body parsed as JSON.
    ///
    /// # Panics
    /// If the body is not JSON.
    #[must_use]
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("body is not JSON ({e}): {}", self.body))
    }

    /// A header's value as text.
    ///
    /// # Panics
    /// If the header is absent or not text.
    #[must_use]
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .unwrap_or_else(|| panic!("missing header {name}"))
            .to_str()
            .expect("header is text")
    }
}

/// Base URLs of a broker's two listeners, each ending in `/`.
#[derive(Debug, Clone)]
pub struct BaseUrls {
    /// The agent API.
    pub api: Url,
    /// The approval UI.
    pub approval: Url,
}

/// The limits a test may change from the broker's defaults; kept across
/// [`TestBroker::restart`].
#[derive(Debug, Clone)]
struct Limits {
    proxy: ProxyLimits,
    requests: RequestOverrides,
    link_hosts: LinkHosts,
    body_read_timeout: BodyReadTimeout,
    commit_signing_per_day: u32,
    proxy_calls_per_day: u32,
    /// How many are open at once, if not the broker's default.
    relay_sessions: Option<usize>,
    relay_sessions_per_day: u32,
    github_token_per_hour: u32,
    github_api: GithubApi,
    /// Whether it has a receipt key.
    approver_devices: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            approver_devices: true,
            proxy: ProxyLimits::default(),
            requests: RequestOverrides::default(),
            body_read_timeout: BodyReadTimeout::default(),
            commit_signing_per_day: crate::requests::SIGNATURES_PER_DAY,
            proxy_calls_per_day: crate::requests::CALLS_PER_DAY,
            relay_sessions: None,
            relay_sessions_per_day: crate::requests::SESSIONS_PER_DAY,
            github_token_per_hour: crate::requests::MINTS_PER_HOUR,
            github_api: GithubApi::public(),
            link_hosts: LinkHosts::default(),
        }
    }
}

/// A broker running in-process: real state, real routes driven with
/// `tower::ServiceExt::oneshot` (or on loopback ports after
/// [`TestBroker::spawn`]), a fake backend, a capturing notifier and a manual
/// clock, on a temporary database and audit log.
pub struct TestBroker {
    state: ApprovalState,
    router: Router,
    api_router: Router,
    /// The bounds the agent API counts against; hold its slots to test them.
    api_load: ApiLoad,
    /// The broker's clock.
    pub clock: Arc<ManualClock>,
    /// Captures every doorbell.
    pub capture: Arc<CapturingNotifier>,
    /// The broker's policy source.
    pub backend: Arc<FakeBackend>,
    /// What the broker actually asks: [`Self::backend`], unless built with
    /// [`TestBroker::with_secret_backend`].
    policy_source: Arc<dyn SecretBackend>,
    db_path: PathBuf,
    /// See [`Files::operator`].
    operator: Option<PgPool>,
    /// See [`Files::live`].
    live: LivePool,

    default_passkey: Passkey,
    servers: Mutex<Vec<JoinHandle<()>>>,
    /// Every port the broker has served on, held across restarts.
    ports: ports::Ports,
    relays: Mutex<Vec<(tokio::sync::watch::Sender<bool>, JoinHandle<()>)>>,
    dir: Option<TempDir>,
    limits: Limits,
    /// `WARDEN_RELAY_PUBLIC_ADDR`, if the relay is configured.
    relay: Option<String>,
}

/// A broker's own passkey, once it is enrolled.
type Passkey = Arc<tokio::sync::Mutex<Option<SoftAuthenticator>>>;

/// The fake backend a test can change, and the backend the broker asks: the
/// same one, unless built with [`TestBroker::with_secret_backend`].
struct PolicySources {
    fake: Arc<FakeBackend>,
    asked: Arc<dyn SecretBackend>,
}

impl PolicySources {
    fn fake() -> Self {
        let fake = Arc::new(FakeBackend::new());
        Self {
            asked: fake.clone(),
            fake,
        }
    }
}

/// What a broker keeps on disk, its database open.
struct Files {
    /// Holds the files, and deletes them when dropped.
    dir: Option<TempDir>,
    pool: PgPool,
    db_path: PathBuf,
    /// An administrator's connections, if the broker itself logs in as another role.
    operator: Option<PgPool>,
    /// Where to note `pool`, if a broker on this database ran before.
    live: Option<LivePool>,
}

impl Files {
    /// Those of a new broker, in a directory of their own.
    async fn fresh() -> Self {
        // The first TLS connection or certificate of a process waits some 20 ms for its random
        // generator to be seeded. Most tests need one, and the database takes longer.
        std::thread::spawn(|| aws_lc_rs::rand::fill(&mut [0]));
        let dir = tempfile::tempdir().expect("temp dir");
        let db_path = dir.path().join("warden.db");
        Self {
            pool: super::database::ready_database(&db_path).await,

            db_path,
            dir: Some(dir),
            operator: None,
            live: None,
        }
    }
}

/// The database at `path`, with at most as many connections as `before` could have to it.
async fn open_again(before: &PgPool, path: &Path) -> PgPool {
    let sessions = before.options().get_max_connections();
    let opened = store::FEWER_SESSIONS.scope(sessions, store::open(path));
    opened.await.expect("open database")
}

impl Drop for TestBroker {
    fn drop(&mut self) {
        if let Ok(servers) = self.servers.get_mut() {
            for server in servers.drain(..) {
                server.abort();
            }
        }
        if let Ok(relays) = self.relays.get_mut() {
            for (_, relay) in relays.drain(..) {
                relay.abort();
            }
        }
    }
}

impl TestBroker {
    /// A fresh broker with no agents and no passkeys. Its relay is
    /// configured: public address [`RELAY_PUBLIC_HOST`]:[`RELAY_PUBLIC_PORT`],
    /// host key created in the temporary directory.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn new() -> Self {
        Self::with_proxy_limits(ProxyLimits::default()).await
    }

    /// What `made` gives, with at most `sessions` connections to the database for each broker that
    /// it starts, instead of 8. Two are enough for a change and a read at the same time. A test
    /// that holds some itself needs more. A broker keeps its number when it is restarted.
    pub async fn with_sessions<T>(sessions: u32, made: impl Future<Output = T>) -> T {
        store::FEWER_SESSIONS.scope(sessions, made).await
    }

    /// Like [`TestBroker::new`], on the database that the file `warden.db` in `dir` names, where
    /// the broker logs in as `role`. `operator` is an administrator's pool on it.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn as_role(dir: TempDir, operator: PgPool, role: &str) -> Self {
        let files = Files {
            pool: log_in_as(&operator, role).await,
            db_path: dir.path().join("warden.db"),
            dir: Some(dir),
            operator: Some(operator),
            live: None,
        };
        let clock = Arc::new(ManualClock::new(TEST_START));
        Box::pin(Self::build(
            files,
            clock,
            PolicySources::fake(),
            Limits::default(),
            None,
        ))
        .await
    }

    /// The database as an administrator has it, for what an operator does and the broker may not.
    #[must_use]
    pub fn operator(&self) -> &PgPool {
        self.operator.as_ref().unwrap_or(&self.state.pool)
    }

    /// Like [`TestBroker::new`], reading its policy from `backend` instead of
    /// [`Self::backend`], and with a directory of its own for its files.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_secret_backend(backend: Arc<dyn SecretBackend>) -> Self {
        Self::with_backend_and_limits(backend, Limits::default()).await
    }

    /// Like [`TestBroker::with_secret_backend`], minting GitHub tokens at `github_api`.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_secret_backend_and_github_api(
        backend: Arc<dyn SecretBackend>,
        github_api: GithubApi,
    ) -> Self {
        let limits = Limits {
            github_api,
            ..Limits::default()
        };
        Self::with_backend_and_limits(backend, limits).await
    }

    /// Test a real policy backend under a daily call limit.
    pub async fn with_backend_and_budget(
        backend: Arc<dyn SecretBackend>,
        proxy_calls_per_day: u32,
    ) -> Self {
        let limits = Limits {
            proxy_calls_per_day,
            ..Limits::default()
        };
        Self::with_backend_and_limits(backend, limits).await
    }

    async fn with_backend_and_limits(backend: Arc<dyn SecretBackend>, limits: Limits) -> Self {
        Self::build(
            Files::fresh().await,
            Arc::new(ManualClock::new(TEST_START)),
            PolicySources {
                fake: Arc::new(FakeBackend::new()),
                asked: backend,
            },
            limits,
            None,
        )
        .await
    }

    /// Like [`TestBroker::new`], without `WARDEN_RELAY_PUBLIC_ADDR`: the
    /// relay is off.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn without_relay() -> Self {
        Self::fresh(Limits::default(), None).await
    }

    /// Like [`TestBroker::without_relay`], also without `WARDEN_RECEIPT_KEY_FILE`: approver
    /// devices are off.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn without_approver_devices() -> Self {
        let limits = Limits {
            approver_devices: false,
            ..Limits::default()
        };
        Self::fresh(limits, None).await
    }

    /// Like [`TestBroker::restart`], but the broker comes back with another receipt key.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub fn restart_with_another_receipt(self) -> impl Future<Output = Self> {
        let directory = self
            .db_path
            .parent()
            .expect("the database is in a directory");
        std::fs::remove_file(super::receipt_file(directory)).expect("remove the receipt key");
        self.restart()
    }

    /// Like [`TestBroker::new`], with the relay already running on an
    /// ephemeral loopback port that is also its public address: relay
    /// grants name where it really listens, so a client following a grant
    /// (like the `warden` CLI) reaches it. Returns the relay's address too. A session that
    /// it ends by force has a tenth of the usual second to close gracefully.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_reachable_relay() -> (Self, std::net::SocketAddr) {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind relay listener");
        let addr = listener.local_addr().expect("relay listener address");
        let broker = Self::fresh(Limits::default(), Some(addr.to_string())).await;
        let limits = RelayLimits {
            forced_close_wait: std::time::Duration::from_millis(100),
            ..RelayLimits::default()
        };
        broker.serve_relay(listener, &limits);
        (broker, addr)
    }

    /// Like [`TestBroker::new`], with proxied calls held to `proxy` (for
    /// example a short timeout).
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_proxy_limits(proxy: ProxyLimits) -> Self {
        Self::fresh(
            Limits {
                proxy,
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], minting GitHub tokens at `github_api` instead of
    /// the public API.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_github_api(github_api: GithubApi) -> Self {
        Self::fresh(
            Limits {
                github_api,
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], minting GitHub tokens at `github_api`, with
    /// `per_hour` tokens
    /// per agent per hour.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_github(github_api: GithubApi, per_hour: u32) -> Self {
        Self::fresh(
            Limits {
                github_api,
                github_token_per_hour: per_hour,
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::with_github`], at the API that `api_of` names of what `upstream` gives,
    /// which is started while the database is made.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn beside_github<T>(
        upstream: impl Future<Output = T>,
        api_of: impl FnOnce(&T) -> GithubApi,
        per_hour: u32,
    ) -> (Self, T) {
        let (files, upstream) = tokio::join!(Files::fresh(), upstream);
        let limits = Limits {
            github_api: api_of(&upstream),
            github_token_per_hour: per_hour,
            ..Limits::default()
        };
        let broker = Self::build(
            files,
            Arc::new(ManualClock::new(TEST_START)),
            PolicySources::fake(),
            limits,
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        );
        (broker.await, upstream)
    }

    /// Like [`TestBroker::new`], with `WARDEN_COMMIT_SIGNING_MAX_PER_DAY` at this.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_commit_signing_per_day(commit_signing_per_day: u32) -> Self {
        Self::fresh(
            Limits {
                commit_signing_per_day,
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], with `WARDEN_PROXY_MAX_CALLS_PER_DAY` at this.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_proxy_calls_per_day(proxy_calls_per_day: u32) -> Self {
        Self::fresh(
            Limits {
                proxy_calls_per_day,
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], with a grant good for so many proxied calls, relay sessions or
    /// signatures a day.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_uses_per_day(calls: u32, sessions: u32, signatures: u32) -> Self {
        Self::fresh(
            Limits {
                commit_signing_per_day: signatures,
                proxy_calls_per_day: calls,
                relay_sessions_per_day: sessions,
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], with `WARDEN_RELAY_MAX_SESSIONS` at this.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_relay_sessions(at_once: usize) -> Self {
        Self::fresh(
            Limits {
                relay_sessions: Some(at_once),
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], with `WARDEN_RELAY_MAX_SESSIONS_PER_DAY` at this.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_relay_sessions_per_day(relay_sessions_per_day: u32) -> Self {
        Self::fresh(
            Limits {
                relay_sessions_per_day,
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], accepting links to `hosts` (comma separated).
    ///
    /// # Panics
    /// If `hosts` is not a valid setting, or any part of the setup fails.
    pub async fn with_link_hosts(hosts: &str) -> Self {
        Self::fresh(
            Limits {
                link_hosts: LinkHosts::parse(hosts).expect("link hosts"),
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], with agents held to `requests`.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_request_limits(requests: RequestLimits) -> Self {
        Self::fresh(
            Limits {
                requests: RequestOverrides {
                    max_pending: Some(requests.max_pending),
                    max_new: Some(requests.max_new),
                    window_secs: Some(requests.window_secs),
                },
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    /// Like [`TestBroker::new`], with the body of a signed request given
    /// `timeout` to arrive instead of the broker's fixed default (to test
    /// it without waiting seconds).
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn with_body_read_timeout(timeout: BodyReadTimeout) -> Self {
        Self::fresh(
            Limits {
                body_read_timeout: timeout,
                ..Limits::default()
            },
            Some(format!("{RELAY_PUBLIC_HOST}:{RELAY_PUBLIC_PORT}")),
        )
        .await
    }

    async fn fresh(limits: Limits, relay: Option<String>) -> Self {
        Self::build(
            Files::fresh().await,
            Arc::new(ManualClock::new(TEST_START)),
            PolicySources::fake(),
            limits,
            relay,
        )
        .await
    }

    /// Stop this broker and start another on the same database, audit log,
    /// clock, policy source and passkey. Everything held in memory is lost,
    /// as in a process restart: begun ceremonies, long polls, listeners and
    /// captured doorbells. Its idle database sessions go on, as new ones but
    /// for the statements that they prepared, as [`TestScenes::next`] keeps
    /// them, unless the operator has a login of its own.
    ///
    /// The ports it served on stay held, so that nothing else can take them:
    /// until [`TestBroker::spawn_behind_serve_at`] serves on them again, each
    /// resets every connection, as a port with no process behind it refuses
    /// one.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn restart(self) -> Self {
        let relay = self.relay.clone();
        self.restart_with(relay).await
    }

    /// Like [`TestBroker::restart`], but the broker comes back without
    /// `WARDEN_RELAY_PUBLIC_ADDR`.
    ///
    /// # Panics
    /// If any part of the setup fails.
    pub async fn restart_without_relay(self) -> Self {
        self.restart_with(None).await
    }

    async fn restart_with(mut self, relay: Option<String>) -> Self {
        // Stop serving first, as an exiting process would; the ports stay
        // held, refusing connections until the new broker serves on them.
        let servers = std::mem::take(self.servers.get_mut().expect("servers lock poisoned"));
        for server in servers {
            server.abort();
            if let Err(e) = server.await
                && e.is_panic()
            {
                std::panic::resume_unwind(e.into_panic());
            }
        }
        let ports = std::mem::take(&mut self.ports).down();
        let login = self.state.pool.connect_options();
        if self.operator.is_none() {
            store::warm::keep(&self.state.pool, &store::fixture::deployment(&self.db_path));
        }
        self.state.pool.close().await;
        let passkey = self.default_passkey.clone();
        let operator = self.operator.take();
        let pool = match &operator {
            Some(operator) => log_in_as(operator, login.get_username()).await,
            None => open_again(&self.state.pool, &self.db_path).await,
        };
        let files = Files {
            pool,
            dir: self.dir.take(),
            db_path: self.db_path.clone(),
            operator,
            live: Some(self.live.clone()),
        };
        // Boxed, so that every test that restarts a broker stays small on the stack.
        let mut next = Box::pin(Self::build(
            files,
            self.clock.clone(),
            PolicySources {
                fake: self.backend.clone(),
                asked: self.policy_source.clone(),
            },
            self.limits.clone(),
            relay,
        ))
        .await;
        next.default_passkey = passkey;
        next.ports = ports;
        next
    }

    async fn build(
        Files {
            dir,
            pool,
            db_path,
            operator,
            live,
        }: Files,
        clock: Arc<ManualClock>,
        sources: PolicySources,
        limits: Limits,
        relay: Option<String>,
    ) -> Self {
        let PolicySources {
            fake: backend,
            asked: policy_source,
        } = sources;
        let live = live.unwrap_or_else(|| Arc::new(Mutex::new(pool.clone())));
        *live.lock().expect("pool lock poisoned") = pool.clone();
        let audit = AuditLog::open(&pool);
        let audit = Arc::new(audit.await.expect("open audit log"));
        audit.set_clock(clock.clone());
        let directory = db_path.parent().expect("the database is in a directory");
        let deployment = store::fixture::setting(&db_path);
        let mut config = Config::from_lookup(|var| match var {
            "WARDEN_RELAY_PUBLIC_ADDR" => relay.clone(),
            "WARDEN_RELAY_HOST_KEY_FILE" => relay
                .as_ref()
                .map(|_| super::relay_key_file(directory).display().to_string()),
            "WARDEN_DEPLOYMENT" => Some(deployment.clone()),
            other => test_env(other),
        })
        .expect("test configuration");
        config.proxy = limits.proxy;
        if let Some(at_once) = limits.relay_sessions {
            config.relay.max_sessions = at_once;
        }
        config.body_read_timeout = limits.body_read_timeout;
        let config = Arc::new(config);
        let relay_endpoint = relay_endpoint(directory, &config);
        let audience = store::audience(&pool).await.expect("audience");
        let capture = Arc::new(CapturingNotifier::new());
        let requests = Requests::new(
            pool.clone(),
            audit.clone(),
            policy_source.clone(),
            capture.clone(),
            config.public_url.clone(),
            clock.clone(),
            relay_endpoint,
        )
        .with_limits(limits.requests)
        .with_commit_signing_per_day(limits.commit_signing_per_day)
        .with_proxy_calls_per_day(limits.proxy_calls_per_day)
        .with_relay_sessions_per_day(limits.relay_sessions_per_day)
        .with_github_token_per_hour(limits.github_token_per_hour)
        .with_github_api(limits.github_api.clone())
        .with_link_hosts(limits.link_hosts.clone())
        .with_call_limits(config.proxy.max_calls_per_agent, config.proxy.max_calls);
        requests
            .end_unscoped_github()
            .await
            .expect("ending unscoped GitHub grants");
        let passkeys = passkey_service(&pool, &audit, &config, clock.clone());
        let app = AppState {
            pool,
            limits: Arc::new(ServingLimits::from(config.as_ref())),
            owner_login: Some(config.owner_login.as_str().into()),
            identity: Arc::new(TailscaleServeIdentity),
            audit,
            backend: policy_source.clone(),
            clock: clock.clone(),
            ceilings: requests.ceilings(),
            requests,
            audience,
            github: limits.github_api.clone(),
            repository_offers: Arc::new(RepositoryOfferCache::new()),
            approver: approver_state(directory, limits.approver_devices),
        };
        Box::pin(Ledger::new(&app).end_lost_calls())
            .await
            .expect("ending the calls of the last run");
        let api_load = ApiLoad::default();
        let api_router = crate::api::router(app.clone(), api_load.clone());
        let state = ApprovalState {
            app,
            config: config.clone(),
            passkeys,
        };
        let router = crate::approval::router(state.clone());
        Self {
            state,
            router,
            api_router,
            api_load,
            clock,
            capture,
            backend,
            policy_source,
            db_path,
            operator,
            live,

            default_passkey: Passkey::default(),
            servers: Mutex::new(Vec::new()),
            ports: ports::Ports::default(),
            relays: Mutex::new(Vec::new()),
            dir,
            limits,
            relay,
        }
    }
}

/// The passkeys of a broker with `config`.
fn passkey_service(
    pool: &PgPool,
    audit: &Arc<AuditLog>,
    config: &Config,
    clock: Arc<ManualClock>,
) -> Arc<Passkeys> {
    let passkeys = Passkeys::new(pool.clone(), audit.clone(), &config.public_url, clock);
    Arc::new(passkeys.expect("passkey service"))
}

/// Where the relay of the broker whose data is in `directory` is reached, if it is configured.
fn relay_endpoint(directory: &Path, config: &Config) -> Option<RelayEndpoint> {
    let addr = config.relay.public_addr.as_ref()?;
    let key = host_key::load(&super::relay_key_file(directory)).expect("relay host key");
    Some(RelayEndpoint::new(addr, &key).expect("relay endpoint"))
}

/// The receipt key of the broker whose data is in `directory`, if approver devices are on.
fn approver_state(directory: &Path, is_on: bool) -> Arc<ApproverState> {
    let receipt = is_on.then(|| super::receipt_file(directory));
    Arc::new(ApproverState::load(receipt.as_deref()).expect("receipt key"))
}

fn test_env(var: &str) -> Option<String> {
    let value = match var {
        "WARDEN_PUBLIC_URL" => TEST_ORIGIN,
        "WARDEN_OWNER_LOGIN" => TEST_OWNER,
        "WARDEN_OP_CONNECT_URL" => "https://connect.invalid:8080",
        "WARDEN_OP_CONNECT_TOKEN" => "unused-test-token",
        "WARDEN_NOTIFY" => "ntfy",
        "WARDEN_NOTIFY_NTFY_URL" => "https://ntfy.invalid/warden",
        _ => return None,
    };
    Some(value.to_owned())
}
