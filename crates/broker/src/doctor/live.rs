//! The real [`Environment`] of `warden-server doctor`.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use tokio::net::TcpStream;
use warden_broker_proto::doctor::{Check, Report};

use super::{
    Asked, AuditLogProbe, AuditTable, Environment, GithubAccess, ListenerProbe, PasskeyProbe,
    audit_log, audit_table, aws, examine, github, invalid_config_report, issuer, tailscale,
    unusable_client_report,
};
use crate::approval::passkeys;
use crate::approver::ReceiptKey;
use crate::config::{BackendSettings, Config};
use crate::github_app::GithubApi;
use crate::github_http;
use crate::health::probe_target;
use crate::notify::{ChannelSettings, Doorbell, NotifyError};
use crate::policy::{
    CaProbe, CommitSigningProbe, GithubAppProbe, ItemsProbe, LocalBackend, LocalProbe,
    OnePasswordConnect, PolicyError, ReleaseAppProbe, ReleaseSigningProbe, VaultProbe,
};
use crate::relay::host_key::{self, HostKeyError};
use crate::requests::SystemClock;
use crate::requests::revocation::count_waiting_read_only;
use crate::store::{self, Deployment};

/// How long a listener has to accept a connection.
const LISTENER_TIMEOUT: Duration = Duration::from_secs(3);

/// How long one channel has to accept the test notification, as for a real
/// notification.
const RING_TIMEOUT: Duration = Duration::from_secs(5);

/// Doctor's report for this process's environment.
pub async fn report(asked: Asked) -> Report {
    // This reads secret files. The binary runs on the multi-thread runtime,
    // which `block_in_place` needs.
    match tokio::task::block_in_place(Config::from_env) {
        Err(e) => invalid_config_report(&e),
        Ok(config) => match Live::new(&config).await {
            Ok(env) => {
                let mut result = examine(&config, &env, asked).await;
                result.checks.push(match check_deployment(&config).await {
                    Ok(limits) => Check::pass("request_limits", limits),
                    Err(e) => Check::fail(
                        "deployment",
                        format!("The deployment's database, limits, audience or catalog is refused: {e:#}"),
                        "Check WARDEN_DEPLOYMENT, the PG* variables, the database role and the \
                         approved revision. For a pool timeout, check the PostgreSQL role, \
                         database and server connection limits.",
                    ),
                });
                result
            }
            Err(e) => unusable_client_report(&e),
        },
    }
}

async fn check_deployment(config: &Config) -> anyhow::Result<String> {
    let pool = store::open_read_only(&config.deployment).await?;
    store::audience(&pool).await?;
    store::check_request_limits(&pool).await?;
    let limits = config.requests.check(&pool).await?;
    let catalog = config
        .backend
        .catalog()
        .context("missing WARDEN_CATALOG_REVISION")?;
    // Before the first start none is pinned.
    store::is_catalog_pinned(&pool, catalog).await?;
    pool.close().await;
    Ok(limits)
}

/// What [`examine`] would be told about a backend that is not the configured
/// one. It never asks, and the answer must not read as a working backend.
const NOT_CONFIGURED: &str = "this secret backend is not the configured one";

enum Live {
    OnePassword(OnePasswordConnect),
    Local(LocalBackend),
}

impl Live {
    async fn new(config: &Config) -> anyhow::Result<Self> {
        Ok(match &config.backend {
            BackendSettings::OnePassword(connect) => {
                Self::OnePassword(OnePasswordConnect::for_diagnostics(connect).await?)
            }
            BackendSettings::Local(settings) => Self::Local(LocalBackend::unaudited(settings)),
        })
    }
}

/// Count passkeys in a read-only PostgreSQL session without creating any state.
async fn count_passkeys(db: &Deployment) -> anyhow::Result<usize> {
    let pool = store::open_read_only(db).await?;
    let listed = passkeys::list(&pool).await;
    pool.close().await;
    Ok(listed?.len())
}

#[async_trait]
impl Environment for Live {
    async fn vault(&self) -> VaultProbe {
        match self {
            Self::OnePassword(connect) => connect.probe_vault().await,
            Self::Local(_) => VaultProbe::Unhealthy(NOT_CONFIGURED.to_owned()),
        }
    }

    async fn fetch_public(&self, url: &reqwest::Url) -> Result<Vec<u8>, String> {
        let client = github_http::client(None)
            .map_err(|_| "cannot be read, as no TLS client could be made".to_owned())?;
        issuer::fetch(&client, url).await
    }

    async fn tailscale(&self) -> Vec<Check> {
        match self {
            Self::OnePassword(connect) => tailscale::ask(connect, &SystemClock).await,
            Self::Local(_) => Vec::new(),
        }
    }

    async fn aws(&self) -> Vec<Check> {
        match self {
            Self::OnePassword(connect) => aws::ask(connect, &SystemClock).await,
            Self::Local(_) => Vec::new(),
        }
    }

    async fn items(&self) -> ItemsProbe {
        match self {
            Self::OnePassword(connect) => connect.probe_vault_items().await,
            Self::Local(_) => ItemsProbe {
                unread: vec![NOT_CONFIGURED.to_owned()],
                ..ItemsProbe::default()
            },
        }
    }

    async fn ca(&self) -> CaProbe {
        match self {
            Self::OnePassword(connect) => connect.probe_ca().await,
            Self::Local(_) => CaProbe::Unknown(NOT_CONFIGURED.to_owned()),
        }
    }

    async fn commit_signing(&self) -> CommitSigningProbe {
        match self {
            Self::OnePassword(connect) => connect.probe_commit_signing().await,
            Self::Local(_) => CommitSigningProbe::Unknown(NOT_CONFIGURED.to_owned()),
        }
    }

    async fn github_app(&self) -> GithubAppProbe {
        match self {
            Self::OnePassword(connect) => connect.probe_github_app().await,
            Self::Local(_) => GithubAppProbe::Unknown(NOT_CONFIGURED.to_owned()),
        }
    }

    async fn release_signing(&self) -> ReleaseSigningProbe {
        match self {
            Self::OnePassword(connect) => connect.probe_release_signing().await,
            Self::Local(_) => ReleaseSigningProbe::Unknown(NOT_CONFIGURED.to_owned()),
        }
    }

    async fn release_app(&self) -> ReleaseAppProbe {
        match self {
            Self::OnePassword(connect) => connect.probe_release_app().await,
            Self::Local(_) => ReleaseAppProbe::Unknown(NOT_CONFIGURED.to_owned()),
        }
    }

    async fn github_access(&self) -> GithubAccess {
        let keys = match self {
            Self::OnePassword(connect) => github::Keys {
                agents: connect.github_apps().await,
                release_apps: connect.release_apps().await,
                signing: connect.release_signing_keys().await,
            },
            Self::Local(_) => github::Keys {
                agents: Err(PolicyError::NoGithubApp),
                release_apps: Err(PolicyError::NoReleaseApp),
                signing: Ok(Vec::new()),
            },
        };
        github::access(keys, &GithubApi::public()).await
    }

    async fn local(&self) -> LocalProbe {
        match self {
            Self::OnePassword(_) => LocalProbe::Unreadable(NOT_CONFIGURED.to_owned()),
            Self::Local(backend) => backend.probe().await,
        }
    }

    async fn ring(
        &self,
        channel: &ChannelSettings,
        doorbell: &Doorbell,
    ) -> Result<(), NotifyError> {
        let notifier = channel.build()?;
        match tokio::time::timeout(RING_TIMEOUT, notifier.ring(doorbell)).await {
            Ok(rung) => rung.map(|_channel| ()),
            Err(_elapsed) => Err(NotifyError::Timeout {
                notifier: channel.kind().name(),
                after: RING_TIMEOUT,
            }),
        }
    }

    async fn passkeys(&self, db: &Deployment) -> PasskeyProbe {
        match count_passkeys(db).await {
            Ok(count) => PasskeyProbe::Enrolled(count),
            Err(e) if store::is_missing(&e) => PasskeyProbe::NoDatabase,
            Err(e) => PasskeyProbe::Unreadable(e.to_string()),
        }
    }

    async fn waiting_entries(&self, db: &Deployment) -> Result<i64, String> {
        count_waiting_read_only(db).await
    }

    async fn cloudflare_tokens(&self, db: &Deployment) -> Result<i64, String> {
        let pool = match store::open_read_only(db).await {
            Ok(pool) => pool,
            Err(error) if store::is_missing(&error) => return Ok(0),
            Err(_) => return Err("The broker database could not be opened.".into()),
        };
        let count = sqlx::query_scalar(
            "SELECT count(*) FROM cloudflare_tokens WHERE expires_at - 120 <= extract(epoch FROM now())",
        )
        .fetch_one(&pool)
        .await
        .map_err(|_| "Cloudflare cleanup records could not be read.".into());
        pool.close().await;
        count
    }

    async fn audit_log(&self, db: &Deployment) -> AuditLogProbe {
        audit_log::probe(db).await
    }

    async fn audit_table(&self, db: &Deployment) -> Result<Option<AuditTable>, String> {
        audit_table::probe(db).await
    }

    async fn listener(&self, addr: SocketAddr) -> ListenerProbe {
        let target = probe_target(addr);
        match tokio::time::timeout(LISTENER_TIMEOUT, TcpStream::connect(target)).await {
            Ok(Ok(_stream)) => ListenerProbe::Accepted,
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => ListenerProbe::Refused,
            Ok(Err(e)) => ListenerProbe::Inconclusive(e.to_string()),
            Err(_elapsed) => ListenerProbe::Inconclusive(format!(
                "no answer within {} s",
                LISTENER_TIMEOUT.as_secs()
            )),
        }
    }

    async fn relay_host_key(&self, path: &Path) -> Result<String, HostKeyError> {
        tokio::task::block_in_place(|| host_key::load(path)).map(|key| key.fingerprint())
    }

    async fn receipt_fingerprint(&self, path: &Path) -> Result<String, HostKeyError> {
        tokio::task::block_in_place(|| ReceiptKey::load(path))
            .map(|receipt| receipt.fingerprint().to_owned())
    }
}

#[cfg(test)]
mod tests {

    use secrecy::SecretString;
    use url::Url;
    use warden_broker_proto::doctor::Status;

    use super::{Environment, ListenerProbe, Live, PasskeyProbe};
    use crate::store;
    use crate::testkit::ready_database;

    fn live() -> Live {
        Live::OnePassword(
            crate::policy::OnePasswordConnect::new(
                Url::parse("http://connect.invalid").unwrap(),
                SecretString::from("unused"),
                "Warden".to_owned(),
            )
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn an_aws_key_left_in_the_vault_fails_the_items_check() {
        let (_server, connect) = crate::policy::OnePasswordConnect::with_a_leftover_aws_key().await;
        let found = Live::OnePassword(connect).items().await;
        let check = crate::doctor::connect_items::check(Some(found));
        assert_eq!(check.status, Status::Fail, "{check:?}");
        let said = "the item \"old-key\" holds an AWS access key that warden no longer uses: \
                    delete the item and its IAM user";
        assert!(check.detail.contains(said), "{check:?}");
    }

    #[tokio::test]
    async fn a_missing_database_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let missing = store::fixture::deployment(dir.path().join("none"));
        assert_eq!(live().passkeys(&missing).await, PasskeyProbe::NoDatabase);
        // Nothing waits in a database that is not there, and that is no failure to read.
        assert_eq!(live().waiting_entries(&missing).await, Ok(0));
    }

    #[tokio::test]
    async fn counting_passkeys_leaves_the_database_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("warden.db");
        let pool = ready_database(&db).await;
        sqlx::query(
            "INSERT INTO passkeys (id, label, credential, created_at) VALUES ('a', 'l', 'c', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let state = async || {
            let rows: (String, String) = sqlx::query_as(
                "SELECT (SELECT p::text FROM passkeys p), (SELECT i::text FROM broker_identity i)",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            rows
        };
        let before = state().await;
        let deployment = store::fixture::deployment(&db);
        assert_eq!(
            live().passkeys(&deployment).await,
            PasskeyProbe::Enrolled(1)
        );
        assert_eq!(state().await, before);
    }

    #[tokio::test]
    async fn a_database_of_another_deployment_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("warden.db");
        let pool = ready_database(&db).await;
        sqlx::query("UPDATE broker_identity SET deployment = repeat('0', 32)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let probe = live().passkeys(&store::fixture::deployment(&db)).await;
        assert!(matches!(probe, PasskeyProbe::Unreadable(_)), "{probe:?}");
    }

    #[tokio::test]
    async fn a_database_without_the_table_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("warden.db");
        let pool = ready_database(&db).await;
        sqlx::query("DROP TABLE passkeys")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let probe = live().passkeys(&store::fixture::deployment(&db)).await;
        assert!(matches!(probe, PasskeyProbe::Unreadable(_)), "{probe:?}");
    }

    #[tokio::test]
    async fn listeners_accept_or_refuse() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(live().listener(addr).await, ListenerProbe::Accepted);
        let closed = crate::testkit::ClosedPort::hold();
        assert_eq!(live().listener(closed.addr()).await, ListenerProbe::Refused);
    }
}
