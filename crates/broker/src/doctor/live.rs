//! The real [`Environment`] of `warden-server doctor`.

use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use tokio::net::TcpStream;
use warden_broker_proto::doctor::Report;

use super::{
    Asked, AuditLogProbe, Environment, GithubAccess, ListenerProbe, PasskeyProbe, PathFacts,
    audit_log, examine, github, invalid_config_report, unusable_client_report,
};
use crate::approval::passkeys;
use crate::config::{BackendSettings, Config};
use crate::github_app::GithubApi;
use crate::health::probe_target;
use crate::notify::{ChannelSettings, Doorbell, NotifyError};
use crate::policy::{
    CaProbe, CommitSigningProbe, GithubAppProbe, ItemsProbe, LocalBackend, LocalProbe,
    OnePasswordConnect, PolicyError, ReleaseAppProbe, ReleaseSigningProbe, VaultProbe,
};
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
                if let Err(e) = check_deployment(&config).await {
                    result.checks.push(warden_broker_proto::doctor::Check::fail(
                        "deployment",
                        format!("The deployment's database, audience or catalog is refused: {e:#}"),
                        "Correct WARDEN_DEPLOYMENT, the PG* variables, the database role or the \
                                         approved revision.",
                    ));
                }
                result
            }
            Err(e) => unusable_client_report(&e),
        },
    }
}

async fn check_deployment(config: &Config) -> anyhow::Result<()> {
    let pool = store::open_read_only(&config.deployment).await?;
    store::audience(&pool).await?;
    let catalog = config
        .backend
        .catalog()
        .context("missing WARDEN_CATALOG_REVISION")?;
    // Before the first start none is pinned.
    store::is_catalog_pinned(&pool, catalog).await?;
    pool.close().await;
    Ok(())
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

    async fn items(&self) -> ItemsProbe {
        match self {
            Self::OnePassword(connect) => connect.probe_items().await,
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

    async fn audit_log(&self, db: &Deployment) -> AuditLogProbe {
        audit_log::probe(db).await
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

    async fn path_facts(&self, path: &Path) -> io::Result<PathFacts> {
        let meta = tokio::fs::symlink_metadata(path).await?;
        Ok(PathFacts {
            is_file: meta.is_file(),
            uid: meta.uid(),
            mode: meta.permissions().mode(),
        })
    }

    fn euid(&self) -> u32 {
        rustix::process::geteuid().as_raw()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use secrecy::SecretString;
    use url::Url;

    use super::{Environment, ListenerProbe, Live, PasskeyProbe};
    use crate::store;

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
    async fn a_missing_database_is_reported_and_not_created() {
        let dir = tempfile::tempdir().unwrap();
        let missing = store::fixture::deployment(dir.path().join("none"));
        // Twice: the first does not make one that the second finds.
        for _ in 0..2 {
            assert_eq!(live().passkeys(&missing).await, PasskeyProbe::NoDatabase);
        }
    }

    #[tokio::test]
    async fn counting_passkeys_leaves_the_database_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("warden.db");
        let pool = store::open(&db).await.unwrap();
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
        let pool = store::open(&db).await.unwrap();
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
        let pool = store::open(&db).await.unwrap();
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

    #[tokio::test]
    async fn path_facts_do_not_follow_links() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let env = live();
        let facts = env.path_facts(&file).await.unwrap();
        assert!(facts.is_file);
        assert_eq!(facts.mode & 0o777, 0o640);
        assert_eq!(facts.uid, env.euid());
        let facts = env.path_facts(&link).await.unwrap();
        assert!(!facts.is_file);
    }
}
