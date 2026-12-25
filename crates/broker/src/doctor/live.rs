//! The real [`Environment`] of `warden-server doctor`.

use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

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
                if check_deployment(&config).await.is_err() {
                    result.checks.push(warden_broker_proto::doctor::Check::fail(
                        "deployment", "The database, audience or catalog binding cannot be verified.",
                        "Check the deployment marker, database role, audience file and approved revision together."
                    ));
                }
                result
            }
            Err(e) => unusable_client_report(&e),
        },
    }
}

async fn check_deployment(config: &Config) -> anyhow::Result<()> {
    let pool = crate::store::open_read_only(&config.db_path).await?;
    let (audience, catalog, migrated): (Option<String>, Option<String>, bool) = sqlx::query_as(
        "SELECT audience, catalog, current_schema()='warden' FROM broker_identity WHERE version=1",
    )
    .fetch_one(&pool)
    .await?;
    if !migrated && audience.is_none() && catalog.is_none() {
        return Ok(());
    }
    let actual = crate::audience::read_existing(config.audience_path.clone()).await?;
    let pin = match &config.backend {
        BackendSettings::Local(_) => Some("local"),
        BackendSettings::OnePassword(settings) => settings.revision.as_deref(),
    };
    anyhow::ensure!(
        audience == Some(actual.to_string()) && pin.is_some() && catalog.as_deref() == pin,
        "deployment mismatch"
    );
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
async fn count_passkeys(db: &Path) -> Result<usize, String> {
    let pool = crate::store::open_read_only(db)
        .await
        .map_err(|e| e.to_string())?;
    let listed = passkeys::list(&pool).await.map_err(|e| e.to_string());
    pool.close().await;
    listed.map(|list| list.len())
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

    async fn passkeys(&self, db: &Path) -> PasskeyProbe {
        match tokio::fs::symlink_metadata(db).await {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return PasskeyProbe::NoDatabase,
            Err(e) => return PasskeyProbe::Unreadable(e.to_string()),
            Ok(_) => {}
        }
        match count_passkeys(db).await {
            Ok(count) => PasskeyProbe::Enrolled(count),
            Err(reason) => PasskeyProbe::Unreadable(reason),
        }
    }

    async fn waiting_entries(&self, db: &Path) -> Result<i64, String> {
        // With no database there is nothing waiting: the passkey check reports it.
        match tokio::fs::symlink_metadata(db).await {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            _ => count_waiting_read_only(db).await,
        }
    }

    async fn audit_log(&self, db: &Path, audit: &Path) -> AuditLogProbe {
        audit_log::probe(db, audit).await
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
            is_dir: meta.is_dir(),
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
        let db = dir.path().join("warden.db");
        assert_eq!(live().passkeys(&db).await, PasskeyProbe::NoDatabase);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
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
        pool.close().await;
        let before = fs::read(&db).unwrap();
        assert_eq!(live().passkeys(&db).await, PasskeyProbe::Enrolled(1));
        assert_eq!(fs::read(&db).unwrap(), before);
    }

    #[tokio::test]
    async fn a_file_that_is_no_database_is_unreadable_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("warden.db");
        fs::write(&db, "not a database, and long enough to be read as one").unwrap();
        let probe = live().passkeys(&db).await;
        assert!(matches!(probe, PasskeyProbe::Unreadable(_)), "{probe:?}");
        assert!(
            fs::read_to_string(&db)
                .unwrap()
                .starts_with("not a database")
        );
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
        let probe = live().passkeys(&db).await;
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
        assert!(!facts.is_file && !facts.is_dir);
    }
}
