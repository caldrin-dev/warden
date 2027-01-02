//! Read-only startup checks for a scheduler-managed replacement. Only the
//! scheduler writes the role file. PostgreSQL still decides who may serve.

use std::path::Path;
use std::time::Duration;

use anyhow::{Result, ensure};
use axum::{Router, http::StatusCode, routing::get};
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};
use warden_broker::audit;
use warden_broker::config::{BackendSettings, Config};
use warden_broker::lease::{standby_retry, standby_role_wait};
use warden_broker::policy::OnePasswordConnect;
use warden_broker::serve::{ServeLimits, serve};
use warden_broker::store;

const FRESH: Duration = Duration::from_secs(60);

#[derive(PartialEq, Eq)]
enum Role {
    Waiting,
    Staging,
    Active,
}

async fn role(path: &Path) -> Result<Role> {
    let mut data = Vec::new();
    tokio::fs::File::open(path)
        .await?
        .take(10)
        .read_to_end(&mut data)
        .await?;
    match data.as_slice() {
        b"active" | b"active\n" => Ok(Role::Active),
        b"staging" | b"staging\n" => Ok(Role::Staging),
        b"" | b"\n" => Ok(Role::Waiting),
        _ => anyhow::bail!("invalid activation file"),
    }
}

pub(super) async fn require_active(path: &Path) -> Result<()> {
    ensure!(role(path).await? == Role::Active, "activation withdrawn");
    Ok(())
}

async fn check(config: &Config) -> Result<()> {
    let BackendSettings::OnePassword(connect) = &config.backend else {
        anyhow::bail!("standby requires Connect");
    };
    let pool = store::open_standby(&config.deployment).await?;
    config.requests.check(&pool).await?;
    let (_, pin) = super::check_binding(config, &pool).await?;
    ensure!(pin.is_none(), "standby requires a pinned catalog");
    audit::AuditLog::open(&pool).await?.refuse_if_broken()?;
    pool.close().await;
    OnePasswordConnect::configured(connect).await?;
    Ok(())
}

async fn refresh(config: &Config, ready: watch::Sender<Option<Instant>>) {
    loop {
        let start = Instant::now();
        let valid = matches!(timeout(FRESH, check(config)).await, Ok(Ok(())));
        ready.send_replace(valid.then_some(start));
        if !valid {
            tracing::warn!("standby could not verify the database, audit chain or Connect catalog");
        }
        sleep(if valid {
            Duration::from_secs(20)
        } else {
            standby_retry()
        })
        .await;
    }
}

/// No API or approval routes, no notification, no lease. Drop this listener
/// and all of its connections before starting normal broker initialization.
pub(super) async fn wait(config: &Config, path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "activation file must be absolute");
    ensure!(
        matches!(config.backend, BackendSettings::OnePassword(_)),
        "standby requires Connect"
    );
    ensure!(
        config.api_listen.ip().is_loopback(),
        "standby needs a loopback API listener"
    );
    loop {
        match role(path).await? {
            Role::Active => return Ok(()),
            Role::Waiting => sleep(standby_role_wait()).await,
            Role::Staging => break,
        }
    }
    let (ready, state) = watch::channel::<Option<Instant>>(None);
    let listener = TcpListener::bind(config.api_listen).await?;
    let router = Router::new().route(
        "/standby",
        get(move || async move {
            if state.borrow().is_some_and(|at| at.elapsed() < FRESH) {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }),
    );
    let promoted = async {
        loop {
            sleep(standby_role_wait()).await;
            match role(path).await? {
                Role::Staging => (),
                Role::Active => return Ok(()),
                Role::Waiting => anyhow::bail!("standby registration lost"),
            }
        }
    };
    tokio::select! {
        result = promoted => result,
        () = refresh(config, ready) => anyhow::bail!("standby checks stopped"),
        () = serve("standby", listener, router, ServeLimits::API, std::future::pending()) =>
            anyhow::bail!("standby listener stopped"),
    }
}
