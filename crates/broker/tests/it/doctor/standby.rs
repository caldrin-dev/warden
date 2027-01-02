use super::{Deployment, REVISION};
use std::fs;
use tokio::process::Command;
use warden_broker::{store, testkit::wait::within_hang};

#[tokio::test(flavor = "multi_thread")]
async fn standby_waits_for_the_outgoing_session_and_rechecks_promotion() {
    // At once, each on a deployment of its own.
    for one in [false, true].map(|withdrawn| tokio::spawn(handover(withdrawn))) {
        one.await.unwrap();
    }
}

async fn handover(withdrawn: bool) {
    let deployment = Deployment::new().await;
    let pool = store::open(&deployment.dir.path().join("warden.db"))
        .await
        .unwrap();
    let mut old = pool.acquire().await.unwrap().detach();
    sqlx::query("SELECT pg_advisory_lock(hashtextextended(current_schema(), 1))")
        .execute(&mut old)
        .await
        .unwrap();
    let path = deployment.dir.path().join("role");
    fs::write(&path, "staging\n").unwrap();
    let address = deployment.api.local_addr().unwrap();
    let mut command = Command::from(deployment.serve());
    drop(deployment.api);
    let mut child = command
        .env("WARDEN_API_LISTEN", address.to_string())
        .arg("--activation-file")
        .arg(&path)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let get = |route: &str| client.get(format!("http://{address}/{route}")).send();
    let mut wait = async |route: &str, status: u16| {
        within_hang("broker probe", async {
            loop {
                assert!(child.try_wait().unwrap().is_none());
                if get(route)
                    .await
                    .is_ok_and(|r| r.status().as_u16() == status)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
    };
    wait("standby", 503).await;
    store::pin_catalog(&pool, REVISION).await.unwrap();
    wait("standby", 200).await;
    assert_eq!(get("healthz").await.unwrap().status().as_u16(), 404);
    let next = path.with_extension("next");
    fs::write(&next, "active\n").unwrap();
    fs::rename(next, &path).unwrap();
    within_hang("promoted broker waiting on the old session", async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
             AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
        )
        .fetch_one(&mut old)
        .await
        .unwrap()
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(get("healthz").await.is_err());
    if withdrawn {
        fs::write(&path, "staging\n").unwrap();
    }
    drop(old);
    if withdrawn {
        let exit = within_hang("withdrawn promotion", child.wait())
            .await
            .unwrap();
        assert!(!exit.success());
        return;
    }
    wait("healthz", 200).await;
    child.kill().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn standby_rejects_ambiguous_registration() {
    let deployment = Deployment::new().await;
    let path = deployment.dir.path().join("role");
    fs::write(&path, "active\nstaging\n").unwrap();
    let output = deployment
        .serve()
        .arg("--activation-file")
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid activation"));
}
