//! What the credential of a launch opens, and how a launch goes on and ends.

use axum::body::Body;
use axum::http::{HeaderValue, Request, header};
use serde_json::json;
use warden_broker::requests::{Clock as _, FAR_FUTURE, remove_app};
use warden_broker::testkit::{TestBroker, TestLauncher, break_audit_log, hold_write_lock};
use warden_broker_proto::{AppRole, Id};

use super::{
    CLOSE, LEASE, PROJECT, REGISTER, RENEW, close, closed, commits_in, plainly_refused, refused,
    renew, renewed_until, stored, until_waiting,
};
use crate::launcher::{StatusCode, delayed, trust};

#[tokio::test]
async fn the_credential_renews_its_own_lease_until_it_is_over() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let idle = launcher.register(&Id::random()).await;
    let answer = launcher.post(RENEW, &json!({})).await;
    refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
    let answer = launch.post(&broker, RENEW, &json!({"more": 1})).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");

    broker.clock.advance(LEASE - 1);
    let renewed = broker.clock.now();
    renewed_until(&renew(&broker, &launch).await, renewed + LEASE);
    broker.clock.advance(1);
    refused(
        &renew(&broker, &idle).await,
        StatusCode::GONE,
        "launch_over",
    );
    broker.clock.set(renewed + LEASE - 1);
    let last = broker.clock.now();
    renewed_until(&renew(&broker, &launch).await, last + LEASE);
    broker.clock.advance(LEASE);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );

    // Whoever was told that it is over is told so for good, whatever the clock says later.
    broker.clock.set(last);
    for over in [&launch, &idle] {
        refused(&renew(&broker, over).await, StatusCode::GONE, "launch_over");
        assert_eq!(close(&broker, over).await.status, StatusCode::NO_CONTENT);
        refused(&renew(&broker, over).await, StatusCode::GONE, "launch_over");
    }
}

#[tokio::test]
async fn a_launch_is_over_with_the_role_of_its_app() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let left_open = launcher.register(&Id::random()).await;
    let name = "desk-app".parse().unwrap();
    let (pool, now) = (&broker.state().pool, broker.clock.now());
    remove_app(pool, &name, Some(AppRole::Launcher), now)
        .await
        .unwrap();
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );
    // The app is trusted still, and no launcher.
    let body = json!({"generation": launch.generation});
    plainly_refused(&launcher.post(CLOSE, &body).await, StatusCode::FORBIDDEN);
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);

    trust(&broker, &launcher.app, AppRole::Launcher).await;
    for over in [&launch, &left_open] {
        refused(&renew(&broker, over).await, StatusCode::GONE, "launch_over");
    }
    launcher.register(&Id::random()).await;
}

#[tokio::test]
async fn a_credential_opens_its_launch_and_nothing_else() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let sibling = launcher.register(&Id::random()).await;
    let id = Id::random();
    for (method, path) in [
        ("GET", "/v1/grants".to_owned()),
        ("GET", "/v1/requests".to_owned()),
        ("POST", "/v1/requests".to_owned()),
        ("GET", "/v1/offers".to_owned()),
        ("GET", "/v1/apps/self".to_owned()),
        ("GET", "/v1/approver/devices".to_owned()),
        ("POST", "/v1/approver/enrolments".to_owned()),
        ("POST", format!("/v1/approver/requests/{id}/deny")),
        ("GET", "/v1/delegate/requests".to_owned()),
        ("POST", "/v1/launch/deploy".to_owned()),
        ("POST", "/v1/launch/create".to_owned()),
        ("POST", "/v1/launch/status".to_owned()),
        ("POST", "/v1/launch/cancel".to_owned()),
        ("POST", "/v1/launch/use".to_owned()),
        ("POST", REGISTER.to_owned()),
    ] {
        let body = launcher.registration(&Id::random());
        let answer = broker.api_send(launch.call(method, &path, &body)).await;
        let is_refused = [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&answer.status);
        assert!(is_refused, "{method} {path}: {}", answer.status);
    }
    let body = json!({"generation": sibling.generation});
    let answer = launch.post(&broker, CLOSE, &body).await;
    refused(&answer, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(stored(&broker).await.len(), 2);
    assert_eq!(closed(&broker).await, Vec::<String>::new());
    renewed_until(&renew(&broker, &sibling).await, sibling.end_before);
    renewed_until(&renew(&broker, &launch).await, launch.end_before);
}

#[tokio::test]
async fn a_credential_comes_alone_and_whole() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let shown = launch.credential.clone();
    let random = shown.strip_prefix("wdl_").unwrap();
    // The first character has six whole bits of what is random.
    let other = if random.starts_with('A') { "B" } else { "A" };
    let changed = format!("wdl_{other}{}", &random[1..]);
    let hash = warden_broker::requests::sha256_hex(&shown);
    let altered = [
        format!("WardenLaunch {changed}"),
        format!("WardenLaunch wdl_{hash}"),
        format!("WardenLaunch {hash}"),
        format!("WardenLaunch {random}"),
        format!("WardenLaunch  {shown}"),
        format!("WardenLaunch {shown}="),
        format!("WardenLaunch {shown},{shown}"),
        "WardenLaunch wdl_".to_owned(),
        "WardenLaunch ".to_owned(),
        "WardenLaunch".to_owned(),
    ];
    let body = json!({"generation": launch.generation});
    for path in [RENEW, CLOSE] {
        let body = if path == RENEW { &json!({}) } else { &body };
        let send = async |change: &dyn Fn(&mut Request<Body>)| {
            let mut request = launch.call("POST", path, body);
            change(&mut request);
            broker.api_send(request).await
        };
        for (which, value) in altered.iter().enumerate() {
            let value = HeaderValue::from_str(value).unwrap();
            let answer = send(&|request| {
                let headers = request.headers_mut();
                headers.insert(header::AUTHORIZATION, value.clone());
            })
            .await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path} {which}");
            refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
        }
        for second in [
            format!("WardenLaunch {shown}"),
            "WardenDevice build-agent".to_owned(),
        ] {
            let second = HeaderValue::from_str(&second).unwrap();
            let answer = send(&|request| {
                let headers = request.headers_mut();
                headers.append(header::AUTHORIZATION, second.clone());
            })
            .await;
            refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let query = launch.call("POST", &format!("{path}?x=1"), body);
        let answer = broker.api_send(query).await;
        refused(&answer, StatusCode::UNAUTHORIZED, "unauthorized");

        // Beside a signature, also a good one of its own launcher.
        let answer = send(&|request| {
            let bytes = body.to_string().into_bytes();
            let key = &launcher.app.key;
            let signed = broker.signed_request(key, "desk-app", "POST", path, bytes);
            request.headers_mut().extend(signed.headers().clone());
        })
        .await;
        plainly_refused(&answer, StatusCode::UNAUTHORIZED);
        let answer = send(&|request| {
            let reserved = HeaderValue::from_static("1");
            request.headers_mut().insert("warden-extra", reserved);
        })
        .await;
        plainly_refused(&answer, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(closed(&broker).await, Vec::<String>::new());
    renewed_until(&renew(&broker, &launch).await, launch.end_before);
}

#[tokio::test]
async fn an_app_closes_its_own_launches_only() {
    let broker = TestBroker::new().await;
    let entries = commits_in(&[PROJECT]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let other = TestLauncher::new(&broker, "other-app", &entries).await;
    let launch = launcher.register(&Id::random()).await;
    let body = json!({"generation": launch.generation});
    let answer = other.post(CLOSE, &body).await;
    refused(&answer, StatusCode::NOT_FOUND, "not_found");
    let unknown = json!({"generation": Id::random()});
    let answer = launcher.post(CLOSE, &unknown).await;
    refused(&answer, StatusCode::NOT_FOUND, "not_found");
    let answer = launcher.post(CLOSE, &json!({"generation": 1})).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    renewed_until(&renew(&broker, &launch).await, launch.end_before);

    for _ in 0..2 {
        let answer = launcher.post(CLOSE, &body).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    }
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );
    assert_eq!(closed(&broker).await, [launch.generation.to_string()]);
    let entries = broker.audit_events("proxy_launch_closed").await;
    assert_eq!(entries.len(), 1, "{entries:?}");
}

/// The time that counts is that of the change, not that of the call.
#[tokio::test]
async fn what_ends_while_a_call_waits_gives_nothing() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    broker.clock.advance(60);
    let answer = delayed(&broker, LEASE - 60, renew(&broker, &launch)).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    assert_eq!(closed(&broker).await, [launch.generation.to_string()]);
    assert_eq!(broker.audit_events("launch_renewed").await.len(), 0);

    let body = launcher.registration(&Id::random());
    let answer = delayed(&broker, 86_400, launcher.post(REGISTER, &body)).await;
    plainly_refused(&answer, StatusCode::FORBIDDEN);
    assert_eq!(stored(&broker).await, [launch.generation.to_string()]);
    assert_eq!(broker.audit_events("launch_registered").await.len(), 1);
}

/// A clock set back to before the launch began does not say whether the lease goes on. The launch
/// is not ended, so its holder is not told that it is over.
#[tokio::test]
async fn a_clock_set_back_while_a_renewal_waits_ends_nothing() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    broker.clock.advance(60);
    let answer = delayed(&broker, -120, renew(&broker, &launch)).await;
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    assert_eq!(closed(&broker).await, Vec::<String>::new());
    broker.clock.advance(120);
    renewed_until(&renew(&broker, &launch).await, launch.end_before + 60);
}

#[tokio::test]
async fn a_launch_closed_while_a_renewal_waits_is_over() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    broker.clock.advance(60);
    let mut lock = hold_write_lock(&broker.state().pool).await;
    let close_waits = tokio::sync::Notify::new();
    // The lock goes to those who wait in the order in which they came.
    let (answer, ended, ()) = tokio::join!(
        async {
            close_waits.notified().await;
            renew(&broker, &launch).await
        },
        close(&broker, &launch),
        async {
            until_waiting(&mut lock, 1).await;
            close_waits.notify_one();
            until_waiting(&mut lock, 2).await;
            lock.commit().await.unwrap();
        }
    );
    assert_eq!(ended.status, StatusCode::NO_CONTENT, "{}", ended.body);
    refused(&answer, StatusCode::GONE, "launch_over");
    assert_eq!(broker.audit_events("launch_renewed").await.len(), 0);
}

/// A removal closes the launches too. Here only the role or the app goes, so nothing but that says
/// that the launch is over. Its lease is not.
#[tokio::test]
async fn a_renewal_that_waits_while_its_app_stops_being_a_launcher_is_over() {
    for removal in [
        "UPDATE trusted_app_roles SET removed_at = $1 WHERE role = 'launcher'",
        "UPDATE trusted_apps SET removed_at = $1",
    ] {
        let broker = TestBroker::new().await;
        let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
        let launch = launcher.register(&Id::random()).await;
        broker.clock.advance(60);
        let mut lock = hold_write_lock(&broker.state().pool).await;
        let (answer, ()) = tokio::join!(renew(&broker, &launch), async {
            until_waiting(&mut lock, 1).await;
            let gone = sqlx::query(removal).bind(broker.clock.now());
            assert_eq!(gone.execute(&mut *lock).await.unwrap().rows_affected(), 1);
            lock.commit().await.unwrap();
        });
        refused(&answer, StatusCode::GONE, "launch_over");
        assert_eq!(broker.audit_events("launch_renewed").await.len(), 0);
    }
}

#[tokio::test]
async fn a_restart_of_the_broker_keeps_launches() {
    let broker = TestBroker::new().await;
    let (launch, ended) = {
        let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
        let launch = launcher.register(&Id::random()).await;
        (launch, launcher.register(&Id::random()).await)
    };
    assert_eq!(close(&broker, &ended).await.status, StatusCode::NO_CONTENT);
    let broker = broker.restart().await;
    broker.clock.advance(60);
    renewed_until(&renew(&broker, &launch).await, launch.end_before + 60);
    refused(
        &renew(&broker, &ended).await,
        StatusCode::GONE,
        "launch_over",
    );
}

/// Nothing is registered or renewed that the audit log does not have. A launch ends all the same.
#[tokio::test]
async fn a_launch_needs_the_audit_log_and_its_end_does_not() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let body = launcher.registration(&Id::random());
    broker.clock.advance(60);
    break_audit_log(&broker.state().pool).await;
    for answer in [
        launcher.post(REGISTER, &body).await,
        renew(&broker, &launch).await,
    ] {
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    let lease: Vec<(String, i64, i64)> =
        sqlx::query_as("SELECT generation, end_before, confirmed_before FROM proxy_launches")
            .fetch_all(&broker.state().pool)
            .await
            .unwrap();
    let end = launch.end_before;
    assert_eq!(lease, [(launch.generation.to_string(), end, end)]);
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    assert_eq!(closed(&broker).await, [launch.generation.to_string()]);
}

/// The database did not say whether the change was made. None is said not to have been.
#[tokio::test]
async fn a_launcher_is_told_what_may_have_been_made() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let body = launcher.registration(&Id::random());
    broker.clock.advance(60);
    crate::unconfirmed::confirm_no_commit(&broker).await;
    let generation = json!({"generation": launch.generation});
    for (answer, next) in [
        (launcher.post(REGISTER, &body).await, "a new generation"),
        (renew(&broker, &launch).await, "Renew it again"),
        (launcher.post(CLOSE, &generation).await, "Close it again"),
    ] {
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unconfirmed");
        let said = crate::unconfirmed::error(&answer);
        crate::unconfirmed::assert_unknown(&said);
        assert!(said.contains(next), "{said}");
    }
}

/// Without the time nobody can say that a lease goes on. A launch ends all the same.
#[tokio::test]
async fn an_unusable_clock_gives_no_lease() {
    let broker = TestBroker::new().await;
    let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[PROJECT])).await;
    let launch = launcher.register(&Id::random()).await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
    );
    broker.clock.set(now);
    assert_eq!(closed(&broker).await, Vec::<String>::new());
    renewed_until(&renew(&broker, &launch).await, launch.end_before);
    // Set back to before the launch began, the clock cannot be right.
    broker.clock.set(now - 1);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
    );
    broker.clock.set(FAR_FUTURE);
    assert_eq!(close(&broker, &launch).await.status, StatusCode::NO_CONTENT);
    broker.clock.set(now);
    refused(
        &renew(&broker, &launch).await,
        StatusCode::GONE,
        "launch_over",
    );
}
