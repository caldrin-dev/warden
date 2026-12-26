//! Expiry, agent revocation and the audit trail of every transition.

use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use warden_broker::requests::RequestError;
use warden_broker::testkit::CapturingNotifier;
use warden_broker::testkit::wait::within_hang;
use warden_broker::{agents, audit};
use warden_broker_proto::{RequestStatus, Window};

use super::{
    START, agent, assertion, audit_types, create_notified, grant_for, harness, pi_request,
    wait_for, wait_for_waiter,
};

#[tokio::test]
async fn sweep_expires_after_600s() {
    let h = harness().await;
    let (created, token) = create_notified(&h, "bot", pi_request()).await;
    let mut rx = h.requests.bus().subscribe();

    h.clock.advance(599);
    assert_eq!(h.requests.sweep_expired().await.unwrap(), 0);
    assert_eq!(
        h.requests
            .status(&agent("bot"), &created.id, Duration::ZERO)
            .await
            .unwrap(),
        RequestStatus::Pending
    );

    h.clock.advance(1);
    assert_eq!(h.requests.sweep_expired().await.unwrap(), 1);
    wait_for(&mut rx, &created.id).await;
    assert_eq!(
        h.requests
            .status(&agent("bot"), &created.id, Duration::ZERO)
            .await
            .unwrap(),
        RequestStatus::Expired
    );
    assert_eq!(h.requests.sweep_expired().await.unwrap(), 0);
    assert!(matches!(
        h.requests.pending_for_token(&token).await,
        Err(RequestError::NotFound)
    ));
}

#[tokio::test]
async fn revoking_agent_cancels_pending_and_wakes_waiters() {
    let h = Arc::new(harness().await);
    // One approved request with an active grant, then a pending one.
    let (approved, token) = create_notified(&h, "bot", pi_request()).await;
    let grant = grant_for(&h, Window::M30);
    h.requests
        .mark_approved(&token, Window::M30, grant.clone(), assertion(&h).await, &[])
        .await
        .unwrap();
    let (pending, pending_token) = create_notified(&h, "bot", pi_request()).await;
    let (theirs, _) = create_notified(&h, "other", pi_request()).await;

    let poller = {
        let h = h.clone();
        let id = pending.id.clone();
        tokio::spawn(async move {
            h.requests
                .status(&agent("bot"), &id, Duration::from_secs(30))
                .await
        })
    };
    wait_for_waiter(&h).await;
    h.requests.revoke_agent(&agent("bot")).await.unwrap();

    // Short of the 30 s wait, whose end would also find the request revoked:
    // as long as a loaded machine could need, while still telling them apart.
    let woke = tokio::time::timeout(Duration::from_secs(20), poller)
        .await
        .expect("long-poll not woken")
        .unwrap();
    assert_eq!(woke.unwrap(), RequestStatus::Revoked);
    assert_eq!(
        h.requests
            .status(&agent("bot"), &approved.id, Duration::ZERO)
            .await
            .unwrap(),
        RequestStatus::Revoked
    );
    let revoked_at: Option<i64> = sqlx::query("SELECT revoked_at FROM grants WHERE id = $1")
        .bind(grant.grant_id.as_str())
        .fetch_one(&h.pool)
        .await
        .unwrap()
        .get(0);
    assert_eq!(revoked_at, Some(START));
    assert!(matches!(
        agents::authenticate(&h.pool, &h.bot_key).await,
        Err(agents::AgentError::Revoked)
    ));
    // Other agents are untouched.
    assert_eq!(
        h.requests
            .status(&agent("other"), &theirs.id, Duration::ZERO)
            .await
            .unwrap(),
        RequestStatus::Pending
    );
    // The cancelled request cannot be approved, and no new one can be made.
    assert!(matches!(
        h.requests
            .mark_approved(
                &pending_token,
                Window::M30,
                grant_for(&h, Window::M30),
                assertion(&h).await,
                &[]
            )
            .await,
        Err(RequestError::AlreadyDecided)
    ));
    assert!(matches!(
        h.requests.create(&agent("bot"), pi_request()).await,
        Err(RequestError::AgentRevoked)
    ));
    let types = audit_types(&h).await;
    assert!(types.contains(&"agent_revoked".to_owned()));
    assert!(types.contains(&"grant_revoked".to_owned()));
    assert!(matches!(
        h.requests.revoke_agent(&agent("nobody")).await,
        Err(RequestError::UnknownAgent(_))
    ));
}

#[tokio::test]
async fn every_transition_is_audited() {
    let h = harness().await;
    let (_, token) = create_notified(&h, "bot", pi_request()).await;
    h.requests.deny(&token).await.unwrap();

    let (_, token) = create_notified(&h, "bot", pi_request()).await;
    let grant = grant_for(&h, Window::M30);
    h.requests
        .mark_approved(&token, Window::M30, grant.clone(), assertion(&h).await, &[])
        .await
        .unwrap();
    h.requests
        .revoke_grant(&grant.grant_id, "owner")
        .await
        .unwrap();

    create_notified(&h, "bot", pi_request()).await;
    h.clock.advance(600);
    h.requests.sweep_expired().await.unwrap();

    create_notified(&h, "bot", pi_request()).await;
    h.requests.revoke_agent(&agent("bot")).await.unwrap();

    assert_eq!(
        audit_types(&h).await,
        [
            "request_created",
            "notified",
            "denied",
            "request_created",
            "notified",
            "approved",
            "cert_issued",
            "grant_revoked",
            "request_created",
            "notified",
            "expired",
            "request_created",
            "notified",
            "agent_revoked",
        ]
    );
    assert_eq!(audit::verify(&h.pool).await.unwrap().seq, 14);
}

#[tokio::test]
async fn dropped_create_still_rings() {
    let h = harness().await;
    // Hold the request's audit entry, as a log that has stalled would, so the
    // detached insert waits at its audit entry, before its write transaction.
    let stall = h
        .audit
        .stall_appends(|event| matches!(event, audit::AuditEvent::RequestCreated { .. }));
    let create = tokio::spawn({
        let requests = h.requests.clone();
        async move { requests.create(&agent("bot"), pi_request()).await }
    });
    // Once the create has reached the blocked insert, drop the caller.
    within_hang("the create reaching the insert", stall.until_holding(1)).await;
    assert!(!create.is_finished());
    create.abort();
    assert!(create.await.unwrap_err().is_cancelled());
    drop(stall);

    // The insert still commits, and the owner is still notified about it.
    let bell = h.capture.next().await;
    let token = CapturingNotifier::token(&bell);
    let pending: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM requests WHERE status = 'pending' AND approval_token_hash = $1",
    )
    .bind(hex::encode(Sha256::digest(token.as_bytes())))
    .fetch_one(&h.pool)
    .await
    .unwrap()
    .get("n");
    assert_eq!(pending, 1);
}
