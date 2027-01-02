//! What refuses `stage-catalog --remove`.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use warden_broker::testkit::SHORT_LOCK_WAIT;

use super::{
    LATER, PROJECT, add_request, api_rule, assert_refused, body, remove, run_sql, two_secrets,
};
use crate::common::pinned_deployment::{Deployment, revision, said};

/// An envelope of a native controller, for a call with `secret`, and when it expires.
pub(super) fn envelope(secret: &str) -> (String, i64) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let issued = i64::try_from(now.as_secs()).unwrap() - 10;
    let uuid = |last: u8| format!("00000000-0000-4000-8000-00000000000{last}");
    let envelope = json!({
        "version": 1, "session": uuid(2), "generation": uuid(3), "provider": "claude",
        "project": PROJECT, "nonce": uuid(4), "issued": issued, "expires": issued + 300,
        "repository": "org/repo",
        "action": {"kind": "api", "secret": secret, "method": "GET", "path": "/x"},
        "digest": "0".repeat(64),
    });
    (envelope.to_string(), issued + 300)
}

pub(super) fn native_request(delegate: &str, envelope: &str, expires: i64) -> String {
    format!(
        "INSERT INTO delegates(name,digest,created) VALUES('{delegate}','{delegate}',1);
         INSERT INTO native_requests(delegate,nonce,generation,revision,envelope,fingerprint,
             destination,created,expires,state,changed)
             VALUES('{delegate}','n','g',1,'{envelope}','f','d',1,{expires},'approved',1)"
    )
}

pub(super) fn api_limit(secret: &str) -> Value {
    json!([{
        "project": PROJECT, "repository": "org/repo",
        "permission": {"kind": "api", "secret": secret, "method": "GET", "prefix": "/"},
    }])
}

pub(super) fn limits(delegate: &str, policy: &str) -> String {
    format!(
        "INSERT INTO delegates(name,digest,created) VALUES('{delegate}','{delegate}',1);
         INSERT INTO delegate_limits(delegate,policy,revision) VALUES('{delegate}','{policy}',1)"
    )
}

/// The trusted app `app`, removed at `removed` unless that is `NULL`.
pub(super) fn trusted_app(app: &str, removed: &str) -> String {
    format!(
        "INSERT INTO trusted_apps(id,name,public_key,key_fingerprint,created_at,removed_at)
             VALUES('id-{app}','{app}','key','{app}',1,{removed})"
    )
}

/// What the trusted app `app` may ask for.
pub(super) fn may_ask(app: &str, permission: &str) -> String {
    format!(
        "INSERT INTO proxy_launcher_policy(launcher_app,project,repository,permission)
             VALUES('id-{app}','p','org/repo','{permission}')"
    )
}

pub(super) fn asks_for_home_api() -> String {
    r#"{"kind":"api","service":"home-api","method":"GET","prefix":"/"}"#.to_owned()
}

pub(super) fn service_call(service: &str) -> Value {
    json!({"kind": "api", "service": service, "method": "GET", "path": "/v1/status"})
}

fn command(target: &str) -> Value {
    json!({"kind": "ssh", "target": target, "user": "deploy"})
}

/// What the request of a trusted app for the call `action` stores. Its IDs are those of no row: a
/// removal goes by the action alone.
fn call_body(action: &Value) -> String {
    let id = "0".repeat(32);
    body(&json!({
        "kind": "call", "app": id, "project": id, "project_label": "service",
        "repository": "org/repo", "session": id, "generation": id, "action": action,
        "digest": "0".repeat(64),
    }))
}

/// The request `request` of the trusted app `app` for a call, with `body` and `status`.
fn call_request(app: &str, request: &str, status: &str, body: &str) -> String {
    format!(
        "INSERT INTO requests(id,agent,launcher_app,call_nonce,call_description,fingerprint,
             dedupe_key,body,approval_token_hash,status,created_at,expires_at)
             VALUES('{request}','launcher:id-{app}','id-{app}','{request}','d','f','{request}',
                 '{body}','{request}','{status}',1,{LATER})"
    )
}

/// The call `action` of the trusted app `app`, which waits for the owner.
pub(super) fn waiting_call(app: &str, request: &str, action: &Value) -> String {
    call_request(app, request, "pending", &call_body(action))
}

/// The call `action` of the trusted app `app`, approved and not sent.
pub(super) fn approved_call(app: &str, request: &str, action: &Value) -> String {
    let asked = call_request(app, request, "approved", &call_body(action));
    format!(
        "{asked};
         INSERT INTO proxy_operations(operation,nonce,principal,generation,revision,envelope,digest,
             phase,changed,passkey_id,request_id,live_until,deployment)
             VALUES('{request}','{request}','launcher:id-{app}','g',1,'x','{}','approved',1,'key',
                 '{request}',{LATER},false)",
        "0".repeat(64)
    )
}

/// How a test ends what refuses a removal.
enum End {
    Sql(&'static str),
    /// The way out that the refusal names.
    Command([&'static str; 3]),
}

/// Each row of `cases` refuses the removal, with its words, until it is ended. A refusal says all
/// that stands in the way, so that of the next row tells that the one before it is over.
async fn refused_until(deployment: &Deployment, cases: Vec<(String, &str, End)>) {
    let mut before: Option<&str> = None;
    for (row, why, end) in cases {
        if before == Some(why) {
            // The next refusal could not tell the two apart.
            revision(&remove(deployment, &[]));
            before = None;
        }
        run_sql(deployment, row).await;
        let refused = remove(deployment, &["--commit"]);
        assert_refused(&refused, why);
        if let Some(before) = before {
            assert!(!said(&refused).contains(before), "{}", said(&refused));
        }
        before = Some(why);
        assert_eq!(deployment.pinned().await, deployment.pin);
        match end {
            End::Sql(sql) => run_sql(deployment, sql.to_owned()).await,
            End::Command(args) => {
                let way_out = format!("warden-server {}", args.join(" "));
                assert!(said(&refused).contains(&way_out), "{}", said(&refused));
                let ended = deployment.run(&args);
                assert!(ended.status.success(), "{}", said(&ended));
            }
        }
    }
    revision(&remove(deployment, &[]));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_still_names_it_refuses_the_removal() {
    let deployment = two_secrets().await;
    let asked = body(&json!({"kind": "api", "secret": "home-api"}));
    add_request(&deployment, "waiting", "pending", &asked).await;
    assert_refused(
        &remove(&deployment, &["--commit"]),
        "the request waiting waits",
    );
    run_sql(&deployment, "UPDATE requests SET expires_at = 1".to_owned()).await;
    revision(&remove(&deployment, &[]));

    let (envelope, expires) = envelope("home-api");
    let cases = vec![
        (
            native_request("controller", &envelope, expires),
            "a request of the native controller controller",
            End::Sql("UPDATE native_requests SET state = 'consumed'"),
        ),
        (
            limits("limited", &api_limit("home-api").to_string()),
            "the limits of the delegate limited",
            End::Sql("UPDATE delegates SET revoked = 1 WHERE name = 'limited'"),
        ),
        (
            "INSERT INTO agents(name,key_hash,created_at) VALUES('phone','p',1);
             INSERT INTO device_reads(agent,secret,url)
                 VALUES('phone','home-api','https://api.example.com/')"
                .to_owned(),
            "the device phone may read with \"home-api\"",
            End::Sql("UPDATE agents SET revoked_at = 1 WHERE name = 'phone'"),
        ),
        (
            "INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
                 VALUES('agent','f','p','org/repo','home-api','https://api.example.com')"
                .to_owned(),
            "a launcher row of the agent agent",
            End::Sql("DELETE FROM proxy_launcher_policy"),
        ),
        (
            [
                trusted_app("desk-app", "NULL"),
                may_ask("desk-app", &asks_for_home_api()),
            ]
            .join(";"),
            "the trusted app desk-app is enrolled to ask for calls with \"home-api\"",
            End::Sql("DELETE FROM proxy_launcher_policy"),
        ),
        (
            may_ask(
                "desk-app",
                r#"{"kind":"ssh","target":"home-api","user":"deploy"}"#,
            ),
            "the trusted app desk-app is enrolled to ask for calls with \"home-api\"",
            End::Sql("UPDATE trusted_apps SET removed_at = 1"),
        ),
    ];
    refused_until(&deployment, cases).await;
}

/// A launcher can name a service or an SSH target. Its app is enrolled for nothing here, so only
/// the call itself refuses.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_of_a_launcher_that_names_it_refuses_the_removal() {
    let deployment = two_secrets().await;
    run_sql(&deployment, trusted_app("desk-app", "NULL")).await;
    let cases = vec![
        (
            waiting_call("desk-app", "asked-api", &service_call("home-api")),
            "the request asked-api waits for an answer and names \"home-api\"",
            End::Sql("UPDATE requests SET expires_at = 1 WHERE id = 'asked-api'"),
        ),
        (
            waiting_call("desk-app", "asked-ssh", &command("home-api")),
            "the request asked-ssh waits for an answer and names \"home-api\"",
            End::Sql("UPDATE requests SET expires_at = 1 WHERE id = 'asked-ssh'"),
        ),
        (
            approved_call("desk-app", "allowed-api", &service_call("home-api")),
            "the call allowed-api of a trusted app is approved, was not sent and names \"home-api\"",
            End::Sql("UPDATE proxy_operations SET live_until = 1"),
        ),
        (
            approved_call("desk-app", "allowed-ssh", &command("home-api")),
            "the call allowed-ssh of a trusted app is approved, was not sent and names \"home-api\"",
            // It was sent, which spends the approval.
            End::Sql("UPDATE proxy_operations SET phase = 'consumed'"),
        ),
        (
            approved_call("desk-app", "garbled", &json!({"kind": "unknown"})),
            "the approved call garbled cannot be read",
            End::Sql(
                "UPDATE proxy_operations SET phase = 'revoked', stopped = true, ended_by = 'owner'",
            ),
        ),
    ];
    refused_until(&deployment, cases).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_that_cannot_be_read_refuses_the_removal() {
    let deployment = two_secrets().await;
    let cases = vec![
        (
            "INSERT INTO agents(name,key_hash,created_at) VALUES('gone','g',1);
             INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation)
                 VALUES('damaged','gone','r','[]',1,'paused',1);
             INSERT INTO automatic_rule_versions(rule_id,revision,scope,passkey_id,created_at)
                 VALUES('damaged',1,'{}','key',1)"
                .to_owned(),
            "the saved rule damaged cannot be read",
            // A rule of a revoked agent gives nothing again.
            End::Command(["agent", "revoke", "gone"]),
        ),
        // One that names the secret and has no ID to end it by.
        (
            format!(
                "INSERT INTO agents(name,key_hash,created_at) VALUES('lost','l',1);
                 INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation)
                     VALUES('nameless','lost','n','[]',1,'enabled',1);
                 INSERT INTO automatic_rule_versions(rule_id,revision,scope,passkey_id,created_at)
                     VALUES('nameless',1,'{}','key',1)",
                api_rule("home-api")
            ),
            "the saved rule nameless cannot be read",
            End::Command(["agent", "revoke", "lost"]),
        ),
        (
            format!(
                "INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,
                     status,created_at,expires_at)
                     VALUES('used','agent','f','d','{{}}','t','approved',1,{LATER});
                 INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
                     VALUES('broken','used','agent',60,1,{LATER},'{{}}')"
            ),
            "the grant broken cannot be read",
            End::Command(["agent", "revoke", "agent"]),
        ),
        (
            format!(
                "INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,
                     status,created_at,expires_at)
                     VALUES('garbled','agent','f','g','{{}}','g','pending',1,{LATER})"
            ),
            "the waiting request garbled cannot be read",
            End::Sql("UPDATE requests SET expires_at = 1"),
        ),
        (
            native_request("controller", "{}", LATER),
            "the request of a native controller n of controller cannot be read",
            End::Command(["delegate", "revoke", "controller"]),
        ),
        (
            limits("limited", "x"),
            "the limits of the delegate limited cannot be read",
            End::Sql("UPDATE delegates SET revoked = 1 WHERE name = 'limited'"),
        ),
        (
            [
                trusted_app("desk-app", "NULL"),
                may_ask("desk-app", r#"{"kind":"unknown"}"#),
            ]
            .join(";"),
            "the enrolment of the trusted app desk-app cannot be read",
            End::Sql("UPDATE trusted_apps SET removed_at = 1"),
        ),
    ];
    refused_until(&deployment, cases).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_is_of_the_approved_catalog_of_a_stopped_broker() {
    let mut deployment = two_secrets().await;
    let schema = deployment.setting.split_once(':').unwrap().0.to_owned();
    // The lock of a running broker, and the one that it writes with.
    for lock in [1, 0] {
        let mut broker = deployment.database.pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,$2))")
            .bind(&schema)
            .bind(lock)
            .execute(&mut *broker)
            .await
            .unwrap();
        let refused = deployment.run_with(
            &[(SHORT_LOCK_WAIT, "1")],
            &[
                "stage-catalog",
                "--remove",
                &deployment.pin,
                "--item",
                "api1",
                "--commit",
            ],
        );
        assert_refused(&refused, "stop it first");
        broker.rollback().await.unwrap();
    }

    let approved = deployment.pin.clone();
    let unknown = "0".repeat(64);
    let args = ["stage-catalog", "--remove", &unknown, "--item", "api1"];
    let other = deployment.run(&args);
    let why = "removal requires the configured catalog revision";
    assert!(!other.status.success() && said(&other).contains(why));
    deployment.pin = unknown;
    assert_refused(&remove(&deployment, &["--commit"]), "another revision");
    deployment.pin = approved;

    deployment
        .database
        .change("UPDATE broker_identity SET catalog = NULL")
        .await;
    let never = "start it once with this WARDEN_CATALOG_REVISION";
    assert_refused(&remove(&deployment, &["--commit"]), never);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_needs_every_migration() {
    let deployment = two_secrets().await;
    let earlier = "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
                   UPDATE broker_identity SET version = 12";
    run_sql(&deployment, earlier.to_owned()).await;
    assert_refused(&remove(&deployment, &["--commit"]), "0021");
    assert_eq!(deployment.pinned().await, deployment.pin);
}
