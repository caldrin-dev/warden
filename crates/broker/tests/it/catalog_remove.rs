//! `stage-catalog --remove`, the real binary, on a deployment with approvals that are in force.

use std::collections::BTreeSet;
use std::process::Output;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use wiremock::matchers::path;
use wiremock::{Mock, ResponseTemplate};

use crate::common::pinned_deployment::{Deployment, SECRET, item, nomad, revision, rsa, said};

/// 2100-01-01 00:00:00 UTC.
const LATER: i64 = 4_102_444_800;
const PROJECT: &str = "00000000-0000-4000-8000-000000000001";

/// An ID of 32 times `digit`.
fn id(digit: char) -> String {
    digit.to_string().repeat(32)
}

/// A [`Deployment`] whose catalog also holds the API secret `lab-api` (item `api2`).
async fn two_secrets() -> Deployment {
    let fields = [("f2", "credential", SECRET)];
    let lab = item("api2", "warden:api-secret", "lab-api", &fields);
    let deployment = Deployment::with(&[lab]).await;
    deployment
        .database
        .change("INSERT INTO agents(name,key_hash,created_at) VALUES('agent','h',1)")
        .await;
    deployment
}

async fn run_sql(deployment: &Deployment, sql: String) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&deployment.database.pool)
        .await
        .unwrap();
}

fn remove(deployment: &Deployment, more: &[&str]) -> Output {
    let args = [
        "stage-catalog",
        "--remove",
        &deployment.pin,
        "--item",
        "api1",
    ];
    deployment.run(&[&args[..], more].concat())
}

#[track_caller]
fn assert_refused(output: &Output, why: &str) {
    let text = said(output);
    assert!(!output.status.success() && text.contains(why), "{text}");
    let nothing = "catalog removal refused, nothing was changed";
    assert!(text.contains(nothing), "{text}");
}

fn api_grant(secret: &str) -> Value {
    json!({
        "kind": "api", "secret": secret, "origin": "https://api.example.com",
        "methods": ["GET"], "path_prefix": "/", "header": "Authorization", "digest": "d",
    })
}

fn scope(target: &Value) -> Value {
    json!({
        "agent": "agent", "key_fingerprint": "f", "target": target,
        "cap": "1h", "expires_at": null,
    })
}

fn api_rule(secret: &str) -> Value {
    let mut details = api_grant(secret);
    details.as_object_mut().unwrap().remove("kind");
    scope(&json!({"exact": {
        "access": {"kind": "api", "secret": secret},
        "destination_digest": "d",
        "details": {"api": details},
    }}))
}

async fn add_rule(deployment: &Deployment, rule: &str, state: &str, scope: &str) {
    run_sql(
        deployment,
        format!(
            "INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation)
                 VALUES('{rule}','agent','{rule}','[]',1,'{state}',1);
             INSERT INTO automatic_rule_versions(rule_id,revision,scope,passkey_id,created_at)
                 VALUES('{rule}',1,'{scope}','key',1)"
        ),
    )
    .await;
}

async fn add_request(deployment: &Deployment, request: &str, status: &str, body: &str) {
    run_sql(
        deployment,
        format!(
            "INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,
                 created_at,expires_at)
                 VALUES('{request}','agent','f','{request}','{body}','{request}','{status}',1,{LATER})"
        ),
    )
    .await;
}

fn body(access: &Value) -> String {
    json!({"goal": "test", "access": access, "window": "1h"}).to_string()
}

/// The request that the grant `grant` was approved for.
fn request_of(grant: &str) -> String {
    format!("e{}", &grant[1..])
}

/// A grant of `access`, with its approved request.
async fn add_grant(deployment: &Deployment, grant: &str, access: &Value) {
    let request = request_of(grant);
    let asked = json!({"kind": "api", "secret": "home-api"});
    add_request(deployment, &request, "approved", &body(&asked)).await;
    let view = json!({"grant_id": grant, "not_before": 1, "not_after": LATER, "access": access});
    run_sql(
        deployment,
        format!(
            "INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
                 VALUES('{grant}','{request}','agent',3600,1,{LATER},'{view}')"
        ),
    )
    .await;
}

async fn decided_by(deployment: &Deployment, grant: &str, rule: &str) {
    let request = request_of(grant);
    run_sql(
        deployment,
        format!(
            "INSERT INTO automatic_decisions(request_id,rule_id,revision,grant_id,reused)
                 VALUES('{request}','{rule}',1,'{grant}',0)"
        ),
    )
    .await;
}

/// Every row that says what is approved, as `table key` and the row.
async fn approved(deployment: &Deployment) -> BTreeSet<(String, String)> {
    let mut rows = BTreeSet::new();
    for (table, key) in [
        ("agents", "name"),
        ("requests", "id"),
        ("grants", "id"),
        ("automatic_rules", "id"),
        ("automatic_rule_versions", "rule_id"),
        ("automatic_decisions", "request_id"),
    ] {
        let sql = format!("SELECT t.{key}, to_jsonb(t)::text FROM {table} t");
        let found: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(&deployment.database.pool)
            .await
            .unwrap();
        rows.extend(
            found
                .into_iter()
                .map(|(key, row)| (format!("{table} {key}"), row)),
        );
    }
    rows
}

async fn count(deployment: &Deployment, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&deployment.database.pool)
        .await
        .unwrap()
}

/// What the removal of `home-api` ends, and what it leaves.
struct Saved {
    ended_rules: [String; 3],
    ended_grants: [String; 3],
    kept: [String; 4],
}

/// Rules and grants for `home-api` and for what stays.
async fn approve_both(deployment: &Deployment) -> Saved {
    let [enabled, paused, other, github, calls, shell] = ['1', '2', '3', '4', '5', '6'].map(id);
    for (rule, state, secret) in [
        (&enabled, "enabled", "home-api"),
        (&paused, "paused", "home-api"),
        (&other, "enabled", "lab-api"),
    ] {
        add_rule(deployment, rule, state, &api_rule(secret).to_string()).await;
    }
    let legacy = json!({
        "agent": "agent", "key_fingerprint": "f", "repository": {"name": "Org/Repo", "id": 1},
        "app_digest": "d", "permissions": "contents:read", "extras": null, "cap": "1h",
        "expires_at": null,
    });
    add_rule(deployment, &github, "enabled", &legacy.to_string()).await;
    let operation = scope(&json!({"operation": {
        "target": "manager", "project": id('9'), "repository": "org/repo", "place": {},
        "permission": {"action": {"nomad": "list_jobs"}}, "logs": false,
        "destination": "0".repeat(64), "origin": "https://cluster.example:4646",
        "policy_revision": 1,
    }}));
    add_rule(deployment, &calls, "enabled", &operation.to_string()).await;
    // In another role: an SSH certificate grant does not name its target, and ends with its
    // rule.
    let ssh = scope(&json!({"exact": {
        "access": {"kind": "ssh", "target": "home-api", "user": "deploy", "public_key": "k"},
        "destination_digest": "d",
        "details": {"ssh": {"relay": false, "host": "h", "port": 22}},
    }}));
    add_rule(deployment, &shell, "needs_review", &ssh.to_string()).await;

    let [ruled, by_hand, unrelated, certificate] = ['a', 'b', 'c', 'd'].map(id);
    add_grant(deployment, &ruled, &api_grant("home-api")).await;
    decided_by(deployment, &ruled, &enabled).await;
    add_grant(deployment, &by_hand, &api_grant("home-api")).await;
    add_grant(deployment, &unrelated, &api_grant("lab-api")).await;
    let certified = json!({
        "kind": "ssh", "certificate": "c", "host": "h", "port": 22, "user": "deploy",
        "host_keys": [],
    });
    add_grant(deployment, &certificate, &certified).await;
    decided_by(deployment, &certificate, &shell).await;
    Saved {
        ended_rules: [enabled, paused, shell],
        ended_grants: [ruled, by_hand, certificate],
        kept: [other, github, calls, unrelated],
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_api_secret_goes_and_only_what_names_it_ends() {
    let mut deployment = two_secrets().await;
    let saved = approve_both(&deployment).await;
    let [enabled, paused, shell] = &saved.ended_rules;
    let [ruled, by_hand, certificate] = &saved.ended_grants;
    let before = approved(&deployment).await;
    let recorded = count(&deployment, "SELECT count(*) FROM audit_entries").await;

    let preview = remove(&deployment, &[]);
    let next = revision(&preview);
    let text = said(&preview);
    let until = "of agent, which lasts until 2100-01-01 00:00:00 UTC";
    for part in [
        "removes the API secret \"home-api\"\n  1Password item: api1, in vault vault1\n".to_owned(),
        "\n  origin: https://api.example.com\n".to_owned(),
        "\n  credential: the value of field f1\n".to_owned(),
        format!("ends the saved rule {enabled} of agent (enabled)"),
        format!("ends the saved rule {paused} of agent (paused)"),
        format!("ends the saved rule {shell} of agent (needs review)"),
        format!("ends the grant {ruled} {until}"),
        format!("ends the grant {by_hand} {until}"),
        format!("ends the grant {certificate} {until}"),
        "rolled back 4 catalog entries".to_owned(),
    ] {
        assert!(text.contains(&part), "{part}: {text}");
    }
    for kept in &saved.kept {
        assert!(!text.contains(kept.as_str()), "{text}");
    }
    assert_eq!(deployment.pinned().await, deployment.pin);
    assert_eq!(approved(&deployment).await, before);
    let waiting = "SELECT count(*) FROM unwritten_audit";
    assert_eq!(count(&deployment, waiting).await, 0);

    let committed = remove(&deployment, &["--commit"]);
    assert_eq!(revision(&committed), next);
    assert_eq!(deployment.pinned().await, next);
    let after = approved(&deployment).await;
    assert_eq!(after.len(), before.len());
    let changed: BTreeSet<_> = before
        .difference(&after)
        .map(|(key, _)| key.clone())
        .collect();
    let stopped = saved.ended_rules.iter();
    let ended: BTreeSet<_> = saved
        .ended_grants
        .iter()
        .flat_map(|grant| {
            let request = request_of(grant);
            [format!("grants {grant}"), format!("requests {request}")]
        })
        .chain(stopped.map(|rule| format!("automatic_rules {rule}")))
        .collect();
    assert_eq!(changed, ended, "{}", said(&committed));
    let deleted = "SELECT count(*) FROM automatic_rules WHERE state = 'deleted'";
    assert_eq!(count(&deployment, deleted).await, 3);
    let revoked = "SELECT count(*) FROM grants WHERE revoked_at IS NOT NULL";
    assert_eq!(count(&deployment, revoked).await, 3);
    // Every ending is on record.
    assert_eq!(count(&deployment, waiting).await, 0);
    let written = count(&deployment, "SELECT count(*) FROM audit_entries").await;
    assert!(written >= recorded + 6, "{recorded} {written}");
    let ledger: (String, String, Vec<String>) = sqlx::query_as(
        "SELECT previous, revision, changed FROM warden_catalog.changes ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&deployment.database.pool)
    .await
    .unwrap();
    let ids = vec!["api1".to_owned()];
    assert_eq!(ledger, (deployment.pin.clone(), next.clone(), ids));
    deployment.pin = next;
    let verified = deployment.run(&["stage-catalog", "--verify", &deployment.pin]);
    assert!(verified.status.success(), "{}", said(&verified));
}

/// A broker does not start while the item of a pinned entry is archived or deleted, so
/// removing that entry is the way out (warden-ripo.17).
#[tokio::test(flavor = "multi_thread")]
async fn an_archived_or_deleted_item_can_be_removed() {
    for is_archived in [false, true] {
        let mut deployment = two_secrets().await;
        let answer = if is_archived {
            let mut archived = deployment.items["api1"].clone();
            archived["state"] = json!("ARCHIVED");
            ResponseTemplate::new(200).set_body_json(archived)
        } else {
            ResponseTemplate::new(404)
        };
        Mock::given(path("/v1/vaults/vault1/items/api1"))
            .respond_with(answer)
            .with_priority(1)
            .mount(&deployment.server)
            .await;
        let broken = deployment.run(&["stage-catalog", "--verify", &deployment.pin]);
        assert!(!broken.status.success(), "{}", said(&broken));

        let removed = remove(&deployment, &["--commit"]);
        assert!(said(&removed).contains("nothing that you approved names it"));
        deployment.pin = revision(&removed);
        let verified = deployment.run(&["stage-catalog", "--verify", &deployment.pin]);
        assert!(verified.status.success(), "{}", said(&verified));
    }
}

/// An envelope of a native controller, for a call with the secret `home-api`.
fn envelope() -> (String, i64) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let issued = i64::try_from(now.as_secs()).unwrap() - 10;
    let uuid = |last: u8| format!("00000000-0000-4000-8000-00000000000{last}");
    let envelope = json!({
        "version": 1, "session": uuid(2), "generation": uuid(3), "provider": "claude",
        "project": PROJECT, "nonce": uuid(4), "issued": issued, "expires": issued + 300,
        "repository": "org/repo",
        "action": {"kind": "api", "secret": "home-api", "method": "GET", "path": "/x"},
        "digest": "0".repeat(64),
    });
    (envelope.to_string(), issued + 300)
}

fn native_request(delegate: &str, envelope: &str, expires: i64) -> String {
    format!(
        "INSERT INTO delegates(name,digest,created) VALUES('{delegate}','{delegate}',1);
         INSERT INTO native_requests(delegate,nonce,generation,revision,envelope,fingerprint,
             destination,created,expires,state,changed)
             VALUES('{delegate}','n','g',1,'{envelope}','f','d',1,{expires},'approved',1)"
    )
}

fn limits(delegate: &str, policy: &str) -> String {
    format!(
        "INSERT INTO delegates(name,digest,created) VALUES('{delegate}','{delegate}',1);
         INSERT INTO delegate_limits(delegate,policy,revision) VALUES('{delegate}','{policy}',1)"
    )
}

/// Each row of `cases` refuses the removal, with its words, until the statement that follows
/// has ended what it gives.
async fn refused_until(deployment: &Deployment, cases: Vec<(String, &str, &str)>) {
    for (row, why, end) in cases {
        run_sql(deployment, row).await;
        assert_refused(&remove(deployment, &["--commit"]), why);
        assert_eq!(deployment.pinned().await, deployment.pin);
        run_sql(deployment, end.to_owned()).await;
        revision(&remove(deployment, &[]));
    }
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

    let (envelope, expires) = envelope();
    let limit = json!([{
        "project": PROJECT, "repository": "org/repo",
        "permission": {"kind": "api", "secret": "home-api", "method": "GET", "prefix": "/"},
    }]);
    let cases = vec![
        (
            native_request("controller", &envelope, expires),
            "a request of the native controller controller",
            "UPDATE native_requests SET state = 'consumed'",
        ),
        (
            limits("limited", &limit.to_string()),
            "the limits of the delegate limited",
            "UPDATE delegates SET revoked = 1 WHERE name = 'limited'",
        ),
        (
            "INSERT INTO agents(name,key_hash,created_at) VALUES('phone','p',1);
             INSERT INTO device_reads(agent,secret,url)
                 VALUES('phone','home-api','https://api.example.com/')"
                .to_owned(),
            "the device phone may read with \"home-api\"",
            "UPDATE agents SET revoked_at = 1 WHERE name = 'phone'",
        ),
        (
            "INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
                 VALUES('agent','f','p','org/repo','home-api','https://api.example.com')"
                .to_owned(),
            "a launcher row of the agent agent",
            "DELETE FROM proxy_launcher_policy",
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
            "UPDATE agents SET revoked_at = 1 WHERE name = 'gone'",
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
            "UPDATE grants SET not_after = 1",
        ),
        (
            format!(
                "INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,
                     status,created_at,expires_at)
                     VALUES('garbled','agent','f','g','{{}}','g','pending',1,{LATER})"
            ),
            "the waiting request garbled cannot be read",
            "UPDATE requests SET expires_at = 1",
        ),
        (
            native_request("controller", "{}", LATER),
            "the request of a native controller n of controller cannot be read",
            "UPDATE native_requests SET state = 'consumed'",
        ),
        (
            limits("limited", "x"),
            "the limits of the delegate limited cannot be read",
            "UPDATE delegates SET revoked = 1 WHERE name = 'limited'",
        ),
    ];
    refused_until(&deployment, cases).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_later_entry_with_the_name_gives_nothing_old() {
    let mut deployment = two_secrets().await;
    let (rule, grant) = (id('1'), id('a'));
    add_rule(
        &deployment,
        &rule,
        "enabled",
        &api_rule("home-api").to_string(),
    )
    .await;
    add_grant(&deployment, &grant, &api_grant("home-api")).await;
    deployment.pin = revision(&remove(&deployment, &["--commit"]));
    deployment.document["entries"]
        .as_object_mut()
        .unwrap()
        .remove("api1");

    let mut cluster = nomad("nomad2", "home-api", &rsa());
    // A field ID cannot hold the hyphen of the name, which `nomad` puts in it.
    cluster["fields"][5]["id"] = json!("tls2");
    cluster["fields"][6]["id"] = json!("jwt2");
    deployment.hold(&cluster).await;
    let added = deployment.extend(&[&cluster], &["--commit"]);
    assert_eq!(deployment.pinned().await, revision(&added));
    let rules = "SELECT count(*) FROM automatic_rules WHERE state <> 'deleted'";
    assert_eq!(count(&deployment, rules).await, 0);
    let grants = "SELECT count(*) FROM grants WHERE revoked_at IS NULL";
    assert_eq!(count(&deployment, grants).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_is_of_the_approved_catalog_of_a_stopped_broker() {
    let mut deployment = two_secrets().await;
    let schema = deployment.setting.split_once(':').unwrap().0.to_owned();
    let mut broker = deployment.database.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,1))")
        .bind(schema)
        .execute(&mut *broker)
        .await
        .unwrap();
    assert_refused(&remove(&deployment, &["--commit"]), "stop it first");
    broker.rollback().await.unwrap();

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
