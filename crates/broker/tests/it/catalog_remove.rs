//! `stage-catalog --remove`, the real binary, on a deployment with approvals that are in force.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Output;

use serde_json::{Value, json};
use warden_broker::testkit::{another_rsa_key as rsa, audit_entries, break_audit_log};
use wiremock::matchers::path;
use wiremock::{Mock, ResponseTemplate};

use crate::common::pinned_deployment::{Deployment, SECRET, item, nomad, revision, said};

mod launcher;
mod refused;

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

fn relay_grant(target: &str) -> Value {
    json!({
        "kind": "relay", "target": target, "user": "deploy", "relay_host": "relay.example",
        "relay_port": 22, "relay_host_key": "k", "digest": "d",
    })
}

fn operation_rule(target: &str) -> Value {
    scope(&json!({"operation": {
        "target": target, "project": id('9'), "repository": "org/repo", "place": {},
        "permission": {"action": {"nomad": "list_jobs"}}, "logs": false,
        "destination": "0".repeat(64), "origin": "https://cluster.example:4646",
        "policy_revision": 1,
    }}))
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
    let keys = BTreeMap::from([
        ("agents", "name"),
        ("requests", "id"),
        ("grants", "id"),
        ("automatic_rules", "id"),
        ("automatic_rule_versions", "rule_id"),
        ("automatic_decisions", "request_id"),
        ("native_requests", "nonce"),
        ("proxy_operations", "operation"),
        ("delegate_limits", "delegate"),
        ("device_reads", "agent"),
        ("proxy_launcher_policy", "revision"),
    ]);
    let tables: Vec<_> = keys.keys().copied().collect();
    let rows = deployment.database.rows(&tables).await;
    rows.into_iter()
        .map(|(table, row)| {
            let key = &row[keys[table.as_str()]];
            let key = key.as_str().map_or_else(|| key.to_string(), str::to_owned);
            (format!("{table} {key}"), row.to_string())
        })
        .collect()
}

async fn count(deployment: &Deployment, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&deployment.database.pool)
        .await
        .unwrap()
}

/// What the removal of `home-api` ends, and what it leaves.
struct Saved {
    ended_rules: [String; 4],
    /// Those that name it.
    ended_grants: [String; 4],
    /// Ends with its rule.
    issued: String,
    kept: [String; 4],
}

/// Rules and grants for `home-api` and for what stays.
async fn approve_both(deployment: &Deployment) -> Saved {
    let [enabled, paused, other, github, calls, shell, called] =
        ['1', '2', '3', '4', '5', '6', '7'].map(id);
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
    for (rule, target) in [(&calls, "manager"), (&called, "home-api")] {
        let scope = operation_rule(target).to_string();
        add_rule(deployment, rule, "enabled", &scope).await;
    }
    // In another role: an SSH certificate grant does not name its target, and ends with its
    // rule.
    let ssh = scope(&json!({"exact": {
        "access": {"kind": "ssh", "target": "home-api", "user": "deploy", "public_key": "k"},
        "destination_digest": "d",
        "details": {"ssh": {"relay": false, "host": "h", "port": 22}},
    }}));
    add_rule(deployment, &shell, "needs_review", &ssh.to_string()).await;

    let [ruled, by_hand, unrelated, issued, later, relayed] =
        ['a', 'b', 'c', 'd', 'f', '0'].map(id);
    add_grant(deployment, &ruled, &api_grant("home-api")).await;
    decided_by(deployment, &ruled, &enabled).await;
    add_grant(deployment, &by_hand, &api_grant("home-api")).await;
    add_grant(deployment, &unrelated, &api_grant("lab-api")).await;
    add_grant(deployment, &later, &api_grant("home-api")).await;
    let starts = format!("UPDATE grants SET not_before = {LATER} - 60 WHERE id = '{later}'");
    run_sql(deployment, starts).await;
    add_grant(deployment, &relayed, &relay_grant("home-api")).await;
    let certified = json!({
        "kind": "ssh", "certificate": "c", "host": "h", "port": 22, "user": "deploy",
        "host_keys": [],
    });
    add_grant(deployment, &issued, &certified).await;
    decided_by(deployment, &issued, &shell).await;
    Saved {
        ended_rules: [enabled, paused, shell, called],
        ended_grants: [ruled, by_hand, later, relayed],
        issued,
        kept: [other, github, calls, unrelated],
    }
}

/// What may name a secret, and names only `lab-api`, or `home-api` where it gives nothing again.
async fn add_what_is_unrelated(deployment: &Deployment) {
    let asked = body(&json!({"kind": "api", "secret": "lab-api"}));
    add_request(deployment, "unrelated", "pending", &asked).await;
    let (envelope, expires) = refused::envelope("lab-api");
    let limit = refused::api_limit("lab-api").to_string();
    for row in [
        refused::native_request("controller", &envelope, expires),
        refused::limits("limited", &limit),
        "INSERT INTO device_reads(agent,secret,url)
             VALUES('agent','lab-api','https://api.example.com/');
         INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
             VALUES('agent','f','p','org/repo','lab-api','https://api.example.com')"
            .to_owned(),
        refused::trusted_app("desk-app", "NULL"),
        refused::may_ask(
            "desk-app",
            r#"{"kind":"api","service":"lab-api","method":"GET","prefix":"/"}"#,
        ),
        refused::may_ask("desk-app", r#"{"kind":"commit"}"#),
        refused::waiting_call("desk-app", "ask-1", &refused::service_call("lab-api")),
        refused::approved_call("desk-app", "ask-2", &refused::service_call("lab-api")),
        refused::waiting_call(
            "desk-app",
            "ask-3",
            // The path has the name of the secret, which is no entry there.
            &json!({"kind": "github", "method": "GET", "path": "/repos/org/repo/labels/home-api",
                    "right": "issues:read"}),
        ),
        refused::approved_call("desk-app", "ask-4", &json!({"kind": "fetch"})),
        refused::waiting_call("desk-app", "ask-5", &json!({"kind": "push_refs"})),
        refused::approved_call(
            "desk-app",
            "ask-6",
            &json!({"kind": "push", "branch": "topic/home-api"}),
        ),
        refused::waiting_call("desk-app", "ask-7", &json!({"kind": "commit"})),
        refused::approved_call("desk-app", "ask-8", &json!({"kind": "commit"})),
        refused::trusted_app("old-app", "1"),
        refused::may_ask("old-app", &refused::asks_for_home_api()),
        refused::may_ask("old-app", "garbled"),
    ] {
        run_sql(deployment, row).await;
    }
}

/// Run as the schema owner, which is no superuser: it may write all that a removal writes, and
/// the audit log.
#[tokio::test(flavor = "multi_thread")]
async fn an_api_secret_goes_and_only_what_names_it_ends() {
    let mut deployment = two_secrets().await;
    let saved = approve_both(&deployment).await;
    add_what_is_unrelated(&deployment).await;
    deployment.give_to_an_owner().await;
    let [enabled, paused, shell, called] = &saved.ended_rules;
    let [ruled, by_hand, later, relayed] = &saved.ended_grants;
    let issued = &saved.issued;
    let before = approved(&deployment).await;
    let recorded = audit_entries(&deployment.database.pool).await.len();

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
        format!("ends the saved rule {called} of agent (enabled)"),
        format!("ends the grant {ruled} {until}"),
        format!("ends the grant {by_hand} {until}"),
        format!("ends the grant {later} {until}"),
        format!("ends the grant {relayed} {until}"),
        format!("ends the grant {issued} {until}"),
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
        .chain([issued])
        .flat_map(|grant| {
            let request = request_of(grant);
            [format!("grants {grant}"), format!("requests {request}")]
        })
        .chain(stopped.map(|rule| format!("automatic_rules {rule}")))
        .collect();
    assert_eq!(changed, ended, "{}", said(&committed));
    let deleted = "SELECT count(*) FROM automatic_rules WHERE state = 'deleted'";
    assert_eq!(count(&deployment, deleted).await, 4);
    assert_on_record(&deployment, &saved, recorded).await;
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

/// Every ending is on record after the first `recorded` entries, once and as what it was, and
/// each grant says what ended it.
async fn assert_on_record(deployment: &Deployment, saved: &Saved, recorded: usize) {
    let mut by: Vec<(String, String)> =
        sqlx::query_as("SELECT id, revoked_by FROM grants WHERE revoked_at IS NOT NULL")
            .fetch_all(&deployment.database.pool)
            .await
            .unwrap();
    by.sort();
    let named = saved.ended_grants.iter();
    let mut expected: Vec<_> = named
        .map(|grant| (grant.clone(), "catalog entry removed".to_owned()))
        .collect();
    let stopped = "automatic approval rule stopped".to_owned();
    expected.push((saved.issued.clone(), stopped));
    expected.sort();
    assert_eq!(by, expected);
    let waiting = "SELECT count(*) FROM unwritten_audit";
    assert_eq!(count(deployment, waiting).await, 0);
    let mut written: Vec<_> = audit_entries(&deployment.database.pool).await[recorded..]
        .iter()
        .map(|entry| entry["event"].to_string())
        .collect();
    written.sort();
    let revoked = expected.iter().map(|(grant, by)| {
        json!({"type": "grant_revoked", "grant_id": grant, "by": by}).to_string()
    });
    let mut events: Vec<_> = saved
        .ended_rules
        .iter()
        .map(|rule| {
            json!({
                "type": "automatic_rule_stopped", "rule_id": rule, "revision": 1,
                "deleted": true, "needs_review": false,
            })
            .to_string()
        })
        .chain(revoked)
        .collect();
    events.sort();
    assert_eq!(written, events);
}

/// Have Connect answer that the item `item` is gone, or archived.
async fn withdraw(deployment: &Deployment, item: &str, is_archived: bool) {
    let answer = if is_archived {
        let mut archived = deployment.items[item].clone();
        archived["state"] = json!("ARCHIVED");
        ResponseTemplate::new(200).set_body_json(archived)
    } else {
        ResponseTemplate::new(404)
    };
    Mock::given(path(format!("/v1/vaults/vault1/items/{item}")))
        .respond_with(answer)
        .with_priority(1)
        .mount(&deployment.server)
        .await;
}

/// A broker does not start while the item of a pinned entry is archived or deleted, so
/// removing that entry is the way out (warden-ripo.17).
#[tokio::test(flavor = "multi_thread")]
async fn an_archived_or_deleted_item_can_be_removed() {
    let mut deployment = two_secrets().await;
    for (secret, is_archived) in [("api1", false), ("api2", true)] {
        withdraw(&deployment, secret, is_archived).await;
        let broken = deployment.run(&["stage-catalog", "--verify", &deployment.pin]);
        assert!(!broken.status.success(), "{}", said(&broken));

        let removal = ["--remove", &deployment.pin, "--item", secret, "--commit"];
        let removed = deployment.run(&[&["stage-catalog"], &removal[..]].concat());
        assert!(said(&removed).contains("nothing that you approved names it"));
        deployment.pin = revision(&removed);
        let verified = deployment.run(&["stage-catalog", "--verify", &deployment.pin]);
        assert!(verified.status.success(), "{}", said(&verified));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_dead_secrets_go_together_and_not_one_alone() {
    let mut deployment = two_secrets().await;
    for (rule, secret) in [(id('1'), "home-api"), (id('2'), "lab-api")] {
        let scope = api_rule(secret).to_string();
        add_rule(&deployment, &rule, "enabled", &scope).await;
    }
    withdraw(&deployment, "api1", true).await;
    withdraw(&deployment, "api2", true).await;
    let unusable = "the catalog without the removed entries cannot be used";
    assert_refused(&remove(&deployment, &["--commit"]), unusable);
    assert_eq!(deployment.pinned().await, deployment.pin);

    let both = remove(&deployment, &["--item", "api2", "--commit"]);
    let text = said(&both);
    for part in [
        "removes the API secret \"home-api\"",
        "removes the API secret \"lab-api\"",
        "staged 3 catalog entries",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    deployment.pin = revision(&both);
    let rules = "SELECT count(*) FROM automatic_rules WHERE state <> 'deleted'";
    assert_eq!(count(&deployment, rules).await, 0);
    let verified = deployment.run(&["stage-catalog", "--verify", &deployment.pin]);
    assert!(verified.status.success(), "{}", said(&verified));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_stands_when_the_audit_log_takes_no_entry() {
    let deployment = two_secrets().await;
    let rule = api_rule("home-api").to_string();
    add_rule(&deployment, &id('1'), "enabled", &rule).await;
    break_audit_log(&deployment.database.pool).await;

    let output = remove(&deployment, &["--commit"]);
    let text = said(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("NOT in the audit log"), "{text}");
    assert!(text.contains("automatic_rule_stopped"), "{text}");
    let pinned = deployment.pinned().await;
    assert_ne!(pinned, deployment.pin);
    assert!(text.contains(&format!("revision {pinned}\n")), "{text}");
    let deleted = "SELECT count(*) FROM automatic_rules WHERE state = 'deleted'";
    assert_eq!(count(&deployment, deleted).await, 1);
    let waiting = "SELECT count(*) FROM unwritten_audit";
    assert_eq!(count(&deployment, waiting).await, 1);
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
