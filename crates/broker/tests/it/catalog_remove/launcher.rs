//! The saved rules for the calls of a trusted app end with the entry that they name, as those of
//! agents do.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use warden_broker::testkit::audit_entries;

use super::{Deployment, assert_refused, id, remove, revision, run_sql, said, two_secrets};

/// A trusted app with the ID of 32 times `digit`, removed at `removed` unless that is `NULL`.
fn app(name: &str, digit: char, removed: &str) -> String {
    format!(
        "INSERT INTO trusted_apps(id,name,public_key,key_fingerprint,created_at,removed_at)
             VALUES('{}','{name}','key','{name}',1,{removed})",
        id(digit)
    )
}

/// The scope of a rule that lets the app do `permission` in all its sessions.
fn rule_for(permission: &Value) -> String {
    let scope = json!({
        "agent": "desk-app", "key_fingerprint": "desk-app", "cap": "15m", "expires_at": null,
        "target": {"call": {
            "app": id('9'), "reach": {"scope": "all_sessions"}, "permission": permission,
            "destination": "0".repeat(64), "enrolled_to": 1,
        }},
    });
    scope.to_string()
}

/// The rule `rule` of the app with the ID of 32 times `digit`.
async fn add_rule(deployment: &Deployment, (rule, digit): (&str, char), state: &str, scope: &str) {
    let app = id(digit);
    let sql = format!(
        "INSERT INTO automatic_rules(id,agent,launcher_app,repository,extras,revision,state,
             generation) VALUES('{rule}','launcher:{app}','{app}','{rule}','[]',1,'{state}',1);
         INSERT INTO automatic_rule_versions(rule_id,revision,scope,passkey_id,created_at)
             VALUES('{rule}',1,'{scope}','key',1)"
    );
    run_sql(deployment, sql).await;
}

async fn states(deployment: &Deployment) -> BTreeMap<String, String> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT id, state FROM automatic_rules")
        .fetch_all(&deployment.database.pool)
        .await
        .unwrap();
    rows.into_iter().collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rule_of_a_launcher_ends_with_the_entry_that_it_names() {
    let deployment = two_secrets().await;
    run_sql(&deployment, app("desk-app", '9', "NULL")).await;
    let reads = |service: &str| json!({"kind": "api", "service": service, "method": "GET", "path": "/v1/status"});
    let ending = [
        ('1', "enabled", "enabled", reads("home-api")),
        ('2', "paused", "paused", reads("home-api")),
        (
            '3',
            "needs_review",
            "needs review",
            json!({"kind": "ssh", "target": "home-api", "user": "deploy"}),
        ),
    ];
    // The path, the prefix and the user have the name of the entry, which is none there.
    let staying = [
        json!({"kind": "api", "service": "lab-api", "method": "GET", "path": "/home-api"}),
        json!({"kind": "ssh", "target": "lab-api", "user": "home-api"}),
        json!({"kind": "github", "rights": "issues:write"}),
        json!({"kind": "fetch"}),
        json!({"kind": "push", "prefixes": ["home-api/"]}),
        json!({"kind": "commit"}),
    ];
    let mut expected = BTreeMap::new();
    for (digit, state, _, permission) in &ending {
        let rule = id(*digit);
        add_rule(&deployment, (&rule, '9'), state, &rule_for(permission)).await;
        expected.insert(rule, "deleted".to_owned());
    }
    for (digit, permission) in "abcdef".chars().zip(&staying) {
        let rule = id(digit);
        add_rule(&deployment, (&rule, '9'), "enabled", &rule_for(permission)).await;
        expected.insert(rule, "enabled".to_owned());
    }
    let recorded = audit_entries(&deployment.database.pool).await.len();
    let before = states(&deployment).await;

    let text = said(&remove(&deployment, &[]));
    for (digit, _, state, _) in &ending {
        let line = format!("ends the saved rule {} of desk-app ({state})", id(*digit));
        assert!(text.contains(&line), "{line}: {text}");
    }
    assert_eq!(text.matches("ends the saved rule").count(), 3, "{text}");
    assert_eq!(states(&deployment).await, before);

    revision(&remove(&deployment, &["--commit"]));
    assert_eq!(states(&deployment).await, expected);
    let entries = audit_entries(&deployment.database.pool).await;
    let mut written: Vec<_> = entries[recorded..]
        .iter()
        .map(|entry| entry["event"].to_string())
        .collect();
    written.sort();
    let stopped = ending.iter().map(|(digit, ..)| {
        let event = json!({
            "type": "automatic_rule_stopped", "rule_id": id(*digit), "revision": 1,
            "deleted": true, "needs_review": false,
        });
        event.to_string()
    });
    assert_eq!(written, stopped.collect::<Vec<_>>());
}

/// It can name the entry. No command ends it while the broker is stopped, so the refusal names the
/// page that does.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_rule_of_a_launcher_refuses_the_removal() {
    let deployment = two_secrets().await;
    run_sql(&deployment, app("desk-app", '9', "NULL")).await;
    // Those of a removed app give nothing again.
    run_sql(&deployment, app("old-app", '8', "1")).await;
    add_rule(&deployment, ("gone", '8'), "enabled", "{}").await;
    revision(&remove(&deployment, &[]));

    add_rule(&deployment, ("damaged", '9'), "paused", "{}").await;
    let refused = remove(&deployment, &["--commit"]);
    let why = "the saved rule damaged cannot be read, so it is not known whether it names \
               \"home-api\". Remove the rule on the Automatic approvals page while the broker runs";
    assert_refused(&refused, why);
    assert_eq!(deployment.pinned().await, deployment.pin);

    let removed = "UPDATE automatic_rules SET state = 'deleted' WHERE id = 'damaged'";
    run_sql(&deployment, removed.to_owned()).await;
    revision(&remove(&deployment, &["--commit"]));
}
