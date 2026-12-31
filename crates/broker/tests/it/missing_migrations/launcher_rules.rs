//! A database without 0022, which has the rules for the calls of trusted apps.

use sqlx::postgres::PgDatabaseError;

use super::{
    BrokerLease, GIVING, LAUNCHER_RULES, LEFT_CALLS, NOT_FIRST, REMOVE_PASSKEY, Server,
    UNDO_CHILDREN, UNDO_DEVICES, undo_launcher_rules, undo_left_calls, with_database,
};
use crate::native::nomad::exchange::launch::Fixture;
use crate::native::nomad::exchange::launch::rules::{always, asked, call, proposal};

const UNDO_LAUNCHER_RULES: &str = concat!(
    undo_launcher_rules!(),
    "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 13; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 13)"
);

#[test]
fn without_0022_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_LAUNCHER_RULES]);
    for args in GIVING {
        server.names(args, "0022_launcher_rules.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(LAUNCHER_RULES);
    server.change(LEFT_CALLS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0022_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(LAUNCHER_RULES, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(LAUNCHER_RULES, "lacks migration 0021");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_LAUNCHER_RULES]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(LAUNCHER_RULES, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, LAUNCHER_RULES, "put the state schema");
    }
    assert_eq!(server.count(version), 13);
    let added = "SELECT count(*) FROM pg_attribute WHERE attname IN ('launcher_app', 'agent_ref')
                 AND attrelid = 'automatic_rules'::regclass AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0021 and one made with 0022 have the same.
#[test]
fn applying_0022_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_LAUNCHER_RULES]);
    let before = earlier.schema();
    assert_ne!(before, new);
    earlier.change(LAUNCHER_RULES);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    for line in [
        "automatic_rules launcher_app text YES",
        "automatic_rules agent_ref text YES",
        "automatic_rules_launcher_app_fkey FOREIGN KEY",
        "automatic_rules_agent_ref_fkey FOREIGN KEY",
        "CREATE INDEX automatic_rules_app ",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
    // The view keeps its columns, and has one more.
    let of_view = "current_automatic_rules ";
    let columns = |schema: &[String]| -> Vec<String> {
        let lines = schema.iter().filter(|line| {
            line.starts_with(of_view) && (line.ends_with(" YES") || line.ends_with(" NO"))
        });
        lines.cloned().collect()
    };
    let mut kept = columns(&before);
    assert_eq!(kept.len(), 9, "{kept:#?}");
    kept.push(format!("{of_view}launcher_app text YES"));
    kept.sort();
    let mut has = columns(&new);
    has.sort();
    assert_eq!(has, kept);
}

/// The rule of an agent is read and approves its calls as before.
#[tokio::test]
async fn migration_0022_keeps_the_rules_of_agents() {
    let f = Fixture::new().await;
    let pool = f.broker.state().pool.clone();

    let list = proposal(&f, &call("GET", "/v1/jobs?namespace=build", ""));

    always(&f, "create", &list).await;
    sqlx::raw_sql(UNDO_LAUNCHER_RULES)
        .execute(&pool)
        .await
        .unwrap();
    let rules = "SELECT row_to_json(r)::text FROM (
                     SELECT id, agent, repository, extras, revision, state, generation, scope
                     FROM current_automatic_rules) r";
    let before: Vec<String> = sqlx::query_scalar(rules).fetch_all(&pool).await.unwrap();
    assert_eq!(before.len(), 1);

    sqlx::raw_sql(LAUNCHER_RULES).execute(&pool).await.unwrap();
    sqlx::raw_sql(super::CLOUDFLARE_TOKENS)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(LEFT_CALLS).execute(&pool).await.unwrap();
    sqlx::raw_sql(super::LAUNCH_ASKS)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(super::KEY_INDEX)
        .execute(&pool)
        .await
        .unwrap();
    let after: Vec<String> = sqlx::query_scalar(rules).fetch_all(&pool).await.unwrap();
    assert_eq!(after, before);
    let of_agent: bool = sqlx::query_scalar(
        "SELECT agent_ref = agent AND launcher_app IS NULL FROM automatic_rules",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(of_agent);
    assert_eq!(asked(&f, "create", &list).await, "approved");
}

/// A rule names an app or an agent, and never one as the other.
#[test]
fn a_rule_is_for_an_agent_or_for_an_app() {
    const APP: &str = "0123456789abcdef0123456789abcdef";
    let server = Server::new(&[
        "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
         VALUES ('0123456789abcdef0123456789abcdef', 'desk-app', 'key', 'print', 1)",
    ]);
    let of_app = format!("launcher:{APP}");
    with_database(&server.db(), async |pool| {
        for (agent, app, refused_by) in [
            ("bot", None, None),
            (of_app.as_str(), Some(APP), None),
            ("bot", Some(APP), Some("automatic_rules_of_app")),
            ("desk-app", None, Some("automatic_rules_agent_ref_fkey")),
            (
                of_app.as_str(),
                None,
                Some("automatic_rules_agent_ref_fkey"),
            ),
        ] {
            let saved = sqlx::query(
                "INSERT INTO automatic_rules (id, agent, launcher_app, repository, extras,
                                              revision, state, generation)
                 VALUES (gen_random_uuid()::text, $1, $2, '', gen_random_uuid()::text, 1,
                         'paused', 1)",
            )
            .bind(agent)
            .bind(app)
            .execute(pool)
            .await;
            let refused = saved.err().map(|e| e.into_database_error().unwrap());
            let refused = refused
                .as_ref()
                .and_then(|e| e.downcast_ref::<PgDatabaseError>().constraint());
            assert_eq!(refused, refused_by, "{agent} {app:?}");
        }
    });
}
