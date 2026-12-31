//! A database without 0018, which lets a trusted app be a launcher.

use sqlx::PgPool;

use super::{
    APP_LAUNCHES, BrokerLease, ENROLMENT, GIVING, LAUNCH_CALL_USES, LAUNCH_CALLS, LAUNCHER_RULES,
    LEFT_CALLS, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_CHILDREN, UNDO_DEVICES, undo_app_launches,
    undo_enrolment, undo_launch_call_uses, undo_launch_calls, undo_launcher_rules, undo_left_calls,
    with_database,
};
use crate::native::nomad::exchange::launch::Fixture;
use crate::native::nomad::exchange::launch::rules::{always, asked, call, proposal};

const UNDO_ENROLMENT: &str = concat!(
    undo_enrolment!(),
    "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 9; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 9)"
);

#[test]
fn without_0018_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_ENROLMENT]);
    for args in GIVING {
        server.names(args, "0018_launcher_enrolment.sql");
    }
    // What it would read is in the columns that 0018 adds.
    server.names(
        &["launcher", "show", "desk-app"],
        "0018_launcher_enrolment.sql",
    );
    server.succeeds(&["launcher", "from-delegate", "controller"]);
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(ENROLMENT);
    server.change(APP_LAUNCHES);
    server.change(LAUNCH_CALLS);
    server.change(LAUNCH_CALL_USES);
    server.change(LAUNCHER_RULES);
    server.change(LEFT_CALLS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0018_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(ENROLMENT, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(ENROLMENT, "lacks migration 0017");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_ENROLMENT]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(ENROLMENT, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, ENROLMENT, "put the state schema");
    }
    assert_eq!(server.count(version), 9);
    let added = "SELECT count(*) FROM pg_attribute WHERE attname = 'launcher_app'
                 AND attrelid = 'proxy_launcher_policy'::regclass AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0017 and one made with 0018 have the same.
#[test]
fn applying_0018_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_ENROLMENT]);
    assert_ne!(earlier.schema(), new);
    earlier.change(ENROLMENT);
    earlier.change(APP_LAUNCHES);
    earlier.change(LAUNCH_CALLS);
    earlier.change(LAUNCH_CALL_USES);
    earlier.change(LAUNCHER_RULES);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    for line in [
        "proxy_launcher_policy_launcher_app_fkey FOREIGN KEY",
        "proxy_launcher_policy_one_launcher CHECK",
        "CREATE UNIQUE INDEX proxy_launcher_policy_app ",
        "proxy_launcher_policy project text NO",
        "proxy_launcher_policy repository text NO",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
}

/// What `warden launch` stored, without the columns that 0018 adds.
async fn of_launches(pool: &PgPool) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT kind, line::text FROM (
             SELECT 'policy' AS kind,
                 to_jsonb(p) - ARRAY['launcher_app', 'repository_id', 'permission'] AS line
             FROM proxy_launcher_policy p
             UNION ALL SELECT 'launch', to_jsonb(l) FROM proxy_launches l
             UNION ALL SELECT 'operation', to_jsonb(o) FROM proxy_operations o
             UNION ALL SELECT 'request', to_jsonb(r) FROM requests r
             UNION ALL SELECT 'rule', to_jsonb(a) FROM automatic_rules a
             UNION ALL SELECT 'version', to_jsonb(v) FROM automatic_rule_versions v
         ) stored ORDER BY 1, 2",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn migration_0018_keeps_the_policies_and_rules_of_warden_launch() {
    let f = Fixture::new().await;
    let pool = f.broker.state().pool.clone();
    let list = proposal(&f, &call("GET", "/v1/jobs?namespace=build", ""));
    always(&f, "create", &list).await;
    // The broker needs what 0019 adds, so it runs only before and after.
    sqlx::raw_sql(UNDO_ENROLMENT).execute(&pool).await.unwrap();
    let before = of_launches(&pool).await;
    for kind in [
        "policy",
        "launch",
        "operation",
        "request",
        "rule",
        "version",
    ] {
        assert!(before.iter().any(|(has, _)| has == kind), "{kind}");
    }

    sqlx::raw_sql(ENROLMENT).execute(&pool).await.unwrap();
    assert_eq!(of_launches(&pool).await, before);
    sqlx::raw_sql(APP_LAUNCHES).execute(&pool).await.unwrap();
    sqlx::raw_sql(LAUNCH_CALLS).execute(&pool).await.unwrap();
    sqlx::raw_sql(LAUNCH_CALL_USES)
        .execute(&pool)
        .await
        .unwrap();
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
    assert_eq!(asked(&f, "create", &list).await, "approved");
}

/// A row is of an agent with its target, or of an app with one permission.
#[test]
fn a_row_has_one_launcher_and_what_that_one_needs() {
    let app = "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
               VALUES ('app', 'desk-app', 'key', 'SHA256:one', 1)";
    let server = Server::new(&[UNDO_ENROLMENT, app, ENROLMENT]);
    let limit = Some("proxy_launcher_policy_one_launcher".to_owned());
    with_database(&server.db(), async |pool| {
        let stored = async |of_agent: [bool; 4], app: Option<&str>, id: Option<i64>, may: bool| {
            let filled = |is_set: bool, value: &'static str| is_set.then_some(value);
            let [agent, fingerprint, target, origin] = of_agent;
            sqlx::query(
                "INSERT INTO proxy_launcher_policy
                     (project, repository, agent, fingerprint, target, origin, launcher_app,
                      repository_id, permission)
                 VALUES ('p', 'example/service', $1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(filled(agent, "bot"))
            .bind(filled(fingerprint, "SHA256:two"))
            .bind(filled(target, "cluster"))
            .bind(filled(origin, "https://cluster.example"))
            .bind(app)
            .bind(id)
            .bind(filled(may, "{}"))
            .execute(pool)
            .await
            .err()
            .map(|refused| {
                let refused = refused.into_database_error().unwrap();
                refused.constraint().unwrap().to_owned()
            })
        };
        let (none, all) = ([false; 4], [true; 4]);
        let app = Some("app");
        assert_eq!(stored(all, None, None, false).await, None, "an agent");
        assert_eq!(stored(none, app, Some(1), true).await, None, "an app");
        assert_eq!(stored(all, app, None, true).await, limit, "both");
        assert_eq!(stored(none, None, None, true).await, limit, "neither");
        for lacks in 0..4 {
            let mut some = all;
            some[lacks] = false;
            assert_eq!(stored(some, None, None, false).await, limit, "{lacks}");
            let mut one = none;
            one[lacks] = true;
            assert_eq!(stored(one, app, None, true).await, limit, "{lacks}");
        }
        assert_eq!(stored(all, None, Some(1), false).await, limit);
        assert_eq!(stored(all, None, None, true).await, limit);
        assert_eq!(stored(none, app, Some(1), false).await, limit);
        let twice = Some("proxy_launcher_policy_app".to_owned());
        assert_eq!(stored(none, app, Some(2), true).await, twice);
        let unknown = Some("proxy_launcher_policy_launcher_app_fkey".to_owned());
        assert_eq!(stored(none, Some("other"), None, true).await, unknown);
        let no_id = Some("proxy_launcher_policy_repository_id_check".to_owned());
        assert_eq!(stored(none, app, Some(0), true).await, no_id);
    });
}
