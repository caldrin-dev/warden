//! A database without 0019, which lets the ledger hold launches of trusted apps.

use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, postgres::PgDatabaseError};
use warden_broker_proto::Id;

use super::{
    APP_LAUNCHES, BrokerLease, GIVING, LAUNCH_CALL_USES, LAUNCH_CALLS, LAUNCHER_RULES, LEFT_CALLS,
    NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_CHILDREN, UNDO_DEVICES, undo_app_launches,
    undo_launch_call_uses, undo_launch_calls, undo_launcher_rules, undo_left_calls, with_database,
};
use crate::native::nomad::exchange::launch::Fixture;

const UNDO_APP_LAUNCHES: &str = concat!(
    undo_app_launches!(),
    "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 10; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 10)"
);

#[test]
fn without_0019_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_APP_LAUNCHES]);
    for args in GIVING {
        server.names(args, "0019_app_launches.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(APP_LAUNCHES);
    server.change(LAUNCH_CALLS);
    server.change(LAUNCH_CALL_USES);
    server.change(LAUNCHER_RULES);
    server.change(LEFT_CALLS);
    server.succeeds(&["agent", "add", "other"]);
}

/// The calls of an agent end with it, also before 0019 is applied.
#[tokio::test]
async fn without_0019_revoking_an_agent_ends_its_calls() {
    let f = Fixture::new().await;
    let (_, url, _) = f.propose().await;
    f.approve(&url).await;
    let ended = revoked_without_0019(&f).await;
    assert_eq!(ended, [("revoked".into(), Some("agent revoked".into()))]);
}

/// So do the steps that its deployment has left, unless the lease of the launch ended them.
#[tokio::test]
async fn without_0019_revoking_an_agent_ends_its_deployment() {
    let live = ("revoked".to_owned(), Some("agent revoked".to_owned()));
    for (waited, expected) in [(899, live), (900, ("completed".to_owned(), None))] {
        let f = Fixture::new().await;
        let (_, url, _) = f.propose().await;
        f.approve(&url).await;
        let planned = "UPDATE proxy_operations SET phase = 'completed', http_status = 200,
                           deployment = true, live_until = live_until + 900";
        let pool = &f.broker.state().pool;
        sqlx::query(planned).execute(pool).await.unwrap();
        f.broker.clock.advance(waited);
        assert_eq!(revoked_without_0019(&f).await, [expected], "{waited}");
    }
}

/// Before 0019 no app has a launch, and removing one or its role needs no migration.
#[test]
fn without_0019_an_app_and_its_role_are_removed() {
    let apps = "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body,
                    approval_token_hash, status, created_at, expires_at)
                VALUES ('ask-1', 'bot', 'fp', 'ask-1', '{}', 'ask-1', 'approved', 1, 2);
                INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
                VALUES ('0123456789abcdef0123456789abcdef', 'desk-app', 'key', 'SHA256:one', 1);
                INSERT INTO trusted_app_roles (request_id, app_id, role, passkey_id, approved_at,
                                               ends_at)
                VALUES ('ask-1', '0123456789abcdef0123456789abcdef', 'launcher', 'p', 1,
                        99999999999)";
    for undo in [UNDO_APP_LAUNCHES, UNDO_DEVICES, UNDO_CHILDREN] {
        let server = Server::new(&[apps, undo]);
        server.succeeds(&["app", "remove", "desk-app", "--role", "launcher"]);
        server.succeeds(&["app", "remove", "desk-app"]);
        let left = "SELECT count(*) FROM trusted_apps WHERE removed_at IS NULL";
        assert_eq!(server.count(left), 0);
        assert_eq!(server.logged("trusted_app_removed"), 2);
    }
}

/// Undo 0019, then revoke the agent of `f`. Returns the phase of each of its calls and what ended
/// it.
async fn revoked_without_0019(f: &Fixture) -> Vec<(String, Option<String>)> {
    let pool = f.broker.state().pool.clone();
    sqlx::raw_sql(UNDO_APP_LAUNCHES)
        .execute(&pool)
        .await
        .unwrap();
    let agent = "launcher".parse().unwrap();
    let now = warden_broker::requests::Clock::now(&*f.broker.clock);
    warden_broker::requests::revoke_agent(&pool, &agent, now)
        .await
        .unwrap();
    sqlx::query_as("SELECT phase, ended_by FROM proxy_operations")
        .fetch_all(&pool)
        .await
        .unwrap()
}

#[test]
fn the_database_refuses_0019_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(APP_LAUNCHES, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(APP_LAUNCHES, "lacks migration 0018");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_APP_LAUNCHES]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(APP_LAUNCHES, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, APP_LAUNCHES, "put the state schema");
    }
    assert_eq!(server.count(version), 10);
    let added = "SELECT count(*) FROM pg_attribute WHERE attname = 'launcher_app'
                 AND attrelid = 'proxy_launches'::regclass AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0018 and one made with 0019 have the same.
#[test]
fn applying_0019_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_APP_LAUNCHES]);
    assert_ne!(earlier.schema(), new);
    earlier.change(APP_LAUNCHES);
    earlier.change(LAUNCH_CALLS);
    earlier.change(LAUNCH_CALL_USES);
    earlier.change(LAUNCHER_RULES);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    for line in [
        "proxy_launches_launcher_app_fkey FOREIGN KEY",
        "proxy_launches_agent_fkey FOREIGN KEY",
        "proxy_launches_kind CHECK",
        "proxy_launches_pkey PRIMARY KEY (principal, generation)",
        "proxy_launches_of_agent UNIQUE (agent, generation)",
        "CREATE INDEX proxy_launches_lease ",
        "CREATE INDEX proxy_launches_started ",
        "CREATE INDEX proxy_launches_session ",
        "proxy_launches agent text YES",
        "proxy_launches principal text NO",
        "proxy_launches project text NO",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
}

/// Every launch, without the columns that 0019 adds.
async fn launches(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT (to_jsonb(l) - ARRAY['launcher_app', 'principal', 'provider', 'project_label',
                     'session_label', 'credential_hash', 'is_open'])::text
         FROM proxy_launches l ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The constraint that refused `stored`, if one did, or the column that may not be null.
fn refused_by(stored: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> Option<String> {
    let refused = stored.err()?.into_database_error().unwrap();
    let refused = refused.downcast_ref::<PgDatabaseError>();
    let by = refused.constraint().or(refused.column());
    Some(by.unwrap().to_owned())
}

#[tokio::test]
async fn migration_0019_keeps_launches_and_their_agents() {
    let f = Fixture::new().await;
    let pool = f.broker.state().pool.clone();
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    sqlx::raw_sql(UNDO_APP_LAUNCHES)
        .execute(&pool)
        .await
        .unwrap();
    let before = launches(&pool).await;
    assert_eq!(before.len(), 1);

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
    assert_eq!(launches(&pool).await, before);
    let names: (String, String, Option<String>) =
        sqlx::query_as("SELECT principal, agent, launcher_app FROM proxy_launches")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(names, ("agent:launcher".into(), "launcher".into(), None));
    // The launch goes on.
    assert_eq!(f.status(&reference).await, "approved");
    f.renew().await;

    let unknown = sqlx::query(
        "INSERT INTO proxy_launches (agent, generation, session_id, project, repository, target,
                                     goal, revision, origin, started, end_before)
         VALUES ('nobody', 'g', 's', 'p', 'example/service', 'cluster', 'goal', 1, 'o', 1, 2)",
    );
    let refused = refused_by(unknown.execute(&pool).await);
    assert_eq!(refused.as_deref(), Some("proxy_launches_agent_fkey"));
}

/// A row is of an agent with its target, or of an app with what it says of its session.
#[test]
fn a_launch_is_of_an_agent_or_of_an_app() {
    let apps = "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at,
                                          removed_at)
                VALUES ('old', 'desk-app', 'key', 'SHA256:one', 1, 2),
                       ('new', 'desk-app', 'key', 'SHA256:two', 1, NULL)";
    let server = Server::new(&[UNDO_APP_LAUNCHES, apps, APP_LAUNCHES]);
    with_database(&server.db(), async |pool| {
        // `has` says which of an agent's six columns and of the app's five are set.
        let stored = async |app: Option<&str>, generation: &str, has: [bool; 11]| {
            let text = |at: usize, value: &'static str| has[at].then_some(value);
            let digest = has[9].then(|| hex::encode(Sha256::digest(Id::random().as_str())));
            let row = sqlx::query(
                "INSERT INTO proxy_launches (agent, launcher_app, generation, session_id, project,
                     started, end_before, repository, target, goal, origin, revision, provider,
                     project_label, session_label, credential_hash, is_open)
                 VALUES ($1, $2, $3, 's', 'p', 1, 2, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            )
            .bind(text(0, "bot"))
            .bind(app)
            .bind(generation)
            .bind(text(1, "example/service"))
            .bind(text(2, "cluster"))
            .bind(text(3, "goal"))
            .bind(text(4, "https://cluster.example"))
            .bind(has[5].then_some(1_i64))
            .bind(text(6, "claude"))
            .bind(text(7, "service"))
            .bind(text(8, "fix the build"))
            .bind(digest)
            .bind(has[10].then_some(true));
            refused_by(row.execute(pool).await)
        };
        let of_agent = std::array::from_fn(|at| at < 6);
        let of_app = of_agent.map(|is_set| !is_set);
        // One generation for an agent and for two apps of one name.
        for who in [None, Some("old"), Some("new")] {
            let has = if who.is_none() { of_agent } else { of_app };
            assert_eq!(stored(who, "1", has).await, None, "{who:?}");
            let again = stored(who, "1", has).await;
            assert_eq!(again.as_deref(), Some("proxy_launches_pkey"), "{who:?}");
        }
        for at in 0..11 {
            for (who, mut has) in [(Some("new"), of_app), (None, of_agent)] {
                has[at] = !has[at];
                let refused = stored(who, "2", has).await;
                // Without an agent and an app nothing says whose it is.
                let is_nobodys = who.is_none() && at == 0;
                let by = if is_nobodys {
                    "principal"
                } else {
                    "proxy_launches_kind"
                };
                assert_eq!(refused.as_deref(), Some(by), "{who:?} {at}");
            }
        }
        let unknown = Some("proxy_launches_launcher_app_fkey".to_owned());
        assert_eq!(stored(Some("other"), "3", of_app).await, unknown);
    });
    let named = "SELECT count(*) FROM proxy_launches WHERE principal = CASE
                     WHEN launcher_app IS NULL THEN 'agent:bot' ELSE 'launcher:' || launcher_app END";
    assert_eq!(server.count(named), 3);
    assert_eq!(server.count("SELECT count(*) FROM proxy_launches"), 3);
}
