//! A database without 0019, which lets the ledger hold launches of trusted apps.

use sqlx::PgPool;

use super::{
    APP_LAUNCHES, BrokerLease, GIVING, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_CHILDREN,
    UNDO_DEVICES, undo_app_launches, with_database,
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
    server.succeeds(&["agent", "add", "other"]);
}

/// The calls of an agent end with it, also before 0019 is applied.
#[tokio::test]
async fn without_0019_revoking_an_agent_ends_its_calls() {
    let f = Fixture::new().await;
    let (_, url, _) = f.propose().await;
    f.approve(&url).await;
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
    let ended: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT phase, ended_by FROM proxy_operations")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(ended, [("revoked".into(), Some("agent revoked".into()))]);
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
    assert_eq!(earlier.schema(), new);
    for line in [
        "proxy_launches_launcher_app_fkey FOREIGN KEY",
        "proxy_launches_agent_ref_fkey FOREIGN KEY",
        "proxy_launches_kind CHECK",
        "CREATE UNIQUE INDEX proxy_launches_principal ",
        "CREATE INDEX proxy_launches_session ",
        "proxy_launches agent text NO",
        "proxy_launches principal text NO",
        "proxy_launches project text NO",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
}

/// Every launch, without the columns that 0019 adds.
async fn launches(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT (to_jsonb(l) - ARRAY['launcher_app', 'agent_ref', 'principal', 'provider',
                     'project_label', 'session_label', 'credential_hash'])::text
         FROM proxy_launches l ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The constraint that refused `stored`, if one did.
fn refused_by(stored: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> Option<String> {
    let refused = stored.err()?.into_database_error().unwrap();
    Some(refused.constraint().unwrap().to_owned())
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
    assert_eq!(launches(&pool).await, before);
    let names: (String, String, Option<String>) =
        sqlx::query_as("SELECT principal, agent_ref, launcher_app FROM proxy_launches")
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
    assert_eq!(refused.as_deref(), Some("proxy_launches_agent_ref_fkey"));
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
        // `has` says which of the target's five columns and of the app's four are set.
        let stored = async |app: Option<&str>, generation: &str, has: [bool; 9]| {
            let text = |at: usize, value: &'static str| has[at].then_some(value);
            let digest = has[8].then(|| format!("{generation:0>64}"));
            let row = sqlx::query(
                "INSERT INTO proxy_launches (agent, launcher_app, generation, session_id, project,
                     started, end_before, repository, target, goal, origin, revision, provider,
                     project_label, session_label, credential_hash)
                 VALUES ($1, $2, $3, 's', 'p', 1, 2, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(if app.is_some() { "desk-app" } else { "bot" })
            .bind(app)
            .bind(generation)
            .bind(text(0, "example/service"))
            .bind(text(1, "cluster"))
            .bind(text(2, "goal"))
            .bind(text(3, "https://cluster.example"))
            .bind(has[4].then_some(1_i64))
            .bind(text(5, "claude"))
            .bind(text(6, "service"))
            .bind(text(7, "fix the build"))
            .bind(digest);
            refused_by(row.execute(pool).await)
        };
        let of_agent = [true, true, true, true, true, false, false, false, false];
        let of_app = of_agent.map(|is_set| !is_set);
        assert_eq!(stored(None, "1", of_agent).await, None, "an agent");
        assert_eq!(stored(Some("old"), "2", of_app).await, None, "an app");
        assert_eq!(stored(Some("new"), "3", of_app).await, None, "its name");
        let kind = Some("proxy_launches_kind".to_owned());
        for at in 0..9 {
            let mut app = of_app;
            app[at] = !app[at];
            assert_eq!(stored(Some("new"), "4", app).await, kind, "{at}");
            let mut agent = of_agent;
            agent[at] = !agent[at];
            // An agent's launch may have a credential too.
            let expected = kind.clone().filter(|_| at != 8);
            assert_eq!(stored(None, "5", agent).await, expected, "{at}");
        }
        let unknown = Some("proxy_launches_launcher_app_fkey".to_owned());
        assert_eq!(stored(Some("other"), "6", of_app).await, unknown);
    });
    let named = "SELECT count(*) FROM proxy_launches WHERE CASE WHEN launcher_app IS NULL
                     THEN (principal, agent_ref) = ('agent:bot', 'bot')
                     ELSE principal = 'launcher:' || launcher_app AND agent_ref IS NULL END";
    assert_eq!(server.count(named), 4);
}
