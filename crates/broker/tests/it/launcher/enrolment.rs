//! What a launcher may ask for, as the operator enrols it.

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use ssh_key::Algorithm;
use warden_broker::launcher::configure;
use warden_broker::requests::{Clock as _, StoredEntries, remove_app};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    TestBroker, TestResponse, TrustedAppKey, audit_events, hold_write_lock,
};
use warden_broker_proto::{AppName, AppRole, Id};

use super::{AGENT, StatusCode, trust, with_launcher};

mod shown;

const PROJECT: &str = "33333333333333333333333333333333";
const REPOSITORY: &str = "example/service";

/// A permission of GitHub in [`PROJECT`], for the repository [`REPOSITORY`] with the ID 1001.
fn of_github(permission: &Value) -> Value {
    json!({"project":PROJECT,"repository":REPOSITORY,"repository_id":1001,"permission":permission})
}

/// Any other permission in [`PROJECT`].
fn elsewhere(permission: &Value) -> Value {
    json!({"project":PROJECT,"repository":REPOSITORY,"permission":permission})
}

fn fetch() -> Value {
    of_github(&json!({"kind":"fetch"}))
}

/// `entry` with `field` set to `value`.
fn with(mut entry: Value, field: &str, value: Value) -> Value {
    entry[field] = value;
    entry
}

/// Returns the audit entries left waiting in the database.
async fn enrol(broker: &TestBroker, app: &str, input: &[u8]) -> anyhow::Result<StoredEntries> {
    let state = broker.state();
    let app: AppName = app.parse().unwrap();
    configure(&state.pool, &state.audit, &app, input, &*broker.clock).await
}

/// Let the agent `launcher` launch in [`PROJECT`], by a row of its own.
async fn let_agent_launch(broker: &TestBroker) {
    sqlx::query(
        "INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
         SELECT name,key_fingerprint,$1,$2,'cluster','https://cluster.example:4646'
         FROM agents WHERE name='launcher'",
    )
    .bind(PROJECT)
    .bind(REPOSITORY)
    .execute(&broker.state().pool)
    .await
    .unwrap();
}

/// Every row of an app: its revision, and what it says.
async fn stored(broker: &TestBroker) -> Vec<(i64, String)> {
    sqlx::query_as(
        "SELECT p.revision, concat_ws(' ', a.name, p.project, p.repository, p.repository_id,
                                      p.permission)
         FROM proxy_launcher_policy p JOIN trusted_apps a ON a.id = p.launcher_app
         ORDER BY p.permission COLLATE \"C\", p.project, p.repository, a.id",
    )
    .fetch_all(&broker.state().pool)
    .await
    .unwrap()
}

async fn recorded(broker: &TestBroker) -> Vec<Value> {
    audit_events(&broker.state().pool, "launcher_enrolment").await
}

#[tokio::test]
async fn an_enrolment_is_replaced_whole_and_unchanged_rows_keep_their_revision() {
    let (broker, _) = with_launcher().await;
    let commit = elsewhere(&json!({"kind":"commit"}));
    let push = of_github(&json!({"kind":"push","prefix":"topic/"}));

    let first = json!([fetch(), commit]).to_string();
    enrol(&broker, "desk-app", first.as_bytes()).await.unwrap();
    let before = stored(&broker).await;
    let says: Vec<&str> = before.iter().map(|(_, says)| says.as_str()).collect();
    let commit_row = format!(r#"desk-app {PROJECT} {REPOSITORY} {{"kind":"commit"}}"#);
    let fetch_row = format!(r#"desk-app {PROJECT} {REPOSITORY} 1001 {{"kind":"fetch"}}"#);
    assert_eq!(says, [commit_row.as_str(), fetch_row.as_str()]);

    let second = json!([push, commit]).to_string();
    enrol(&broker, "desk-app", second.as_bytes()).await.unwrap();
    let after = stored(&broker).await;
    let push_row =
        format!(r#"desk-app {PROJECT} {REPOSITORY} 1001 {{"kind":"push","prefix":"topic/"}}"#);
    assert_eq!(after.len(), 2, "{after:?}");
    assert_eq!(after[0], before[0], "the row that did not change");
    assert_eq!(after[1].1, push_row);
    let last = before.iter().map(|(revision, _)| *revision).max().unwrap();
    assert!(after[1].0 > last, "{before:?} {after:?}");

    // Another repository now has the name: what was enrolled for the first does not go on.
    let moved = json!([commit, with(push, "repository_id", json!(1002))]).to_string();
    enrol(&broker, "desk-app", moved.as_bytes()).await.unwrap();
    let renamed = stored(&broker).await;
    assert_eq!(renamed[0], before[0]);
    assert!(renamed[1].0 > after[1].0, "{after:?} {renamed:?}");

    enrol(&broker, "desk-app", b"[]").await.unwrap();
    assert_eq!(stored(&broker).await, []);

    // The digest is of the entries in the order of their text, however they were given.
    let head = format!(r#"{{"project":"{PROJECT}","repository":"{REPOSITORY}","#);
    let line = |rest: &str| format!("{head}{rest}}}");
    let commit = line(r#""permission":{"kind":"commit"}"#);
    let fetch = line(r#""repository_id":1001,"permission":{"kind":"fetch"}"#);
    let push = |id: &str| {
        line(&format!(
            r#""repository_id":{id},"permission":{{"kind":"push","prefix":"topic/"}}"#
        ))
    };
    let app: String = sqlx::query_scalar("SELECT id FROM trusted_apps")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let entry = |list: String, entries: usize| {
        json!({"type":"launcher_enrolment","app_id":app,"app":"desk-app",
            "digest":hex::encode(Sha256::digest(list)),"entries":entries})
    };
    assert_eq!(
        recorded(&broker).await,
        [
            entry(format!("[{commit},{fetch}]"), 2),
            entry(format!("[{commit},{}]", push("1001")), 2),
            entry(format!("[{commit},{}]", push("1002")), 2),
            entry("[]".to_owned(), 0),
        ]
    );
}

#[tokio::test]
async fn every_kind_of_permission_can_be_enrolled() {
    let (broker, _) = with_launcher().await;
    let all = [
        of_github(&json!({"kind":"github","right":"issues:write"})),
        fetch(),
        of_github(&json!({"kind":"push","prefix":"team/topic-1/"})),
        elsewhere(
            &json!({"kind":"api","service":"home-api","method":"GET","prefix":"/api/states/"}),
        ),
        elsewhere(&json!({"kind":"ssh","target":"nas","user":"deploy"})),
        elsewhere(&json!({"kind":"commit"})),
    ];
    let input = json!(all).to_string();
    enrol(&broker, "desk-app", input.as_bytes()).await.unwrap();
    assert_eq!(stored(&broker).await.len(), all.len());
}

/// `count` entries, each for other branches.
fn many(count: usize) -> Value {
    let push = |i| of_github(&json!({"kind":"push","prefix":format!("topic-{i}/")}));
    (0..count).map(push).collect()
}

/// What cannot be enrolled, each with what is wrong with it.
fn unacceptable() -> Vec<(&'static str, Value)> {
    let ssh = elsewhere(&json!({"kind":"ssh","target":"nas","user":"deploy"}));
    let commit = elsewhere(&json!({"kind":"commit"}));
    let github = |right: &str| of_github(&json!({"kind":"github","right":right}));
    let push = |prefix: &str| of_github(&json!({"kind":"push","prefix":prefix}));
    let api = |method: &str, prefix: &str| {
        elsewhere(&json!({"kind":"api","service":"home-api","method":method,"prefix":prefix}))
    };
    vec![
        (
            "two IDs for one repository",
            json!([fetch(), with(push("topic/"), "repository_id", json!(2))]),
        ),
        (
            "one ID for two repositories",
            json!([
                fetch(),
                with(push("topic/"), "repository", json!("example/other"))
            ]),
        ),
        (
            "an ID with SSH",
            json!([with(ssh, "repository_id", json!(1001))]),
        ),
        (
            "a null ID with a commit",
            json!([with(commit.clone(), "repository_id", Value::Null)]),
        ),
        (
            "no ID with a fetch",
            json!([elsewhere(&json!({"kind":"fetch"}))]),
        ),
        (
            "the ID 0",
            json!([with(fetch(), "repository_id", json!(0))]),
        ),
        ("a sensitive write", json!([github("administration:write")])),
        ("a sensitive read", json!([github("secrets:read")])),
        ("an admin right", json!([github("contents:admin")])),
        ("two rights", json!([github("contents:read,issues:read")])),
        (
            "SSH as root",
            json!([elsewhere(
                &json!({"kind":"ssh","target":"nas","user":"root"})
            )]),
        ),
        ("a prefix without its end", json!([push("topic")])),
        ("every branch", json!([push("/")])),
        ("no prefix", json!([push("")])),
        ("an escape in a branch", json!([push("%2e/")])),
        ("a parent in a branch", json!([push("topic/../")])),
        ("an escape in a path", json!([api("GET", "/api/%2e")])),
        ("a parent in a path", json!([api("GET", "/api/../")])),
        ("a method in lower case", json!([api("get", "/api/")])),
        (
            "a repository in capitals",
            json!([with(fetch(), "repository", json!("Example/Service"))]),
        ),
        (
            "another project",
            json!([with(fetch(), "project", json!("p"))]),
        ),
        (
            "an unknown field",
            json!([with(fetch(), "note", json!("x"))]),
        ),
        (
            "an unknown field of a permission",
            json!([of_github(&json!({"kind":"fetch","prefix":"topic/"}))]),
        ),
        (
            "an unknown kind",
            json!([of_github(&json!({"kind":"any"}))]),
        ),
        ("a session", json!([with(fetch(), "session", Value::Null)])),
        (
            "a generation",
            json!([with(fetch(), "generation", json!(Id::random()))]),
        ),
        ("a duplicate", json!([commit, commit])),
        ("1,025 entries", many(1025)),
        ("no list", fetch()),
    ]
}

#[tokio::test]
async fn an_ambiguous_or_sensitive_enrolment_changes_nothing() {
    let (broker, _) = with_launcher().await;
    let kept = json!([fetch()]).to_string();
    enrol(&broker, "desk-app", kept.as_bytes()).await.unwrap();
    let before = stored(&broker).await;

    for (what, input) in unacceptable() {
        let input = input.to_string();
        let done = enrol(&broker, "desk-app", input.as_bytes()).await;
        assert!(done.is_err(), "{what}");
        assert_eq!(stored(&broker).await, before, "{what}");
    }
    let padded = format!("{kept}{}", " ".repeat(256 * 1024));
    assert!(enrol(&broker, "desk-app", padded.as_bytes()).await.is_err());

    // None of these is a launcher, whatever is asked for it.
    let screen = TrustedAppKey::new(&broker, "screen-app");
    trust(&broker, &screen, AppRole::ApprovalScreen).await;
    let removed = TrustedAppKey::new(&broker, "old-app");
    trust(&broker, &removed, AppRole::Launcher).await;
    let pool = &broker.state().pool;
    let now = broker.clock.now();
    remove_app(pool, &"old-app".parse().unwrap(), None, now)
        .await
        .unwrap();
    for (name, input) in [
        (AGENT, kept.as_str()),
        (AGENT, "[]"),
        ("screen-app", kept.as_str()),
        ("old-app", kept.as_str()),
        ("old-app", "[]"),
        ("no-such-app", kept.as_str()),
        ("no-such-app", "[]"),
    ] {
        let done = enrol(&broker, name, input.as_bytes()).await;
        assert!(done.is_err(), "{name} {input}");
    }
    assert_eq!(stored(&broker).await, before);
    assert_eq!(recorded(&broker).await.len(), 1);

    enrol(&broker, "desk-app", many(1024).to_string().as_bytes())
        .await
        .unwrap();
    assert_eq!(stored(&broker).await.len(), 1024);
}

/// The role is looked at as it stands now, and a later app with the name has nothing of the first.
#[tokio::test]
async fn an_enrolment_is_of_one_app_while_it_is_a_launcher() {
    let (broker, _) = with_launcher().await;
    let input = json!([fetch()]).to_string();
    enrol(&broker, "desk-app", input.as_bytes()).await.unwrap();

    let name = "desk-app".parse().unwrap();
    let pool = &broker.state().pool;
    remove_app(pool, &name, None, broker.clock.now())
        .await
        .unwrap();
    let later = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &later, AppRole::Launcher).await;
    enrol(&broker, "desk-app", input.as_bytes()).await.unwrap();
    enrol(&broker, "desk-app", b"[]").await.unwrap();
    let left: Vec<bool> = sqlx::query_scalar(
        "SELECT a.removed_at IS NOT NULL FROM proxy_launcher_policy p
         JOIN trusted_apps a ON a.id = p.launcher_app",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(left, [true], "the row of the removed app alone");

    broker.clock.advance(3600);
    assert!(enrol(&broker, "desk-app", input.as_bytes()).await.is_err());
}

/// To clear only takes away, so it needs no live role: a role that is given again starts with
/// nothing.
#[tokio::test]
async fn an_enrolment_is_cleared_without_a_live_role() {
    let input = json!([fetch()]).to_string();
    for how in ["expired", "removed"] {
        let (broker, app) = with_launcher().await;
        enrol(&broker, "desk-app", input.as_bytes()).await.unwrap();
        if how == "expired" {
            broker.clock.advance(3600);
        } else {
            let (pool, now) = (&broker.state().pool, broker.clock.now());
            let name = "desk-app".parse().unwrap();
            remove_app(pool, &name, Some(AppRole::Launcher), now)
                .await
                .unwrap();
        }
        let refused = enrol(&broker, "desk-app", input.as_bytes()).await;
        assert!(refused.is_err(), "{how}");
        assert_eq!(stored(&broker).await.len(), 1, "{how}");

        let cleared = enrol(&broker, "desk-app", b"[]").await;
        assert!(cleared.is_ok(), "{how}: {cleared:?}");
        assert_eq!(stored(&broker).await, [], "{how}");
        let entries = recorded(&broker).await;
        assert_eq!(entries.len(), 2, "{how}");
        assert_eq!(entries[1]["entries"], 0, "{how}");
        assert_eq!(entries[1]["app"], "desk-app", "{how}");

        trust(&broker, &app, AppRole::Launcher).await;
        assert_eq!(stored(&broker).await, [], "{how}");
    }

    // An app that never was a launcher has nothing to clear, which is on record too.
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let screen = TrustedAppKey::new(&broker, "screen-app");
    trust(&broker, &screen, AppRole::ApprovalScreen).await;
    enrol(&broker, "screen-app", b"[]").await.unwrap();
    assert_eq!(recorded(&broker).await.len(), 1);
}

#[tokio::test]
async fn an_apps_rows_open_nothing_for_an_agent() {
    let (broker, _) = with_launcher().await;
    let input = json!([fetch(), elsewhere(&json!({"kind":"commit"}))]).to_string();
    enrol(&broker, "desk-app", input.as_bytes()).await.unwrap();

    let key = broker
        .add_signing_agent("launcher", Algorithm::Ed25519)
        .await;
    let body = json!({"session":Id::random(),"generation":Id::random(),"project":PROJECT,
        "repository":REPOSITORY,"target":"cluster","goal":"deploy application"});
    let register = async || -> TestResponse {
        let body = serde_json::to_vec(&body).unwrap();
        broker
            .api_signed(&key, "launcher", "POST", "/v1/launch/register", &body)
            .await
    };
    assert_eq!(register().await.status, StatusCode::FORBIDDEN);

    // Only a row of its own lets it, beside those of the app.
    let_agent_launch(&broker).await;
    let registered = register().await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
}

/// The role ends while the command waits for the write lock, which another writer holds.
#[tokio::test]
async fn a_role_that_ends_before_the_change_starts_gives_nothing() {
    let (broker, _) = with_launcher().await;
    let input = json!([fetch()]).to_string();
    let mut lock = hold_write_lock(&broker.state().pool).await;
    let ending = async {
        within_hang("the enrolment waiting for the write lock", async {
            let waiting = "SELECT EXISTS (SELECT 1 FROM pg_locks held JOIN pg_locks waits
                               USING (locktype, database, classid, objid, objsubid)
                           WHERE held.pid = pg_backend_pid() AND held.granted
                               AND NOT waits.granted)";
            while !sqlx::query_scalar::<_, bool>(waiting)
                .fetch_one(&mut *lock)
                .await
                .unwrap()
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
        broker.clock.advance(3600);
        lock.commit().await.unwrap();
    };
    let (done, ()) = tokio::join!(enrol(&broker, "desk-app", input.as_bytes()), ending);
    let why = format!("{:#}", done.expect_err("the role has ended"));
    assert!(why.contains("does not have the role launcher now"), "{why}");
    assert_eq!(stored(&broker).await, []);
    assert_eq!(recorded(&broker).await, [] as [Value; 0]);
}

/// What was enrolled is the app's, not its role's: it counts again with the same rows.
#[tokio::test]
async fn an_enrolment_that_was_not_cleared_is_there_when_the_role_is_given_again() {
    let input = json!([fetch()]).to_string();
    for how in ["expired", "removed"] {
        let (broker, app) = with_launcher().await;
        enrol(&broker, "desk-app", input.as_bytes()).await.unwrap();
        let before = stored(&broker).await;
        assert_eq!(before.len(), 1, "{how}");
        if how == "expired" {
            broker.clock.advance(3600);
        } else {
            let (pool, now) = (&broker.state().pool, broker.clock.now());
            let name = "desk-app".parse().unwrap();
            remove_app(pool, &name, Some(AppRole::Launcher), now)
                .await
                .unwrap();
        }
        assert_eq!(stored(&broker).await, before, "{how}");

        trust(&broker, &app, AppRole::Launcher).await;
        assert_eq!(stored(&broker).await, before, "{how}");
        assert_eq!(recorded(&broker).await.len(), 1, "{how}");
    }
}

#[tokio::test]
async fn an_enrolment_changes_nothing_of_another_launcher() {
    let (broker, _) = with_launcher().await;
    let other = TrustedAppKey::new(&broker, "other-app");
    trust(&broker, &other, AppRole::Launcher).await;
    broker
        .add_signing_agent("launcher", Algorithm::Ed25519)
        .await;
    let_agent_launch(&broker).await;
    let input = json!([fetch(), elsewhere(&json!({"kind":"commit"}))]).to_string();
    enrol(&broker, "desk-app", input.as_bytes()).await.unwrap();
    enrol(&broker, "other-app", input.as_bytes()).await.unwrap();

    // Every row that is not of `desk-app`, whole.
    let others = async || -> Vec<String> {
        sqlx::query_scalar(
            "SELECT row_to_json(p)::text FROM proxy_launcher_policy p
             LEFT JOIN trusted_apps a ON a.id = p.launcher_app
             WHERE a.name IS DISTINCT FROM 'desk-app' ORDER BY p.revision",
        )
        .fetch_all(&broker.state().pool)
        .await
        .unwrap()
    };
    let before = others().await;
    assert_eq!(before.len(), 3, "one of the agent and two of the app");

    let replaced = json!([of_github(&json!({"kind":"push","prefix":"topic/"}))]).to_string();
    for (list, left) in [(replaced.as_str(), 1), ("[]", 0)] {
        enrol(&broker, "desk-app", list.as_bytes()).await.unwrap();
        assert_eq!(others().await, before, "{list}");
        let all = stored(&broker).await;
        assert_eq!(all.len(), 2 + left, "{list}: {all:?}");
    }
}

/// The log refuses the entry once the rows are changed. A list with entries then changes nothing.
/// An empty one ends access all the same, and the caller is told that its entry waits.
#[tokio::test]
async fn an_entry_that_the_log_refuses_undoes_a_new_enrolment_and_not_an_ending() {
    let (broker, _) = with_launcher().await;
    let kept = json!([fetch()]).to_string();
    let written = enrol(&broker, "desk-app", kept.as_bytes()).await.unwrap();
    assert_eq!(written, StoredEntries::default());
    let before = stored(&broker).await;
    sqlx::raw_sql(
        "CREATE TRIGGER refuse BEFORE INSERT ON audit_entries FOR EACH ROW
             WHEN (strpos(NEW.line, 'launcher_enrolment') > 0) EXECUTE FUNCTION test_refuse()",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();

    let replaced = json!([elsewhere(&json!({"kind":"commit"}))]).to_string();
    let refused = enrol(&broker, "desk-app", replaced.as_bytes()).await;
    assert!(refused.is_err());
    assert_eq!(stored(&broker).await, before);

    let waiting = enrol(&broker, "desk-app", b"[]").await.unwrap();
    assert_ne!(waiting, StoredEntries::default());
    assert_eq!(stored(&broker).await, []);
    assert_eq!(recorded(&broker).await.len(), 1);
}
