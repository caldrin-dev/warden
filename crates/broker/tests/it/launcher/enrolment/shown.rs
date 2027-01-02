//! Reading an enrolment back, and making one of what a delegate may do.

use serde_json::{Value, json};
use warden_broker::delegate;
use warden_broker::launcher::{LeftOut, from_delegate, show};
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::{TestBroker, TrustedAppKey, audit_entries};
use warden_broker_proto::{AppName, AppRole, DelegateName, Id};

use super::super::{AGENT, trusted, with_launcher};
use super::{REPOSITORY, elsewhere, enrol, fetch, of_github, recorded, stored, with};

/// A project as a delegate's ceiling writes it: a UUID with its hyphens.
const PROJECT_UUID: &str = "33333333-3333-4333-8333-333333333333";
const SESSION: &str = "11111111-1111-4111-8111-111111111111";
const GENERATION: &str = "22222222-2222-4222-8222-222222222222";

/// What `launcher show` prints, as JSON.
async fn shown(broker: &TestBroker, app: &str) -> anyhow::Result<Value> {
    let app: AppName = app.parse().unwrap();
    let entries = show(&broker.state().pool, &app).await?;
    Ok(serde_json::to_value(entries).unwrap())
}

async fn converted(
    broker: &TestBroker,
    delegate: &str,
) -> anyhow::Result<(Value, Vec<(Value, &'static str)>)> {
    let delegate: DelegateName = delegate.parse().unwrap();
    let (entries, left_out) = from_delegate(&broker.state().pool, &delegate).await?;
    let left_out = left_out
        .into_iter()
        .map(|LeftOut { entry, why }| (serde_json::from_str(&entry).unwrap(), why))
        .collect();
    Ok((serde_json::to_value(entries).unwrap(), left_out))
}

/// The ceiling of the delegate `controller` becomes `scopes`.
async fn limit(broker: &TestBroker, scopes: &[Value]) {
    let state = broker.state();
    let name = "controller".parse().unwrap();
    let input = json!(scopes).to_string();
    let now = broker.clock.now();
    delegate::configure(&state.pool, &state.audit, &name, input.as_bytes(), now)
        .await
        .unwrap();
}

/// All that reading could have changed: the rows of the launchers and the delegates, and how many
/// audit entries there are, but for those about notifications, which come in their own time.
async fn everything(broker: &TestBroker) -> (Vec<String>, usize) {
    let pool = &broker.state().pool;
    let rows = sqlx::query_scalar(
        "SELECT row_to_json(p)::text FROM proxy_launcher_policy p
         UNION ALL SELECT row_to_json(l)::text FROM delegate_limits l
         UNION ALL SELECT row_to_json(d)::text FROM delegates d
         UNION ALL SELECT row_to_json(a)::text FROM trusted_apps a ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let entries = audit_entries(pool).await;
    let kept = entries
        .iter()
        .filter(|entry| entry["event"]["type"] != "notified");
    (rows, kept.count())
}

#[tokio::test]
async fn what_show_prints_configures_the_same_enrolment() {
    let (broker, _) = with_launcher().await;
    assert_eq!(shown(&broker, "desk-app").await.unwrap(), json!([]));

    let all = json!([
        of_github(&json!({"kind":"github","right":"issues:write"})),
        fetch(),
        of_github(&json!({"kind":"push","prefix":"topic/"})),
        elsewhere(&json!({"kind":"api","service":"home-api","method":"GET","prefix":"/api/\"a\""})),
        elsewhere(&json!({"kind":"ssh","target":"nas","user":"deploy"})),
        with(
            elsewhere(&json!({"kind":"commit"})),
            "project",
            json!(Id::random())
        ),
    ]);
    enrol(&broker, "desk-app", all.to_string().as_bytes())
        .await
        .unwrap();
    // Another launcher's list is not of this one.
    let other = TrustedAppKey::new(&broker, "other-app");
    trusted(&broker, &other, AppRole::Launcher).await;
    let commit = json!([elsewhere(&json!({"kind":"commit"}))]);
    enrol(&broker, "other-app", commit.to_string().as_bytes())
        .await
        .unwrap();

    let before = everything(&broker).await;
    let list = shown(&broker, "desk-app").await.unwrap();
    assert_eq!(shown(&broker, "other-app").await.unwrap(), commit);
    assert_eq!(everything(&broker).await, before, "show changes nothing");
    let entries = list.as_array().unwrap();
    assert_eq!(entries.len(), 6);
    for entry in all.as_array().unwrap() {
        assert!(entries.contains(entry), "{entry}");
    }

    let rows = stored(&broker).await;
    enrol(&broker, "desk-app", list.to_string().as_bytes())
        .await
        .unwrap();
    assert_eq!(stored(&broker).await, rows, "every row keeps its revision");
    let digests: Vec<Value> = recorded(&broker)
        .await
        .into_iter()
        .filter(|event| event["app"] == "desk-app")
        .map(|event| event["digest"].clone())
        .collect();
    assert_eq!(digests.len(), 2);
    assert_eq!(digests[0], digests[1]);
}

/// The list in `docs/launchers.md` has one entry of each kind, and can be enrolled as it is.
#[tokio::test]
async fn the_documented_list_can_be_enrolled() {
    const DOC: &str = include_str!("../../../../../../docs/launchers.md");
    let (_, rest) = DOC.split_once("```json\n").unwrap();
    let (list, rest) = rest.split_once("```").unwrap();
    assert!(!rest.contains("```json"), "there is one list");
    let (broker, _) = with_launcher().await;
    enrol(&broker, "desk-app", list.as_bytes()).await.unwrap();
    let shown = shown(&broker, "desk-app").await.unwrap();
    let mut kinds: Vec<&str> = shown
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["permission"]["kind"].as_str().unwrap())
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, ["api", "commit", "fetch", "github", "push", "ssh"]);
}

/// It shows whatever `configure` can still empty, and refuses the apps that `configure` refuses
/// even an empty list for.
#[tokio::test]
async fn an_enrolment_is_shown_for_every_app_that_is_still_trusted() {
    let (broker, _) = with_launcher().await;
    let screen = TrustedAppKey::new(&broker, "screen-app");
    trusted(&broker, &screen, AppRole::ApprovalScreen).await;
    let removed = TrustedAppKey::new(&broker, "old-app");
    trusted(&broker, &removed, AppRole::Launcher).await;
    let input = json!([fetch()]);
    for app in ["desk-app", "old-app"] {
        enrol(&broker, app, input.to_string().as_bytes())
            .await
            .unwrap();
    }
    let pool = &broker.state().pool;
    let old: AppName = "old-app".parse().unwrap();
    remove_app(pool, &old, None, broker.clock.now())
        .await
        .unwrap();

    assert_eq!(shown(&broker, "screen-app").await.unwrap(), json!([]));
    for app in ["old-app", "no-such-app", AGENT] {
        let why = format!("{:#}", shown(&broker, app).await.unwrap_err());
        assert_eq!(why, format!("no trusted app is named {app}"));
    }
    // A later app with the name has nothing of the first.
    let later = TrustedAppKey::new(&broker, "old-app");
    trusted(&broker, &later, AppRole::Launcher).await;
    assert_eq!(shown(&broker, "old-app").await.unwrap(), json!([]));

    // The role ends, and what was enrolled stays.
    broker.clock.advance(3600);
    assert_eq!(shown(&broker, "desk-app").await.unwrap(), input);
    let desk: AppName = "desk-app".parse().unwrap();
    remove_app(pool, &desk, Some(AppRole::Launcher), broker.clock.now())
        .await
        .unwrap();
    assert_eq!(shown(&broker, "desk-app").await.unwrap(), input);
}

/// A row that this version cannot read is not passed over: the list would look complete.
#[tokio::test]
async fn an_enrolment_with_an_unreadable_row_is_not_shown() {
    let (broker, _) = with_launcher().await;
    let commit = elsewhere(&json!({"kind":"commit"}));
    let input = json!([fetch(), commit]).to_string();
    enrol(&broker, "desk-app", input.as_bytes()).await.unwrap();
    for unreadable in [
        r#"{"kind":"any"}"#,
        r#"{"kind":"ssh","target":"nas","user":"root"}"#,
    ] {
        sqlx::query("UPDATE proxy_launcher_policy SET permission = $1 WHERE repository_id IS NULL")
            .bind(unreadable)
            .execute(&broker.state().pool)
            .await
            .unwrap();
        assert!(shown(&broker, "desk-app").await.is_err(), "{unreadable}");
    }
}

/// `permission` in the project of the ceiling, with a repository ID if `id` is one.
fn scope(id: Option<u64>, permission: &Value) -> Value {
    let mut scope = json!({"project":PROJECT_UUID,"repository":REPOSITORY,"permission":permission});
    if let Some(id) = id {
        scope["repository_id"] = json!(id);
    }
    scope
}

/// `scope` for one session, and with `launch` for one launch of it.
fn bound(scope: Value, launch: bool) -> Value {
    let scope = with(scope, "session", json!(SESSION));
    if launch {
        with(scope, "generation", json!(GENERATION))
    } else {
        scope
    }
}

/// Scopes that a launcher's list cannot say, each with a part of the reason.
fn inexpressible() -> Vec<(Value, &'static str)> {
    let id = Some(1001);
    let fetch = json!({"kind":"fetch"});
    let shared = |name: &str| with(scope(Some(2002), &fetch), "repository", json!(name));
    vec![
        (
            scope(
                None,
                &json!({"kind":"aws","target":"build","resource":"*",
                    "action":"sts:GetCallerIdentity"}),
            ),
            "AWS",
        ),
        (
            scope(
                None,
                &json!({"kind":"nomad","request":{"target":"cluster","namespace":"build",
                    "job":"runner","operation":"status"}}),
            ),
            "Nomad",
        ),
        (
            bound(
                scope(
                    None,
                    &json!({"kind":"nomad_acl","target":"cluster","right":"role:deploy"}),
                ),
                true,
            ),
            "Nomad",
        ),
        (
            bound(
                scope(
                    id,
                    &json!({"kind":"github_rest","method":"GET","right":"issues:read",
                        "path":"/repos/example/service/issues/7/timeline"}),
                ),
                true,
            ),
            "path",
        ),
        (
            bound(
                scope(id, &json!({"kind":"github","right":"administration:write"})),
                true,
            ),
            "not sensitive",
        ),
        (
            bound(scope(None, &json!({"kind":"commit"})), false),
            "session",
        ),
        (bound(scope(id, &fetch), true), "session"),
        (
            scope(id, &json!({"kind":"push","prefix":"release/"})),
            "push to no branch",
        ),
        (
            with(
                scope(Some(1 << 63), &fetch),
                "repository",
                json!("example/huge"),
            ),
            "too large",
        ),
        (shared("example/first"), "another repository"),
        (shared("example/second"), "another repository"),
    ]
}

#[tokio::test]
async fn a_delegates_ceiling_converts_and_says_what_it_leaves_out() {
    let (broker, _) = with_launcher().await;
    broker.add_delegate("controller").await;
    let id = Some(1001);
    let api = |name: &str| json!({"kind":"api",name:"home-api","method":"GET","prefix":"/v1/a"});
    let same = [
        json!({"kind":"github","right":"issues:write"}),
        json!({"kind":"fetch"}),
        json!({"kind":"push","prefix":"topic/"}),
    ];
    let others = [
        json!({"kind":"ssh","target":"nas","user":"deploy"}),
        json!({"kind":"commit"}),
    ];
    let mut scopes: Vec<Value> = same.iter().map(|p| scope(id, p)).collect();
    scopes.extend(others.iter().map(|p| scope(None, p)));
    scopes.push(scope(None, &api("secret")));
    let project = PROJECT_UUID.replace('-', "");
    let expected: Vec<Value> = same
        .iter()
        .map(of_github)
        .chain(others.iter().map(elsewhere))
        .chain([elsewhere(&api("service"))])
        .map(|entry| with(entry, "project", json!(project)))
        .collect();
    let inexpressible = inexpressible();
    scopes.extend(inexpressible.iter().map(|(scope, _)| scope.clone()));
    limit(&broker, &scopes).await;

    let before = everything(&broker).await;
    let (list, left_out) = converted(&broker, "controller").await.unwrap();
    assert_eq!(everything(&broker).await, before, "it changes nothing");
    assert_eq!(list, json!(expected));
    assert_eq!(left_out.len(), inexpressible.len(), "{left_out:?}");
    for ((scope, reason), (entry, why)) in inexpressible.iter().zip(&left_out) {
        assert_eq!(entry, scope);
        assert!(why.contains(reason), "{entry}: {why}");
    }

    // What it gives can be enrolled as it is.
    enrol(&broker, "desk-app", list.to_string().as_bytes())
        .await
        .unwrap();
    assert_eq!(stored(&broker).await.len(), expected.len());
}

/// An ID that the ceiling gives to two names is ambiguous also when the entry of one of them is
/// left out for another reason.
#[tokio::test]
async fn an_id_shared_with_a_left_out_entry_is_left_out_too() {
    let broker = TestBroker::new().await;
    broker.add_delegate("controller").await;
    let fetch = json!({"kind":"fetch"});
    let named = |name: &str| with(scope(Some(2002), &fetch), "repository", json!(name));
    let scopes = [
        named("example/first"),
        bound(named("example/second"), false),
    ];
    limit(&broker, &scopes).await;

    let (list, left_out) = converted(&broker, "controller").await.unwrap();
    assert_eq!(list, json!([]));
    let (entries, why): (Vec<_>, Vec<_>) = left_out.into_iter().unzip();
    assert_eq!(entries, scopes);
    assert!(why[0].contains("another repository"), "{why:?}");
    assert!(why[1].contains("session"), "{why:?}");
}

#[tokio::test]
async fn only_a_delegate_with_access_converts() {
    let broker = TestBroker::new().await;
    broker.add_delegate("controller").await;
    let nothing = (json!([]), vec![]);
    assert_eq!(converted(&broker, "controller").await.unwrap(), nothing);
    limit(&broker, &[]).await;
    assert_eq!(converted(&broker, "controller").await.unwrap(), nothing);

    limit(&broker, &[scope(None, &json!({"kind":"commit"}))]).await;
    let pool = &broker.state().pool;
    let damage = "UPDATE delegate_limits SET policy = '[{}]'";
    sqlx::query(damage).execute(pool).await.unwrap();
    let why = format!("{:#}", converted(&broker, "controller").await.unwrap_err());
    assert!(why.contains("cannot be read"), "{why}");

    // To give a launcher what a revoked delegate had would undo the revocation.
    let name = "controller".parse().unwrap();
    delegate::revoke(pool, &name, broker.clock.now())
        .await
        .unwrap();
    for name in ["controller", "tablet"] {
        let why = format!("{:#}", converted(&broker, name).await.unwrap_err());
        assert_eq!(why, "unknown or revoked delegate");
    }
}
