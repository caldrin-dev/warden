//! What the two lists say of each kind of rule and of call, in each state, and what they say of a row
//! that is damaged.

use warden_broker::testkit::HttpsUpstream;

use super::super::git::{ADVERTISE, fetching};
use super::super::push::{listing, may_push, pack, pushing};
use super::super::rules::{always_until, signs_in, stop};
use super::super::services::{may_call, reading, serves};
use super::super::signing::a_commit;
use super::super::ssh::a_command;
use super::*;

/// The app of these tests, which may ask for every kind of call, and one launch of it.
async fn of_every_kind<'a>(
    broker: &'a TestBroker,
    service: &HttpsUpstream,
) -> (TestLauncher<'a>, TestLaunch) {
    a_command_target(broker);
    serves(broker, service);
    let mut entries = may_push(&["fix/", "topic/"]);
    let all = entries.as_array_mut().unwrap();
    all.push(may_run("deploy"));
    for more in [
        may_call(&[("GET", "/v1/status")]),
        signs_in(&[(PROJECT, REPOSITORY)]),
    ] {
        all.extend(more.as_array().unwrap().iter().cloned());
    }
    let app = TestLauncher::stored(broker, APP, &entries).await;
    let launch = app.register(&Id::random()).await;
    (app, launch)
}

/// The state of each rule in the list, and when it ends.
async fn states(broker: &TestBroker, app: Signer<'_>) -> Vec<(Value, Value)> {
    let listed = read(broker, app, RULES).await;
    let rules = listed["rules"].as_array().unwrap().iter();
    rules
        .map(|rule| (rule["state"].clone(), rule["ends_at"].clone()))
        .collect()
}

#[tokio::test]
async fn a_rule_of_each_kind_and_reach_is_told() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _github) = at_github(10).await;
    let service = HttpsUpstream::start().await;
    let (app, launch) = of_every_kind(&broker, &service).await;
    let me = (APP, &app.app);
    let start = broker.clock.now();
    let session = json!({"scope": "session", "project": PROJECT, "repository": REPOSITORY,
                         "session": launch.session});
    let mut on_github = session.clone();
    on_github["repository_id"] = json!(1001);

    let issues = launch.asking(&broker, &issue("mine")).await;
    // Each saved a second after the one before, with the reach, the end, and what is told of it.
    let saved = [
        (
            issues,
            ("repository", Some(start + HOUR)),
            json!({"scope": "repository", "project": PROJECT, "repository": REPOSITORY,
                   "repository_id": 1001}),
            json!({"kind": "github", "rights": "issues:write,metadata:read"}),
            "desk-app can change issues of example/service in any session of this project",
        ),
        (
            fetching(&launch, ADVERTISE),
            ("project", None),
            json!({"scope": "project", "project": PROJECT, "account": "example"}),
            json!({"kind": "fetch"}),
            "desk-app can fetch any repository of the GitHub account example in this project, also \
             those added later",
        ),
        (
            pushing(&launch, &pack()),
            ("session", None),
            on_github,
            json!({"kind": "push", "prefixes": ["fix/", "topic/"]}),
            "desk-app can push to fix/ and topic/ branches of example/service in this session",
        ),
        (
            reading(&launch).0,
            ("all_sessions", None),
            json!({"scope": "all_sessions"}),
            json!({"kind": "api", "service": "status-api", "method": "GET",
                   "path": "/v1/status/a"}),
            "desk-app can send GET /v1/status/a to status-api in any session, in any project \
             where this is allowed, also later ones",
        ),
        (
            a_command(&launch).0,
            ("repository", None),
            json!({"scope": "repository", "project": PROJECT, "repository": REPOSITORY}),
            json!({"kind": "ssh", "target": "build-host", "user": "deploy"}),
            "desk-app can run any command on build-host as deploy in any session of this project \
             that works on example/service",
        ),
        (
            a_commit(&launch).0,
            ("session", None),
            session,
            json!({"kind": "commit"}),
            "desk-app can have any commit signed in this session",
        ),
    ];
    let mut expected = Vec::new();
    for (asked, (reach, ends_at), scope, permission, allows) in saved {
        always_until(&broker, &launch, &asked, (reach, ends_at)).await;
        let id: String = sqlx::query_scalar(
            "SELECT rule_id FROM automatic_rule_versions ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
        let mut told = json!({
            "id": id, "state": "enabled", "scope": scope, "permission": permission,
            "allows": allows, "saved_at": broker.clock.now(), "saved_by": "passkey",
        });
        if let Some(end) = ends_at {
            told["ends_at"] = json!(end);
        }
        expected.insert(0, told);
        broker.clock.advance(1);
    }
    assert_eq!(read(&broker, me, RULES).await, json!({ "rules": expected }));

    each_state_is_told(&broker, &app, &expected, start + HOUR).await;
}

/// The last of the `saved` rules is paused by the owner, the one before by the app, the next needs a
/// review, and the end of the first passes, at `end`.
async fn each_state_is_told(
    broker: &TestBroker,
    app: &TestLauncher<'_>,
    saved: &[Value],
    end: i64,
) {
    let me = (APP, &app.app);
    let id = |at: usize| -> Id { saved[at]["id"].as_str().unwrap().parse().unwrap() };
    stop(broker, &id(0), "pause").await;
    let path = format!("{RULES}/{}/pause", id(1));
    let paused = app.post(&path, &json!({})).await;
    assert_eq!(paused.status, StatusCode::NO_CONTENT, "{}", paused.body);
    sqlx::query("UPDATE automatic_rules SET state = 'needs_review' WHERE id = $1")
        .bind(id(2).as_str())
        .execute(broker.operator())
        .await
        .unwrap();
    let mut told = [
        ("paused", Value::Null),
        ("paused", Value::Null),
        ("needs_review", Value::Null),
        ("enabled", Value::Null),
        ("enabled", Value::Null),
        ("enabled", json!(end)),
    ]
    .map(|(state, end)| (json!(state), end));
    broker.clock.set(end - 1);
    assert_eq!(states(broker, me).await, told);
    broker.clock.advance(1);
    told[5].0 = json!("expired");
    assert_eq!(states(broker, me).await, told);
}

#[tokio::test]
async fn a_call_of_each_kind_is_told() {
    let (broker, _github) = at_github(10).await;
    let service = HttpsUpstream::start().await;
    let (app, launch) = of_every_kind(&broker, &service).await;
    for (asked, action, allows) in [
        (fetching(&launch, ADVERTISE), "git fetch", "One call"),
        (
            listing(&launch),
            "list of branches for a git push",
            "One call",
        ),
        (pushing(&launch, &pack()), "git push topic/a", "One call"),
        (
            reading(&launch).0,
            "status-api: GET /v1/status/a",
            "One call",
        ),
        (a_command(&launch).0, "ssh deploy@build-host", "One command"),
        (a_commit(&launch).0, "commit signature", "One signature"),
    ] {
        let request = request_of(&broker, &launch, &asked).await;
        let listed = read(&broker, (APP, &app.app), REQUESTS).await;
        assert_eq!(
            one(&listed, &request),
            &json!({
                "id": request, "at": broker.clock.now(), "status": "pending",
                "project": "service", "repository": REPOSITORY, "session": "fix the build",
                "action": action, "allows": allows,
            })
        );
    }
}

/// Neither leaves out a row that it cannot read, or that is of something else than its columns say:
/// the list would look complete.
#[tokio::test]
async fn a_damaged_row_is_no_part_of_a_list() {
    let (broker, _github) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &may(&["issues:write"])).await;
    let launch = app.register(&Id::random()).await;
    let asked = launch.asking(&broker, &issue("mine")).await;
    always(&broker, &launch, &asked, "session").await;
    let me = (APP, &app.app);
    read(&broker, me, RULES).await;
    read(&broker, me, REQUESTS).await;

    let version = "SELECT scope FROM automatic_rule_versions";
    let scope: String = sqlx::query_scalar(version)
        .fetch_one(broker.operator())
        .await
        .unwrap();
    let of_another = scope.replace(app.id().await.as_str(), Id::random().as_str());
    let in_another = scope.replace(launch.session.as_str(), Id::random().as_str());
    for damaged in [of_another.as_str(), in_another.as_str(), "{}"] {
        assert_ne!(damaged, scope);
        sqlx::query("UPDATE automatic_rule_versions SET scope = $1")
            .bind(damaged)
            .execute(broker.operator())
            .await
            .unwrap();
        let answer = get(&broker, me, RULES).await;
        assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(answer.json(), json!({"error": "internal error"}));
    }

    sqlx::query(
        "UPDATE requests SET body = jsonb_set(body::jsonb, '{goal}', '1')::text
         WHERE launcher_app IS NOT NULL",
    )
    .execute(broker.operator())
    .await
    .unwrap();
    let answer = get(&broker, me, REQUESTS).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(answer.json(), json!({"error": "internal error"}));
}
