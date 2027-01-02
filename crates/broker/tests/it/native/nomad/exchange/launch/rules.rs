//! Rules that always approve a type of call.

use base64::Engine as _;
use futures_util::future::join_all;
use warden_broker::testkit::upstream::Gate;
use warden_broker::testkit::wait::until;

use super::access::history;
use super::deploy::{answered_with, execute, propose};
use super::requests::{PATH, answer};
use super::{CapturingNotifier, Fixture, Id, STANDARD, Scripted, StatusCode, TEST_START};
use super::{TestBroker, TestResponse, Value, device, json, request, token};
use crate::common::saved_rule;
use crate::policy::replace_single_item;

const NODE: &str = "01234567-89ab-cdef-0123-456789abcdef";
const ALLOC: &str = "22222222-2222-4222-8222-222222222222";
const OTHER_ALLOC: &str = "33333333-3333-4333-8333-333333333333";

pub(crate) fn call(method: &str, path: &str, body: &str) -> Value {
    let mut raw = request();
    raw["method"] = json!(method);
    raw["path_and_query"] = json!(path);
    raw["body_b64"] = json!(STANDARD.encode(body));
    raw
}

fn exec(alloc: &str, command: &str) -> Value {
    let path = format!(
        "/v1/client/allocation/{alloc}/exec?command=%5B%22{command}%22%5D&task=app&tty=false"
    );
    let mut raw = call("GET", &path, "");
    raw["transport"] = json!("web_socket");
    raw
}

fn logs(alloc: &str, stream: &str) -> Value {
    let path = format!("/v1/client/fs/logs/{alloc}?task=app&type={stream}");
    call("GET", &path, "")
}

fn job(id: &str, image: &str) -> Value {
    let body = json!({"Job":{"ID":id,"Image":image}});
    call("PUT", "/v1/jobs", &body.to_string())
}

/// The body of a proposal of `raw`, or of a deployment of `job` with a log if `logs`.
pub(crate) fn proposal(f: &Fixture, raw: &Value) -> Value {
    json!({"generation":f.generation,"request":raw})
}

pub(super) fn deployment(f: &Fixture, image: &str, logs: bool) -> Value {
    let spec = json!({"ID":"demo","Name":image,"Namespace":"default","Region":null});
    let plan = json!({"Job":spec,"Diff":true,"SecretID":"","Region":"","Namespace":""});
    let run = json!({"Job":spec,"EnforceIndex":true,"JobModifyIndex":8});
    json!({"generation":f.generation,"cleanup":false,
        "plan":call("PUT", "/v1/job/demo/plan", &plan.to_string()),
        "run":call("PUT", "/v1/jobs", &run.to_string()),
        "logs":logs.then(|| json!({"task":"app","stream":"stdout"}))})
}

/// Have the owner sign the rule that the review at `path` shows, saved with `input`.
pub(super) async fn save(f: &Fixture, path: &str, input: &Value) -> TestResponse {
    let mut passkey = f.passkey().await;
    saved_rule::save_with(&f.broker, &mut passkey, path, input).await
}

/// Always approve what `body` proposes to `action`. Returns the rule, the page that the
/// owner reviewed and the reference to the call, which is approved with it.
pub(crate) async fn always(f: &Fixture, action: &str, body: &Value) -> (Id, String, Value) {
    // The page offers a rule only once there is a passkey to sign it with.
    drop(f.passkey().await);
    let asked = f.post(action, body).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert_eq!(asked.json()["status"], "pending");
    let token = CapturingNotifier::token(&f.rung().await);
    let page = f.broker.get(&format!("/approve/{token}")).await.body;
    assert!(page.contains("Always approve…"), "{page}");
    let input = json!({"approval":{"token":token,"window":"15m"},"rule":{"agent":f.launcher(),
        "repositories":[],"cap":"15m","extras":null,"expires_at":null,"replace":null}});
    let review = save(f, &format!("/approve/{token}/automatic"), &input).await;
    let reference = json!({"operation_b64":asked.json()["operation_b64"]});
    assert_eq!(f.status(&reference).await, "approved");
    let rule = sqlx::query_scalar::<_, String>("SELECT id FROM automatic_rules WHERE agent = $1")
        .bind(f.launcher())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    (rule.parse().unwrap(), review.body, reference)
}

/// Enable the saved `rule` again, or change its end. Returns the page of the review.
pub(super) async fn enable(f: &Fixture, rule: &Id, expires_at: Option<i64>) -> String {
    let end = expires_at.map_or_else(String::new, |end| format!("&expires_at={end}"));
    let path = format!(
        "/automatic/review?agent={}&repositories=&extras=&cap=15m&replace={rule}{end}",
        f.agent
    );
    let input = json!({"approval":null,"rule":{"agent":f.agent,"repositories":[],
        "cap":"15m","extras":null,"expires_at":expires_at,"replace":rule}});
    save(f, &path, &input).await.body
}

pub(super) async fn stop(f: &Fixture, rule: &Id, how: &str) {
    let path = format!("/automatic/{rule}/{how}");
    let done = f.broker.post_json(&path, &json!({})).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

/// What `body` proposes to `action` comes to at once.
pub(crate) async fn asked(f: &Fixture, action: &str, body: &Value) -> String {
    let answer = f.post(action, body).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.json()["status"].as_str().unwrap().to_owned()
}

/// The state of the one rule of the agent with the key.
pub(super) async fn state(f: &Fixture) -> String {
    sqlx::query_scalar("SELECT state FROM automatic_rules WHERE agent = $1")
        .bind(f.agent.as_str())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap()
}

/// Start another launch for `project` and `repository`.
pub(super) async fn relaunch(f: &mut Fixture, project: &str, repository: &str) {
    relaunch_on(f, project, repository, "scheduler").await;
}

async fn relaunch_on(f: &mut Fixture, project: &str, repository: &str, target: &str) {
    f.generation = Id::random();
    let body = json!({"session":Id::random(),"generation":f.generation,"project":project,
        "repository":repository,"target":target,"goal":"check status"});
    let registered = f.post("register", &body).await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
}

/// The project that the launcher was enrolled for first.
pub(super) async fn project(f: &Fixture) -> String {
    sqlx::query_scalar(
        "SELECT project FROM proxy_launcher_policy WHERE agent = $1
         ORDER BY revision LIMIT 1",
    )
    .bind(f.agent.as_str())
    .fetch_one(&f.broker.state().pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn a_rule_approves_its_type_of_call_until_it_is_stopped() {
    let drain = format!("/v1/node/{NODE}/drain");
    // What the review says, the call it is made from and one with other arguments.
    let table = [
        (
            "list the jobs",
            request(),
            call("GET", "/v1/jobs?namespace=build&region=west&index=9", ""),
        ),
        (
            "search the jobs by their stored values",
            call("GET", "/v1/jobs?filter=Meta.key+matches+%22%5Ea%22", ""),
            call("GET", "/v1/jobs?filter=Meta.key+matches+%22%5Eb%22", ""),
        ),
        (
            "deploy any version of job",
            job("web", "one"),
            job("web", "two"),
        ),
        (
            "and delete it for good",
            call("DELETE", "/v1/job/web?purge=true", ""),
            call("DELETE", "/v1/job/web?no_shutdown_delay=true&purge=1", ""),
        ),
        (
            "in every region",
            call("DELETE", "/v1/job/web?global=true", ""),
            call("DELETE", "/v1/job/web?global=1&region=west", ""),
        ),
        (
            "run any command in any job",
            exec(ALLOC, "id"),
            exec(OTHER_ALLOC, "env"),
        ),
        (
            "read the logs of any job",
            logs(ALLOC, "stdout"),
            logs(OTHER_ALLOC, "stderr"),
        ),
        (
            "start or stop draining node",
            call("PUT", &drain, r#"{"DrainSpec":{"Deadline":1}}"#),
            call("PUT", &drain, r#"{"DrainSpec":null}"#),
        ),
        (
            "write anything to variable",
            call("PUT", "/v1/var/app/web", r#"{"Items":{"key":"one"}}"#),
            call("PUT", "/v1/var/app/web?cas=1", r#"{"Items":{"key":"two"}}"#),
        ),
        (
            "Unknown to warden",
            call("POST", "/v1/acl/token", r#"{"Type":"client"}"#),
            call("POST", "/v1/acl/token?x=1", r#"{"Type":"management"}"#),
        ),
    ];
    // Each row has an agent of its own, and all go through the same steps together.
    let launches = Fixture::several(table.len()).await;
    let broker = &launches[0].broker;
    let rows = join_all(
        launches
            .iter()
            .zip(&table)
            .map(async |(f, (says, first, same))| {
                let (rule, review, _) = Box::pin(always(f, "create", &proposal(f, first))).await;
                assert!(review.contains(says), "{says}: {review}");
                let version = format!("href=\"/automatic/{rule}/versions/1\"");
                (f, *says, proposal(f, same), rule, version)
            }),
    )
    .await;
    let rung = broker.capture.rung().len();
    let access = broker.get("/grants").await.body;
    assert_eq!(
        access.matches("Rule linked").count(),
        rows.len(),
        "{access}"
    );
    assert!(!access.contains("Auto-approved"), "{access}");
    for (_, says, _, _, version) in &rows {
        assert_eq!(access.matches(version).count(), 1, "{says}: {access}");
    }

    let before = broker.audit_events("proxy_operation").await.len();
    let come_to = async |outcome: &str| {
        join_all(rows.iter().map(async |(f, says, same, ..)| {
            assert_eq!(asked(f, "create", same).await, outcome, "{says}");
        }))
        .await;
    };
    come_to("approved").await;
    let access = broker.get("/grants").await.body;
    let auto_approved = access.matches("Auto-approved").count();
    assert_eq!(auto_approved, rows.len(), "{access}");
    assert_eq!(broker.capture.rung().len(), rung);
    let events = broker.audit_events("proxy_operation").await;
    let approved = &events[before..];
    assert_eq!(approved.len(), rows.len(), "{approved:?}");
    assert!(approved.iter().all(|event| event["outcome"] == "approved"));
    join_all(rows.iter().map(async |(f, says, _, rule, version)| {
        assert_eq!(access.matches(version).count(), 2, "{says}: {access}");
        assert_eq!(history(f).await.matches(version).count(), 1, "{says}");
        let by_rule = approved.iter().filter(|e| e["rule_id"] == json!(rule));
        assert_eq!(by_rule.count(), 1, "{says}");
        stop(f, rule, "pause").await;
    }))
    .await;
    come_to("pending").await;
    join_all(
        rows.iter()
            .map(|(f, _, _, rule, _)| enable(f, rule, Some(TEST_START + 86_400))),
    )
    .await;
    come_to("approved").await;
    join_all(
        rows.iter()
            .map(|(f, _, _, rule, _)| stop(f, rule, "delete")),
    )
    .await;
    come_to("pending").await;
}

/// Calls that name one object by its ID: what a rule for them says, whether the region that
/// they name limits them, and the call. The query is completed with a place.
const BY_ID: &[(&str, bool, &str)] = &[
    (
        "run any command in any job",
        false,
        "WS client/allocation/{id}/exec?command=%5B%22id%22%5D&task=app&tty=false&",
    ),
    (
        "read the logs of any job",
        false,
        "GET client/fs/logs/{id}?task=app&type=stdout&",
    ),
    (
        "restart any allocation",
        false,
        "PUT client/allocation/{id}/restart?",
    ),
    (
        "send any signal",
        false,
        "PUT client/allocation/{id}/signal?",
    ),
    ("read any allocation", false, "GET allocation/{id}?"),
    ("stop any allocation", true, "PUT allocation/{id}/stop?"),
    ("any deployment", true, "PUT deployment/promote/{id}?"),
    ("read any deployment", true, "GET deployment/{id}?"),
    ("read any evaluation", true, "GET evaluation/{id}?"),
];

fn by_id(line: &str, id: &str, place: &str) -> Value {
    let (method, path) = line.split_once(' ').unwrap();
    let path = format!("/v1/{}{place}", path.replace("{id}", id));
    if method == "WS" {
        let mut raw = call("GET", &path, "");
        raw["transport"] = json!("web_socket");
        return raw;
    }
    call(method, &path, "")
}

/// Nomad finds these by ID, so neither the rule nor its text is held to the namespace that a
/// call names, nor to its region where a Nomad agent may not check that.
#[tokio::test]
async fn a_rule_for_calls_by_id_says_and_covers_every_namespace() {
    let launches = Fixture::several(BY_ID.len()).await;
    let rules = join_all(
        launches
            .iter()
            .zip(BY_ID)
            .map(async |(f, (says, in_region, line))| {
                let first = proposal(f, &by_id(line, ALLOC, "namespace=default"));
                let (rule, review, _) = Box::pin(always(f, "create", &first)).await;
                assert_covers(&review, says, *in_region);
                rule
            }),
    )
    .await;
    let saved = launches[0].broker.get("/automatic").await.body;
    join_all(
        launches
            .iter()
            .zip(BY_ID)
            .zip(&rules)
            .map(async |((f, row), rule)| {
                let (says, in_region, line) = row;
                let mut cards = saved.split("<section class=\"card rule-card").skip(1);
                let card = cards.find(|card| card.contains(rule.as_str())).unwrap();
                assert_covers(card, says, *in_region);
                assert_eq!(card.contains("region <bdi>"), *in_region, "{says}");

                let elsewhere = if *in_region { "pending" } else { "approved" };
                for (place, outcome) in [
                    ("namespace=prod", "approved"),
                    ("namespace=prod&region=west", elsewhere),
                ] {
                    let other = proposal(f, &by_id(line, OTHER_ALLOC, place));
                    let asked = asked(f, "create", &other).await;
                    assert_eq!(asked, outcome, "{says} {place}");
                }
            }),
    )
    .await;
}

/// Assert that `page` says what a rule of [`BY_ID`] covers.
fn assert_covers(page: &str, says: &str, in_region: bool) {
    let place = if in_region {
        " of any namespace</h2>"
    } else {
        " of any namespace and any region</h2>"
    };
    assert!(page.contains(says), "{says}: {page}");
    assert!(page.contains(place), "{says}: {page}");
}

/// Ask for `raw`, which the saved rule of `f` must not cover, and withdraw it again.
async fn asks_the_owner(f: &Fixture, raw: &Value, what: &str) {
    let answer = f.post("create", &proposal(f, raw)).await;
    assert_eq!(answer.status, StatusCode::OK, "{what}: {}", answer.body);
    assert_eq!(answer.json()["status"], "pending", "{what}");
    assert_eq!(state(f).await, "enabled", "{what}");
    // An agent can have five that wait.
    let reference = json!({"operation_b64":answer.json()["operation_b64"]});
    let withdrawn = f.post("cancel", &reference).await;
    assert_eq!(withdrawn.json()["status"], "cancelled", "{what}");
}

#[tokio::test]
async fn a_rule_for_a_job_matches_no_call_by_id() {
    let f = Fixture::new().await;
    let job = proposal(&f, &call("GET", "/v1/job/web?namespace=default", ""));
    always(&f, "create", &job).await;
    for (says, _, line) in BY_ID {
        asks_the_owner(&f, &by_id(line, ALLOC, "namespace=default"), says).await;
    }
    // The rule still does what it is for.
    assert_eq!(asked(&f, "create", &job).await, "approved");
}

/// Nomad tells through a filter what the answer withholds, so the owner of a rule to list the
/// jobs has not allowed that.
#[tokio::test]
async fn a_rule_for_a_list_matches_no_search() {
    let f = Fixture::new().await;
    let list = call("GET", "/v1/jobs", "");
    always(&f, "create", &proposal(&f, &list)).await;
    for query in ["filter=x", "%66ilter=x", "filter=&filter=x"] {
        let search = call("GET", &format!("/v1/jobs?{query}"), "");
        let asked = asked(&f, "create", &proposal(&f, &search)).await;
        assert_eq!(asked, "pending", "{query}");
    }
}

#[tokio::test]
async fn asks_outside_the_context() {
    let stop = |path: &str| call("DELETE", path, "");
    let first = stop("/v1/job/web");
    let mut f = Box::pin(Fixture::new()).await;
    always(&f, "create", &proposal(&f, &first)).await;
    for (what, other) in [
        ("another job", stop("/v1/job/db")),
        ("another namespace", stop("/v1/job/web?namespace=prod")),
        ("another region", stop("/v1/job/web?region=west")),
        ("another action", stop("/v1/job/web?purge=true")),
        ("a stop in every region", stop("/v1/job/web?global=true")),
        ("an encoded name", stop("/v1/job/w%65b")),
        ("a trailing slash", stop("/v1/job/web/")),
    ] {
        asks_the_owner(&f, &other, what).await;
    }
    assert_eq!(asked(&f, "create", &proposal(&f, &first)).await, "approved");

    let pool = f.broker.state().pool.clone();
    let project = project(&f).await;
    let other = Id::random();
    for (project, repository) in [
        (project.as_str(), "example/another"),
        (other.as_str(), "example/service"),
    ] {
        sqlx::query(
            "INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
             SELECT agent,fingerprint,$1,$2,target,origin FROM proxy_launcher_policy
             WHERE agent='launcher' LIMIT 1",
        )
        .bind(project)
        .bind(repository)
        .execute(&pool)
        .await
        .unwrap();
        relaunch(&mut f, project, repository).await;
        let asked = asked(&f, "create", &proposal(&f, &first)).await;
        assert_eq!(asked, "pending", "{project} {repository}");
        // One that matched but for this would have been stopped for review.
        assert_eq!(state(&f).await, "enabled", "{project} {repository}");
    }
    // The same call in the same checkout, by another agent.
    sqlx::query(
        "DELETE FROM proxy_launcher_policy WHERE repository='example/another' OR project=$1",
    )
    .bind(other.as_str())
    .execute(&pool)
    .await
    .unwrap();
    device::enroll(&f).await;
    device::allow(&f).await;
    f.is_device = true;
    relaunch(&mut f, &project, "example/service").await;
    assert_eq!(asked(&f, "create", &proposal(&f, &first)).await, "pending");
    assert_eq!(state(&f).await, "enabled");
}

/// Another target asks the owner, even one with the same address and credentials.
#[tokio::test]
async fn a_rule_for_one_target_matches_no_other() {
    let mut f = Fixture::new().await;
    let stop = call("DELETE", "/v1/job/web", "");
    always(&f, "create", &proposal(&f, &stop)).await;
    f.item["title"] = json!("another");
    replace_single_item(&f.catalog, &f.item).await;
    sqlx::query("UPDATE proxy_launcher_policy SET target='another'")
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
    let project = project(&f).await;
    relaunch_on(&mut f, &project, "example/service", "another").await;
    assert_eq!(asked(&f, "create", &proposal(&f, &stop)).await, "pending");
    assert_eq!(state(&f).await, "enabled");
}

#[tokio::test]
async fn a_deployment_with_a_log_needs_a_rule_that_allows_one() {
    let table = [
        (false, false, "approved"),
        (false, true, "pending"),
        (true, false, "approved"),
        (true, true, "approved"),
    ];
    let mut launches = Fixture::several(table.len()).await;
    join_all(launches.iter_mut().zip(table).map(async |(f, row)| {
        let (allowed, wanted, outcome) = row;
        Box::pin(always(f, "deploy", &deployment(f, "one", allowed))).await;
        // A launch makes one deployment.
        let project = project(f).await;
        relaunch(f, &project, "example/service").await;
        let next = deployment(f, "two", wanted);
        let asked = asked(f, "deploy", &next).await;
        assert_eq!(asked, outcome, "rule {allowed}, deployment {wanted}");
    }))
    .await;
}

/// What a rule for calls is bound to and can change under it.
#[derive(Clone, Copy, Debug)]
enum Changed {
    Login,
    Address,
    Policy,
}

/// Replace the launcher policy by the same one, which has a new revision.
pub(super) async fn replace_policy(pool: &sqlx::PgPool) {
    sqlx::query(
        "WITH old AS (DELETE FROM proxy_launcher_policy RETURNING *)
         INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
         SELECT agent,fingerprint,project,repository,target,origin FROM old
         ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
}

impl Changed {
    /// Make the change where the operator makes it.
    async fn make(self, f: &mut Fixture) {
        let pool = f.broker.state().pool.clone();
        match self {
            Self::Login => f.item["fields"][5]["value"] = json!("rotated"),
            Self::Address => {
                let moved = "https://moved.example:4646";
                f.item["fields"][0]["value"] = json!(moved);
                sqlx::query("UPDATE proxy_launcher_policy SET origin=$1")
                    .bind(moved)
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            Self::Policy => replace_policy(&pool).await,
        }
        replace_single_item(&f.catalog, &f.item).await;
    }

    /// What the review says of it.
    const fn said(self) -> &'static str {
        match self {
            Self::Login => "The target's login or TLS settings changed.",
            Self::Address => "to <code><bdi>https://moved.example:4646</bdi></code>",
            Self::Policy => "The launcher policy that allows these calls was replaced.",
        }
    }
}

#[tokio::test]
async fn a_changed_destination_needs_review() {
    // One after the other, as the target is the same for every launch. Each starts with the
    // target as it was.
    let original = Box::pin(Fixture::new()).await;
    for changed in [Changed::Login, Changed::Address, Changed::Policy] {
        replace_single_item(&original.catalog, &original.item).await;
        let mut f = original
            .another(&format!("for-{changed:?}").to_lowercase())
            .await;
        let (rule, ..) = always(&f, "create", &proposal(&f, &request())).await;
        let project = project(&f).await;
        changed.make(&mut f).await;
        relaunch(&mut f, &project, "example/service").await;
        let body = proposal(&f, &request());
        assert_eq!(asked(&f, "create", &body).await, "pending", "{changed:?}");
        assert_eq!(state(&f).await, "needs_review", "{changed:?}");
        // The call that was approved with the rule, and not sent.
        let ended: Option<String> = sqlx::query_scalar(
            "SELECT o.ended_by FROM proxy_operations o JOIN requests r ON r.id = o.request_id
             WHERE r.agent = $1",
        )
        .bind(f.launcher())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
        let cause = Some("automatic approval rule stopped");
        assert_eq!(ended.as_deref(), cause, "{changed:?}");

        let review = enable(&f, &rule, None).await;
        for other in [Changed::Login, Changed::Address, Changed::Policy] {
            let is_said = std::mem::discriminant(&other) == std::mem::discriminant(&changed);
            assert_eq!(
                review.contains(other.said()),
                is_said,
                "{changed:?}: {review}"
            );
        }
        assert_eq!(asked(&f, "create", &body).await, "approved", "{changed:?}");
    }
}

#[tokio::test]
async fn an_ended_rule_approves_nothing() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    let (rule, ..) = always(&f, "create", &body).await;
    enable(&f, &rule, Some(TEST_START + 120)).await;
    // The approval of a call ends with the rule.
    assert_eq!(asked(&f, "create", &body).await, "approved");
    let end: i64 = sqlx::query_scalar("SELECT max(live_until) FROM proxy_operations o JOIN requests r ON r.id=o.request_id WHERE r.approval_token_hash LIKE 'automatic:%'")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(end, TEST_START + 120);
    f.broker.clock.advance(120);
    assert_eq!(asked(&f, "create", &body).await, "pending");
    let token = CapturingNotifier::token(&f.broker.capture.next().await);
    let page = f.broker.get(&format!("/approve/{token}")).await.body;
    assert!(page.contains("id=\"no-rule\""), "{page}");
}

/// A call that a rule approved lives and ends like one that the owner approved, but the owner
/// is never asked.
#[tokio::test]
async fn a_call_of_a_rule_has_five_minutes_and_its_answer_is_kept() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    always(&f, "create", &body).await;
    let rung = f.broker.capture.rung().len();
    let approved = async || {
        let made = f.post("create", &body).await.json();
        assert_eq!(made["status"], "approved");
        assert_eq!(f.pending().await, Vec::<String>::new());
        assert!(!f.broker.get("/pending").await.body.contains("/v1/jobs"));
        made["operation_b64"].clone()
    };
    answered_with(&f, &approved().await, &request(), 409).await;
    let page = history(&f).await;
    for said in [">Automatically approved</span>", "Nomad refused it (409)"] {
        assert_eq!(page.matches(said).count(), 1, "{said}: {page}");
    }
    let events = f.broker.audit_events("proxy_operation").await;
    assert_eq!(events.last().unwrap()["http_status"], 409);

    let unsent = json!({"operation_b64":approved().await});
    f.broker.clock.advance(299);
    assert_eq!(f.status(&unsent).await, "approved");
    f.broker.clock.advance(1);
    assert_eq!(f.status(&unsent).await, "expired");
    assert_eq!(f.broker.capture.rung().len(), rung);
}

#[tokio::test]
async fn removing_a_rule_stops_its_running_call() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    let (rule, _, first) = always(&f, "create", &body).await;
    let approved = f.post("create", &body).await.json();
    assert_eq!(approved["status"], "approved");
    let call = json!({"operation_b64":approved["operation_b64"],"request":request()});
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    // Never opened: only the removal can end the call.
    let gate = Gate::new();
    f.upstream
        .script_route(PATH, Scripted::with_body(200, "[]").held_by(&gate));
    let owner = async {
        until("the call reaches Nomad", || {
            let received = f.upstream.received();
            received.iter().any(|call| call.path_and_query == PATH)
        })
        .await;
        stop(&f, &rule, "delete").await;
    };
    let (sent, ()) = tokio::join!(f.post("use", &call), owner);
    assert!(!sent.status.is_success(), "{}", sent.body);
    // The call that the owner approved with the rule was not sent, and ended with it.
    assert_eq!(f.status(&first).await, "revoked");
    let events = f.broker.audit_events("proxy_operation").await;
    let by = |outcome| {
        let ended = events.iter().filter(|event| event["outcome"] == outcome);
        ended.map(|event| &event["by"]).collect::<Vec<_>>()
    };
    assert_eq!(by("stopped"), ["automatic approval rule stopped"]);
    assert_eq!(by("revoked"), ["automatic approval rule stopped"]);
}

/// The tool leaves a call that a rule approved, and the owner stops the rule: the first of the
/// two is what ended it, and the only one on record.
#[tokio::test]
async fn a_call_of_a_rule_keeps_what_ended_it_first() {
    let left = "the command stopped waiting, or lost contact with warden, after it was approved";
    let stopped = "the automatic approval rule behind it was stopped";
    let launches = Fixture::several(2).await;
    for (f, (leaves_first, by, reason)) in launches.iter().zip([
        (true, "caller timeout", left),
        (false, "automatic approval rule stopped", stopped),
    ]) {
        let earlier = f.broker.audit_events("proxy_operation").await.len();
        let body = proposal(f, &request());
        let (rule, _, first) = always(f, "create", &body).await;
        answer(f);
        let send = json!({"operation_b64":first["operation_b64"],"request":request()});
        assert_eq!(f.post("use", &send).await.status, StatusCode::OK);
        let made = f.post("create", &body).await.json();
        assert_eq!(made["status"], "approved");
        let call = json!({"operation_b64":made["operation_b64"]});

        if leaves_first {
            assert_eq!(f.post("abandon", &call).await.status, StatusCode::OK);
            stop(f, &rule, "delete").await;
        } else {
            stop(f, &rule, "delete").await;
            assert_eq!(f.post("abandon", &call).await.status, StatusCode::OK);
        }

        let told = f.post("status", &call).await.json();
        assert_eq!(told["status"], "revoked", "{by}");
        let cause = json!({"by": by, "reason": reason});
        assert_eq!(told["ended"], cause, "{by}");
        let id: String = sqlx::query_scalar(
            "SELECT id FROM requests WHERE approval_token_hash LIKE 'automatic:%' AND agent = $1",
        )
        .bind(f.launcher())
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
        let answer = f.api("GET", &format!("/v1/requests/{id}")).await.json();
        assert_eq!(answer["status"], "revoked", "{by}");
        assert_eq!(answer["ended"], cause, "{by}");
        let path = format!("/history?outcome=caller_timeout&agent={}", f.launcher());
        let page = f.broker.get(&path).await.body;
        assert_eq!(page.contains("/v1/jobs"), leaves_first, "{by}: {page}");
        assert!(history(f).await.contains(by), "{by}");
        let events = f.broker.audit_events("proxy_operation").await;
        let ended = events[earlier..]
            .iter()
            .filter(|event| !event["by"].is_null());
        let causes: Vec<_> = ended.map(|event| &event["by"]).collect();
        assert_eq!(causes, [by]);
        assert_eq!(f.broker.audit_events("request_ended").await.len(), 0);
    }
}

/// The owner opens the review of a rule, or is on it, when the tool gives up.
#[tokio::test]
async fn the_review_of_a_rule_says_that_its_request_ended() {
    const SAID: &str =
        "The command stopped waiting, or lost contact with warden, before you answered.";
    let f = Fixture::new().await;
    let mut passkey = f.broker.enroll_soft_passkey().await;
    let (reference, url, _) = f.propose().await;
    let path = format!("{url}/automatic");
    let review = f.broker.get(&path).await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    let digest = review.body.split_once("data-digest=\"").unwrap().1;
    let digest = digest.split_once('"').unwrap().0;
    let token = url.strip_prefix("/approve/").unwrap();
    let input = json!({"approval":{"token":token,"window":"15m"},"rule":{"agent":"launcher",
        "repositories":[],"cap":"15m","extras":null,"expires_at":null,"replace":null}});
    let begin = json!({"input":input,"digest":digest});
    let started = f.broker.post_json("/automatic/begin", &begin).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &started);

    assert_eq!(f.post("abandon", &reference).await.status, StatusCode::OK);

    let page = f.broker.get(&path).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.body);
    assert!(page.body.contains("<h1>"), "not a page: {}", page.body);
    assert!(page.body.contains(SAID), "{}", page.body);
    let finish = json!({"input":input,"ceremony":ceremony,"credential":credential});
    for (step, body) in [("begin", &begin), ("finish", &finish)] {
        let late = f
            .broker
            .post_json(&format!("/automatic/{step}"), body)
            .await;
        assert_eq!(late.status, StatusCode::CONFLICT, "{step}: {}", late.body);
        assert!(late.body.contains(SAID), "{step}: {}", late.body);
    }
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM automatic_rules")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(rules, 0);
    assert_eq!(f.status(&reference).await, "cancelled");
}

/// The step that changes the cluster is recorded with who approved its deployment: the owner,
/// or a rule and no passkey.
#[tokio::test]
async fn a_step_of_a_deployment_names_the_rule_that_approved_it() {
    let mut f = Fixture::new().await;
    let mut body = deployment(&f, "one", false);
    let (rule, _, first) = always(&f, "deploy", &body).await;
    let mut root = first["operation_b64"].clone();
    for by_rule in [false, true] {
        if by_rule {
            let project = project(&f).await;
            relaunch(&mut f, &project, "example/service").await;
            body = deployment(&f, "two", false);
            let approved = f.post("deploy", &body).await.json();
            assert_eq!(approved["status"], "approved");
            root = approved["operation_b64"].clone();
        }
        let plan =
            json!({"JobModifyIndex":8,"Diff":{"ID":"demo","Type":"Edited"},"FailedTGAllocs":null});
        let planned = execute(&f, &root, &body["plan"], plan).await;
        assert_eq!(planned, StatusCode::OK);
        let registration = propose(&f, &body["run"]).await;
        assert_eq!(registration.json()["status"], "approved");

        let events = f.broker.audit_events("proxy_operation").await;
        let step = events.last().unwrap();
        let outcome = step["outcome"].as_str().unwrap();
        assert!(outcome.starts_with("deployment-approved/"), "{step}");
        assert_eq!(step["passkey_id"].is_null(), by_rule, "{step}");
        let named = [json!(rule), json!(1)].map(|value| by_rule.then_some(value));
        assert_eq!(
            [step.get("rule_id"), step.get("revision")],
            named.each_ref().map(Option::as_ref)
        );
    }
}

#[tokio::test]
async fn pausing_a_rule_stops_the_steps_of_its_deployment() {
    let mut f = Fixture::new().await;
    let (rule, ..) = always(&f, "deploy", &deployment(&f, "one", false)).await;
    let project = project(&f).await;
    relaunch(&mut f, &project, "example/service").await;
    let body = deployment(&f, "two", false);
    let root = f.post("deploy", &body).await.json();
    assert_eq!(root["status"], "approved");
    let plan =
        json!({"JobModifyIndex":8,"Diff":{"ID":"demo","Type":"Edited"},"FailedTGAllocs":null});
    let planned = execute(&f, &root["operation_b64"], &body["plan"], plan).await;
    assert_eq!(planned, StatusCode::OK);
    stop(&f, &rule, "pause").await;
    let reference = json!({"operation_b64":root["operation_b64"]});
    assert_eq!(f.status(&reference).await, "revoked");
    let registration = propose(&f, &body["run"]).await;
    assert_eq!(registration.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_completed_call_stays_completed_when_its_rule_is_removed() {
    let f = Fixture::new().await;
    let (rule, _, first) = always(&f, "create", &proposal(&f, &request())).await;
    answer(&f);
    let call = json!({"operation_b64":first["operation_b64"],"request":request()});
    assert_eq!(f.post("use", &call).await.status, StatusCode::OK);
    stop(&f, &rule, "delete").await;
    assert_eq!(f.status(&first).await, "completed");
}

#[tokio::test]
async fn a_rule_holds_nothing_of_its_call_but_the_permission() {
    let f = Fixture::new().await;
    let body = json!({"Items":{"key":"marker-in-body"}}).to_string();
    let raw = call("PUT", "/v1/var/app/web?cas=1&x=marker-in-query", &body);
    always(&f, "create", &proposal(&f, &raw)).await;
    assert_eq!(asked(&f, "create", &proposal(&f, &raw)).await, "approved");
    let stored = super::requests::dump(&f).await;
    let told = format!("{:?}", f.broker.capture.rung());
    for page in [&stored, &told, &f.broker.get("/automatic").await.body] {
        assert!(!page.contains("marker-in-"), "{page}");
    }
    assert!(stored.contains("write_variable"), "{stored}");
}
