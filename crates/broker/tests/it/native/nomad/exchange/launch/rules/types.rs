//! Which calls a rule that always approves covers, for each type of call.

use futures_util::future::join_all;

use super::{Fixture, StatusCode, request, state, stop};
use super::{TEST_START, Value, always, asked, call, enable, json, proposal};

const NODE: &str = "01234567-89ab-cdef-0123-456789abcdef";
const ALLOC: &str = "22222222-2222-4222-8222-222222222222";
const OTHER_ALLOC: &str = "33333333-3333-4333-8333-333333333333";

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

/// What the review says, the call that the rule is made from and one with other arguments.
fn types_of_call() -> [(&'static str, Value, Value); 10] {
    let drain = format!("/v1/node/{NODE}/drain");
    [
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
    ]
}

#[tokio::test]
async fn a_rule_approves_its_type_of_call_until_it_is_stopped() {
    let table = types_of_call();
    // Each row has an agent of its own, and all go through the same steps together.
    let launches = Fixture::several_with_a_passkey(table.len()).await;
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
    // Of every agent, with room for all their calls.
    let history = broker.get("/history").await.body;
    join_all(rows.iter().map(async |(f, says, _, rule, version)| {
        assert_eq!(access.matches(version).count(), 2, "{says}: {access}");
        assert_eq!(history.matches(version).count(), 1, "{says}");
        // It is in the row of its own agent.
        let row = history.split("<tr>").find(|row| row.contains(version));
        let agent = format!("<bdi>{}</bdi>", f.launcher());
        assert!(row.unwrap().contains(&agent), "{says}: {row:?}");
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
    let launches = Fixture::several_with_a_passkey(BY_ID.len()).await;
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
pub(super) async fn asks_the_owner(f: &Fixture, raw: &Value, what: &str) {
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
    // An agent can have five that wait.
    for some in BY_ID.chunks(5) {
        let asks = some.iter().map(async |(says, _, line)| {
            asks_the_owner(&f, &by_id(line, ALLOC, "namespace=default"), says).await;
        });
        join_all(asks).await;
    }
    // The rule still does what it is for.
    assert_eq!(asked(&f, "create", &job).await, "approved");
}
