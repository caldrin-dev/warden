//! A git push that the owner approved: the branches are listed for it, and then its pack is sent once,
//! to the branch and with the commits that the owner was shown.

use std::fmt::Write as _;

use axum::body::Body;
use axum::http::{Version, header};
use futures_util::stream;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};

use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::{HttpsUpstream, TestBroker, TestLaunch, TestLauncher, TestResponse};
use warden_broker_proto::launch::call::CreateCall;
use warden_broker_proto::operation::Digest;
use warden_broker_proto::{Id, Window};

use super::StatusCode;
use super::git::{ADVERTISE, fetcher, fetching, ledger, may_fetch};
use super::github::held::owner_revokes;
use super::github::{
    REPOSITORY, approve, approved_as, approved_at_once, at_github, calls, hand_over, handing_over,
    mints, told, wait_for_owner,
};
use super::launches::{PROJECT, refused};

mod cut;

const BRANCH: &str = "topic/a";
const OLD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NEW: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ZERO: &str = "0000000000000000000000000000000000000000";
const PACK: &str = "PACK0000000000000000000000000000";
const CAPABILITIES: &str = "report-status-v2 side-band-64k object-format=sha1 agent=git/2.54.0";

const REFS: &str = "/example/service.git/info/refs?service=git-receive-pack";
const RECEIVE: &str = "/example/service.git/git-receive-pack";
const REFS_MEDIA: &str = "application/x-git-receive-pack-advertisement";
const RECEIVE_MEDIA: &str = "application/x-git-receive-pack-result";

/// What a project is enrolled for that may do what [`may_fetch`] says, and push to the branches that
/// start with one of `prefixes`.
pub(super) fn may_push(prefixes: &[&str]) -> Value {
    let mut entries = may_fetch();
    entries
        .as_array_mut()
        .unwrap()
        .extend(prefixes.iter().map(|prefix| {
            json!({
                "project": PROJECT, "repository": REPOSITORY, "repository_id": 1001,
                "permission": {"kind": "push", "prefix": prefix},
            })
        }));
    entries
}

/// The launcher `name` whose project may push to `topic/`, and one launch of it.
pub(super) async fn pusher<'a>(
    broker: &'a TestBroker,
    name: &str,
) -> (TestLauncher<'a>, TestLaunch) {
    let launcher = TestLauncher::stored(broker, name, &may_push(&["topic/"])).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

/// The bytes of a push with a command for each of `updates`, the old commit, the new one and the
/// name, and with `capabilities`.
fn commands(updates: &[(&str, &str, &str)], capabilities: &str) -> Vec<u8> {
    let mut bytes = "rpc\n".to_owned();
    for (i, (old, new, name)) in updates.iter().enumerate() {
        let after = if i == 0 {
            format!("\0 {capabilities}")
        } else {
            String::new()
        };
        let line = format!("{old} {new} {name}{after}\n");
        write!(bytes, "{:04x}{line}", line.len() + 4).unwrap();
    }
    (bytes + "0000" + PACK).into_bytes()
}

/// The bytes of a push that moves [`BRANCH`] from [`OLD`] to [`NEW`].
pub(super) fn pack() -> Vec<u8> {
    commands(&[(OLD, NEW, &format!("refs/heads/{BRANCH}"))], CAPABILITIES)
}

/// What asks for the push that [`pack`] makes, by exactly `bytes`, which can do something else.
pub(super) fn pushing(launch: &TestLaunch, bytes: &[u8]) -> CreateCall {
    let call = json!({
        "kind": "push", "branch": BRANCH, "old": OLD, "new": NEW,
        "pack": {"bytes": PACK.len(), "sha256": Digest::of(PACK.as_bytes())},
    });
    described(launch, call, bytes)
}

/// What asks for the list of branches for a push.
pub(super) fn listing(launch: &TestLaunch) -> CreateCall {
    described(launch, json!({"kind": "push_refs"}), ADVERTISE)
}

/// What asks for `call` by exactly `bytes`.
fn described(launch: &TestLaunch, call: Value, bytes: &[u8]) -> CreateCall {
    let mut asked = json!(fetching(launch, bytes));
    asked["call"] = call;
    serde_json::from_value(asked).unwrap()
}

/// What `asked` has for `call` with `value` in the place of `field`.
fn with(asked: &CreateCall, field: &str, value: Value) -> CreateCall {
    let mut changed = json!(asked);
    changed["call"][field] = value;
    serde_json::from_value(changed).unwrap()
}

/// Have GitHub say that nothing protects [`BRANCH`], whose last commit is [`OLD`].
fn is_free(upstream: &HttpsUpstream) {
    let branch = json!({"name": BRANCH, "protected": false, "commit": {"sha": OLD}});
    says(upstream, "main", "[]", &branch);
}

/// Have GitHub say what the default branch is, and the rules and the state of [`BRANCH`], which is
/// null if there is no such branch.
fn says(upstream: &HttpsUpstream, default: &str, rules: &str, branch: &Value) {
    let base = format!("/repos/{REPOSITORY}");
    let found = if branch.is_null() { 404 } else { 200 };
    for (path, status, answer) in [
        (
            base.clone(),
            200,
            json!({"default_branch": default}).to_string(),
        ),
        (
            format!("{base}/rules/branches/topic%2Fa"),
            200,
            rules.to_owned(),
        ),
        (
            format!("{base}/branches/topic%2Fa"),
            found,
            branch.to_string(),
        ),
    ] {
        upstream.script_route(&path, Scripted::with_body(status, answer));
    }
}

/// Have git take a push with `answer`.
fn takes(broker: &TestBroker, upstream: &HttpsUpstream, answer: Scripted) {
    mints(broker, upstream, &[("contents", "write")]);
    is_free(upstream);
    upstream.script_route(RECEIVE, answer.header("content-type", RECEIVE_MEDIA));
}

/// How often git got a pack.
fn packs(upstream: &HttpsUpstream) -> usize {
    let sent = calls(upstream);
    sent.iter()
        .filter(|call| call.path_and_query == RECEIVE)
        .count()
}

async fn use_push(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
    bytes: &[u8],
) -> TestResponse {
    hand_over(broker, launch, operation.as_str(), bytes.to_vec()).await
}

/// What a push is called in a failure, its description, and the bytes that are sent as it.
type Sent = (&'static str, CreateCall, Vec<u8>);

/// That none of `pushes`, which the owner approved as they are described, is taken with its bytes.
async fn are_not_taken(
    broker: &TestBroker,
    upstream: &HttpsUpstream,
    launch: &TestLaunch,
    pushes: &[Sent],
) {
    // No more calls of one launch than these wait together.
    for pushes in pushes.chunks(8) {
        let calls: Vec<_> = pushes
            .iter()
            .map(|(_, asked, _)| (launch, asked.clone()))
            .collect();
        let operations = approved_at_once(broker, &calls).await;
        for ((what, _, bytes), operation) in pushes.iter().zip(operations) {
            let answer = use_push(broker, launch, &operation, bytes).await;
            assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{what}");
            assert_eq!(answer.json()["code"], "invalid", "{what}");
            assert!(upstream.received().is_empty(), "{what}");
            let status = told(broker, launch, &operation).await;
            assert_eq!(status["status"], "approved", "{what}");
        }
    }
}

/// That the project of `launch` may not ask for `asked`, and nobody was asked.
pub(super) async fn is_not_enrolled(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) {
    let before = broker.capture.rung().len();
    let answer = launch
        .post(broker, "/v1/launch/create", &json!(asked))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let expected = json!({"status": "refused", "reason": "not_enrolled"});
    assert_eq!(answer.json(), expected);
    assert_eq!(broker.capture.rung().len(), before);
    assert!(!broker.holds_calls());
}

#[tokio::test]
async fn a_push_reaches_the_upstream_once() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = pusher(&broker, "desk-app").await;

    let (operation, link) = wait_for_owner(&broker, &launch, &listing(&launch)).await;
    let page = broker.get(&format!("/approve/{link}")).await.body;
    assert!(page.contains("list of branches for a git push"), "{page}");
    approve(&broker, &link).await;
    mints(&broker, &upstream, &[("contents", "write")]);
    let refs = Scripted::with_body(200, "0000").header("content-type", REFS_MEDIA);
    upstream.script_route(REFS, refs);
    let answer = use_push(&broker, &launch, &operation, ADVERTISE).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body, "0000");
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "completed");

    let bytes = pack();
    let (operation, link) = wait_for_owner(&broker, &launch, &pushing(&launch, &bytes)).await;
    let page = broker.get(&format!("/approve/{link}")).await.body;
    for said in ["Can modify: branch topic/a", "git push topic/a", OLD, NEW] {
        assert!(page.contains(said), "{said}: {page}");
    }
    assert!(!page.contains("Read-only"), "{page}");
    approve(&broker, &link).await;
    takes(
        &broker,
        &upstream,
        Scripted::with_body(200, "000eunpack ok\n0000"),
    );
    let answer = use_push(&broker, &launch, &operation, &bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body, "000eunpack ok\n0000");
    let done = ("completed".to_owned(), Some(200));
    assert_eq!(ledger(&broker, &operation).await, done);

    // Each by its own credential, to write to that repository alone.
    let received = upstream.received();
    let paths: Vec<_> = received
        .iter()
        .map(|request| request.path_and_query.as_str())
        .collect();
    let [mint, listed, again, _, _, _, sent] = received.as_slice() else {
        panic!("{paths:?}");
    };
    for mint in [mint, again] {
        let asked: Value = serde_json::from_slice(&mint.body).unwrap();
        assert_eq!(asked["repository_ids"], json!([1001]));
        let writes = json!({"contents": "write", "metadata": "read"});
        assert_eq!(asked["permissions"], writes);
    }
    assert_eq!((listed.method.as_str(), paths[1]), ("GET", REFS));
    assert_eq!((sent.method.as_str(), paths[6]), ("POST", RECEIVE));
    assert_eq!(sent.body, bytes[4..]);

    let answer = use_push(&broker, &launch, &operation, &bytes).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(upstream.received().len(), 7);
    let history = broker.get("/history").await.body;
    assert!(history.contains("git push topic/a"), "{history}");
    let unread = "Git answered. Warden does not read whether it took the push: look at the branch.";
    assert_eq!(history.matches(unread).count(), 1, "{history}");
}

/// GitHub says before it whether there is such a branch.
#[tokio::test]
async fn a_push_creates_a_branch_only_if_there_is_none() {
    let _few = warden_broker::testkit::few_sessions();
    let bytes = commands(
        &[(ZERO, NEW, &format!("refs/heads/{BRANCH}"))],
        CAPABILITIES,
    );
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = pusher(&broker, "desk-app").await;
    let mut scenes = broker.into_scenes().await;
    for exists in [false, true] {
        let broker = scenes.next().await;
        upstream.forget();
        let asked = with(&pushing(&launch, &bytes), "old", json!(ZERO));
        let operation = approved_as(&broker, &launch, &asked).await;
        if exists {
            takes(&broker, &upstream, Scripted::with_body(200, "0000"));
        } else {
            mints(&broker, &upstream, &[("contents", "write")]);
            says(&upstream, "main", "[]", &Value::Null);
            let taken = Scripted::with_body(200, "0000").header("content-type", RECEIVE_MEDIA);
            upstream.script_route(RECEIVE, taken);
        }
        let answer = use_push(&broker, &launch, &operation, &bytes).await;
        let status = told(&broker, &launch, &operation).await;
        if exists {
            refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");
            let never = json!({"never_sent": {"status": null}});
            assert_eq!(status["status"], never);
            assert_eq!(packs(&upstream), 0);
        } else {
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
            assert_eq!(status["status"], "completed");
            let received = upstream.received();
            assert_eq!(received.last().unwrap().path_and_query, RECEIVE);
            assert_eq!(received.last().unwrap().body, bytes[4..]);
            assert_eq!(packs(&upstream), 1);
        }
    }
}

/// The app gave the true hash of its bytes, and described another push than they make.
#[tokio::test]
async fn a_push_goes_to_the_described_branch_only() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = pusher(&broker, "desk-app").await;
    let bytes = pack();
    let other = "c".repeat(40);
    let mut pushes = Vec::new();
    let true_pack = json!(pushing(&launch, &bytes))["call"]["pack"].take();
    for (field, value) in [
        ("branch", json!("topic/b")),
        ("old", json!(other)),
        ("old", json!(ZERO)),
        ("new", json!(other)),
        (
            "pack",
            json!({"bytes": 33, "sha256": true_pack["sha256"].clone()}),
        ),
        ("pack", json!({"bytes": 32, "sha256": Digest::of(b"other")})),
    ] {
        let asked = with(&pushing(&launch, &bytes), field, value);
        pushes.push((field, asked, bytes.clone()));
    }
    let reference = format!("refs/heads/{BRANCH}");
    for (what, update) in [
        ("another branch sent", (OLD, NEW, "refs/heads/topic/b")),
        ("another old commit sent", (other.as_str(), NEW, &reference)),
        ("a new branch sent", (ZERO, NEW, &reference)),
        ("another new commit sent", (OLD, &other, &reference)),
    ] {
        let sent = commands(&[update], CAPABILITIES);
        let asked = pushing(&launch, &sent);
        pushes.push((what, asked, sent));
    }
    // Nor do other bytes than those that were described make it, or those of another kind.
    let fetch = b"rpc\n0014command=ls-refs\n00010000".as_slice();
    let mut longer = bytes.clone();
    longer.push(b'0');
    for (what, asked, sent) in [
        ("another pack", pushing(&launch, &bytes), longer.as_slice()),
        ("a list for a push", pushing(&launch, ADVERTISE), ADVERTISE),
        ("a fetch for a push", pushing(&launch, fetch), fetch),
        (
            "a push for a list",
            described(&launch, json!({"kind": "push_refs"}), &bytes),
            bytes.as_slice(),
        ),
        (
            "a fetch for a list",
            described(&launch, json!({"kind": "push_refs"}), fetch),
            fetch,
        ),
    ] {
        pushes.push((what, asked, sent.to_vec()));
    }
    are_not_taken(&broker, &upstream, &launch, &pushes).await;
}

#[tokio::test]
async fn a_push_outside_the_prefixes_or_to_a_protected_branch_is_refused() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, upstream) = at_github(20).await;
    let launcher = TestLauncher::stored(&broker, "desk-app", &may_push(&["topic/"])).await;
    let launch = launcher.register(&Id::random()).await;
    let bytes = pack();
    let asked = pushing(&launch, &bytes);
    for branch in ["other/x", "topicx/a", "topic"] {
        is_not_enrolled(&broker, &launch, &with(&asked, "branch", json!(branch))).await;
    }
    // Nobody is asked about a push that no bytes could make.
    let before = broker.capture.rung().len();
    let too_long = json!({"bytes": 16 * 1024 * 1024 + 1, "sha256": Digest::of(b"")});
    for (field, value) in [
        ("branch", json!("main")),
        ("branch", json!("Main/a")),
        ("branch", json!("release/1")),
        ("new", json!(ZERO)),
        ("new", json!(OLD)),
        ("pack", too_long),
        ("pack", json!({"bytes": 31, "sha256": Digest::of(b"")})),
    ] {
        let body = json!(with(&asked, field, value.clone()));
        let answer = launch.post(&broker, "/v1/launch/create", &body).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        let said = answer.json()["error"].to_string();
        assert!(said.contains("one branch"), "{field}, {value}: {said}");
    }
    // What an app describes has a shorter name than what git and an agent take.
    let long = format!("{BRANCH}{}", "a".repeat(121 - BRANCH.len()));
    let mut body = json!(asked);
    body["call"]["branch"] = json!(long);
    let answer = launch.post(&broker, "/v1/launch/create", &body).await;
    refused(&answer, StatusCode::BAD_REQUEST, "invalid");
    let said = answer.json()["error"].to_string();
    assert!(said.contains("at most 120 characters"), "{said}");
    assert_eq!(broker.capture.rung().len(), before);

    // The tag and the plain name end as the approved branch does, so only the kind of what they
    // name can refuse them. No description is of main or of a delete, as seen above: that their
    // bytes are refused too is tested where they are read.
    let (topic, second) = ("refs/heads/topic/a", "refs/heads/topic/b");
    let with_options = format!("{CAPABILITIES} push-options");
    let pushes = [
        (
            "a tag",
            commands(&[(OLD, NEW, "refs/tags/topic/a")], CAPABILITIES),
        ),
        (
            "a plain name",
            commands(&[(OLD, NEW, BRANCH)], CAPABILITIES),
        ),
        (
            "two commands",
            commands(&[(OLD, NEW, topic), (OLD, NEW, second)], CAPABILITIES),
        ),
        (
            "a push option",
            commands(&[(OLD, NEW, topic)], &with_options),
        ),
    ]
    .map(|(what, sent)| (what, pushing(&launch, &sent), sent));
    are_not_taken(&broker, &upstream, &launch, &pushes).await;

    // GitHub is asked about the branch before it gets the pack.
    let free = json!({"name": BRANCH, "protected": false, "commit": {"sha": OLD}});
    let protected = json!({"name": BRANCH, "protected": true, "commit": {"sha": OLD}});
    let moved = json!({"name": BRANCH, "protected": false, "commit": {"sha": "c".repeat(40)}});
    for (what, default, rules, branch) in [
        ("the default branch", BRANCH, "[]", &free),
        ("a rule", "main", r#"[{"type":"deletion"}]"#, &free),
        ("a protected branch", "main", "[]", &protected),
        ("a moved old commit", "main", "[]", &moved),
    ] {
        upstream.forget();
        let operation = approved_as(&broker, &launch, &pushing(&launch, &bytes)).await;
        mints(&broker, &upstream, &[("contents", "write")]);
        says(&upstream, default, rules, branch);
        upstream.script_route(RECEIVE, Scripted::with_body(200, "0000"));
        let answer = use_push(&broker, &launch, &operation, &bytes).await;
        assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{what}");
        assert_eq!(answer.json()["code"], "not_sent", "{what}");
        assert!(!calls(&upstream).is_empty(), "{what}");
        assert_eq!(packs(&upstream), 0, "{what}");
        let status = told(&broker, &launch, &operation).await;
        let never = json!({"never_sent": {"status": null}});
        assert_eq!(status["status"], never, "{what}");
        let again = use_push(&broker, &launch, &operation, &bytes).await;
        refused(&again, StatusCode::CONFLICT, "conflict");
        assert_eq!(packs(&upstream), 0, "{what}");
    }
}

/// The project may still ask for other things, and push to other branches.
#[tokio::test]
async fn a_prefix_withdrawn_after_the_approval_stops_the_push() {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = pusher(&broker, "desk-app").await;
    let bytes = pack();
    let push = approved_as(&broker, &launch, &pushing(&launch, &bytes)).await;
    let list = approved_as(&broker, &launch, &listing(&launch)).await;
    let (waits, link) = wait_for_owner(&broker, &launch, &pushing(&launch, &bytes)).await;
    // It is another entry when it is there again, which the owner was not asked by.
    for prefixes in [["other/"].as_slice(), &["other/", "topic/"]] {
        launcher.enrol(&may_push(prefixes)).await;
        for (operation, bytes) in [(&push, bytes.as_slice()), (&list, ADVERTISE)] {
            let answer = use_push(&broker, &launch, operation, bytes).await;
            refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
            let status = told(&broker, &launch, operation).await;
            assert_eq!(status["status"], "approved");
        }
        // One that waits still does, and cannot be approved.
        let answer = broker.begin_approval(&link, Window::M15).await;
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        let why = "what this project may ask for changed since the app asked for this call, so \
                   nothing was approved";
        assert_eq!(answer.json()["error"], why);
        let answer = use_push(&broker, &launch, &waits, &bytes).await;
        refused(&answer, StatusCode::CONFLICT, "not_approved");
        let status = told(&broker, &launch, &waits).await;
        assert_eq!(status["status"], "pending");
        assert!(upstream.received().is_empty());
    }
}

/// To fetch is another permission, and so is to write the contents by GitHub's API.
#[tokio::test]
async fn listing_refs_for_a_push_needs_a_push_entry() {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = fetcher(&broker, "desk-app").await;
    let mut entries = may_fetch();
    let mut writes = entries[0].clone();
    writes["permission"] = json!({"kind": "github", "right": "contents:write"});
    entries.as_array_mut().unwrap().push(writes);
    launcher.enrol(&entries).await;
    is_not_enrolled(&broker, &launch, &listing(&launch)).await;
    is_not_enrolled(&broker, &launch, &pushing(&launch, &pack())).await;
    assert!(upstream.received().is_empty());
}

/// Its answer is a stream, whose end says that it is whole.
#[tokio::test]
async fn a_push_over_http_1_0_or_too_long_is_refused_and_keeps_its_approval() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = pusher(&broker, "desk-app").await;
    let bytes = pack();
    for (asked, bytes) in [
        (listing(&launch), ADVERTISE),
        (pushing(&launch, &bytes), bytes.as_slice()),
    ] {
        let operation = approved_as(&broker, &launch, &asked).await;
        for (version, length, status, code) in [
            (Version::HTTP_10, bytes.len(), 505, "http_version"),
            (Version::HTTP_11, 16 * 1024 * 1024 + 1, 413, "too_large"),
        ] {
            // Whoever waits for any of it gets no answer to give but that it did not arrive.
            let body = Body::from_stream(stream::pending::<std::io::Result<Vec<u8>>>());
            let mut request = handing_over(&launch, operation.as_str(), body);
            *request.version_mut() = version;
            let headers = request.headers_mut();
            headers.insert(header::CONTENT_LENGTH, length.into());
            let response = broker.api_stream(request).await;
            assert_eq!(response.status().as_u16(), status, "{code}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let answer: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(answer["code"], code, "{answer}");
            let status = told(&broker, &launch, &operation).await;
            assert_eq!(status["status"], "approved");
        }
    }
    assert!(upstream.received().is_empty());
}

/// What the owner is told after Revoke. The page cannot tell how far the push was.
#[tokio::test]
async fn revoking_a_push_does_not_say_that_the_branch_is_as_it_was() {
    let (broker, _) = at_github(10).await;
    let (_, launch) = pusher(&broker, "desk-app").await;
    for (asked, expected) in [
        (
            pushing(&launch, &pack()),
            "Revoked. If the push was already sent, the branch may have been updated.",
        ),
        (
            listing(&launch),
            "Revoked. The request is ended. The launcher keeps what it already got of the list.",
        ),
    ] {
        let operation = approved_as(&broker, &launch, &asked).await;
        assert_eq!(owner_revokes(&broker, &launch, &operation).await, expected);
    }
}

/// Git has the pack then, whatever it answers: the branch may have moved.
#[tokio::test]
async fn a_push_that_git_does_not_answer_as_git_may_have_been_done() {
    let bytes = pack();
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = pusher(&broker, "desk-app").await;
    let mut scenes = broker.into_scenes().await;
    for answer in [Scripted::with_body(403, "no"), Scripted::unanswered()] {
        let broker = scenes.next().await;
        upstream.forget();
        let operation = approved_as(&broker, &launch, &pushing(&launch, &bytes)).await;
        takes(&broker, &upstream, answer);
        let answer = use_push(&broker, &launch, &operation, &bytes).await;
        refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
        let why = answer.json()["error"].to_string();
        assert!(why.contains("the branch may have been updated"), "{why}");
        assert!(why.contains("Never send it again"), "{why}");
        assert_eq!(packs(&upstream), 1);
    }
}
