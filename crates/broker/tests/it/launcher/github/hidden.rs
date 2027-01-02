//! What the owner could not see, or was told that Warden checks before the call is sent: a body of
//! which the page had only the size and the hash, the permissions that it needs, the repository of
//! what a GraphQL body names, and what the credential can do.

use super::*;

/// All that the calls here need, so that no enrolment refuses a lie.
const RIGHTS: [&str; 4] = [
    "issues:read",
    "issues:write",
    "pull_requests:read",
    "contents:write",
];

/// What comments on the issue or pull request with the ID `I_one`.
pub(super) fn comments() -> Value {
    let body = json!({
        "query": "mutation($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}",
        "variables": {"input": {"subjectId": "I_one", "body": "done"}},
    });
    github_payload("POST", "/graphql", "", &body.to_string())
}

/// What reads the titles of issues, also by GraphQL.
fn reads_titles() -> Value {
    let query =
        "query{repository(owner:\"example\",name:\"service\"){issues(first:5){nodes{title}}}}";
    let body = json!({ "query": query }).to_string();
    github_payload("POST", "/graphql", "", &body)
}

/// `asked` with `value` at `pointer` of its call.
fn with(asked: &CreateCall, pointer: &str, value: Value) -> CreateCall {
    let mut changed = json!(asked);
    *changed["call"].pointer_mut(pointer).unwrap() = value;
    serde_json::from_value(changed).unwrap()
}

/// `asked` without the text of its body.
fn hidden(asked: &CreateCall) -> CreateCall {
    let mut changed = json!(asked);
    let body = changed["call"]["body"].as_object_mut().unwrap();
    assert!(body.remove("text").is_some());
    serde_json::from_value(changed).unwrap()
}

/// The hash of the body that was asked for.
fn body_of(asked: &CreateCall) -> Digest {
    let hash = json!(asked)["call"]["body"]["sha256"].clone();
    serde_json::from_value(hash).unwrap()
}

/// GitHub's answer to the question which repository the node `id` is in.
pub(super) fn node(id: &str, repository: &str) -> Scripted {
    let node = json!({"id": id, "repository": {"nameWithOwner": repository}});
    Scripted::with_body(200, json!({"data": {"node": node}}).to_string())
}

#[tokio::test]
async fn a_body_that_was_not_shown_is_sent_if_it_is_the_one() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &RIGHTS).await;

    let payload = issue("a new one");
    let asked = hidden(&launch.asking(&broker, &payload).await);
    let operation = approved_as(&broker, &launch, &asked).await;
    mints(&broker, &upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let [sent] = calls(&upstream).try_into().unwrap();
    assert_eq!(
        (sent.method.as_str(), sent.path_and_query.as_str()),
        ("POST", ISSUES)
    );
    assert_eq!(Digest::of(&sent.body), body_of(&asked));

    let payload = comments();
    let asked = hidden(&launch.asking(&broker, &payload).await);
    let operation = approved_as(&broker, &launch, &asked).await;
    let needed = [("issues", "write"), ("pull_requests", "read")];
    mints(&broker, &upstream, &needed);
    upstream.script_route("/graphql", node("I_one", REPOSITORY));
    upstream.script_route("/graphql", Scripted::with_body(200, r#"{"data":{}}"#));
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // The question of the repository, and then the call.
    let [_, _, sent] = calls(&upstream).try_into().unwrap();
    assert_eq!(
        (sent.method.as_str(), sent.path_and_query.as_str()),
        ("POST", "/graphql")
    );
    assert_eq!(Digest::of(&sent.body), body_of(&asked));
}

/// Each of these can be asked for and approved, as only the bytes show the lie.
#[tokio::test]
async fn a_lie_about_a_body_that_was_not_shown_sends_nothing() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &RIGHTS).await;
    let other = launch.asking(&broker, &issue("a new two")).await;
    let size = json!(other)["call"]["body"]["bytes"].as_u64().unwrap() + 1;
    for (what, payload, pointer, lie) in [
        (
            "fewer permissions",
            comments(),
            "/right",
            json!("issues:write"),
        ),
        (
            "another permission",
            comments(),
            "/right",
            json!("contents:write"),
        ),
        (
            "a change as a read",
            comments(),
            "/right",
            json!("issues:read"),
        ),
        (
            "a read as a change",
            reads_titles(),
            "/right",
            json!("issues:write"),
        ),
        (
            "another hash",
            issue("a new one"),
            "/body/sha256",
            json!(body_of(&other)),
        ),
        (
            "another size",
            issue("a new one"),
            "/body/bytes",
            json!(size),
        ),
    ] {
        let asked = hidden(&launch.asking(&broker, &payload).await);
        let asked = with(&asked, pointer, lie);
        let operation = approved_as(&broker, &launch, &asked).await;
        let answer = use_call(&broker, &launch, &operation, &payload).await;
        refused(&answer, StatusCode::BAD_REQUEST, "invalid");
        kept(what, &broker, &upstream, &launch, &operation).await;
    }
}

/// It is shorter than what can be handed over.
#[tokio::test]
async fn a_body_of_rest_has_a_limit_of_its_own() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &RIGHTS).await;
    let short = hidden(&launch.asking(&broker, &issue("a new one")).await);
    let limit = 256 * 1024;
    for (length, is_sent) in [(limit + 1, false), (limit, true)] {
        // A title has a shorter limit.
        let around = json!({"title": "a", "body": ""}).to_string().len();
        let body = json!({"title": "a", "body": "a".repeat(length - around)}).to_string();
        assert_eq!(body.len(), length);
        let payload = github_payload("POST", ISSUES, "", &body);
        let asked = with(&short, "/body/bytes", json!(length));
        let mut asked = with(&asked, "/body/sha256", json!(Digest::of(body.as_bytes())));
        asked.digest = Digest::of(payload.to_string().as_bytes());
        asked.nonce = Id::random();
        if !is_sent {
            // It is neither described nor asked for, so its app has to lie.
            let described = launch.describe(&broker, &payload).await;
            refused(&described, StatusCode::FORBIDDEN, "denied");
            let honest = json!(asked);
            let honest = launch.post(&broker, "/v1/launch/create", &honest);
            refused(&honest.await, StatusCode::FORBIDDEN, "denied");
            asked = with(&asked, "/body/bytes", json!(limit));
        }
        let operation = approved_as(&broker, &launch, &asked).await;
        mints(&broker, &upstream, &[("issues", "write")]);
        upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
        let answer = use_call(&broker, &launch, &operation, &payload).await;
        if is_sent {
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        } else {
            refused(&answer, StatusCode::BAD_REQUEST, "invalid");
            kept("too long", &broker, &upstream, &launch, &operation).await;
        }
    }
}

/// The page says that Warden checks it before the call is sent, with the body and without.
#[tokio::test]
async fn what_a_body_names_must_be_in_the_approved_repository() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &RIGHTS).await;
    let mut scenes = broker.into_scenes().await;
    for is_hidden in [false, true] {
        for (id, repository) in [("I_one", "example/other"), ("I_two", REPOSITORY)] {
            let broker = scenes.next().await;
            upstream.forget();
            let payload = comments();
            let mut asked = launch.asking(&broker, &payload).await;
            if is_hidden {
                asked = hidden(&asked);
            }
            let operation = approved_as(&broker, &launch, &asked).await;
            let needed = [("issues", "write"), ("pull_requests", "read")];
            mints(&broker, &upstream, &needed);
            upstream.script_route("/graphql", node(id, repository));
            let answer = use_call(&broker, &launch, &operation, &payload).await;
            refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");
            // Only the question was sent.
            let [sent] = calls(&upstream).try_into().unwrap();
            let sent: Value = serde_json::from_slice(&sent.body).unwrap();
            assert!(sent["query"].as_str().unwrap().starts_with("query("));
            let status = told(&broker, &launch, &operation).await;
            assert_eq!(status["status"], json!({"never_sent": {"status": null}}));
        }
    }
}

/// A repository that was renamed, or whose name another one has now, is not the approved one.
#[tokio::test]
async fn a_credential_for_anything_else_is_not_used() {
    let read = [("issues", "read")];
    let more = [("issues", "read"), ("contents", "read")];
    let write = [("issues", "write")];
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &RIGHTS).await;
    let mut scenes = broker.into_scenes().await;
    for (what, repositories, permissions) in [
        ("another name", vec![(1001, "example/renamed")], &read[..]),
        ("another ID", vec![(2002, REPOSITORY)], &read[..]),
        (
            "one more",
            vec![(1001, REPOSITORY), (2002, "example/other")],
            &read[..],
        ),
        ("one permission more", vec![(1001, REPOSITORY)], &more[..]),
        ("another level", vec![(1001, REPOSITORY)], &write[..]),
        ("no permission", vec![(1001, REPOSITORY)], &[][..]),
    ] {
        let broker = scenes.next().await;
        upstream.forget();
        let operation = approved(&broker, &launch, &reading()).await;
        let ends = broker.clock.now() + 3_600;
        let wrong = token_answer(MINTED, ends, &repositories, permissions, "selected");
        upstream.script_github_token(wrong);
        let answer = use_call(&broker, &launch, &operation, &reading()).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_GATEWAY,
            "{what}: {}",
            answer.body
        );
        assert_eq!(answer.json()["code"], "not_sent", "{what}");
        assert!(!answer.body.contains(MINTED), "{what}");
        assert_eq!(calls(&upstream).len(), 0, "{what}");
    }
}
