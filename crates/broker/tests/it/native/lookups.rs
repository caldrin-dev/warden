//! How often one controller operation asks GitHub what the App may do, with
//! `WARDEN_GITHUB_REQUEST_ALL=1` and the App's item in a Connect server.

use super::{
    CREATE, REPO, approve, git::push, github::Setup, intent, request as requested, use_once,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use warden_broker::{
    requests::RequestError,
    testkit::{
        TestBroker, TestResponse,
        github_app::INSTALLATION_ID,
        upstream::{Scripted, installation_json},
    },
};
use warden_broker_proto::{AgentName, Window};

const READ: [(&str, &str); 2] = [("contents", "read"), ("metadata", "read")];
const WRITE: [(&str, &str); 2] = [("contents", "write"), ("metadata", "read")];
const ISSUES: [(&str, &str); 2] = [("issues", "write"), ("metadata", "read")];
const METADATA: [(&str, &str); 1] = [("metadata", "read")];

fn holds(s: &Setup, permissions: &[(&str, &str)]) {
    s.upstream
        .answer_github_installation(Some(Scripted::with_body(
            200,
            installation_json(permissions),
        )));
}

/// Lookups so far. Each reads the App and then its installation.
fn lookups(s: &Setup) -> usize {
    let received = s.upstream.received();
    let reads = |path: &str| {
        received
            .iter()
            .filter(|r| r.method == "GET" && r.path_and_query == path)
            .count()
    };
    let installation = format!("/app/installations/{INSTALLATION_ID}");
    assert_eq!(reads("/app"), reads(&installation));
    reads("/app")
}

fn mints(s: &Setup) -> usize {
    s.upstream
        .received()
        .iter()
        .filter(|r| r.path_and_query.ends_with("/access_tokens"))
        .count()
}

fn git_answer(media: &str) -> Scripted {
    Scripted::with_body(200, "0000").header("content-type", &format!("application/x-git-{media}"))
}

fn fetch(s: &Setup, n: u32) -> Value {
    intent(&s.b, n, json!({"kind":"fetch"}), b"advertise")
}

/// The one use of a fetch approved as `grant`.
async fn use_fetch(s: &Setup, grant: &Value) -> TestResponse {
    use_once(&s.b, &s.key, grant, b"advertise").await
}

#[tokio::test]
async fn one_operation_asks_github_once_what_the_app_may_do() {
    let get = json!({"repository":REPO,"method":"GET","path":"/repos/example/service"});
    let issue = json!({"query":"mutation Create($input:CreateIssueInput!){createIssue(input:$input){issue{id}}}",
        "variables":{"input":{"repositoryId":"R_target","title":"Test"}}});
    let issue = json!({"repository":REPO,"method":"POST","path":"/graphql",
        "body_b64":STANDARD.encode(issue.to_string())});
    let node = r#"{"data":{"node":{"id":"R_target","nameWithOwner":"example/service"}}}"#;
    let mut counted = Vec::new();
    for (operation, permission, data, token, answers) in [
        (
            "fetch",
            json!({"kind":"fetch"}),
            b"advertise".to_vec(),
            &READ[..],
            vec![(
                "/example/service.git/info/refs?service=git-upload-pack",
                git_answer("upload-pack-advertisement"),
            )],
        ),
        (
            "push",
            json!({"kind":"push","prefix":"topic/"}),
            push("refs/heads/topic/test"),
            &WRITE[..],
            vec![
                (
                    "/repos/example/service",
                    Scripted::with_body(200, r#"{"default_branch":"main"}"#),
                ),
                (
                    "/repos/example/service/rules/branches/topic%2Ftest",
                    Scripted::with_body(200, "[]"),
                ),
                (
                    "/repos/example/service/branches/topic%2Ftest",
                    Scripted::with_body(404, ""),
                ),
                (
                    "/example/service.git/git-receive-pack",
                    git_answer("receive-pack-result"),
                ),
            ],
        ),
        (
            "gh read",
            json!({"kind":"github","right":"metadata:read"}),
            get.to_string().into_bytes(),
            &METADATA[..],
            vec![("/repos/example/service", Scripted::with_body(200, "{}"))],
        ),
        (
            "gh issue",
            json!({"kind":"github","right":"issues:write"}),
            issue.to_string().into_bytes(),
            &ISSUES[..],
            vec![
                ("/graphql", Scripted::with_body(200, node)),
                ("/graphql", Scripted::with_body(200, r#"{"data":{}}"#)),
            ],
        ),
    ] {
        let (s, _connect) = Setup::with_connect(&[permission]).await;
        holds(&s, token);
        s.answer(token);
        let action = match operation {
            "fetch" | "push" => json!({"kind":operation}),
            _ => {
                let wire: Value = serde_json::from_slice(&data).unwrap();
                s.classify(&wire).await.json()["action"].clone()
            }
        };
        let grant = approve(&s.b, &s.key, &intent(&s.b, 1, action, &data)).await;
        // Queued last: the fixture's routes answer in this order only.
        for (path, answer) in answers {
            s.upstream.script_route(path, answer);
        }
        let used = use_once(&s.b, &s.key, &grant, &data).await;
        assert_eq!(used.status, 200, "{operation}: {}", used.body);
        assert_eq!(mints(&s), 1, "{operation}");
        counted.push((operation, lookups(&s)));
    }
    assert_eq!(
        counted,
        [("fetch", 1), ("push", 1), ("gh read", 1), ("gh issue", 1)]
    );
}

#[tokio::test]
async fn a_permission_removed_at_github_stops_the_next_mint() {
    // GitHub refuses a token with a permission the installation lost, or answers with
    // a token that lacks it.
    for (n, refused_by_github) in [(1, true), (3, false)] {
        let (s, _connect) = Setup::with_connect(&[json!({"kind":"fetch"})]).await;
        holds(&s, &READ);
        let grant = approve(&s.b, &s.key, &fetch(&s, n)).await;
        holds(&s, &METADATA);
        if refused_by_github {
            s.upstream.script_github_token(Scripted::with_body(422, ""));
        } else {
            s.answer(&METADATA);
        }
        let used = use_fetch(&s, &grant).await;
        assert!(!used.status.is_success(), "{}", used.body);
        assert_eq!((lookups(&s), mints(&s)), (1, 1));
        // That refusal ends what was remembered: the next request is refused by what
        // GitHub says now, before any mint.
        let next = s.b.api_post_json(&s.key, CREATE, &fetch(&s, n + 1)).await;
        assert_eq!(next.status, 403, "{}", next.body);
        assert_eq!((lookups(&s), mints(&s)), (2, 1));
    }
}

#[tokio::test]
async fn an_agents_request_and_approval_ask_github_while_an_answer_is_remembered() {
    let (s, _connect) = Setup::with_connect(&[json!({"kind":"fetch"})]).await;
    holds(&s, &READ);
    s.b.add_agent("bot").await;
    let agent = AgentName::try_from("bot".to_owned()).unwrap();
    let wanting_contents = || {
        TestBroker::github_token_request_with_extras(
            "read the code",
            Window::M30,
            &[REPO],
            "contents:read",
        )
    };
    requested(&s.b, &s.key, &fetch(&s, 1)).await;
    requested(&s.b, &s.key, &fetch(&s, 2)).await;
    assert_eq!(lookups(&s), 1);
    let (_, token) = s.b.create_request("bot", wanting_contents()).await;
    assert!(lookups(&s) > 1);

    holds(&s, &METADATA);
    // The approval page resolves the repository's name with a metadata token.
    s.answer(&METADATA);
    let before = lookups(&s);
    let page = s.b.get(&format!("/approve/{token}")).await;
    assert!(
        page.body.contains(r#"id="cannot-approve""#),
        "{}",
        page.body
    );
    assert!(lookups(&s) > before);
    // While it pends, the same access is answered with it, without another check.
    assert_eq!(s.b.deny(&token).await.status, 200);
    let before = lookups(&s);
    let refused =
        s.b.state()
            .requests
            .create(&agent, wanting_contents())
            .await;
    assert!(
        matches!(refused, Err(RequestError::Rejected(_))),
        "{refused:?}"
    );
    assert!(lookups(&s) > before);
    // Native operations still go by the answer they remembered all along.
    let before = lookups(&s);
    requested(&s.b, &s.key, &fetch(&s, 3)).await;
    assert_eq!(lookups(&s), before);
}

#[tokio::test]
async fn a_permission_added_at_github_is_seen_at_once() {
    let (s, _connect) = Setup::with_connect(&[
        json!({"kind":"fetch"}),
        json!({"kind":"push","prefix":"topic/"}),
    ])
    .await;
    holds(&s, &READ);
    requested(&s.b, &s.key, &fetch(&s, 1)).await;
    holds(&s, &WRITE);
    let data = push("refs/heads/topic/test");
    let write = intent(&s.b, 2, json!({"kind":"push"}), &data);
    requested(&s.b, &s.key, &write).await;
}
