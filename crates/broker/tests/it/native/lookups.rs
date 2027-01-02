//! What one controller operation asks GitHub, with the App's item in a Connect server
//! and no limit on it: one token, and never what the App may do.

use super::{REPO, approve, assert_outcome, git::push, github::Setup, intent, use_once};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use warden_broker::testkit::upstream::Scripted;

const READ: [(&str, &str); 2] = [("contents", "read"), ("metadata", "read")];
const WRITE: [(&str, &str); 2] = [("contents", "write"), ("metadata", "read")];
const ISSUES: [(&str, &str); 2] = [("issues", "write"), ("metadata", "read")];
const METADATA: [(&str, &str); 1] = [("metadata", "read")];

/// The path of every call to GitHub so far, in order.
fn calls(s: &Setup) -> Vec<String> {
    let received = s.upstream.received();
    received.iter().map(|r| r.path_and_query.clone()).collect()
}

fn git_answer(media: &str) -> Scripted {
    Scripted::with_body(200, "0000").header("content-type", &format!("application/x-git-{media}"))
}

#[tokio::test]
async fn one_operation_asks_github_only_for_its_token() {
    let get = json!({"repository":REPO,"method":"GET","path":"/repos/example/service"});
    let issue = json!({"query":"mutation Create($input:CreateIssueInput!){createIssue(input:$input){issue{id}}}",
        "variables":{"input":{"repositoryId":"R_target","title":"Test"}}});
    let issue = json!({"repository":REPO,"method":"POST","path":"/graphql",
        "body_b64":STANDARD.encode(issue.to_string())});
    let node = r#"{"data":{"node":{"id":"R_target","nameWithOwner":"example/service"}}}"#;
    let (s, _connect) = Setup::with_connect(&[]).await;
    let rows = [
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
    ];
    for (n, (operation, permission, data, token, answers)) in (1..).zip(rows) {
        s.allow(&[permission]).await;
        let earlier = calls(&s).len();
        s.answer(token);
        let action = match operation {
            "fetch" | "push" => json!({"kind":operation}),
            _ => {
                let wire: Value = serde_json::from_slice(&data).unwrap();
                s.classify(&wire).await.json()["action"].clone()
            }
        };
        let grant = approve(&s.b, &s.key, &intent(&s.b, n, action, &data)).await;
        let asked = &calls(&s)[earlier..];
        assert!(asked.is_empty(), "{operation}: {asked:?}");
        // Queued last: the fixture's routes answer in this order only.
        let work: Vec<&str> = answers.iter().map(|(path, _)| *path).collect();
        for (path, answer) in answers {
            s.upstream.script_route(path, answer);
        }
        let used = use_once(&s.b, &s.key, &grant, &data).await;
        assert_eq!(used.status, 200, "{operation}: {}", used.body);
        let calls = &calls(&s)[earlier..];
        assert!(calls[0].ends_with("/access_tokens"), "{operation}");
        assert_eq!(calls[1..], work, "{operation}");
    }
}

#[tokio::test]
async fn a_permission_the_app_lacks_stops_the_operation_at_the_mint() {
    // GitHub refuses a token with a permission the installation lacks, or answers with
    // a token that lacks it.
    for refused_by_github in [true, false] {
        let (s, _connect) = Setup::with_connect(&[json!({"kind":"fetch"})]).await;
        let wanted = intent(&s.b, 1, json!({"kind":"fetch"}), b"advertise");
        let grant = approve(&s.b, &s.key, &wanted).await;
        if refused_by_github {
            s.upstream.script_github_token(Scripted::with_body(422, ""));
        } else {
            s.answer(&METADATA);
        }
        let used = use_once(&s.b, &s.key, &grant, b"advertise").await;
        assert_eq!(used.status, 403, "{}", used.body);
        assert_eq!(used.json()["error"], "denied");
        assert_outcome(&s.b, &grant, "use_refused_or_failed").await;
        // Nothing went to the repository, and the approval is spent.
        let again = use_once(&s.b, &s.key, &grant, b"advertise").await;
        assert_eq!(again.status, 409, "{}", again.body);
        let calls = calls(&s);
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0].ends_with("/access_tokens"));
    }
}
