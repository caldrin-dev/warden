use super::{AGENT, REPO, REPO_ID, TOKEN, setup_for, text, token_answer};
use serde_json::json;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{
    TestBroker,
    upstream::{Scripted, installation_json},
};

#[tokio::test(flavor = "multi_thread")]
async fn device_reader_prints_only_an_exact_token_and_never_prompts() {
    let s = setup_for(true).await;
    let config =
        std::fs::read_to_string(s.machine.root.path().join("config/warden/config.toml")).unwrap();
    let server = config.split('"').nth(1).unwrap();
    let login = s
        .machine
        .warden()
        .args(["login", "--server", server, "--agent", AGENT, "--device"])
        .output()
        .unwrap();
    assert!(login.status.success(), "{}", text(&login.stderr));
    let read = |args: &[&str]| {
        s.machine
            .warden()
            .args(["github", "read-token", "--repo", REPO, "--repo-id", "1001"])
            .args(args)
            .output()
            .unwrap()
    };
    let no_rule = read(&[]);
    assert_eq!(no_rule.status.code(), Some(5));
    assert_eq!(no_rule.stdout.len(), 0);
    let permissions = [
        ("metadata", "read"),
        ("checks", "read"),
        ("pull_requests", "read"),
    ];
    let policy = warden_broker::policy::GithubPermissionPolicy {
        default: warden_broker_proto::github_permissions::PermissionSet::legacy(),
        allowed_extras: warden_broker_proto::github_permissions::PermissionSet::parse(
            "checks:read",
        )
        .unwrap(),
    };
    s.broker.backend.set_github_app(Some(
        warden_broker::testkit::github_app::app_with_permissions(policy),
    ));
    s.upstream
        .answer_github_installation(Some(Scripted::with_body(
            200,
            installation_json(&permissions),
        )));
    let mut authenticator = s.broker.enroll_soft_passkey().await;
    for _ in 0..4 {
        s.upstream.script_github_token(token_answer(
            "ghs_resolve_0123456789",
            s.broker.clock.now() + 3600,
            &[(REPO_ID, REPO)],
            &[("metadata", "read")],
            "selected",
        ));
    }
    let page=s.broker.get("/automatic/review?agent=build-agent&repositories=example-owner%2Fexample-repo&extras=&scheduled=reviews&cap=15m").await;
    let digest = page
        .body
        .split_once("data-digest=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    let input = json!({"rule":{"agent":AGENT,"repositories":[REPO],"scheduled":"reviews","cap":"15m","extras":null,"expires_at":null,"replace":null},"approval":null});
    let start = s
        .broker
        .post_json("/automatic/begin", &json!({"input":input,"digest":digest}))
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &start);
    let finish = s
        .broker
        .post_json(
            "/automatic/finish",
            &json!({"input":input,"ceremony":ceremony,"credential":credential}),
        )
        .await;
    assert!(finish.status.is_success(), "{}", finish.body);
    s.upstream.script_github_token(token_answer(
        TOKEN,
        s.broker.clock.now() + 3600,
        &[(REPO_ID, REPO)],
        &permissions,
        "selected",
    ));
    let token = read(&[]);
    assert!(token.status.success(), "{}", text(&token.stderr));
    assert_eq!(text(&token.stdout), format!("{TOKEN}\n"));
    let broader = read(&["--issues"]);
    assert_eq!(broader.status.code(), Some(5));
    assert_eq!(broader.stdout.len(), 0);
    assert!(!s.machine.cache().exists());
    assert_eq!(s.broker.capture.rung().len(), 0);
}
