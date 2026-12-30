//! `warden request release --next`: releases approved ahead, what the command says of them, and
//! why a rule did not cover one.

use std::io::BufRead as _;
use std::process::ChildStderr;

use serde_json::json;
use warden_broker::github_app::GithubApi;
use warden_broker::test_wait::within_hang;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{CapturingNotifier, TestBroker};
use warden_broker_proto::Window;

use crate::common::{
    Cli, KillOnDrop, RELEASE_HEAD, RELEASE_REPO, exited, now, offer_releases, scripted_broker,
};

const APPROVED_AHEAD: &str = "`warden request release` for a tag and commit on the default \
                              branch is then approved without asking, until the number that the \
                              owner approved, which may be lower than asked, is used up";

const NOTE: &str = "warden: the owner's rule for releases of this repository does not cover \
                    this: no release is left on it, so the owner is asked";

/// A broker that can release [`RELEASE_REPO`] and the CLI of its agent. The upstream is the
/// broker's GitHub, which lives as long as it is held.
async fn releasing() -> (TestBroker, HttpsUpstream, Cli) {
    let upstream = HttpsUpstream::start().await;
    let api = GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let broker = TestBroker::with_github_api(api).await;
    // GitHub's tokens end by the real time, so the broker keeps it.
    broker.clock.set(now());
    offer_releases(&broker, &upstream);
    let key = broker.add_agent("build-agent").await;
    let urls = broker.spawn_behind_serve().await;
    let cli = Cli::new(&urls.api, "build-agent", key);
    (broker, upstream, cli)
}

/// Start `warden` with `args` and a goal.
fn asking(cli: &Cli, args: &[&str]) -> KillOnDrop {
    KillOnDrop::spawn(cli.command().args(args).args(["--goal", "Release it"]))
}

/// What `asking` says on stderr until it waits for the owner.
async fn said_until_waiting(asking: &mut KillOnDrop) -> String {
    let stderr: std::io::BufReader<ChildStderr> = asking.stderr();
    let reading = tokio::task::spawn_blocking(move || {
        let mut said = String::new();
        for line in stderr.lines() {
            let line = line.unwrap();
            said.push_str(&line);
            said.push('\n');
            if line.contains("waiting for approval") {
                break;
            }
        }
        said
    });
    within_hang("the command to wait", reading).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn releases_approved_ahead_need_no_more_approval() {
    let (broker, _upstream, cli) = releasing().await;
    let ahead = [
        "request",
        "release",
        RELEASE_REPO,
        "--next",
        "1",
        "--for",
        "7d",
    ];

    let mut first = asking(&cli, &ahead);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let approved = broker.approve(&token, Window::D7).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let stderr = first.stderr();
    let (stdout, _) = exited(&first.output(stderr).await, 0);
    let prefix = format!("approved: releases of {RELEASE_REPO} ahead, until ");
    assert!(stdout.starts_with(&prefix), "{stdout}");
    assert!(stdout.contains(APPROVED_AHEAD), "{stdout}");
    assert!(!stdout.contains("warden launch"), "{stdout}");

    let rung = broker.capture.rung().len();
    let mut same = asking(&cli, &ahead);
    let stderr = same.stderr();
    let (stdout, _) = exited(&same.output(stderr).await, 0);
    let prefix = format!("allowed already: the next release of {RELEASE_REPO}, until ");
    assert!(stdout.starts_with(&prefix), "{stdout}");
    assert_eq!(broker.capture.rung().len(), rung);

    let release = |tag| {
        [
            "request",
            "release",
            RELEASE_REPO,
            tag,
            "--commit",
            RELEASE_HEAD,
        ]
    };
    let mut covered = asking(&cli, &release("v1.2.3"));
    let stderr = covered.stderr();
    let (stdout, stderr) = exited(&covered.output(stderr).await, 0);
    assert!(stderr.contains("automatically approved"), "{stderr}");
    assert!(!stderr.contains("so the owner is asked"), "{stderr}");
    assert!(stdout.starts_with("approved: grant "), "{stdout}");
    assert!(stdout.contains("create the tag"), "{stdout}");

    let mut uncovered = asking(&cli, &release("v1.2.4"));
    let said = said_until_waiting(&mut uncovered).await;
    assert!(said.lines().any(|line| line == NOTE), "{said}");

    // A list says the same of each release it asks the owner for.
    let file = cli.root.path().join("needs.json");
    let needs = json!([{"access": {"kind": "release", "repository": RELEASE_REPO,
        "tag": "v1.2.5", "commit": RELEASE_HEAD}, "secs": 86400}]);
    std::fs::write(&file, needs.to_string()).unwrap();
    let mut listed = asking(&cli, &["request", "--file", file.to_str().unwrap()]);
    let said = said_until_waiting(&mut listed).await;
    let line = format!("{NOTE}: release {RELEASE_REPO} v1.2.5");
    assert!(said.lines().any(|said| said == line), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_can_ask_for_releases_ahead() {
    let (broker, _upstream, cli) = releasing().await;
    let file = cli.root.path().join("needs.json");
    let needs = json!([{"access": {"kind": "release_permission", "repository": RELEASE_REPO,
        "count": 2}, "secs": 604_800}]);
    std::fs::write(&file, needs.to_string()).unwrap();
    let file = file.to_str().unwrap();
    exited(&cli.run(&["check", "--file", file]), 5);

    let mut listed = asking(&cli, &["request", "--file", file]);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let mut passkey = broker.enroll_soft_passkey().await;
    let week = [json!({"approve": {"window": "7d"}})];
    let approved = broker.decide_set(&mut passkey, &token, &week).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let stderr = listed.stderr();
    let (stdout, _) = exited(&listed.output(stderr).await, 0);
    let prefix = format!("releases of {RELEASE_REPO} ahead: approved until ");
    assert!(stdout.starts_with(&prefix), "{stdout}");
    assert!(stdout.contains(APPROVED_AHEAD), "{stdout}");
    assert!(!stdout.contains("warden launch"), "{stdout}");

    exited(&cli.run(&["check", "--file", file]), 0);
}

/// The broker does not say how many releases the owner approved, so neither does the command.
#[tokio::test(flavor = "multi_thread")]
async fn the_approved_line_does_not_name_the_number_asked() {
    let (broker, _upstream, cli) = releasing().await;
    let mut asked = asking(
        &cli,
        &[
            "request",
            "release",
            RELEASE_REPO,
            "--next",
            "5",
            "--for",
            "7d",
        ],
    );
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let mut passkey = broker.enroll_soft_passkey().await;
    let target = broker.page_target_digest(&token).await;
    let lower = json!({"window": "7d", "target": target, "releases": 2});
    let begun = broker
        .post_json(&format!("/approve/{token}/begin"), &lower)
        .await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    let approved = broker.finish_approval(&token, &ceremony, &credential).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let stderr = asked.stderr();
    let (stdout, _) = exited(&asked.output(stderr).await, 0);
    let prefix = format!("approved: releases of {RELEASE_REPO} ahead, until ");
    assert!(stdout.starts_with(&prefix), "{stdout}");
    assert!(stdout.contains(APPROVED_AHEAD), "{stdout}");
    assert!(!stdout.contains("next 5"), "{stdout}");
}

/// The page of a set has no number to change, so there the owner can only give less time.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_says_that_less_time_than_asked_was_approved() {
    let (broker, _upstream, cli) = releasing().await;
    let file = cli.root.path().join("needs.json");
    let needs = json!([{"access": {"kind": "release_permission", "repository": RELEASE_REPO,
        "count": 2}, "secs": 604_800}]);
    std::fs::write(&file, needs.to_string()).unwrap();

    let mut listed = asking(&cli, &["request", "--file", file.to_str().unwrap()]);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let mut passkey = broker.enroll_soft_passkey().await;
    let day = [json!({"approve": {"window": "1d"}})];
    let approved = broker.decide_set(&mut passkey, &token, &day).await;
    assert!(approved.status.is_success(), "{}", approved.body);
    let stderr = listed.stderr();
    let (stdout, _) = exited(&listed.output(stderr).await, 5);
    let prefix = format!("releases of {RELEASE_REPO} ahead: approved until ");
    assert!(stdout.starts_with(&prefix), "{stdout}");
    assert!(
        stdout.contains("This is less than you asked for."),
        "{stdout}"
    );
}

/// Only one request for the next releases of a repository is pending, and this command waits on
/// it only if it asks for the same.
#[tokio::test(flavor = "multi_thread")]
async fn another_number_than_the_pending_request_asks_is_not_waited_on() {
    let (_broker, _upstream, cli) = releasing().await;
    let ahead = |next| {
        [
            "request",
            "release",
            RELEASE_REPO,
            "--next",
            next,
            "--for",
            "7d",
        ]
    };
    let mut first = asking(&cli, &ahead("2"));
    let said = said_until_waiting(&mut first).await;
    let (_, id) = said.split_once("request ").unwrap();
    let (id, _) = id.split_once(',').unwrap();

    let mut second = asking(&cli, &ahead("3"));
    let stderr = second.stderr();
    let (stdout, stderr) = exited(&second.output(stderr).await, 1);
    assert_eq!(stdout, "");
    let pending = format!("a request for releases ahead is pending (id {id}, ");
    assert!(stderr.contains(&pending), "{stderr}");
    assert!(stderr.contains("not waiting on it"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_brokers_refusal_is_shown() {
    let refusal = "need 1: unknown access kind release_permission";
    let (cli, broker) = scripted_broker(vec![("400 Bad Request", json!({"error": refusal}))]);
    let mut asked = asking(
        &cli,
        &[
            "request",
            "release",
            RELEASE_REPO,
            "--next",
            "1",
            "--for",
            "7d",
        ],
    );
    let stderr = asked.stderr();
    let (_, stderr) = exited(&asked.output(stderr).await, 1);
    assert!(stderr.contains(refusal), "{stderr}");
    assert_eq!(broker.join().unwrap(), ["POST /v1/permissions/check"]);
}
