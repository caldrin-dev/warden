//! Launches to a tailnet: real CLI, launcher and sandboxed curl, a real broker, and a fake of
//! Tailscale's API.

use std::fs;

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::process::Child;
use warden_broker::testkit::{
    TestBroker,
    tailscale::{FakeTailscale, TAILNET, issuer},
    upstream::Received,
};
use warden_broker_proto::Window;

use super::{
    agent::{Agent, EXIT_NO_GRANT, EXIT_USAGE, ended},
    relay::Forward,
};
use crate::common::write_private;

const DEVICES: &str = "/api/v2/tailnet/-/devices";
/// What a tool sends that takes the key from its environment.
const LOGIN: &str = "Authorization: Bearer tskey-api-warden-placeholder";

/// An agent whose checkout is enrolled for a cluster, which is not there, and for the tailnet of
/// the fake.
async fn enrolled() -> (Agent, FakeTailscale) {
    let broker = TestBroker::new().await;
    broker.clock.follow_system();
    let keys = issuer().jwks(None).unwrap();
    let fake = FakeTailscale::start_at(&keys, broker.clock.clone()).await;
    let address = fake.origin().strip_prefix("https://").unwrap();
    let named = Forward::start(address.parse().unwrap(), None).await;
    let parent = fake.add_parent(&["federated_keys", "devices:core"], &["tag:ci"]);
    let target = fake.target_at(&named.origin, TAILNET, &parent);
    let key = broker.enroll_tailscale_launcher(target).await;
    let agent = Agent::new(broker, &key, named).await;
    let profile = agent.cli.config_path().with_file_name("launch.toml");
    let text = fs::read_to_string(&profile).unwrap();
    let text = text.replace("[tools]\n", "targets = ['tailnet-01']\n[tools]\n");
    fs::write(profile, format!("{text}env = '/usr/bin/env'\n")).unwrap();
    (agent, fake)
}

/// Start `tool` in a launch of `agent` to the tailnet.
fn launch(agent: &Agent, tool: &[&str]) -> Child {
    let goal = ["launch", "--target", "tailnet-01", "--goal", "Look", "--"];
    agent.start(&[&goal, tool].concat())
}

/// The calls that reached the fake at `path`.
fn sent(fake: &FakeTailscale, path: &str) -> Vec<Received> {
    let mut calls = fake.calls();
    calls.retain(|call| call.path_and_query == path);
    calls
}

#[tokio::test(flavor = "multi_thread")]
async fn curl_lists_devices_after_approval() {
    let (agent, fake) = enrolled().await;
    let url = format!("{}{DEVICES}", agent.named.origin);
    let asking = launch(&agent, &["curl", "-q", "-fsS", "-H", LOGIN, &url]);
    let token = agent.rung().await;
    assert_eq!(sent(&fake, DEVICES).len(), 0);
    agent.approve(&token, Window::M15).await;
    let (listed, said) = ended(asking, 0).await;
    assert_eq!(listed, "{}");
    assert!(said.contains("waits for the owner's approval"), "{said}");
    assert!(said.contains("`warden request tailscale`"), "{said}");
    let calls = sent(&fake, DEVICES);
    assert_eq!(calls.len(), 1);
    let login = calls[0].headers["authorization"].to_str().unwrap();
    assert!(!login.contains("placeholder"), "{login}");
    agent.end().await;
}

/// The credentials of an OAuth client would be real ones, so they go nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_tool_that_asks_for_an_oauth_token_first_works() {
    let (agent, fake) = enrolled().await;
    let origin = &agent.named.origin;
    let [token, url] = ["/api/v2/oauth/token", DEVICES].map(|path| format!("{origin}{path}"));
    let login = [
        "curl",
        "-q",
        "-fsS",
        "-d",
        "client_id=a",
        "-d",
        "client_secret=b",
    ];
    let list = ["--next", "-q", "-fsS", "-H", LOGIN, &url];
    let asking = launch(&agent, &[&login[..], &[&token], &list].concat());
    // Only the list rings.
    agent.approve(&agent.rung().await, Window::M15).await;
    let (answers, _) = ended(asking, 0).await;
    let token: Value = serde_json::from_str(answers.strip_suffix("{}").unwrap()).unwrap();
    let placeholder = json!({"access_token":"tskey-api-warden-placeholder",
        "token_type":"Bearer","expires_in":3600});
    assert_eq!(token, placeholder);
    assert_eq!(agent.broker.capture.rung().len(), 1);
    assert_eq!(sent(&fake, "/api/v2/oauth/token").len(), 0);
    assert_eq!(sent(&fake, DEVICES).len(), 1);
    agent.end().await;
}

/// Tailscale could read each of these as the same path, so none takes a credential anywhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_is_answered_however_its_path_is_spelled() {
    const SPELLINGS: [&str; 7] = [
        "/api/v2/oauth/token?x=1",
        "/api/v2/oauth/token/",
        "/api/v2/oauth/%74oken",
        "/api/v2/oauth%2Ftoken",
        "/api/v2//oauth/token",
        "/api/v2/oauth/./token",
        "/api/v2/OAuth/Token",
    ];
    let (agent, fake) = enrolled().await;
    let before = fake.calls().len();
    let urls = SPELLINGS.map(|path| format!("{}{path}", agent.named.origin));
    let mut curl = vec!["curl"];
    for url in &urls {
        if curl.len() > 1 {
            curl.push("--next");
        }
        curl.extend(["-q", "-fsS", "--path-as-is", "-d", "client_secret=b", url]);
    }
    let (answers, said) = ended(launch(&agent, &curl), 1).await;
    let given = answers.matches("tskey-api-warden-placeholder").count();
    assert_eq!(given, SPELLINGS.len(), "{answers}{said}");
    assert_eq!(agent.broker.capture.rung().len(), 0);
    assert_eq!(fake.calls().len(), before);
    agent.end().await;
}

/// The owner decides on any other login, and warden's own login has no part in it.
#[tokio::test(flavor = "multi_thread")]
async fn another_login_of_a_tool_is_asked_for_and_sent_without_a_token() {
    const LOGIN_PATH: &str = "/api/v2/oauth/token-exchange";
    let (agent, fake) = enrolled().await;
    let url = format!("{}{LOGIN_PATH}", agent.named.origin);
    let own = "client_id=own&jwt=a";
    let curl = ["curl", "-q", "-sS", "-H", LOGIN, "-d", own, &url];
    let asking = launch(&agent, &curl);
    agent.approve(&agent.rung().await, Window::M15).await;
    ended(asking, 0).await;
    let mut calls = sent(&fake, LOGIN_PATH);
    calls.retain(|call| call.body == own.as_bytes());
    assert_eq!(calls.len(), 1);
    assert!(!calls[0].headers.contains_key("authorization"));
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tailnet_takes_no_input_of_the_launch() {
    let (agent, fake) = enrolled().await;
    let before = fake.calls().len();
    let to = ["launch", "--target", "tailnet-01", "--stdin"];
    let asking = agent.start(&[&to[..], &["--goal", "Look", "--", "env"]].concat());
    let (found, said) = ended(asking, 1).await;
    assert!(said.contains("--stdin"), "{said}");
    assert!(said.contains("this target is a tailnet"), "{said}");
    // The tool never started.
    assert_eq!(found, "");
    assert_eq!(fake.calls().len(), before);
    agent.end().await;
}

/// A tool that makes no other call did nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_alone_is_no_use_of_a_launch() {
    let (agent, fake) = enrolled().await;
    let before = fake.calls().len();
    let token = format!("{}/api/v2/oauth/token", agent.named.origin);
    let asking = launch(&agent, &["curl", "-q", "-fsS", "-X", "POST", &token]);
    let (_, said) = ended(asking, 1).await;
    assert!(said.contains("did not use"), "{said}");
    assert_eq!(fake.calls().len(), before);
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_not_sent_call_prints_that_nothing_was_changed() {
    let (agent, fake) = enrolled().await;
    let url = format!("{}{DEVICES}", agent.named.origin);
    let curl = ["curl", "-q", "-sS", &url];
    fake.fail_next("/token-exchange", 401);
    let asking = launch(&agent, &curl);
    agent.approve(&agent.rung().await, Window::M15).await;
    let (_, said) = ended(asking, 1).await;
    let not_sent = "Not sent: Tailscale refused warden's own login (401). Nothing was changed, \
                    and you can ask again.";
    assert!(said.contains(not_sent), "{said}");
    assert_eq!(sent(&fake, DEVICES).len(), 0);

    let asking = launch(&agent, &curl);
    agent.approve(&agent.rung().await, Window::M15).await;
    let (listed, _) = ended(asking, 0).await;
    assert_eq!(listed, "{}");
    agent.end().await;
}

/// The launcher's own words for it, too, name no login of warden's.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_of_the_tool_that_cannot_be_set_up_prints_no_login_of_wardens() {
    const LOGIN_PATH: &str = "/api/v2/oauth/token-exchange";
    let (agent, fake) = enrolled().await;
    let url = format!("{}{LOGIN_PATH}", agent.named.origin);
    let curl = ["curl", "-q", "-sS", "-d", "client_id=a&jwt=b", url.as_str()];
    // The target is read before the approval is used, which refuses the call, and again to set
    // the call up: let one more read succeed each time until it gets that far.
    for reads in 0..20 {
        agent.broker.backend.set_tailscale_outage(None);
        let asking = launch(&agent, &curl);
        let token = agent.rung().await;
        // The launcher sends at once what it learns is approved, so it is stopped meanwhile.
        let launcher = asking.id().unwrap().try_into().unwrap();
        let launcher = Pid::from_raw(launcher).unwrap();
        kill_process(launcher, Signal::STOP).unwrap();
        agent.approve(&token, Window::M15).await;
        agent.broker.backend.fail_tailscale_reads_after(reads);
        let before = sent(&fake, LOGIN_PATH).len();
        kill_process(launcher, Signal::CONT).unwrap();
        let (_, said) = ended(asking, 1).await;
        agent.broker.backend.fail_tailscale_reads_after(usize::MAX);
        if !said.contains("Not sent: ") {
            continue;
        }
        let not_sent = "Not sent: warden could not set the call up. Nothing was changed, and you \
                        can ask again.";
        assert!(said.contains(not_sent), "{said}");
        assert!(!said.contains("could not log in"), "{said}");
        assert_eq!(sent(&fake, LOGIN_PATH).len(), before);
        agent.end().await;
        return;
    }
    panic!("the call was never set up");
}

const CHECK: [&str; 3] = ["check", "tailscale", "list_devices"];

#[tokio::test(flavor = "multi_thread")]
async fn check_tailscale_list_devices_is_sent_as_a_permission() {
    let (agent, fake) = enrolled().await;
    let call = "tailscale list_devices on tailnet-01, tailnet example.ts.net\n";
    let (said, _) = agent.run(&CHECK, EXIT_NO_GRANT).await;
    assert_eq!(said, format!("needs the owner's approval: {call}"));

    let ask = ["request", "tailscale", "list_devices", "--for", "1h"];
    let ask = [&ask[..], &["--goal", "Watch the devices at night"]].concat();
    let asking = agent.start(&ask);
    let token = agent.rung().await;
    let (said, _) = agent.run(&["status"], 0).await;
    let again = "tailscale list_devices --target tailnet-01 --project \
                 33333333333333333333333333333333 --repository example/service for 1h";
    assert!(said.contains(again), "{said}");
    agent.approve(&token, Window::H1).await;
    let (said, _) = ended(asking, 0).await;
    assert!(
        said.starts_with("approved: tailscale list_devices"),
        "{said}"
    );

    let (said, _) = agent
        .run(&[&CHECK[..], &["--for", "30m"]].concat(), 0)
        .await;
    assert!(said.starts_with("allowed until "), "{said}");
    let url = format!("{}{DEVICES}", agent.named.origin);
    let (listed, _) = ended(launch(&agent, &["curl", "-q", "-fsS", &url]), 0).await;
    assert_eq!(listed, "{}");
    assert_eq!(sent(&fake, DEVICES).len(), 1);
    assert_eq!(agent.broker.capture.rung().len(), 1);
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_names_only_the_action() {
    let (agent, _fake) = enrolled().await;
    let file = agent.cli.root.path().join("needs.json");
    let access = json!({"kind": "permission", "action": {"tailscale": "list_devices"}});
    write_private(
        &file,
        &json!([{"access": access, "secs": 3600}]).to_string(),
    );
    let check = ["check", "--file", file.to_str().unwrap()];
    let (said, _) = agent.run(&check, EXIT_NO_GRANT).await;
    let call = "tailscale list_devices on tailnet-01, tailnet example.ts.net\n";
    assert_eq!(said, format!("needs the owner's approval: {call}"));
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_action_lists_the_names() {
    let (agent, _fake) = enrolled().await;
    let check = ["check", "tailscale", "devices"];
    let (said, _) = agent.run(&check, EXIT_NO_GRANT).await;
    assert!(said.contains("list_devices"), "{said}");
    assert!(said.contains("replace_policy"), "{said}");
    let other = [&CHECK[..], &["--target", "tailnet-02"]].concat();
    let (_, refused) = agent.run(&other, EXIT_USAGE).await;
    assert!(refused.contains("tailnet-01"), "{refused}");
    agent.end().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn request_tailscale_needs_a_goal() {
    let (agent, _fake) = enrolled().await;
    let ask = ["request", "tailscale", "list_devices"];
    let (_, refused) = agent.run(&ask, EXIT_USAGE).await;
    assert!(refused.contains("--goal"), "{refused}");
    agent.end().await;
}

/// `env` prints what a tool finds, and makes no call.
#[tokio::test(flavor = "multi_thread")]
async fn a_tool_finds_the_placeholder_and_the_name_of_the_tailnet() {
    let (agent, _fake) = enrolled().await;
    let (set, _) = ended(launch(&agent, &["env"]), 1).await;
    for line in [
        "TAILSCALE_API_KEY=tskey-api-warden-placeholder",
        "TAILSCALE_TAILNET=example.ts.net",
    ] {
        assert!(set.lines().any(|set| set == line), "{set}");
    }
    assert!(!set.contains("NOMAD_"), "{set}");
    agent.end().await;
}
