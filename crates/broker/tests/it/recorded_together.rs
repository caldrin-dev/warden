//! A change that gives access and its audit entries exist together or not at all: whether
//! the log refuses an entry, or the database refuses the commit.
//!
//! The rows for a controller's operations are in `native/recorded.rs`, and those for a
//! launch and its operations in `native/nomad/exchange/launch/recorded.rs`, each beside
//! the fixture it needs.

use std::pin::Pin;

use axum::http::StatusCode;
use serde_json::json;
use ssh_key::Algorithm;
use warden_broker::agents::{self, AgentPublicKey, DeviceRead};
use warden_broker::approval::passkeys::{self, Assertion};
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{FakeBackend, TEST_ORIGIN, TestBroker, TrustedAppKey};
use warden_broker_proto::{
    AgentName, AppRole, DelegateName, GrantAccess, GrantView, Id, RequestStatus, SshGrant,
    UnixUser, Window,
};
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

use crate::common::automatic;
use crate::common::together::{self, ANY, check, told};

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh0zJ+xlPfFH6uwtZmJ2O9GrkMxjqMwPQTsBVmbbBrE new@host";
const OTHER_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMHnkyhgsKk3ldGSfVxKY0tmgR0BFdMwwXaZyuXq6Tha other";

#[derive(Debug, Clone, Copy)]
enum Flow {
    RequestCreated,
    LinkReplaced,
    Approved,
    BearerAgent,
    KeyAgent,
    Device,
    KeyChanged,
    EnrollmentCode,
    PasskeyEnrolled,
    PasskeyRemoved,
    DelegateAdded,
}

/// Each flow, the tables its change is in and the types of its entries.
const FLOWS: [(Flow, &[&str], &[&str]); 11] = [
    (
        Flow::RequestCreated,
        &["requests"],
        &[r#""type":"request_created""#],
    ),
    (
        Flow::LinkReplaced,
        &["requests"],
        &[r#""type":"approval_link_replaced""#],
    ),
    (
        Flow::Approved,
        &["grants", "requests"],
        &[r#""type":"approved""#, r#""type":"cert_issued""#],
    ),
    (Flow::BearerAgent, &["agents"], &[r#""type":"agent_added""#]),
    (
        Flow::KeyAgent,
        &["agents"],
        &[r#""type":"agent_added""#, r#""type":"agent_key_set""#],
    ),
    (
        Flow::Device,
        &["device_reads"],
        &[r#""type":"device_added""#],
    ),
    (
        Flow::KeyChanged,
        &["agents"],
        &[r#""type":"agent_key_set""#],
    ),
    (
        Flow::EnrollmentCode,
        &["enrollment_codes"],
        &[r#""type":"enrollment_code_created""#],
    ),
    (
        Flow::PasskeyEnrolled,
        &["passkeys"],
        &[r#""type":"passkey_enrolled""#],
    ),
    (
        Flow::PasskeyRemoved,
        &["passkeys"],
        &[r#""type":"passkey_removed""#],
    ),
    (
        Flow::DelegateAdded,
        &["delegates"],
        &[r#""type":"delegate_added""#],
    ),
];

/// The change, ready to be made: whether its caller was told that it was.
type Change = Pin<Box<dyn Future<Output = Result<(), String>>>>;

struct Fixture {
    broker: TestBroker,
    /// A pending SSH request of `bot`, and its approval token.
    ssh: (Id, String),
    /// A pending API request of `bot`.
    api: Id,
}

fn agent(name: &str) -> AgentName {
    name.parse().unwrap()
}

impl Fixture {
    async fn new() -> Self {
        let broker = TestBroker::new().await;
        broker
            .backend
            .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
        tokio::join!(
            broker.add_agent("bot"),
            broker.add_agent("other"),
            broker.enroll_soft_passkey(),
        );
        let (ssh, token) = broker
            .create_request("bot", TestBroker::pi_request("restart", Window::M15))
            .await;
        let (api, _) = broker
            .create_request(
                "bot",
                TestBroker::api_request("github", "list issues", Window::M15),
            )
            .await;
        Self {
            broker,
            ssh: (ssh.id, token),
            api: api.id,
        }
    }

    async fn prepare(&self, flow: Flow) -> Change {
        let state = self.broker.state();
        let (pool, audit) = (state.pool.clone(), state.audit.clone());
        let (requests, passkeys) = (state.requests.clone(), state.passkeys.clone());
        match flow {
            Flow::RequestCreated => Box::pin(async move {
                let request = TestBroker::api_request("github", "list issues", Window::M15);
                let made = Box::pin(requests.create(&agent("other"), request)).await;
                made.map(drop).map_err(|e| e.to_string())
            }),
            Flow::LinkReplaced => {
                let id = self.api.clone();
                Box::pin(async move {
                    let made = requests.replace_link(&id).await;
                    made.map(drop).map_err(|e| e.to_string())
                })
            }
            Flow::Approved => {
                let (token, now) = (self.ssh.1.clone(), self.broker.clock.now());
                let grant = GrantView {
                    grant_id: Id::random(),
                    not_before: now,
                    not_after: now + 900,
                    withheld: None,
                    access: GrantAccess::Ssh(SshGrant {
                        certificate: "ssh-ed25519-cert-v01@openssh.com AAAA".to_owned(),
                        host: "192.0.2.10".to_owned(),
                        port: 22,
                        user: UnixUser::try_from("alice".to_owned()).unwrap(),
                        host_keys: vec![],
                    }),
                };
                let enrolled = passkeys::list(&pool).await.unwrap();
                let assertion = Assertion::by_test_passkey(&pool, &enrolled[0].id).await;
                Box::pin(async move {
                    requests
                        .mark_approved(&token, Window::M15, grant, assertion, &[])
                        .await
                        .map_err(|e| e.to_string())
                })
            }
            Flow::BearerAgent => Box::pin(async move {
                let made = agents::add_audited(&pool, &audit, &agent("bearer")).await;
                made.map(drop).map_err(|e| e.to_string())
            }),
            Flow::KeyAgent => Box::pin(async move {
                let key = AgentPublicKey::parse(KEY).unwrap();
                agents::add_key_audited(&pool, &audit, &agent("signer"), &key)
                    .await
                    .map_err(|e| e.to_string())
            }),
            Flow::Device => Box::pin(async move {
                let read: DeviceRead = "github=https://api.example.com/v1/x".parse().unwrap();
                agents::add_device_with_reads(&pool, &audit, &agent("tablet"), &[read])
                    .await
                    .map_err(|e| e.to_string())
            }),
            Flow::KeyChanged => Box::pin(async move {
                let key = AgentPublicKey::parse(OTHER_KEY).unwrap();
                let made = agents::set_key_audited(&pool, &audit, &agent("other"), &key, 5).await;
                made.map(drop).map_err(|e| e.to_string())
            }),
            Flow::EnrollmentCode => Box::pin(async move {
                let made = passkeys.create_enrollment_code().await;
                made.map(drop).map_err(|e| e.to_string())
            }),
            Flow::PasskeyEnrolled => {
                let code = self.broker.enrollment_code().await;
                let (ceremony, options) = passkeys.begin_registration(&code, "new").await.unwrap();
                let credential = SoftPasskey::new(true)
                    .do_registration(TEST_ORIGIN.parse().unwrap(), options)
                    .unwrap();
                Box::pin(async move {
                    let made = passkeys.finish_registration(&ceremony, &credential).await;
                    made.map(drop).map_err(|e| e.to_string())
                })
            }
            Flow::PasskeyRemoved => {
                let id = passkeys::list(&pool).await.unwrap()[0].id.clone();
                Box::pin(async move {
                    passkeys::remove(&pool, &audit, &id)
                        .await
                        .map_err(|e| e.to_string())
                })
            }
            Flow::DelegateAdded => Box::pin(async move {
                let name = DelegateName::try_from("cards".to_owned()).unwrap();
                warden_broker::delegate::add_audited(&pool, &audit, &name, &"a".repeat(64), 10)
                    .await
                    .map_err(|e| e.to_string())
            }),
        }
    }
}

#[tokio::test]
async fn a_change_that_gives_access_and_its_entries_exist_together_or_not_at_all() {
    let fixture = Fixture::new().await;
    let mut wrong = Vec::new();
    for (flow, stored, entries) in FLOWS {
        let named = together::Flow {
            name: &format!("{flow:?}"),
            commit: (ANY, stored[0]),
            stored,
            entries,
        };
        wrong.extend(check(&fixture.broker, named, async || fixture.prepare(flow).await).await);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_rule_and_what_it_approves_exist_together_with_their_entries_or_not_at_all() {
    let broker = TestBroker::new().await;
    let key = broker
        .add_signing_agent(automatic::AGENT, Algorithm::Ed25519)
        .await;
    let request = TestBroker::pi_request("Check backups", Window::M15);
    let (first, rule) = automatic::enable(&broker, &key, &request).await;
    let bot = agent(automatic::AGENT);
    let requests = &broker.state().requests;
    let status = requests.status(&bot, &first, std::time::Duration::ZERO);
    let RequestStatus::Approved(view) = status.await.unwrap() else {
        panic!("expected approval")
    };
    automatic::revoke(&broker, &key, &view.grant_id).await;

    let approval = together::Flow {
        name: "automatic approval",
        commit: (ANY, "grants"),
        stored: &["grants", "requests", "automatic_decisions"],
        entries: &[
            r#""type":"request_created""#,
            r#""type":"automatically_approved""#,
            r#""type":"cert_issued""#,
        ],
    };
    let mut wrong = check(&broker, approval, async || {
        Box::pin(async { told(&automatic::submit(&broker, &key, &request).await) })
    })
    .await;

    // Saving the rule again also ends what the rule has approved.
    let mut passkey = broker.enroll_soft_passkey().await;
    let review = format!(
        "/automatic/review?agent={}&repositories=&extras=&cap=10m&replace={rule}",
        automatic::AGENT
    );
    let input = json!({"rule": {"agent": automatic::AGENT, "repositories": [], "cap": "10m",
        "extras": null, "expires_at": null, "replace": rule}, "approval": null});
    let saved = together::Flow {
        name: "saved rule",
        commit: (ANY, "automatic_rules"),
        stored: &["automatic_rules", "automatic_rule_versions", "grants"],
        entries: &[
            r#""type":"automatic_rule_enabled""#,
            r#""type":"grant_revoked""#,
        ],
    };
    let save = check(&broker, saved, async || {
        let page = broker.get(&review).await;
        let digest = page.body.split_once("data-digest=\"").unwrap().1;
        let digest = digest.split_once('"').unwrap().0;
        let begin = json!({"input": input, "digest": digest});
        let started = broker.post_json("/automatic/begin", &begin).await;
        let (ceremony, credential) = TestBroker::sign(&mut passkey, &started);
        let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
        let broker = &broker;
        Box::pin(async move { told(&broker.post_json("/automatic/finish", &finish).await) })
    });
    wrong.extend(save.await);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn an_app_its_role_and_their_entry_exist_together_or_not_at_all() {
    let broker = TestBroker::new().await;
    broker.add_agent("build-agent").await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let request = app.ask(AppRole::Launcher, Window::D1);
    let (_, token) = broker.create_request("build-agent", request).await;
    broker.wait_for_audit_kind("notified", 1).await;
    let mut passkey = broker.enroll_soft_passkey().await;
    let flow = together::Flow {
        name: "trusted app",
        commit: (ANY, "trusted_app_roles"),
        stored: &["trusted_apps", "trusted_app_roles", "requests"],
        entries: &[r#""type":"trusted_app_enabled""#],
    };
    let wrong = check(&broker, flow, async || {
        let begin = broker.begin_approval(&token, Window::D1).await;
        let (ceremony, credential) = TestBroker::sign(&mut passkey, &begin);
        let (broker, token) = (&broker, &token);
        Box::pin(async move { told(&broker.finish_approval(token, &ceremony, &credential).await) })
    })
    .await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_device_read_and_its_entries_exist_together_or_not_at_all() {
    let broker = TestBroker::new().await;
    broker
        .backend
        .set_api_secret(FakeBackend::example_api_secret(), "not-a-real-secret");
    let state = broker.state();
    let read: DeviceRead = "github=https://api.example.com/v1/x".parse().unwrap();
    agents::add_device_with_reads(&state.pool, &state.audit, &agent("build-agent"), &[read])
        .await
        .unwrap();
    let request = TestBroker::api_request("github", "Check status", Window::M15);
    let mut request = serde_json::to_value(request).unwrap();
    request["access"]["path_prefix"] = json!("/v1/x");
    request["access"]["methods"] = json!(["GET"]);
    let flow = together::Flow {
        name: "device read",
        commit: (ANY, "grants"),
        stored: &["grants", "requests"],
        entries: &[
            r#""type":"request_created""#,
            r#""type":"device_read_approved""#,
        ],
    };
    let wrong = check(&broker, flow, async || {
        Box::pin(async {
            told(&crate::proxy::device_post(&broker, "/v1/requests", &request).await)
        })
    })
    .await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn what_github_resolved_and_its_entry_exist_together_or_not_at_all() {
    let (broker, _, upstream) = crate::github_token::configured_on_fake().await;
    let repo = "example-owner/example-repo";
    let request = TestBroker::github_token_request("Push the fix", Window::M15, &[repo]);
    let (_, token) = broker.create_request("bot", request).await;
    let flow = together::Flow {
        name: "GitHub scope",
        commit: (ANY, "github_repositories"),
        stored: &["github_repositories"],
        entries: &[r#""type":"github_repositories_resolved""#],
    };
    let wrong = check(&broker, flow, async || {
        upstream.script_github_token(crate::github_token::resolved(&broker, &[(1001, repo)]));
        Box::pin(async {
            let page = broker.get(&format!("/approve/{token}")).await;
            // Only a page that shows what is approved can lead to an approval.
            assert_eq!(page.body.contains(repo), page.status == StatusCode::OK);
            told(&page)
        })
    })
    .await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
