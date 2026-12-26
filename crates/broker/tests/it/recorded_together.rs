//! A change that gives access and its audit entries exist together or not at all: whether
//! the log refuses an entry, or the database refuses the commit.

use std::pin::Pin;

use sqlx::{AssertSqlSafe, PgPool};
use warden_broker::agents::{self, AgentPublicKey, DeviceRead};
use warden_broker::approval::passkeys;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{FakeBackend, TEST_ORIGIN, TestBroker};
use warden_broker_proto::{
    AgentName, DelegateName, GrantAccess, GrantView, Id, SshGrant, UnixUser, Window,
};
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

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

/// Each flow, the table its change is in and the types of its entries.
const FLOWS: [(Flow, &str, &[&str]); 11] = [
    (Flow::RequestCreated, "requests", &["request_created"]),
    (Flow::LinkReplaced, "requests", &["approval_link_replaced"]),
    (Flow::Approved, "grants", &["approved", "cert_issued"]),
    (Flow::BearerAgent, "agents", &["agent_added"]),
    (Flow::KeyAgent, "agents", &["agent_added", "agent_key_set"]),
    (Flow::Device, "device_reads", &["device_added"]),
    (Flow::KeyChanged, "agents", &["agent_key_set"]),
    (
        Flow::EnrollmentCode,
        "enrollment_codes",
        &["enrollment_code_created"],
    ),
    (Flow::PasskeyEnrolled, "passkeys", &["passkey_enrolled"]),
    (Flow::PasskeyRemoved, "passkeys", &["passkey_removed"]),
    (Flow::DelegateAdded, "delegates", &["delegate_added"]),
];

/// The change, ready to be made: whether it was.
type Change = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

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
        for name in ["bot", "other"] {
            broker.add_agent(name).await;
        }
        broker.enroll_soft_passkey().await;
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
                Box::pin(async move {
                    requests
                        .mark_approved(&token, Window::M15, grant, "passkey", &[])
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
                agents::set_key_audited(&pool, &audit, &agent("other"), &key)
                    .await
                    .map_err(|e| e.to_string())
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

    /// What `table` holds, and how many entries of each of `kinds` there are, written or
    /// waiting.
    async fn stored(&self, table: &str, kinds: &[&str]) -> (Vec<String>, Vec<usize>) {
        let pool = &self.broker.state().pool;
        let rows = format!("SELECT t::text FROM {table} t ORDER BY 1");
        let rows = sqlx::query_scalar(AssertSqlSafe(rows))
            .fetch_all(pool)
            .await
            .unwrap();
        let waiting: Vec<String> = sqlx::query_scalar("SELECT event FROM unwritten_audit")
            .fetch_all(pool)
            .await
            .unwrap();
        let mut entries = Vec::new();
        for kind in kinds {
            let named = format!(r#""type":"{kind}""#);
            let waiting = waiting
                .iter()
                .filter(|event| event.contains(&named))
                .count();
            entries.push(self.broker.audit_events(kind).await.len() + waiting);
        }
        (rows, entries)
    }
}

async fn run(pool: &PgPool, sql: String) {
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_change_that_gives_access_and_its_entries_exist_together_or_not_at_all() {
    let fixture = Fixture::new().await;
    let pool = &fixture.broker.state().pool;
    let mut wrong = Vec::new();
    for (flow, table, kinds) in FLOWS {
        for (what, on, trigger) in [
            (
                "a refused append",
                "audit_entries",
                "CREATE TRIGGER refuse_it BEFORE INSERT",
            ),
            (
                "a refused commit",
                table,
                "CREATE CONSTRAINT TRIGGER refuse_it AFTER INSERT OR UPDATE OR DELETE",
            ),
        ] {
            let change = fixture.prepare(flow).await;
            let before = fixture.stored(table, kinds).await;
            let deferred = if on == table {
                "DEFERRABLE INITIALLY DEFERRED"
            } else {
                ""
            };
            run(
                pool,
                format!("{trigger} ON {on} {deferred} FOR EACH ROW EXECUTE FUNCTION test_refuse()"),
            )
            .await;
            let made = change.await;
            run(pool, format!("DROP TRIGGER refuse_it ON {on}")).await;
            if made.is_ok() {
                wrong.push(format!("{flow:?}: {what} was not an error"));
            }
            let after = fixture.stored(table, kinds).await;
            if after != before {
                wrong.push(format!("{flow:?}: {what} left {before:?} as {after:?}"));
            }
        }
        let change = fixture.prepare(flow).await;
        let before = fixture.stored(table, kinds).await;
        if let Err(e) = change.await {
            wrong.push(format!("{flow:?}: refused: {e}"));
        }
        let after = fixture.stored(table, kinds).await;
        let more: Vec<usize> = before.1.iter().map(|count| count + 1).collect();
        if after.0 == before.0 || after.1 != more {
            wrong.push(format!("{flow:?}: made, {before:?} became {after:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    warden_broker::audit::verify(pool).await.unwrap();
}
