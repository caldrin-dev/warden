//! A signed launcher whose target is a role of the fake AWS, for the tests of calls to it.

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::StatusCode;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};
use warden_broker::notify::Doorbell;
use warden_broker::testkit::aws::{FakeAws, ROLE, Seen};
use warden_broker::testkit::tailscale::issuer;
use warden_broker::testkit::{CapturingNotifier, SoftAuthenticator, TestBroker, TestResponse};
use warden_broker_proto::{Id, Window};

pub(crate) const EC2: &str = "ec2.eu-west-1.amazonaws.com";
const FORM: &str = "application/x-www-form-urlencoded; charset=utf-8";

/// A call of `method` to `path` at `host`, with its service and region, more `headers` and `body`.
pub(crate) fn request(
    (method, host, path): (&str, &str, &str),
    (service, region): (&str, &str),
    headers: &[(&str, &str)],
    body: &str,
) -> Value {
    let mut all = vec![
        ("accept", "*/*"),
        ("x-warden-aws-region", region),
        ("x-warden-aws-service", service),
    ];
    all.extend(headers);
    // As the launcher sends them.
    all.sort_unstable();
    let headers: Vec<Value> = all
        .iter()
        .map(|(name, value)| json!([name, STANDARD.encode(value)]))
        .collect();
    json!({"transport":"http","method":method,"host":host,"path_and_query":path,
        "headers":headers,"body_b64":STANDARD.encode(body)})
}

/// A form with `body` to EC2.
pub(crate) fn ec2(body: &str) -> Value {
    let to = ("POST", EC2, "/");
    request(to, ("ec2", "eu-west-1"), &[("content-type", FORM)], body)
}

/// The read of most tests.
pub(crate) fn instances() -> Value {
    ec2("Action=DescribeInstances&Version=2016-11-15")
}

/// A call to IAM, which is one service for every region.
pub(crate) fn users() -> Value {
    let to = ("POST", "iam.amazonaws.com", "/");
    let body = "Action=ListUsers&Version=2010-05-08";
    request(to, ("iam", "us-east-1"), &[("content-type", FORM)], body)
}

pub(crate) struct Calls {
    pub(crate) broker: Arc<TestBroker>,
    pub(crate) aws: FakeAws,
    /// The agent that launches.
    pub(crate) agent: String,
    pub(crate) key: PrivateKey,
    pub(crate) project: Id,
    pub(crate) generation: Id,
    passkey: Passkey,
}

/// What approves the calls at a broker, enrolled at its first use.
type Passkey = Arc<Mutex<Option<SoftAuthenticator>>>;

/// A broker for the launches of several agents, one after the other.
#[derive(Clone)]
pub(crate) struct Shared {
    broker: Arc<TestBroker>,
    passkey: Passkey,
}

impl Shared {
    pub(crate) async fn new() -> Self {
        Self::of(TestBroker::with_sessions(2, TestBroker::new()).await)
    }

    fn of(broker: TestBroker) -> Self {
        Self {
            broker: Arc::new(broker),
            passkey: Passkey::default(),
        }
    }
}

impl Calls {
    /// A launch to the target `build`, with `fields` of its item.
    pub(crate) async fn new(fields: &[(&str, &str)]) -> Self {
        Self::at(Shared::new().await, "launcher", fields).await
    }

    /// [`Self::new`] at `broker`.
    pub(crate) async fn of(broker: TestBroker, fields: &[(&str, &str)]) -> Self {
        Self::at(Shared::of(broker), "launcher", fields).await
    }

    /// A launch of the new agent `agent` at a broker that had others. From now on the target is that
    /// of this launch, at a fake AWS of its own, so the ones before can make no more calls.
    pub(crate) async fn at(shared: Shared, agent: &str, fields: &[(&str, &str)]) -> Self {
        let Shared { broker, passkey } = shared;
        let aws = FakeAws::start_at(&issuer().jwks(None).unwrap(), broker.clock.clone()).await;
        aws.role(ROLE, "warden:aws:build");
        broker.backend.set_issuer(true);
        let key = broker.add_signing_agent(agent, Algorithm::Ed25519).await;
        let (project, generation) = (Id::random(), Id::random());
        sqlx::query(
            "INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
            SELECT name,key_fingerprint,$1,'example/service','build',$2 FROM agents WHERE name=$3",
        )
        .bind(project.as_str())
        .bind(warden_broker_proto::aws::ORIGIN)
        .bind(agent)
        .execute(broker.operator())
        .await
        .unwrap();
        let calls = Self {
            broker,
            aws,
            agent: agent.to_owned(),
            key,
            project,
            generation,
            passkey,
        };
        calls.change(fields);
        let registration = json!({"protocol":2,"session":Id::random(),
            "generation":calls.generation,"project":calls.project,
            "repository":"example/service","target":"build","goal":"look at the instances"});
        let registered = calls.post("register", &registration).await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
        calls
    }

    /// Give the item of the target `fields`, and what [`FakeAws::target`] has beside them.
    pub(crate) fn change(&self, fields: &[(&str, &str)]) {
        let target = self.aws.target_with("build", fields);
        self.broker.backend.set_aws("build", Some(target));
    }

    /// The same launch once its broker has restarted, which no other launch shares.
    pub(crate) async fn restarted(mut self) -> Self {
        let broker = Arc::into_inner(self.broker).expect("a broker of its own");
        self.broker = Arc::new(broker.restart().await);
        self
    }

    /// The broker, for the launch of the next agent.
    pub(crate) fn into_shared(self) -> Shared {
        Shared {
            broker: self.broker,
            passkey: self.passkey,
        }
    }

    /// The passkey that approves the calls.
    pub(crate) async fn passkey(&self) -> MappedMutexGuard<'_, SoftAuthenticator> {
        let mut slot = self.passkey.lock().await;
        if slot.is_none() {
            *slot = Some(self.broker.enroll_soft_passkey().await);
        }
        MutexGuard::map(slot, |slot| slot.as_mut().unwrap())
    }

    /// Approve the request with the page of `token` for `window`.
    pub(crate) async fn approve(&self, token: &str, window: Window) {
        let mut passkey = self.passkey().await;
        let done = self.broker.approve_with(&mut passkey, token, window).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    }

    /// The next notification about a request of this agent.
    pub(crate) async fn rung(&self) -> Doorbell {
        self.broker.capture.next_of(&self.agent).await
    }

    /// A signed call of the agent to the agent API.
    pub(crate) async fn api(&self, method: &str, path: &str, body: &[u8]) -> TestResponse {
        self.broker
            .api_signed(&self.key, &self.agent, method, path, body)
            .await
    }

    async fn post(&self, action: &str, body: &Value) -> TestResponse {
        let bytes = serde_json::to_vec(body).unwrap();
        self.api("POST", &format!("/v1/launch/{action}"), &bytes)
            .await
    }

    /// The answer to a proposal of `raw`.
    pub(crate) async fn create(&self, raw: &Value) -> TestResponse {
        let body = json!({"generation":self.generation,"request":raw});
        self.post("create", &body).await
    }

    /// What a proposal of `raw` comes to at once.
    pub(crate) async fn asked(&self, raw: &Value) -> Value {
        let created = self.create(raw).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        created.json()
    }

    /// The operation of a call that waits for the owner, and the token of its link.
    pub(crate) async fn propose(&self, raw: &Value) -> (Value, String) {
        let created = self.asked(raw).await;
        assert_eq!(created["status"], "pending");
        let token = CapturingNotifier::token(&self.rung().await);
        (created["operation_b64"].clone(), token)
    }

    /// The operation of `raw`, which the owner approved, and the page that shows it.
    pub(crate) async fn approved(&self, raw: &Value) -> (Value, String) {
        let (operation, token) = self.propose(raw).await;
        let page = self.broker.get(&format!("/approve/{token}")).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        self.approve(&token, Window::M15).await;
        (operation, page.body)
    }

    /// Send the approved call `raw`.
    pub(crate) async fn send(&self, operation: &Value, raw: &Value) -> TestResponse {
        let body = json!({"operation_b64":operation,"request":raw});
        self.post("use", &body).await
    }

    /// Approve `raw`, send it, and return the answer.
    pub(crate) async fn run(&self, raw: &Value) -> TestResponse {
        let (operation, _) = self.approved(raw).await;
        self.send(&operation, raw).await
    }

    /// What History says of the calls of the agent.
    pub(crate) async fn history(&self) -> String {
        let path = format!("/history?agent={}", self.agent);
        let page = self.broker.get(&path).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        page.body
    }

    /// The IDs of the requests, oldest first.
    pub(crate) async fn request_ids(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT id FROM requests ORDER BY created_at, id")
            .fetch_all(&self.broker.state().pool)
            .await
            .unwrap()
    }

    /// The logins that arrived, and the calls to a service.
    pub(crate) fn seen(&self) -> (Vec<Seen>, Vec<Seen>) {
        let calls = self.aws.calls().into_iter();
        calls.partition(|call| call.form("WebIdentityToken").is_some())
    }
}

/// The headers of the answer that the launcher got.
pub(crate) fn headers(sent: &TestResponse) -> Vec<(String, String)> {
    let reply = sent.json();
    let pair = |header: &Value| {
        let value = STANDARD.decode(header[1].as_str().unwrap()).unwrap();
        let name = header[0].as_str().unwrap().to_owned();
        (name, String::from_utf8(value).unwrap())
    };
    let headers = reply["headers"].as_array().unwrap();
    headers.iter().map(pair).collect()
}

/// The body of the answer that the launcher got.
pub(crate) fn body(sent: &TestResponse) -> String {
    let body = sent.json()["body_b64"].as_str().unwrap().to_owned();
    String::from_utf8(STANDARD.decode(body).unwrap()).unwrap()
}
