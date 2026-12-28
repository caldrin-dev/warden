//! Launches of trusted apps in the ledger, beside those of agents. No route makes one of an app, so
//! the tests store the rows.

use http::{Method, uri::PathAndQuery};
use sha2::{Digest as _, Sha256};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::operation::{Error, Ledger, Status};
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::{TestBroker, TrustedAppKey};
use warden_broker_proto::operation::{Operation, Principal, Provider, Request, Scope, Transport};
use warden_broker_proto::{AppRole, Id};

use super::{AGENT, trust};

/// How long a launch lives without a renewal.
const LEASE: i64 = 900;

static GET: Method = Method::GET;
static PATH: PathAndQuery = PathAndQuery::from_static("/v1/jobs");

fn request() -> Request<'static> {
    Request {
        transport: Transport::Http,
        method: &GET,
        path_and_query: &PATH,
        headers: &[],
        body: b"",
    }
}

/// A broker with the agent [`AGENT`], which signs with the key.
async fn with_agent() -> (TestBroker, PrivateKey) {
    let broker = TestBroker::new().await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    (broker, key)
}

fn agent() -> Principal {
    Principal::Agent(AGENT.parse().unwrap())
}

/// A new key trusted as the launcher `name` for an hour.
async fn launcher(broker: &TestBroker, name: &str) -> Principal {
    let app = TrustedAppKey::new(broker, name);
    trust(broker, &app, AppRole::Launcher).await;
    let id: String = sqlx::query_scalar("SELECT id FROM trusted_apps WHERE key_fingerprint = $1")
        .bind(app.fingerprint())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    Principal::Launcher(id.parse().unwrap())
}

/// Store a launch of `who` whose lease starts now. Returns its generation.
async fn launch(broker: &TestBroker, who: &Principal) -> Id {
    let generation = Id::random();
    launch_as(broker, who, &generation).await;
    generation
}

/// As [`launch`], with this `generation`.
async fn launch_as(broker: &TestBroker, who: &Principal, generation: &Id) {
    let started = broker.clock.now();
    let (sql, name, credential) = match who {
        Principal::Launcher(app) => (
            "INSERT INTO proxy_launches (launcher_app, provider, project_label, session_label,
                 credential_hash, generation, session_id, project, started, end_before,
                 confirmed_before)
             VALUES ($1, 'claude', 'service', 'fix the build', $2, $3, $4, $5, $6, $7, $7)",
            app.as_str(),
            Some(hex::encode(Sha256::digest(format!("{app}{generation}")))),
        ),
        Principal::Agent(name) => (
            "INSERT INTO proxy_launches (agent, repository, target, goal, origin, revision,
                 credential_hash, generation, session_id, project, started, end_before,
                 confirmed_before)
             VALUES ($1, 'example/service', 'cluster', 'check status',
                 'https://cluster.example:4646', 1, $2, $3, $4, $5, $6, $7, $7)",
            name.as_str(),
            None,
        ),
        Principal::Delegate(name) => panic!("the delegate {name} has no launches"),
    };
    sqlx::query(sql)
        .bind(name)
        .bind(credential)
        .bind(generation.as_str())
        .bind(Id::random().as_str())
        .bind(Id::random().as_str())
        .bind(started)
        .bind(started + LEASE)
        .execute(&broker.state().pool)
        .await
        .unwrap();
}

/// A call of `who`'s launch `generation` that nothing but the end of that launch ends soon.
fn call(broker: &TestBroker, who: &Principal, generation: &Id) -> Operation {
    let now = broker.clock.now();
    let scope = Scope {
        audience: broker.state().audience.clone(),
        principal: who.clone(),
        session: Id::random(),
        generation: generation.clone(),
        project: Id::random(),
        repository: "example/service".parse().unwrap(),
        target: "cluster".parse().unwrap(),
        provider: Provider::Nomad {
            region: "global".into(),
            namespace: "build".into(),
        },
        destination: "d".repeat(64).parse().unwrap(),
        authority: "e".repeat(64).parse().unwrap(),
        output: "f".repeat(64).parse().unwrap(),
        operation: Id::random(),
        nonce: Id::random(),
        issued: now,
        deployment: None,
        dispatch_before: now + 4 * LEASE,
        end_before: now + 4 * LEASE,
    };
    Operation::bind(&scope, request(), now).unwrap()
}

/// The same, approved.
async fn approved(broker: &TestBroker, who: &Principal, generation: &Id) -> Operation {
    let op = call(broker, who, generation);
    broker.approve_call(&op).await.unwrap();
    assert_eq!(status(broker, &op).await, Status::Approved);
    op
}

async fn status(broker: &TestBroker, op: &Operation) -> Status {
    let ledger = Ledger::new(broker.state());
    ledger.status(op).await.unwrap().unwrap()
}

/// Neither `op`, which was approved, nor another call of its launch can be sent.
async fn is_dead(broker: &TestBroker, op: &Operation) {
    let scope = op.scope();
    let who = &scope.principal;
    assert_eq!(status(broker, op).await, Status::Revoked, "{who:?}");
    let ledger = Ledger::new(broker.state());
    let sent = ledger.consume(op, scope, request()).await;
    assert!(matches!(sent, Err(Error::Refused)), "{who:?}");
    let late = broker
        .approve_call(&call(broker, who, &scope.generation))
        .await;
    assert!(matches!(late, Err(Error::Refused)), "{who:?}: {late:?}");
}

async fn sweep(broker: &TestBroker) -> usize {
    broker.state().requests.sweep_launches().await.unwrap()
}

/// What the ledger says ended `op`.
async fn stored_ending(broker: &TestBroker, op: &Operation) -> Option<String> {
    sqlx::query_scalar("SELECT ended_by FROM proxy_operations WHERE operation = $1")
        .bind(op.scope().operation.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// What the agent whose request `op` was approved with is told of its end.
async fn told(broker: &TestBroker, key: &PrivateKey, op: &Operation) -> String {
    let request: String =
        sqlx::query_scalar("SELECT request_id FROM proxy_operations WHERE operation = $1")
            .bind(op.scope().operation.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    let path = format!("/v1/requests/{request}");
    let answer = broker.api_signed(key, AGENT, "GET", &path, b"").await;
    answer.json()["ended"].to_string()
}

/// The generations that ended for good, of whom, by the database.
async fn closed(broker: &TestBroker) -> Vec<(String, String)> {
    sqlx::query_as("SELECT principal, generation FROM proxy_closed ORDER BY 1, 2")
        .fetch_all(&broker.state().pool)
        .await
        .unwrap()
}

fn named(who: &Principal) -> String {
    match who {
        Principal::Agent(name) => format!("agent:{name}"),
        Principal::Delegate(name) => format!("delegate:{name}"),
        Principal::Launcher(app) => format!("launcher:{app}"),
    }
}

#[tokio::test]
async fn an_apps_launch_lapses_and_closes_as_an_agents_does() {
    let (broker, key) = with_agent().await;
    let both = [agent(), launcher(&broker, "desk-app").await];

    let mut lapsing = Vec::new();
    for who in &both {
        let generation = launch(&broker, who).await;
        lapsing.push(approved(&broker, who, &generation).await);
    }
    broker.clock.advance(LEASE - 1);
    assert_eq!(sweep(&broker).await, 0);
    for op in &lapsing {
        assert_eq!(status(&broker, op).await, Status::Approved);
    }
    broker.clock.advance(1);
    for op in &lapsing {
        // From then on, not only from the sweep.
        is_dead(&broker, op).await;
        let said = told(&broker, &key, op).await;
        assert!(said.contains("its launch was not renewed"), "{said}");
    }
    assert_eq!(sweep(&broker).await, 2);
    assert_eq!(sweep(&broker).await, 0);
    for op in &lapsing {
        is_dead(&broker, op).await;
        let by = stored_ending(&broker, op).await;
        assert_eq!(by.as_deref(), Some("launch not renewed"));
    }

    let mut closing = Vec::new();
    for who in &both {
        let generation = launch(&broker, who).await;
        closing.push(approved(&broker, who, &generation).await);
    }
    for op in &closing {
        let scope = op.scope();
        let ledger = Ledger::new(broker.state());
        for _ in 0..2 {
            let closed = ledger.close(&scope.principal, &scope.generation).await;
            closed.unwrap();
        }
        is_dead(&broker, op).await;
        let by = stored_ending(&broker, op).await;
        assert_eq!(by.as_deref(), Some("launch closed"));
    }
    assert_eq!(sweep(&broker).await, 0);

    // A closed generation stays closed, whatever a later write says of its lease.
    sqlx::query("UPDATE proxy_launches SET end_before = $1, confirmed_before = $1")
        .bind(broker.clock.now() + LEASE)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    for op in lapsing.iter().chain(&closing) {
        is_dead(&broker, op).await;
    }

    broker.state().requests.flush_waiting_entries().await;
    let entries = broker.audit_events("proxy_launch_closed").await;
    let [_, app] = &both;
    let Principal::Launcher(id) = app else {
        panic!("{app:?}")
    };
    let of_app = entries
        .iter()
        .filter(|entry| entry["principal"]["launcher"] == id.as_str());
    let of_agent = entries
        .iter()
        .filter(|entry| entry["principal"]["agent"] == AGENT);
    assert_eq!((of_app.count(), of_agent.count()), (2, 2), "{entries:?}");
}

/// How an app stops being a launcher.
#[derive(Debug, Clone, Copy)]
enum Loss {
    AppRemoved,
    RoleRemoved,
    RoleOver,
}

#[tokio::test]
async fn an_app_without_its_role_has_no_live_launch() {
    for loss in [Loss::AppRemoved, Loss::RoleRemoved, Loss::RoleOver] {
        let (broker, key) = with_agent().await;
        let app = launcher(&broker, "desk-app").await;
        // Its lease is not over when the role, which has an hour, is.
        broker.clock.advance(3600 - 10);
        let other = launcher(&broker, "other-app").await;
        let generation = launch(&broker, &app).await;
        let op = approved(&broker, &app, &generation).await;
        let idle = launch(&broker, &app).await;
        let mut kept = Vec::new();
        for who in [agent(), other] {
            let generation = launch(&broker, &who).await;
            kept.push(approved(&broker, &who, &generation).await);
        }
        broker.clock.advance(9);
        assert_eq!(sweep(&broker).await, 0, "{loss:?}");
        assert_eq!(status(&broker, &op).await, Status::Approved, "{loss:?}");

        let (pool, now) = (&broker.state().pool, broker.clock.now());
        let name = "desk-app".parse().unwrap();
        match loss {
            Loss::AppRemoved => drop(remove_app(pool, &name, None, now).await.unwrap()),
            Loss::RoleRemoved => {
                let role = Some(AppRole::Launcher);
                drop(remove_app(pool, &name, role, now).await.unwrap());
            }
            Loss::RoleOver => broker.clock.advance(1),
        }
        is_dead(&broker, &op).await;
        let said = told(&broker, &key, &op).await;
        assert!(said.contains("its launch ended"), "{said}");

        // Also the launch that asked for nothing: it must not live again with a new role.
        assert_eq!(sweep(&broker).await, 2, "{loss:?}");
        assert_eq!(sweep(&broker).await, 0, "{loss:?}");
        let mut ended = [
            (named(&app), generation.to_string()),
            (named(&app), idle.to_string()),
        ];
        ended.sort();
        assert_eq!(closed(&broker).await, ended, "{loss:?}");
        let by = stored_ending(&broker, &op).await;
        assert_eq!(by.as_deref(), Some("launch closed"), "{loss:?}");
        is_dead(&broker, &op).await;
        for op in &kept {
            assert_eq!(status(&broker, op).await, Status::Approved, "{loss:?}");
        }
    }
}

/// An app that lost its role keeps nothing for the time when it gets the role again.
#[tokio::test]
async fn a_launch_that_was_swept_does_not_come_back_with_the_role() {
    let (broker, _) = with_agent().await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &app, AppRole::Launcher).await;
    let id: String = sqlx::query_scalar("SELECT id FROM trusted_apps")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let who = Principal::Launcher(id.parse().unwrap());
    let generation = launch(&broker, &who).await;
    let (pool, now) = (&broker.state().pool, broker.clock.now());
    let role = Some(AppRole::Launcher);
    remove_app(pool, &"desk-app".parse().unwrap(), role, now)
        .await
        .unwrap();
    assert_eq!(sweep(&broker).await, 1);

    trust(&broker, &app, AppRole::Launcher).await;
    let late = broker.approve_call(&call(&broker, &who, &generation)).await;
    assert!(matches!(late, Err(Error::Refused)), "{late:?}");
    let next = launch(&broker, &who).await;
    approved(&broker, &who, &next).await;
}

/// Two apps can choose the same generation too.
#[tokio::test]
async fn a_name_shared_with_a_removed_app_shares_no_launch() {
    let (broker, _) = with_agent().await;
    let old = launcher(&broker, "desk-app").await;
    let generation = launch(&broker, &old).await;
    let call_of_old = approved(&broker, &old, &generation).await;
    let now = broker.clock.now();
    remove_app(
        &broker.state().pool,
        &"desk-app".parse().unwrap(),
        None,
        now,
    )
    .await
    .unwrap();
    let new = launcher(&broker, "desk-app").await;
    assert_ne!(old, new);
    launch_as(&broker, &new, &generation).await;
    let call_of_new = approved(&broker, &new, &generation).await;
    is_dead(&broker, &call_of_old).await;

    // The sweep ends that of the old app only.
    assert_eq!(sweep(&broker).await, 1);
    let number = generation.to_string();
    assert_eq!(closed(&broker).await, [(named(&old), number)]);
    let by = stored_ending(&broker, &call_of_old).await;
    assert_eq!(by.as_deref(), Some("launch closed"));
    assert_eq!(status(&broker, &call_of_new).await, Status::Approved);

    let ledger = Ledger::new(broker.state());
    ledger.close(&new, &generation).await.unwrap();
    is_dead(&broker, &call_of_new).await;
}

/// The lease of each counts for itself.
#[tokio::test]
async fn an_agent_and_an_app_with_one_generation_share_no_launch() {
    for app_first in [true, false] {
        let (broker, _) = with_agent().await;
        let app = launcher(&broker, "desk-app").await;
        let (first, second) = if app_first {
            (app, agent())
        } else {
            (agent(), app)
        };
        let generation = launch(&broker, &first).await;
        let early = approved(&broker, &first, &generation).await;
        broker.clock.advance(LEASE / 2);
        launch_as(&broker, &second, &generation).await;
        let late = approved(&broker, &second, &generation).await;
        broker.clock.advance(LEASE / 2);

        is_dead(&broker, &early).await;
        assert_eq!(status(&broker, &late).await, Status::Approved);
        assert_eq!(sweep(&broker).await, 1);
        let number = generation.to_string();
        assert_eq!(closed(&broker).await, [(named(&first), number)]);
        assert_eq!(stored_ending(&broker, &late).await, None);
        assert_eq!(status(&broker, &late).await, Status::Approved);
    }
}

/// A clock that nobody can trust ends no launch for good, but a removal counts.
#[tokio::test]
async fn an_unusable_clock_sweeps_no_launch_of_an_app() {
    let (broker, _) = with_agent().await;
    let app = launcher(&broker, "desk-app").await;
    let generation = launch(&broker, &app).await;
    let op = approved(&broker, &app, &generation).await;
    let now = broker.clock.now();
    broker.clock.set(warden_broker::requests::FAR_FUTURE);
    assert_eq!(sweep(&broker).await, 0);
    broker.clock.set(now);
    assert_eq!(closed(&broker).await, []);
    assert_eq!(status(&broker, &op).await, Status::Approved);
}
