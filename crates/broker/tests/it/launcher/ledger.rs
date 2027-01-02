//! Launches of trusted apps in the ledger, beside those of agents. The tests store the rows of both,
//! with an operation of the same kind.

use http::{Method, uri::PathAndQuery};
use sha2::{Digest as _, Sha256};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::audit::AuditEvent;
use warden_broker::operation::{Error, Ledger, Sent, Status};
use warden_broker::requests::{Clock as _, FAR_FUTURE, remove_app};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{TestBroker, TrustedAppKey};
use warden_broker_proto::operation::{Operation, Principal, Provider, Request, Scope, Transport};
use warden_broker_proto::{AppRole, Id};

use super::{AGENT, open_means_not_closed, trust, trusted};

mod removal;

/// How long a launch lives without a renewal.
const LEASE: i64 = 900;

static GET: Method = Method::GET;
static PATH: PathAndQuery = PathAndQuery::from_static("/v1/jobs");

fn request() -> Request<'static> {
    Request {
        transport: Transport::Http,
        method: &GET,
        host: None,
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
    trusted(broker, &app, AppRole::Launcher).await;
    principal_of(broker, &app).await
}

/// How the ledger names `app`, which is trusted.
async fn principal_of(broker: &TestBroker, app: &TrustedAppKey) -> Principal {
    let id: String = sqlx::query_scalar("SELECT id FROM trusted_apps WHERE key_fingerprint = $1")
        .bind(app.fingerprint())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    Principal::Launcher(id.parse().unwrap())
}

/// Take `role` from the app `name`, or the app with all of them.
async fn remove(broker: &TestBroker, name: &str, role: Option<AppRole>) {
    let (pool, now) = (&broker.state().pool, broker.clock.now());
    remove_app(pool, &name.parse().unwrap(), role, now)
        .await
        .unwrap();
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
                 confirmed_before, is_open)
             VALUES ($1, 'claude', 'service', 'fix the build', $2, $3, $4, $5, $6, $7, $7, true)",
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

/// Each of `who` with a launch whose lease starts now.
async fn with_launches(broker: &TestBroker, who: [Principal; 2]) -> Vec<(Principal, Id)> {
    let mut launches = Vec::new();
    for who in who {
        let generation = launch(broker, &who).await;
        launches.push((who, generation));
    }
    launches
}

/// An approved call of each of `launches`.
async fn all_approved(broker: &TestBroker, launches: &[(Principal, Id)]) -> Vec<Operation> {
    let mut calls = Vec::new();
    for (who, generation) in launches {
        calls.push(approved(broker, who, generation).await);
    }
    calls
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
        target: Some("cluster".parse().unwrap()),
        provider: Some(Provider::Nomad {
            region: "global".into(),
            namespace: "build".into(),
        }),
        destination: "d".repeat(64).parse().unwrap(),
        authority: "e".repeat(64).parse().unwrap(),
        output: "f".repeat(64).parse().unwrap(),
        operation: Id::random(),
        nonce: Id::random(),
        issued: now,
        call: None,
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
    open_means_not_closed(broker).await;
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
    let (broker, key) = with_agent().await;
    let app = launcher(&broker, "desk-app").await;
    // Its lease is not over when the role, which has an hour, is.
    broker.clock.advance(3600 - 10);
    let other = launcher(&broker, "other-app").await;
    let generation = launch(&broker, &app).await;
    let idle = launch(&broker, &app).await;
    let others = with_launches(&broker, [agent(), other]).await;
    let mut scenes = broker.into_scenes().await;
    for loss in [Loss::AppRemoved, Loss::RoleRemoved, Loss::RoleOver] {
        let broker = scenes.next().await;
        let op = approved(&broker, &app, &generation).await;
        let kept = all_approved(&broker, &others).await;
        broker.clock.advance(9);
        assert_eq!(sweep(&broker).await, 0, "{loss:?}");
        assert_eq!(status(&broker, &op).await, Status::Approved, "{loss:?}");

        match loss {
            Loss::AppRemoved => remove(&broker, "desk-app", None).await,
            Loss::RoleRemoved => remove(&broker, "desk-app", Some(AppRole::Launcher)).await,
            Loss::RoleOver => broker.clock.advance(1),
        }
        is_dead(&broker, &op).await;
        let said = told(&broker, &key, &op).await;
        assert!(said.contains("its launch ended"), "{said}");

        // Also the launch that asked for nothing: it must not live again with a new role. A removal
        // ended both by itself.
        let left = match loss {
            Loss::AppRemoved | Loss::RoleRemoved => 0,
            Loss::RoleOver => 2,
        };
        assert_eq!(sweep(&broker).await, left, "{loss:?}");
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
    trusted(&broker, &app, AppRole::Launcher).await;
    let who = principal_of(&broker, &app).await;
    // Its lease is not over when the role, which has an hour, is.
    broker.clock.advance(3600 - 10);
    let generation = launch(&broker, &who).await;
    broker.clock.advance(10);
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
    remove(&broker, "desk-app", None).await;
    let new = launcher(&broker, "desk-app").await;
    assert_ne!(old, new);
    launch_as(&broker, &new, &generation).await;
    let call_of_new = approved(&broker, &new, &generation).await;
    is_dead(&broker, &call_of_old).await;

    // The removal ended that of the old app only, and nothing is left for the sweep.
    assert_eq!(sweep(&broker).await, 0);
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
    let (broker, _) = with_agent().await;
    let app = launcher(&broker, "desk-app").await;
    let mut scenes = broker.into_scenes().await;
    for (first, second) in [(app.clone(), agent()), (agent(), app)] {
        let broker = scenes.next().await;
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

/// Those of an agent are left as they are unless something waits for them.
#[tokio::test]
async fn the_sweep_closes_the_idle_launches_of_apps_in_batches() {
    let (broker, _) = with_agent().await;
    let app = launcher(&broker, "desk-app").await;
    let other = launcher(&broker, "other-app").await;
    let of_agent = launch(&broker, &agent()).await;
    let mut lapsed = Vec::new();
    for _ in 0..35 {
        for who in [&app, &other] {
            let generation = launch(&broker, who).await;
            lapsed.push((named(who), generation.to_string()));
        }
    }
    lapsed.sort();
    broker.clock.advance(LEASE - 1);
    let live = launch(&broker, &app).await;
    assert_eq!(sweep(&broker).await, 0);
    broker.clock.advance(1);
    assert_eq!(sweep(&broker).await, 64);
    assert_eq!(closed(&broker).await.len(), 64);
    assert_eq!(sweep(&broker).await, 6);
    assert_eq!(sweep(&broker).await, 0);
    assert_eq!(closed(&broker).await, lapsed);
    broker.state().requests.flush_waiting_entries().await;
    let entries = broker.audit_events("proxy_launch_closed").await;
    assert_eq!(entries.len(), 70);

    approved(&broker, &app, &live).await;
    let late = broker
        .approve_call(&call(&broker, &agent(), &of_agent))
        .await;
    assert!(matches!(late, Err(Error::Refused)), "{late:?}");
}

/// The launches of an app end with its role, also if it gets the role again before a sweep.
#[tokio::test]
async fn a_role_given_again_after_a_gap_revives_no_launch() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, key) = with_agent().await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trusted(&broker, &app, AppRole::Launcher).await;
    let who = principal_of(&broker, &app).await;
    // Its lease is not over when the role, which has an hour, is.
    broker.clock.advance(3600 - 10);
    let other = launcher(&broker, "other-app").await;
    let mut scenes = broker.into_scenes().await;
    for is_removed in [true, false] {
        let broker = scenes.next().await;
        let mut ended = Vec::new();
        for _ in 0..2 {
            let generation = launch(&broker, &who).await;
            ended.push(approved(&broker, &who, &generation).await);
        }
        let idle = launch(&broker, &who).await;
        let mut kept = Vec::new();
        for who in [agent(), other.clone()] {
            let generation = launch(&broker, &who).await;
            kept.push(approved(&broker, &who, &generation).await);
        }
        if is_removed {
            remove(&broker, "desk-app", Some(AppRole::Launcher)).await;
        } else {
            broker.clock.advance(10);
        }

        trust(&broker, &app, AppRole::Launcher).await;
        assert_eq!(principal_of(&broker, &app).await, who);
        for op in &ended {
            is_dead(&broker, op).await;
            let by = stored_ending(&broker, op).await;
            assert_eq!(by.as_deref(), Some("launch closed"), "{is_removed}");
            let said = told(&broker, &key, op).await;
            assert!(said.contains("its launch ended"), "{said}");
        }
        let late = broker.approve_call(&call(&broker, &who, &idle)).await;
        assert!(matches!(late, Err(Error::Refused)), "{late:?}");
        let mut generations: Vec<_> = ended.iter().map(|op| &op.scope().generation).collect();
        generations.push(&idle);
        let mut expected: Vec<_> = generations
            .iter()
            .map(|generation| (named(&who), generation.to_string()))
            .collect();
        expected.sort();
        assert_eq!(closed(&broker).await, expected);
        broker.state().requests.flush_waiting_entries().await;
        let entries = broker.audit_events("proxy_launch_closed").await;
        assert_eq!(entries.len(), 3, "{entries:?}");

        // Nothing is left for the sweep, and nothing else ended.
        assert_eq!(sweep(&broker).await, 0);
        for op in &kept {
            assert_eq!(status(&broker, op).await, Status::Approved);
        }
        let next = launch(&broker, &who).await;
        approved(&broker, &who, &next).await;
    }
}

/// A clock that runs ahead makes leases look over, and they go on again once it is corrected.
#[tokio::test]
async fn a_corrected_clock_revives_no_launch_across_a_gap_in_the_role() {
    let (broker, _) = with_agent().await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trusted(&broker, &app, AppRole::Launcher).await;
    let who = principal_of(&broker, &app).await;
    // No sweep found it, and its lease has been over for more than a day at the end.
    let forgotten = launch(&broker, &who).await;
    broker.clock.advance(86400 + LEASE);
    trust(&broker, &app, AppRole::Launcher).await;
    // The role has an hour.
    broker.clock.advance(3600 - 10);
    let started = broker.clock.now();
    let idle = launch(&broker, &who).await;
    let generation = launch(&broker, &who).await;
    let op = approved(&broker, &who, &generation).await;

    // Both the role and the leases are over.
    broker.clock.advance(LEASE);
    trust(&broker, &app, AppRole::Launcher).await;
    let by = stored_ending(&broker, &op).await;
    broker.clock.set(started + 1);
    is_dead(&broker, &op).await;
    let late = broker.approve_call(&call(&broker, &who, &idle)).await;
    assert!(matches!(late, Err(Error::Refused)), "{late:?}");
    let ended = [forgotten, idle, generation];
    let mut expected = ended.map(|ended| (named(&who), ended.to_string()));
    expected.sort();
    assert_eq!(closed(&broker).await, expected);
    assert_eq!(by.as_deref(), Some("launch not renewed"));

    let next = launch(&broker, &who).await;
    approved(&broker, &who, &next).await;
}

/// The role goes on when the owner approves it again, and is over once that can be stored.
#[tokio::test]
async fn a_role_that_ends_while_it_is_given_again_revives_no_launch() {
    let (broker, _) = with_agent().await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trusted(&broker, &app, AppRole::Launcher).await;
    let who = principal_of(&broker, &app).await;
    broker.clock.advance(3600 - 1);
    let generation = launch(&broker, &who).await;
    let op = approved(&broker, &who, &generation).await;

    let stall = broker
        .state()
        .audit
        .stall_appends(|event| matches!(event, AuditEvent::TrustedAppEnabled(_)));
    tokio::join!(trust(&broker, &app, AppRole::Launcher), async {
        stall.until_holding(1).await;
        broker.clock.advance(1);
        drop(stall);
    });
    is_dead(&broker, &op).await;
    assert_eq!(
        closed(&broker).await,
        [(named(&who), generation.to_string())]
    );
}

#[tokio::test]
async fn a_role_that_goes_on_or_another_one_ends_no_launch() {
    let (broker, _) = with_agent().await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trusted(&broker, &app, AppRole::Launcher).await;
    let who = principal_of(&broker, &app).await;
    broker.clock.advance(3600 - 1);
    let generation = launch(&broker, &who).await;
    let op = approved(&broker, &who, &generation).await;

    trust(&broker, &app, AppRole::Launcher).await;
    broker.clock.advance(10);
    trust(&broker, &app, AppRole::ApprovalScreen).await;
    assert_eq!(status(&broker, &op).await, Status::Approved);
    assert_eq!(sweep(&broker).await, 0);
    assert_eq!(closed(&broker).await, []);
    approved(&broker, &who, &generation).await;
}

/// Its launch must be in the records, have begun and be of this app.
#[tokio::test]
async fn an_apps_call_needs_a_launch_that_is_known() {
    let (broker, _) = with_agent().await;
    let app = launcher(&broker, "desk-app").await;
    let other = launcher(&broker, "other-app").await;
    let of_others = launch(&broker, &other).await;
    launch_as(&broker, &agent(), &of_others).await;
    for generation in [Id::random(), of_others] {
        let refused = broker.approve_call(&call(&broker, &app, &generation)).await;
        assert!(matches!(refused, Err(Error::Refused)), "{refused:?}");
    }

    broker.clock.advance(10);
    let early = launch(&broker, &app).await;
    broker.clock.advance(-1);
    let refused = broker.approve_call(&call(&broker, &app, &early)).await;
    assert!(matches!(refused, Err(Error::Refused)), "{refused:?}");
    broker.clock.advance(1);
    approved(&broker, &app, &early).await;
}

/// A call that is being sent when its app loses the role.
#[tokio::test]
async fn a_call_under_way_is_cut_when_the_role_of_its_app_ends() {
    let _sooner = warden_broker::testkit::look_at_calls_every(50);
    let (broker, _) = with_agent().await;
    let app = launcher(&broker, "desk-app").await;
    let generation = launch(&broker, &app).await;
    let op = approved(&broker, &app, &generation).await;
    let ledger = Ledger::new(broker.state());
    let scope = op.scope();
    let dispatch = ledger.consume(&op, scope, request()).await.unwrap();
    let sent = dispatch.run(
        || async { Some(scope.clone()) },
        async |guard| {
            guard.before_send().await.unwrap();
            remove(&broker, "desk-app", Some(AppRole::Launcher)).await;
            std::future::pending::<Sent<u16>>().await
        },
    );
    let cut = within_hang("the end of the call", sent).await;
    assert!(matches!(cut, Err(Error::Uncertain)), "{cut:?}");
    assert_eq!(status(&broker, &op).await, Status::Uncertain);
    assert_eq!(sweep(&broker).await, 0);
    let by = stored_ending(&broker, &op).await;
    assert_eq!(by.as_deref(), Some("launch closed"));
}

/// The steps that a deployment has left ended with the role, not with the restart.
#[tokio::test]
async fn a_restart_does_not_end_the_steps_of_an_app_without_its_role() {
    let (broker, _) = with_agent().await;
    let mut plans = Vec::new();
    for name in ["desk-app", "other-app"] {
        let app = launcher(&broker, name).await;
        let generation = launch(&broker, &app).await;
        plans.push(approved(&broker, &app, &generation).await);
    }
    sqlx::query(
        "UPDATE proxy_operations SET phase = 'completed', http_status = 200, deployment = true",
    )
    .execute(&broker.state().pool)
    .await
    .unwrap();
    remove(&broker, "desk-app", Some(AppRole::Launcher)).await;

    let ledger = Ledger::new(broker.state());
    ledger.end_lost_calls().await.unwrap();
    let [without_role, with_role] = &plans[..] else {
        panic!("{plans:?}")
    };
    assert_eq!(stored_ending(&broker, without_role).await, None);
    let by = stored_ending(&broker, with_role).await;
    assert_eq!(by.as_deref(), Some("broker restarted"));
}

/// A clock that nobody can trust ends no launch for good. A removal then counts all the same.
#[tokio::test]
async fn an_unusable_clock_sweeps_no_launch_of_an_app() {
    let (broker, _) = with_agent().await;
    let app = launcher(&broker, "desk-app").await;
    let generation = launch(&broker, &app).await;
    let op = approved(&broker, &app, &generation).await;
    let now = broker.clock.now();
    broker.clock.set(FAR_FUTURE);
    assert_eq!(sweep(&broker).await, 0);
    broker.clock.set(now);
    assert_eq!(closed(&broker).await, []);
    assert_eq!(status(&broker, &op).await, Status::Approved);

    broker.clock.set(FAR_FUTURE);
    remove(&broker, "desk-app", Some(AppRole::Launcher)).await;
    broker.clock.set(now);
    is_dead(&broker, &op).await;
    assert_eq!(sweep(&broker).await, 0);
    let ended = (named(&app), generation.to_string());
    assert_eq!(closed(&broker).await, [ended]);
}
