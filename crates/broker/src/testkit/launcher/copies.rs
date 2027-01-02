//! More apps, launches and calls, each a copy of one that came by the routes: its rows, and what
//! the broker holds of a call that waits. For a test of what becomes of many calls, which need not
//! be asked for and approved one after the other to be there.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use futures_util::future::join_all;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgConnection};
use warden_broker_proto::operation::{Operation, Principal};
use warden_broker_proto::{Access, AgentName, AppName, CreateRequest, Id, fingerprint};

use super::{TestBroker, TestLaunch, TestLauncher, TrustedAppKey};
use crate::agents::{AgentPublicKey, key_hash, random_token};
use crate::api::launch::AppCall;
use crate::approver::proof::Approver;
use crate::audit::AuditEvent;
use crate::launcher::call::authority;
use crate::launcher::enrolment::{self, Enrolment};
use crate::operation::approved_event;
use crate::requests::automatic::RuleScope;
use crate::requests::{Clock as _, begin, commit_recorded, sha256_hex};

/// A call that waited for the owner, as the broker held it then. Its request can be decided since:
/// a copy of it is as it is when it is copied.
pub struct HeldCall {
    request: Id,
    held: Arc<AppCall>,
}

/// A copy of a call.
pub struct Copied {
    /// Its request.
    pub request: Id,
    /// The operation that it is.
    pub operation: Id,
}

/// Who asks for a copy of a call, and who approved it.
pub struct CopiedCall<'a> {
    /// The app that asks.
    pub launcher: &'a TestLauncher<'a>,
    /// The launch of it that does.
    pub launch: &'a TestLaunch,
    /// What approved it, if not what approved the original. It is of the same sort.
    pub approver: Option<CopiedApprover<'a>>,
}

/// What the owner approved a call with.
#[derive(Clone, Copy)]
pub enum CopiedApprover<'a> {
    /// An approver device, by its ID.
    Device(&'a Id),
    /// A passkey, by its ID.
    Passkey(&'a str),
}

impl From<CopiedApprover<'_>> for Approver {
    fn from(of: CopiedApprover<'_>) -> Self {
        match of {
            CopiedApprover::Device(id) => Self::Device(id.clone()),
            CopiedApprover::Passkey(id) => Self::Passkey(id.to_owned()),
        }
    }
}

/// Insert the rows of `table` whose `key` is `of` once more for each of `changes`, which has the
/// columns that differ.
async fn copy(conn: &mut PgConnection, table: &str, (key, of): (&str, &str), changes: Vec<Value>) {
    // The database numbers rows itself, and works out generated columns.
    let (to, from): (String, String) = sqlx::query_as(
        "SELECT string_agg(quote_ident(attname), ', ' ORDER BY attnum),
                string_agg('c.' || quote_ident(attname), ', ' ORDER BY attnum)
         FROM pg_attribute WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped
             AND attidentity = '' AND attgenerated = ''",
    )
    .bind(table)
    .fetch_one(&mut *conn)
    .await
    .expect("the columns of a table");
    let wanted = changes.len();
    let insert = format!(
        "INSERT INTO {table} ({to})
         SELECT {from} FROM {table} original, jsonb_array_elements($2) AS own (changes),
             LATERAL jsonb_populate_record(original, own.changes) AS c
         WHERE original.{key} = $1"
    );
    let copied = sqlx::query(AssertSqlSafe(insert))
        .bind(of)
        .bind(Value::Array(changes))
        .execute(conn)
        .await
        .expect("copy rows");
    let copied = usize::try_from(copied.rows_affected()).expect("a small number");
    assert!(
        copied >= wanted && copied.is_multiple_of(wanted.max(1)),
        "{copied} copies of {table}, not {wanted}"
    );
}

/// Who has a copy of a call: as in [`CopiedCall`], with what the rows have of the app.
struct Owner<'a> {
    app: Id,
    signer: AgentName,
    launch: &'a TestLaunch,
    approver: Option<CopiedApprover<'a>>,
}

/// What a copy of a call has of its own in the rows of the original.
struct Rows {
    id: Id,
    app: Id,
    op: Operation,
    expires_at: i64,
    request: Value,
    ask: Value,
    /// In the ledger, once it is approved.
    entry: Value,
}

impl Rows {
    /// Of the copy of `of` for `copied`, which `enrolled` lets its app ask for. The original is stored
    /// as `request`, which waits until `expires_at`.
    fn of(
        of: &HeldCall,
        (request, expires_at): (&CreateRequest, i64),
        enrolled: &Enrolment,
        owner: &Owner<'_>,
    ) -> Self {
        let (app, launch, mut request) = (owner.app.clone(), owner.launch, request.clone());
        let Access::Call(access) = &mut request.access else {
            panic!("the request is for no call");
        };
        access.app = app.clone();
        access.session = launch.session.clone();
        access.generation = launch.generation.clone();
        let commitment = access.commitment(of.held.call());

        let (id, mut scope) = (Id::random(), of.held.op.scope().clone());
        scope.principal = Principal::Launcher(app.clone());
        scope.session = launch.session.clone();
        scope.generation = launch.generation.clone();
        scope.operation = Id::random();
        scope.nonce = Id::random();
        scope.call = Some(commitment.expect("a call"));
        let enrolled = enrolled.covers(&access.repository, &access.action).ok();
        let enrolled = enrolled.expect("the same enrolment");
        scope.authority = authority(enrolled, &access.action);
        let op = Operation::bind_bytes(&scope, of.held.op.request(), scope.issued);
        let op = op.expect("an operation");

        let principal = format!("launcher:{app}");
        // Nobody waits for it once its launch is over.
        let expires_at = expires_at.min(launch.end_before);
        Self {
            request: json!({
                "id": id, "agent": principal, "launcher_app": app,
                "fingerprint": fingerprint(&owner.signer, &request),
                "dedupe_key": format!("{principal}|operation|{}", scope.operation),
                "body": serde_json::to_string(&request).expect("a request"),
                "approval_token_hash": sha256_hex(Id::random().as_str()),
                "call_nonce": scope.nonce, "expires_at": expires_at,
            }),
            ask: json!({"request_id": id, "launcher_app": app}),
            entry: json!({
                "operation": scope.operation, "nonce": scope.nonce, "principal": principal,
                "generation": scope.generation, "request_id": id, "digest": op.digest(),
                "envelope": format!("\\x{}", hex::encode(op.encode())),
                "revision": enrolled.revision,
            }),
            id,
            app,
            op,
            expires_at,
        }
    }
}

/// Say in `rows`, the copies of `of` for `to`, by what each was approved: that of the original, or
/// another of the same sort, as a copy of what a passkey approved is nothing that a device did.
/// Returns the audit entries for the approvals.
async fn approve(
    conn: &mut PgConnection,
    of: &HeldCall,
    to: &[Owner<'_>],
    rows: &mut [Rows],
) -> Vec<AuditEvent> {
    let original = sqlx::query(
        "SELECT passkey_id, approver_device_id FROM proxy_operations WHERE request_id = $1",
    );
    let original = original.bind(of.request.as_str()).fetch_one(&mut *conn);
    let original = original.await.expect("the call in the ledger");
    let original = Approver::stored(&original).expect("what approved the call");
    let mut approvals = Vec::new();
    for (row, owner) in rows.iter_mut().zip(to) {
        let approver = owner.approver.map(Approver::from);
        let approver = approver.unwrap_or_else(|| original.clone());
        assert_eq!(
            approver.device_id().is_some(),
            original.device_id().is_some(),
            "the original was approved by something else"
        );
        // The request names a device alone.
        row.request["approver_device_id"] = json!(approver.device_id());
        row.entry["approver_device_id"] = json!(approver.device_id());
        row.entry["passkey_id"] = json!(approver.passkey_id());
        approvals.push(approved_event(&row.op, &row.id, &approver));
    }
    approvals
}

impl TestBroker {
    /// The call that waits by `request`.
    ///
    /// # Panics
    /// If the broker holds none.
    #[must_use]
    pub fn held_call(&self, request: &Id) -> HeldCall {
        let held = self.state().requests.reviews.app_call(request);
        HeldCall {
            request: request.clone(),
            held: held.expect("a call that waits"),
        }
    }

    /// Copies of the approver device `id`, each with a key of its own. Nobody has the other half.
    ///
    /// # Panics
    /// If there is no such device.
    pub async fn copies_of_device(&self, id: &Id, count: usize) -> Vec<Id> {
        let _t = crate::testkit::timed("c_device");
        let ids: Vec<Id> = (0..count).map(|_| Id::random()).collect();
        let changes = ids.iter().map(|id| {
            let halves = [Id::random(), Id::random()].map(|half| sha256_hex(half.as_str()));
            json!({"id": id, "public_key": format!("\\x04{}", halves.concat())})
        });
        let mut conn = self.operator().acquire().await.expect("a connection");
        let changes = changes.collect();
        copy(&mut conn, "approver_devices", ("id", id.as_str()), changes).await;
        ids
    }

    /// Copies of the passkey `id`, each with a credential of its own: what the original signs is never
    /// taken for the signature of a copy.
    ///
    /// # Panics
    /// If there is no such passkey.
    pub async fn copies_of_passkey(&self, id: &str, count: usize) -> Vec<String> {
        let _t = crate::testkit::timed("c_passkey");
        let mut conn = self.operator().acquire().await.expect("a connection");
        let credential: String =
            sqlx::query_scalar("SELECT credential FROM passkeys WHERE id = $1")
                .bind(id)
                .fetch_one(&mut *conn)
                .await
                .expect("the passkey");
        let mut credential: Value = serde_json::from_str(&credential).expect("its credential");
        let ids: Vec<String> = (0..count).map(|_| Id::random().to_string()).collect();
        let changes = ids.iter().map(|id| {
            let named = credential.pointer_mut("/cred/cred_id");
            // Base64 too, as the ID of a credential is stored.
            *named.expect("the ID of the credential") = json!(Id::random());
            json!({"id": id, "credential": credential.to_string()})
        });
        let changes = changes.collect();
        copy(&mut conn, "passkeys", ("id", id), changes).await;
        ids
    }

    /// For each of `to`, the call `of` as it is now: it waits, or it is approved and was not used.
    /// The audit log has an entry for the approval of each.
    ///
    /// # Panics
    /// If the call is in another state, one is to be approved by a device and the original was by a
    /// passkey or the other way round, or the broker has no room for one of them.
    pub async fn copies_of_call(&self, of: &HeldCall, to: &[CopiedCall<'_>]) -> Vec<Copied> {
        let owners = join_all(to.iter().map(async |copied| Owner {
            app: copied.launcher.id().await,
            signer: copied.launcher.name().signer(),
            launch: copied.launch,
            approver: copied.approver,
        }));
        self.copies_for(of, &owners.await).await
    }

    /// As [`TestBroker::copies_of_call`], `count` times for the app and the `launch` that asked for
    /// `of`.
    ///
    /// # Panics
    /// As that does, or if no launcher asked for it.
    pub async fn more_of_call(
        &self,
        of: &HeldCall,
        launch: &TestLaunch,
        count: usize,
    ) -> Vec<Copied> {
        let Principal::Launcher(app) = &of.held.op.scope().principal else {
            panic!("no launcher asked for the call");
        };
        assert_eq!(of.held.op.scope().generation, launch.generation);
        let name: String = sqlx::query_scalar("SELECT name FROM trusted_apps WHERE id = $1")
            .bind(app.as_str())
            .fetch_one(self.operator())
            .await
            .expect("the app of the call");
        let name: AppName = name.parse().expect("the name of an app");
        let owners = (0..count).map(|_| Owner {
            app: app.clone(),
            signer: name.signer(),
            launch,
            approver: None,
        });
        self.copies_for(of, &owners.collect::<Vec<_>>()).await
    }

    async fn copies_for(&self, of: &HeldCall, to: &[Owner<'_>]) -> Vec<Copied> {
        let _t = crate::testkit::timed("c_calls");
        let (body, status, expires_at): (String, String, i64) =
            sqlx::query_as("SELECT body, status, expires_at FROM requests WHERE id = $1")
                .bind(of.request.as_str())
                .fetch_one(self.operator())
                .await
                .expect("the request for the call");
        let original: CreateRequest = serde_json::from_str(&body).expect("the request");
        let project = &of.held.op.scope().project;
        let (mut enrolments, mut rows) = (HashMap::new(), Vec::new());
        let mut conn = self.operator().acquire().await.expect("a connection");
        for owner in to {
            // An app can have many of the copies.
            let enrolled = match enrolments.entry(&owner.app) {
                Entry::Occupied(read) => read.into_mut(),
                Entry::Vacant(missing) => {
                    let enrolled = enrolment::read(&mut conn, &owner.app, project).await;
                    let enrolled = enrolled.expect("read the enrolment");
                    missing.insert(enrolled.expect("an enrolment"))
                }
            };
            rows.push(Rows::of(of, (&original, expires_at), enrolled, owner));
        }
        drop(conn);
        let request = of.request.as_str();
        let mut tx = begin(self.operator()).await.expect("a transaction");
        let approvals = match status.as_str() {
            "pending" => Vec::new(),
            "approved" => approve(&mut tx, of, to, &mut rows).await,
            other => panic!("the call is {other}"),
        };
        let of_each = |row: fn(&Rows) -> &Value| rows.iter().map(row).cloned().collect();
        copy(
            &mut tx,
            "requests",
            ("id", request),
            of_each(|row| &row.request),
        )
        .await;
        copy(
            &mut tx,
            "launch_asks",
            ("request_id", request),
            of_each(|row| &row.ask),
        )
        .await;
        if status == "approved" {
            let entries = of_each(|row| &row.entry);
            copy(
                &mut tx,
                "proxy_operations",
                ("request_id", request),
                entries,
            )
            .await;
        }
        let recorded = commit_recorded(&self.state().audit, tx, approvals).await;
        recorded.expect("commit the copies");
        let copies = rows.iter().map(|row| Copied {
            request: row.id.clone(),
            operation: row.op.scope().operation.clone(),
        });
        let copies = copies.collect();
        if status == "pending" {
            for row in rows {
                self.hold_copy(of, row);
            }
        }
        copies
    }

    /// Hold the copy of `of` that `row` stores, as the route that asks for it does.
    fn hold_copy(&self, of: &HeldCall, row: Rows) {
        let reviews = &self.state().requests.reviews;
        let size = serde_json::to_vec(of.held.call()).expect("a call").len();
        let room = reviews.reserve_app(&row.app, self.clock.now(), size);
        let call = AppCall::new(
            row.op,
            of.held.call().clone(),
            of.held.address().map(str::to_owned),
            of.held.signer().map(str::to_owned),
            row.expires_at,
            room.expect("room for a call"),
        );
        reviews.insert_app(&row.id, call).expect("hold a call");
    }

    /// The apps of which the broker holds a call that waits.
    #[must_use]
    pub fn apps_with_held_calls(&self) -> HashSet<Id> {
        let held = self.state().requests.reviews.app_launches();
        held.into_keys().map(|(app, _)| app).collect()
    }

    /// How many more calls the app `app` may have wait by its launch `generation`, by the checks that
    /// a call passes before anything is done for it, and how many more of all its launches the broker
    /// has room to hold. All that this takes to find out is given back.
    ///
    /// # Panics
    /// If the database cannot be read, or a call is refused for another reason.
    pub async fn places_left(&self, app: &Id, generation: &Id) -> Places {
        let _t = crate::testkit::timed("places_left");
        let (requests, now) = (&self.state().requests, self.clock.now());
        let waiting = requests.call_places_left(app, generation).await;
        let room = std::iter::from_fn(|| requests.reviews.reserve_app(app, now, 1));
        Places {
            waiting: waiting.expect("count the calls that may wait"),
            held: room.collect::<Vec<_>>().len(),
        }
    }
}

/// How many more calls fit: see [`TestBroker::places_left`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Places {
    /// Calls of the launch that may wait for the owner.
    pub waiting: usize,
    /// Calls of the app that the broker may hold.
    pub held: usize,
}

impl TestLauncher<'_> {
    /// An app for each of `names`, trusted for the same roles until the same time as this one, and
    /// enrolled for the same. Each has a key of its own.
    ///
    /// # Panics
    /// If a name is taken or is none.
    pub async fn copies(&self, names: &[String]) -> Vec<Self> {
        let _t = crate::testkit::timed("c_apps");
        let of = self.id().await;
        let keys = names
            .iter()
            .map(|name| TrustedAppKey::new(self.broker, name));
        let apps: Vec<(Id, TrustedAppKey)> = keys.map(|key| (Id::random(), key)).collect();
        let mut tx = self.broker.operator().begin().await.expect("begin");
        let rows = apps.iter().map(|(id, key)| {
            let public = AgentPublicKey::parse(&key.public_key()).expect("a key");
            json!({"id": id, "name": key.app, "public_key": public.openssh(),
                   "key_fingerprint": public.fingerprint()})
        });
        copy(&mut tx, "trusted_apps", ("id", of.as_str()), rows.collect()).await;

        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT request_id FROM trusted_app_roles WHERE app_id = $1 AND removed_at IS NULL",
        )
        .bind(of.as_str())
        .fetch_all(&mut *tx)
        .await
        .expect("the roles of the app");
        for role in &roles {
            let asked: Vec<Id> = apps.iter().map(|_| Id::random()).collect();
            let rows = asked.iter().map(|id| {
                json!({"id": id, "dedupe_key": format!("copy|{id}"),
                       "approval_token_hash": sha256_hex(id.as_str())})
            });
            copy(&mut tx, "requests", ("id", role), rows.collect()).await;
            let rows = asked.iter().zip(&apps);
            let rows = rows.map(|(id, (app, _))| json!({"request_id": id, "app_id": app}));
            copy(
                &mut tx,
                "trusted_app_roles",
                ("request_id", role),
                rows.collect(),
            )
            .await;
        }
        let rows = apps.iter().map(|(id, _)| json!({ "launcher_app": id }));
        let policy = "proxy_launcher_policy";
        copy(
            &mut tx,
            policy,
            ("launcher_app", of.as_str()),
            rows.collect(),
        )
        .await;
        tx.commit().await.expect("commit the copies");
        let apps = apps.into_iter().map(|(id, app)| Self {
            broker: self.broker,
            app,
            project: self.project.clone(),
            id: id.into(),
        });
        apps.collect()
    }

    /// For each of `to`, a launch as `launch` of this app is, whose lease ends then.
    ///
    /// # Panics
    /// If this app has no such launch.
    pub async fn copies_of_launch(
        &self,
        launch: &TestLaunch,
        to: &[(&Self, i64)],
    ) -> Vec<TestLaunch> {
        use secrecy::ExposeSecret as _;
        let (mut launches, mut rows) = (Vec::new(), Vec::new());
        for (launcher, end_before) in to {
            let credential = random_token("wdl_").expect("a credential");
            let own = TestLaunch {
                credential: credential.expose_secret().to_owned(),
                session: Id::random(),
                generation: Id::random(),
                end_before: *end_before,
            };
            rows.push(json!({
                "launcher_app": launcher.id().await, "generation": own.generation,
                "session_id": own.session, "credential_hash": key_hash(&own.credential),
                "end_before": end_before, "confirmed_before": end_before,
            }));
            launches.push(own);
        }
        let mut conn = self.broker.operator().acquire().await.expect("connect");
        let of = ("generation", launch.generation.as_str());
        copy(&mut conn, "proxy_launches", of, rows).await;
        launches
    }

    /// For each of `to`, a copy of this app and of its `launch`, a rule as the one of this app is,
    /// which the owner saved for `launch` alone.
    ///
    /// # Panics
    /// If this app has no rule, or several, or its rule is for more than `launch`.
    pub async fn copies_of_rule(&self, launch: &TestLaunch, to: &[(&Self, &TestLaunch)]) {
        let _t = crate::testkit::timed("c_rule");
        let app = self.id().await;
        let mut tx = self.broker.operator().begin().await.expect("begin");
        let (rule, stored): (String, String) =
            sqlx::query_as("SELECT id, scope FROM current_automatic_rules WHERE launcher_app = $1")
                .bind(app.as_str())
                .fetch_one(&mut *tx)
                .await
                .expect("the rule of the app");
        let newest = "SELECT MAX(revision) FROM proxy_launcher_policy WHERE launcher_app = $1";
        let (mut rules, mut versions) = (Vec::new(), Vec::new());
        for (launcher, copied) in to {
            let (id, own) = (Id::random(), launcher.id().await);
            let enrolled: i64 = sqlx::query_scalar(newest)
                .bind(own.as_str())
                .fetch_one(&mut *tx)
                .await
                .expect("the enrolment of a copy");
            let mut scope: Value = serde_json::from_str(&stored).expect("the scope of the rule");
            scope["agent"] = json!(launcher.name());
            scope["key_fingerprint"] = json!(launcher.app.fingerprint());
            let call = &mut scope["target"]["call"];
            assert_eq!(call["reach"]["session"], json!(launch.session));
            call["app"] = json!(own);
            call["reach"]["session"] = json!(copied.session);
            call["enrolled_to"] = json!(enrolled);
            let scope: RuleScope = serde_json::from_value(scope).expect("the scope of a copy");
            let (slot, _) = scope.target.slot().expect("the slot of a copy");
            rules.push(
                json!({"id": id, "agent": format!("launcher:{own}"), "launcher_app": own,
                              "repository": slot}),
            );
            let scope = serde_json::to_string(&scope).expect("a scope");
            versions.push(json!({"rule_id": id, "scope": scope}));
        }
        copy(&mut tx, "automatic_rules", ("id", &rule), rules).await;
        let of = ("rule_id", rule.as_str());
        copy(&mut tx, "automatic_rule_versions", of, versions).await;
        tx.commit().await.expect("commit the copies");
    }
}
