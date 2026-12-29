//! A [`TestLauncher`] that hands over the bytes of a call, as far as the ledger is concerned: this
//! makes of them what the route does, and nothing is sent.

use serde_json::Value;
use warden_broker_proto::launch::call::Call;
use warden_broker_proto::operation::{Operation, Principal, Scope};
use warden_broker_proto::{Access, CreateRequest, Id};

use super::{TestBroker, TestLaunch, TestLauncher};
use crate::launcher::call::Bound;
use crate::launcher::call::verify::verify;
use crate::launcher::enrolment;
use crate::operation::{Budget, Dispatch, Error, Ledger};

/// The bytes of a call that a launch handed over, with all that the broker reads before it spends
/// the approval. What changes after that is not in here.
#[derive(Clone)]
pub struct HandedOver {
    /// The call that the owner was asked for.
    pub op: Operation,
    /// Its scope, made again from what the broker has now.
    pub live: Scope,
    /// The exact bytes.
    pub bytes: Vec<u8>,
}

impl TestLauncher<'_> {
    /// Hand over the call that `payload` makes as `operation` of `launch`, which was asked for as
    /// `claimed`, whether it was approved or still waits.
    ///
    /// # Panics
    /// If the broker has no such call of the launch, if the bytes do not make it, or if its project
    /// may not ask for it now.
    pub async fn hand_over(
        &self,
        launch: &TestLaunch,
        operation: &Id,
        claimed: &Call,
        payload: &Value,
    ) -> HandedOver {
        let state = self.broker.state();
        let app = self.id().await;
        let (request, body): (String, String) = sqlx::query_as(
            "SELECT id, body FROM requests WHERE launcher_app = $1 AND dedupe_key = $2",
        )
        .bind(app.as_str())
        .bind(format!("launcher:{app}|operation|{operation}"))
        .fetch_one(&state.pool)
        .await
        .expect("the request for the call");
        let envelope: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT envelope FROM proxy_operations
             WHERE operation = $1 AND principal = $2 AND generation = $3",
        )
        .bind(operation.as_str())
        .bind(format!("launcher:{app}"))
        .bind(launch.generation.as_str())
        .fetch_optional(&state.pool)
        .await
        .expect("read the ledger");
        let op = if let Some(envelope) = envelope {
            Operation::decode(&envelope).expect("the operation")
        } else {
            let request = request.parse().expect("the ID of the request");
            let held = state.requests.reviews.app_call(&request);
            held.expect("a call that waits").op.clone()
        };
        let stored: CreateRequest = serde_json::from_str(&body).expect("the request");
        let Access::Call(access) = stored.access else {
            panic!("the request is for no call");
        };

        let bytes = payload.to_string().into_bytes();
        let verified = verify(&access, op.scope().call.as_ref(), &bytes);
        let verified = verified.map_err(|_| "another call").expect("the call");
        assert!(verified.shown == *claimed, "not as it was described");
        let mut conn = state.pool.acquire().await.expect("a connection");
        let project: Id = self.project.parse().expect("the project");
        let enrolment = enrolment::read(&mut conn, &app, &project).await;
        let enrolment = enrolment.expect("read the enrolment").expect("a project");
        let action = verified.shown.action();
        let row = enrolment.covers(verified.call.repository(), &action);
        let row = row.map_err(|_| "not enrolled").expect("an enrolled call");
        let github = state.backend.github_app(row.repository.owner()).await;
        let policy = github.expect("the GitHub App").policy();
        let bound = Bound::new(state.github.base(), &policy, row, &action);
        let call = verified.commitment;
        let live = Scope {
            audience: state.audience.clone(),
            principal: Principal::Launcher(app),
            session: launch.session.clone(),
            generation: launch.generation.clone(),
            project,
            repository: row.repository.clone(),
            target: None,
            provider: None,
            call: Some(call),
            destination: bound.destination,
            authority: bound.authority,
            deployment: None,
            output: bound.output,
            // These only name the approval, and say how long it may last.
            operation: op.scope().operation.clone(),
            nonce: op.scope().nonce.clone(),
            issued: op.scope().issued,
            dispatch_before: op.scope().dispatch_before,
            end_before: op.scope().end_before,
        };
        HandedOver { op, live, bytes }
    }
}

impl HandedOver {
    /// Spend the approval for one use of a GitHub token.
    ///
    /// # Errors
    /// Those of [`Ledger::consume_bytes`].
    pub async fn spend<'a>(&self, broker: &'a TestBroker) -> Result<Dispatch<'a>, Error> {
        Ledger::new(broker.state())
            .consume_bytes(&self.op, &self.live, &self.bytes, Budget::Github)
            .await
    }
}
