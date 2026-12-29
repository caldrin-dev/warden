//! A [`TestLauncher`] that hands over the bytes of a call, as far as the ledger is concerned: this
//! makes of them what the route does, and nothing is sent.

use serde_json::Value;
use warden_broker_proto::launch::call::Call;
use warden_broker_proto::operation::{Operation, Scope};
use warden_broker_proto::{Access, CreateRequest, Id};

use super::{TestBroker, TestLaunch, TestLauncher};
use crate::launcher::call::destination::destination_now;
use crate::launcher::call::live::LiveCall;
use crate::launcher::call::verify::verify;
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
        let project: Id = self.project.parse().expect("the project");
        let action = verified.shown.action();
        let destination = destination_now(state, &access.repository, &action).await;
        let destination = destination.expect("the GitHub App").expect("permitted");
        let of_the_launch = LiveCall {
            audience: &state.audience,
            app: &app,
            session: &launch.session,
            generation: &launch.generation,
            project: &project,
            approved: &op,
            action,
            call: verified.commitment,
        };
        let mut conn = state.pool.acquire().await.expect("a connection");
        let live = of_the_launch.at(&mut conn, destination).await;
        let live = live.expect("read the enrolment").expect("an enrolled call");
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
