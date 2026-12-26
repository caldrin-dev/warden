//! Calls approved without their approval page, for the tests of what comes after it.

use warden_broker_proto::operation::{Operation, OperationAccess, Principal, Transport};
use warden_broker_proto::{Access, Id, Window};

use super::TestBroker;
use crate::AppState;
use crate::operation::{Error, Ledger, Origin, approved_event};
use crate::requests::{Clock as _, begin, commit_recorded};

/// End the calls of the last run, as the server does before it serves.
pub(super) async fn end_lost(state: &AppState) {
    let cancelled = state.requests.cancel_lost_operations().await;
    cancelled.expect("cancel the requests for calls of the last run");
    let revoked = Ledger::new(state).revoke_unsent().await;
    revoked.expect("revoke the approved calls of the last run");
}

impl TestBroker {
    /// Approve `op` as the owner does on the page of its request: the request, its row in the
    /// ledger and the audit entry are one commit. A delegate has no requests of its own, so
    /// the request is that of the agent with the same name.
    ///
    /// # Errors
    /// Those of the ledger. Nothing is stored then.
    ///
    /// # Panics
    /// If the request cannot be stored.
    pub async fn approve_call(&self, op: &Operation) -> Result<(), Error> {
        let (state, scope) = (self.state(), op.scope());
        let agent = match &scope.principal {
            Principal::Agent(name) => name.as_str(),
            Principal::Delegate(name) => name.as_str(),
        };
        let request = warden_broker_proto::CreateRequest {
            goal: "check status".parse().expect("goal"),
            access: Access::Operation(Box::new(OperationAccess {
                provider: scope.provider.clone(),
                target: scope.target.clone(),
                repository: scope.repository.clone(),
                project: scope.project.clone(),
                transport: Transport::Http,
                method: "GET".to_owned(),
                path: "/v1/jobs".to_owned(),
                effects: "Read job metadata with management access.".to_owned(),
                digest: op.digest(),
                generation: scope.generation.clone(),
                deployment: scope.deployment.is_some(),
            })),
            window: Window::M15,
            session: None,
            link: None,
        };
        let id = Id::random();
        let mut tx = begin(&state.pool).await?;
        sqlx::query(
            "INSERT INTO requests (id,agent,fingerprint,dedupe_key,body,approval_token_hash,
                                   status,created_at,expires_at,decided_at)
             VALUES ($1,$2,'0522-b233-6c22',$1,$3,$1,'approved',$4,$5,$4)",
        )
        .bind(id.as_str())
        .bind(agent)
        .bind(serde_json::to_string(&request).expect("request"))
        .bind(self.clock.now())
        .bind(scope.dispatch_before)
        .execute(&mut *tx)
        .await
        .expect("store the request of a call");
        let key = "test-passkey";
        Ledger::new(state)
            .insert_approved(&mut tx, op, Origin::Request(&id), key, scope.end_before)
            .await?;
        commit_recorded(&state.audit, tx, vec![approved_event(op, &id, key)]).await?;
        Ok(())
    }
}
