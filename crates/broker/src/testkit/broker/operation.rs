//! Calls approved without their approval page, for the tests of what comes after it.

use warden_broker_proto::operation::{Operation, OperationAccess, Principal, Transport};
use warden_broker_proto::{Access, Id, Window};

use super::TestBroker;
use crate::approval::passkeys;
use crate::approver::proof::Approver;
use crate::operation::permission::Action;
use crate::operation::{Error, Ledger, Origin, approved_event, nomad};
use crate::requests::{Clock as _, begin, commit_recorded};

impl TestBroker {
    /// Approve `op` as the owner does on the page of its request: the request, its row in the
    /// ledger and the audit entry are one commit. A delegate has no requests of its own, so
    /// the request is that of the agent with the same name. Nor has a trusted app: there it is
    /// that of the agent that asked to trust the app.
    ///
    /// # Errors
    /// Those of the ledger. Nothing is stored then.
    ///
    /// # Panics
    /// If the request cannot be stored.
    pub async fn approve_call(&self, op: &Operation) -> Result<(), Error> {
        let (state, scope) = (self.state(), op.scope());
        let agent = match &scope.principal {
            Principal::Agent(name) => name.to_string(),
            Principal::Delegate(name) => name.to_string(),
            Principal::Launcher(app) => sqlx::query_scalar(
                "SELECT asked.agent FROM trusted_app_roles held
                 JOIN requests asked ON asked.id = held.request_id
                 WHERE held.app_id = $1 LIMIT 1",
            )
            .bind(app.as_str())
            .fetch_one(&state.pool)
            .await
            .expect("the agent that asked to trust the app"),
        };
        let request = warden_broker_proto::CreateRequest {
            goal: "check status".parse().expect("goal"),
            access: Access::Operation(Box::new(OperationAccess {
                provider: scope.provider.clone().expect("a provider"),
                target: scope.target.clone().expect("a target"),
                repository: scope.repository.clone(),
                project: scope.project.clone(),
                transport: Transport::Http,
                method: "GET".to_owned(),
                path: "/v1/jobs".to_owned(),
                action: Action::Nomad(nomad::Action::ListJobs).stored(),
                job: None,
                digest: op.digest(),
                generation: scope.generation.clone(),
                deployment: scope.deployment.is_some(),
                logs: false,
            })),
            window: Window::M15,
            session: None,
            link: None,
        };
        let id = Id::random();
        let key = match &scope.principal {
            // Its approval lasts only while the passkey is enrolled.
            Principal::Launcher(_) => self.enrolled_passkey().await,
            Principal::Agent(_) | Principal::Delegate(_) => {
                Approver::Passkey("test-passkey".to_owned())
            }
        };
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
        Ledger::new(state)
            .insert_approved(&mut tx, op, Origin::Request(&id), &key, scope.end_before)
            .await?;
        commit_recorded(&state.audit, tx, vec![approved_event(op, &id, &key)]).await?;
        Ok(())
    }

    /// The passkey that was enrolled first, which approved the role of an app.
    ///
    /// # Panics
    /// If none is enrolled.
    pub(crate) async fn enrolled_passkey(&self) -> Approver {
        let enrolled = passkeys::list(&self.state().pool).await;
        let first = enrolled.expect("list the passkeys").into_iter().next();
        Approver::Passkey(first.expect("a passkey").id)
    }
}
