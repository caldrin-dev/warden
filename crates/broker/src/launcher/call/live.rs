//! The scope of an app's approved call, made again from what the broker has now: what its approval
//! is compared with before it is spent, and while the call is sent.

use sqlx::PgConnection;
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::CallAction;
use warden_broker_proto::operation::{Digest, Operation, Principal, Scope};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::signing::Audience;

use super::{Bound, destination};
use crate::AppState;
use crate::launcher::enrolment::{self, Enrolled};
use crate::policy::PolicyError;
use crate::requests::RequestError;
use crate::upstream::app_for;

/// Where a call of `repository` that does `action` goes, and as which GitHub App, by what the
/// backend has now. `None` when the App of its owner does not permit what the call needs.
///
/// # Errors
/// Those of the backend.
pub(crate) async fn destination_now(
    state: &AppState,
    repository: &RepoName,
    action: &CallAction,
) -> Result<Option<Digest>, PolicyError> {
    let CallAction::Github { right, .. } = action;
    let github = app_for(state, repository, right).await?;
    Ok(github.map(|(github, _)| {
        let github = github.policy().destination_digest();
        destination(state.github.base(), &github)
    }))
}

/// What the scope of an approved call is made of again: the launch that hands it over, and the call
/// that its bytes make.
pub(crate) struct LiveCall<'a> {
    pub(crate) audience: &'a Audience,
    pub(crate) app: &'a Id,
    pub(crate) session: &'a Id,
    pub(crate) generation: &'a Id,
    pub(crate) project: &'a Id,
    pub(crate) approved: &'a Operation,
    pub(crate) action: CallAction,
    pub(crate) call: Digest,
}

impl LiveCall<'_> {
    /// The scope for what lets the project ask for the call now, if anything does.
    ///
    /// # Errors
    /// Those of reading the enrolment.
    pub(crate) async fn at(
        &self,
        conn: &mut PgConnection,
        destination: Digest,
    ) -> Result<Option<Scope>, RequestError> {
        let enrolment = enrolment::read(conn, self.app, self.project).await?;
        let repository = &self.approved.scope().repository;
        let row = enrolment
            .as_ref()
            .and_then(|enrolment| enrolment.covers(repository, &self.action).ok());
        Ok(row.map(|row| self.scope(row, destination)))
    }

    fn scope(&self, row: &Enrolled, destination: Digest) -> Scope {
        let bound = Bound::at(destination, row, &self.action);
        let approved = self.approved.scope();
        Scope {
            audience: self.audience.clone(),
            principal: Principal::Launcher(self.app.clone()),
            session: self.session.clone(),
            generation: self.generation.clone(),
            project: self.project.clone(),
            repository: row.repository.clone(),
            target: None,
            provider: None,
            call: Some(self.call.clone()),
            destination: bound.destination,
            authority: bound.authority,
            deployment: None,
            output: bound.output,
            // These only name the approval, and say how long it may last.
            operation: approved.operation.clone(),
            nonce: approved.nonce.clone(),
            issued: approved.issued,
            dispatch_before: approved.dispatch_before,
            end_before: approved.end_before,
        }
    }
}
