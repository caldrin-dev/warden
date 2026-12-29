//! Whether a call may be sent, and for whom. The adapters shared between authorities read
//! every fact about the approval here, so none of them depends on how it was asked for. The
//! AWS and Nomad adapters are not shared: they take a [`DelegateUse`].
use std::marker::PhantomData;

use super::Failure;
use crate::{
    AppState,
    delegate::{intent::Action, run::DelegateUse},
    github_app::MintError,
    policy::GithubAppKey,
};
use warden_broker_proto::{AgentName, Id, github_permissions::PermissionSet, release::RepoName};

mod launch;
use launch::LaunchUse;
pub(crate) use launch::{send_command, send_git, send_github, send_service, sign_commit};

/// Who one upstream call is sent for. An adapter shared between authorities never asks
/// which: it reads the facts and calls [`Use::before_send`] or [`Use::before_checked_send`]
/// immediately before each request that carries a credential.
pub(crate) enum Use<'a> {
    Delegate(DelegateUse<'a>),
    /// A trusted app, by one of its launches.
    Launch(LaunchUse<'a>),
}

/// What is about to be sent.
#[derive(Clone, Copy)]
pub(crate) enum Step {
    /// Warden's own login, mint, lookup or signature. If it fails, the call was never sent.
    Before,
    /// The call itself. From here on its outcome can be unknown.
    Call,
}

/// What warden compares with the approval once it has GitHub's answers.
#[derive(Clone, Copy)]
pub(crate) enum Check {
    /// The repository and the permissions of the credential that was minted.
    Credential,
    /// The repository of what the body of a call names.
    Node,
}

/// Shows that a destination was compared with the approved one. Only
/// [`Use::same_destination`] makes it.
pub(crate) struct Compared<'a>(PhantomData<&'a ()>);

/// What a GitHub call needs.
pub(crate) struct GithubNeed {
    pub repository_id: u64,
    pub app: GithubAppKey,
    pub rights: PermissionSet,
}

impl Use<'_> {
    pub(crate) fn state(&self) -> &AppState {
        match self {
            Self::Delegate(own) => own.state,
            Self::Launch(own) => own.state(),
        }
    }

    pub(crate) fn repository(&self) -> &RepoName {
        match self {
            Self::Delegate(own) => &own.entry.intent.repository,
            Self::Launch(own) => own.repository(),
        }
    }

    /// Refuse unless `digest` is that of the App, item or target that was approved.
    pub(crate) fn same_destination(&self, digest: &str) -> Result<Compared<'_>, Failure> {
        let is_approved = match self {
            Self::Delegate(own) => digest == own.entry.destination,
            Self::Launch(own) => own.is_destination(digest),
        };
        if !is_approved {
            return Err(Failure::Denied);
        }
        Ok(Compared(PhantomData))
    }

    /// Refuse unless `digest` is that of the payload that was approved.
    pub(crate) fn same_payload(&self, digest: &str) -> Result<(), Failure> {
        let is_approved = match self {
            Self::Delegate(own) => digest == own.entry.intent.digest,
            Self::Launch(own) => own.is_payload(digest),
        };
        if !is_approved {
            return Err(Failure::Denied);
        }
        Ok(())
    }

    pub(crate) fn deadline(&self) -> tokio::time::Instant {
        match self {
            Self::Delegate(own) => own.entry.deadline,
            Self::Launch(own) => own.deadline(),
        }
    }

    /// Unix seconds. A certificate made for the call ends then.
    pub(crate) fn expires(&self) -> i64 {
        match self {
            Self::Delegate(own) => own.entry.intent.expires,
            Self::Launch(own) => own.expires(),
        }
    }

    /// Whether exactly this GitHub call was approved. Every arm compares both arguments with
    /// what was approved. None may answer from a check its caller made earlier, so an arm
    /// that is always `true` is never right.
    pub(crate) fn approves(&self, repository: &RepoName, action: &Action) -> bool {
        match self {
            Self::Delegate(own) => {
                own.entry.intent.action == *action && own.entry.intent.repository == *repository
            }
            Self::Launch(own) => own.approves(repository, action),
        }
    }

    /// Names the caller in an SSH certificate, and in no other place.
    pub(crate) fn certificate_id(&self) -> Result<(AgentName, Id), Failure> {
        match self {
            Self::Delegate(own) => own.certificate_id(),
            Self::Launch(own) => own.certificate_id(),
        }
    }

    /// Note that warden could not log in to the target of a trusted app's command, so that nothing
    /// ran. A controller is told so by the failure alone.
    pub(crate) fn login_failed(&self, error: &impl std::fmt::Display) {
        match self {
            Self::Delegate(_) => {}
            Self::Launch(own) => own.login_failed(error),
        }
    }

    /// Note that there was no connection on which the call of a trusted app to a service could be
    /// sent, though [`Step::Call`] was taken. A controller is told so by the failure alone.
    pub(crate) fn not_connected(&self, error: &impl std::fmt::Display) {
        match self {
            Self::Delegate(_) => {}
            Self::Launch(own) => own.not_connected(error),
        }
    }

    /// Note that the call of a trusted app to a service could not be made ready to send, though
    /// [`Step::Call`] was taken and before any connection. A controller is told so by the failure
    /// alone.
    pub(crate) fn not_prepared(&self, error: &impl std::fmt::Display) {
        match self {
            Self::Delegate(_) => {}
            Self::Launch(own) => own.not_prepared(error),
        }
    }

    /// The repository ID and the exact rights of a GitHub call, read from the ceiling now.
    pub(crate) async fn github(&self) -> Result<GithubNeed, Failure> {
        match self {
            Self::Delegate(own) => own.github().await,
            Self::Launch(own) => own.github().await,
        }
    }

    /// Say in the server's log whose mint failed.
    pub(crate) fn mint_failed(&self, error: &MintError) {
        match self {
            Self::Delegate(own) => own.mint_failed(error),
            Self::Launch(own) => own.mint_failed(error),
        }
    }

    /// Say in the server's log that `check` refused the call of a trusted app. A controller reads
    /// the refusal in its answer, and no log has it.
    pub(crate) fn check_failed(&self, check: Check) {
        match self {
            Self::Delegate(_) => {}
            Self::Launch(own) => own.check_failed(check),
        }
    }

    /// Whether a push may change `branch`.
    pub(crate) async fn writable(&self, branch: &str) -> Result<(), Failure> {
        match self {
            Self::Delegate(own) => own.writable(branch).await,
            Self::Launch(own) => own.writable(branch),
        }
    }

    /// Whether the approval still stands.
    pub(crate) async fn live(&self) -> Result<(), Failure> {
        match self {
            Self::Delegate(own) => own.live().await,
            Self::Launch(own) => own.live().await,
        }
    }

    /// Whether `step` may be sent now: the approval still stands, for this destination.
    pub(crate) async fn before_send(&self, step: Step) -> Result<(), Failure> {
        match (self, step) {
            (Self::Delegate(own), Step::Before | Step::Call) => own.before_send().await,
            (Self::Launch(own), step) => own.before_send(step).await,
        }
    }

    /// [`Use::before_send`] for an adapter that has itself just compared the destination it
    /// sends to, as [`Compared`] shows. A delegate's destination is not read again.
    pub(crate) async fn before_checked_send(
        &self,
        step: Step,
        _compared: &Compared<'_>,
    ) -> Result<(), Failure> {
        match (self, step) {
            (Self::Delegate(own), Step::Before | Step::Call) => own.live().await,
            (Self::Launch(own), step) => own.before_checked_send(step).await,
        }
    }
}

#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests;
