//! A call that a trusted app asked for by one of its launches, while it is sent.
//!
//! What was approved is in the scope of its operation, and in what its request stores, to which the
//! scope commits. The database and the backend say whether that still holds.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use serde_json::Value;
use tokio::sync::mpsc;
use warden_broker_proto::Id;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::release::RepoName;

use super::{Check, Failure, GithubNeed, Step, Use};
use crate::AppState;
use crate::delegate::intent::Action;
use crate::github_app::MintError;
use crate::launcher::lookups::in_time;
use crate::launcher::{call, enrolment};
use crate::operation::{Answer, Error, Guard, Sent};
use crate::policy::GithubAppKey;
use crate::upstream::{git, github};

/// One spent approval of a launch's call.
pub(crate) struct LaunchUse<'a> {
    guard: Guard<'a>,
    access: Arc<CallAccess>,
    progress: Arc<Progress>,
}

/// What an adapter that fails does not say: whether the call itself may have been sent.
#[derive(Default)]
struct Progress {
    /// Its first byte may be out, or the call or its launch was over before that. The ledger then
    /// keeps what ended it, and does not say that it was never sent.
    is_unknown: AtomicBool,
    /// Set once warden's own login failed, with the HTTP status by which GitHub refused it, if it
    /// gave one.
    login: OnceLock<Option<u16>>,
}

impl Progress {
    /// What an adapter leaves that gave `result`: that the call was never sent if it failed before
    /// [`Step::Call`], unless the launch was over.
    fn sent<T>(&self, result: Result<T, Failure>) -> Sent<T> {
        match result {
            Ok(answer) => Sent::Answered(answer),
            Err(_) if self.is_unknown.load(Ordering::SeqCst) => Sent::Unknown,
            Err(_) => self
                .login
                .get()
                .map_or(Sent::NotPrepared, |status| Sent::Never(*status)),
        }
    }
}

/// GitHub's answer, as the app gets it.
pub(crate) struct GithubAnswer {
    status: u16,
    pub(crate) answer: Value,
}

impl Answer for GithubAnswer {
    fn http_status(&self) -> u16 {
        self.status
    }
}

/// Send `call` of GitHub once, for the approval that `guard` watches and whose request stores
/// `access`.
pub(crate) async fn send_github(
    guard: Guard<'_>,
    access: Arc<CallAccess>,
    call: github::Call,
) -> Sent<GithubAnswer> {
    let progress = Arc::new(Progress::default());
    let grant = Use::Launch(LaunchUse {
        guard,
        access,
        progress: progress.clone(),
    });
    let result = github::execute(&grant, call).await.and_then(|answer| {
        let status = answer["status"].as_u64().and_then(|s| s.try_into().ok());
        let status = status.ok_or(Failure::Unavailable)?;
        Ok(GithubAnswer { status, answer })
    });
    progress.sent(result)
}

/// Send the request of git that `data` makes once, for the approval that `guard` watches and whose
/// request stores `access`, and pass git's answer on to `frames` as it comes. `began` is called once
/// git answered, before the first frame. Which service of git gets it is what was approved, as the
/// bytes that ask for the branches are the same for both.
///
/// This ends once the last frame was taken, or whoever takes them is gone: what is still to be
/// taken can be withheld. Its answer has the status of git's.
pub(crate) async fn send_git(
    guard: Guard<'_>,
    access: Arc<CallAccess>,
    data: Bytes,
    began: impl FnOnce(&git::Stream) + Send,
    frames: &mpsc::Sender<git::Frame>,
) -> Sent<u16> {
    let progress = Arc::new(Progress::default());
    let service = match &access.action {
        CallAction::Github { .. } => None,
        CallAction::Fetch {} => Some((git::Direction::Fetch, Action::Fetch {})),
        CallAction::PushRefs {} | CallAction::Push { .. } => {
            Some((git::Direction::Push, Action::Push {}))
        }
    };
    let grant = Use::Launch(LaunchUse {
        guard,
        access,
        progress: progress.clone(),
    });
    let exchange = async {
        let (direction, action) = service.ok_or(Failure::Denied)?;
        if !grant.approves(grant.repository(), &action) {
            return Err(Failure::Denied);
        }
        let stream = git::open(&grant, data, direction).await?;
        began(&stream);
        stream.pump(&grant, frames).await?;
        let all_taken = frames.reserve_many(frames.max_capacity()).await;
        all_taken.map_err(|_| Failure::Unavailable)?;
        // `open` takes no other.
        Ok(200)
    };
    let result = tokio::select! {
        biased;
        () = frames.closed() => {
            progress.is_unknown.store(true, Ordering::SeqCst);
            Err(Failure::Unavailable)
        }
        result = exchange => result,
    };
    progress.sent(result)
}

impl LaunchUse<'_> {
    pub(super) fn state(&self) -> &AppState {
        self.guard.state()
    }

    pub(super) fn repository(&self) -> &RepoName {
        &self.guard.scope().repository
    }

    /// Whether the GitHub App whose policy has this digest makes the approved call where it goes.
    pub(super) fn is_destination(&self, app: &str) -> bool {
        call::destination(self.state().github.base(), app) == self.guard.scope().destination
    }

    pub(super) fn is_payload(&self, digest: &str) -> bool {
        self.access.digest.as_str() == digest
    }

    pub(super) fn expires(&self) -> i64 {
        self.guard.live_until()
    }

    pub(super) fn deadline(&self) -> tokio::time::Instant {
        let left = self.expires() - self.state().clock.now();
        tokio::time::Instant::now() + Duration::from_secs(left.try_into().unwrap_or(0))
    }

    pub(super) fn approves(&self, repository: &RepoName, action: &Action) -> bool {
        let approved = match &self.access.action {
            CallAction::Github {
                method,
                path,
                right,
            } => Action::Github {
                method: method.clone(),
                path: path.clone(),
                right: right.clone(),
            },
            CallAction::Fetch {} => Action::Fetch {},
            // Neither says to which branch: `writable` does.
            CallAction::PushRefs {} | CallAction::Push { .. } => Action::Push {},
        };
        *repository == self.access.repository
            && *repository == *self.repository()
            && *action == approved
    }

    /// The App that makes the call now, with exactly the permissions that were approved. The backend
    /// is read for a spent approval only, so the limit on uses bounds how often.
    async fn app(&self) -> Result<(GithubAppKey, PermissionSet), Failure> {
        let CallAccess {
            repository, action, ..
        } = &*self.access;
        let reading = github::app_for(self.state(), repository, action.rights());
        in_time(reading).await?.ok_or(Failure::Denied)
    }

    /// Whether `branch` is the one of the approved push, and the project may still push to it by the
    /// entry that the owner was asked by.
    pub(super) async fn writable(&self, branch: &str) -> Result<(), Failure> {
        match &self.access.action {
            CallAction::Push { branch: approved } if approved == branch => {
                self.enrolled_id().await.map(drop)
            }
            CallAction::Push { .. }
            | CallAction::PushRefs {}
            | CallAction::Fetch {}
            | CallAction::Github { .. } => Err(Failure::Denied),
        }
    }

    /// The ID of the repository, from the enrolment, if that is still the approved one.
    async fn enrolled_id(&self) -> Result<u64, Failure> {
        let access = &self.access;
        let mut conn = self.state().pool.acquire().await?;
        let enrolment = enrolment::read(&mut conn, &access.app, &access.project).await?;
        drop(conn);
        let row = enrolment
            .as_ref()
            .and_then(|enrolment| enrolment.covers(&access.repository, &access.action).ok())
            .filter(|row| call::authority(row, &access.action) == self.guard.scope().authority)
            .ok_or(Failure::Denied)?;
        row.repository_id.ok_or(Failure::Denied)
    }

    pub(super) async fn github(&self) -> Result<GithubNeed, Failure> {
        let repository_id = self.enrolled_id().await?;
        let (app, rights) = self.app().await?;
        Ok(GithubNeed {
            repository_id,
            app,
            rights,
        })
    }

    pub(super) fn mint_failed(&self, error: &MintError) {
        if *error == MintError::WrongScope {
            return self.check_failed(Check::Credential);
        }
        // One call has one mint.
        self.progress.login.get_or_init(|| error.status());
        let (app, operation) = self.names();
        tracing::warn!(%app, %operation, %error, "minting a GitHub token for a launcher's call failed");
    }

    /// Say in the server's log which check refused the call, and nothing of what it compared.
    pub(super) fn check_failed(&self, check: Check) {
        let (app, operation) = self.names();
        match check {
            Check::Credential => tracing::warn!(
                %app,
                %operation,
                "the credential for a launcher's call is not the one that was approved"
            ),
            Check::Node => tracing::warn!(
                %app,
                %operation,
                "what a launcher's call names is not in the approved repository"
            ),
        }
    }

    /// The app and the operation.
    fn names(&self) -> (&Id, &Id) {
        (&self.access.app, &self.guard.scope().operation)
    }

    /// From then on nobody says that the call was never sent.
    fn over(&self) -> Failure {
        self.progress.is_unknown.store(true, Ordering::SeqCst);
        Failure::Expired
    }

    /// Whether the approval still stands, by the database alone.
    pub(super) async fn live(&self) -> Result<(), Failure> {
        let checked: Result<(), Error> = self.guard.check_active().await;
        checked.map_err(|_| self.over())
    }

    /// Whether `step` may be sent now, to a destination that was just compared.
    pub(super) async fn before_checked_send(&self, step: Step) -> Result<(), Failure> {
        self.guard.check_live().await.map_err(|_| self.over())?;
        if matches!(step, Step::Call) {
            self.progress.is_unknown.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Whether `step` may be sent now. The backend can be slow, so it is read first.
    pub(super) async fn before_send(&self, step: Step) -> Result<(), Failure> {
        let (app, _) = self.app().await?;
        if !self.is_destination(&app.policy().destination_digest()) {
            return Err(Failure::Denied);
        }
        self.before_checked_send(step).await
    }
}
