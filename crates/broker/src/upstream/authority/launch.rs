//! A call that a trusted app asked for by one of its launches, while it is sent.
//!
//! What was approved is in the scope of its operation, and in what its request stores, to which the
//! scope commits. The database and the backend say whether that still holds.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use warden_broker_proto::github_permissions::PermissionSet;
use warden_broker_proto::launch::call::{CallAccess, CallAction};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id};

use super::{Check, Failure, GithubNeed, Step, Use};
use crate::AppState;
use crate::audit::{AuditEvent, LaunchCommitSigned};
use crate::delegate::intent::Action;
use crate::github_app::MintError;
use crate::launcher::call::destination::destination;
use crate::launcher::lookups::in_time;
use crate::launcher::{call, enrolment};
use crate::operation::{Answer, Error, Guard, Sent};
use crate::policy::GithubAppKey;
use crate::upstream::{api, git, github, sign, ssh};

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

/// The answer of GitHub's API or of a service, as the app gets it.
pub(crate) struct HttpAnswer {
    status: u16,
    pub(crate) answer: Value,
}

impl HttpAnswer {
    fn of(answer: Value) -> Result<Self, Failure> {
        let status = answer["status"].as_u64().and_then(|s| s.try_into().ok());
        let status = status.ok_or(Failure::Unavailable)?;
        Ok(Self { status, answer })
    }
}

impl Answer for HttpAnswer {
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
) -> Sent<HttpAnswer> {
    let progress = Arc::new(Progress::default());
    let grant = Use::Launch(LaunchUse {
        guard,
        access,
        progress: progress.clone(),
    });
    let result = github::execute(&grant, call).await;
    progress.sent(result.and_then(HttpAnswer::of))
}

/// Send `call` to a service once, for the approval that `guard` watches and whose request stores
/// `access`, which says the service, the method and the path.
pub(crate) async fn send_service(
    guard: Guard<'_>,
    access: Arc<CallAccess>,
    call: api::Call,
) -> Sent<HttpAnswer> {
    let progress = Arc::new(Progress::default());
    let grant = Use::Launch(LaunchUse {
        guard,
        access: access.clone(),
        progress: progress.clone(),
    });
    let exchange = async {
        let (secret, method, path) = match &access.action {
            CallAction::Api {
                service,
                method,
                path,
            } => (service, method, path),
            CallAction::Github { .. }
            | CallAction::Fetch {}
            | CallAction::PushRefs {}
            | CallAction::Push { .. }
            | CallAction::Ssh { .. }
            | CallAction::Commit {} => return Err(Failure::Denied),
        };
        // What is sent is read from `access`, and `api` compares where it goes with the scope.
        if access.repository != *grant.repository() {
            return Err(Failure::Denied);
        }
        api::execute(&grant, secret, method, path, call).await
    };
    let result = exchange.await.and_then(HttpAnswer::of);
    progress.sent(result)
}

/// What a command that ran leaves: its exit status, its output and its errors.
pub(crate) struct CommandAnswer {
    exit: u32,
    pub(crate) answer: Value,
}

impl Answer for CommandAnswer {
    /// There is none: the ledger needs one of whatever was answered. Whoever reads its row has to look
    /// at the exit status first, and nobody is told of this one.
    fn http_status(&self) -> u16 {
        200
    }

    fn exit_status(&self) -> Option<u32> {
        Some(self.exit)
    }
}

/// Run `command` once, for the approval that `guard` watches and whose request stores `access`,
/// which says the target and the user.
pub(crate) async fn send_command(
    guard: Guard<'_>,
    access: Arc<CallAccess>,
    command: ssh::Command,
) -> Sent<CommandAnswer> {
    let progress = Arc::new(Progress::default());
    let grant = Use::Launch(LaunchUse {
        guard,
        access: access.clone(),
        progress: progress.clone(),
    });
    let exchange = async {
        let (target, user) = match &access.action {
            CallAction::Ssh { target, user } => (target, user),
            CallAction::Github { .. }
            | CallAction::Fetch {}
            | CallAction::PushRefs {}
            | CallAction::Push { .. }
            | CallAction::Api { .. }
            | CallAction::Commit {} => return Err(Failure::Denied),
        };
        // As for a service.
        if access.repository != *grant.repository() {
            return Err(Failure::Denied);
        }
        let answer = ssh::execute(&grant, target, user, command).await?;
        let exit = answer["status"].as_u64().and_then(|s| s.try_into().ok());
        let exit = exit.ok_or(Failure::Unavailable)?;
        Ok(CommandAnswer { exit, answer })
    };
    progress.sent(exchange.await)
}

/// The signature on a commit, as the app gets it.
pub(crate) struct SignatureAnswer {
    pub(crate) answer: Value,
}

impl Answer for SignatureAnswer {
    /// There is none, as for a command.
    fn http_status(&self) -> u16 {
        200
    }

    fn is_signature(&self) -> bool {
        true
    }
}

/// Sign the commit that `data` is once, for the approval that `guard` watches and whose request
/// stores `access`. The signature leaves only once it is on record.
pub(crate) async fn sign_commit(
    guard: Guard<'_>,
    access: Arc<CallAccess>,
    data: Bytes,
) -> Sent<SignatureAnswer> {
    let progress = Arc::new(Progress::default());
    let grant = LaunchUse {
        guard,
        access: access.clone(),
        progress: progress.clone(),
    };

    let (app_id, operation) = grant.names();
    let (app_id, operation) = (app_id.clone(), operation.clone());
    let exchange = async {
        let grant = Use::Launch(grant);
        // As for a service.
        if access.repository != *grant.repository() {
            return Err(Failure::Denied);
        }
        let signed = sign(&grant, data).await?;
        // From here on there is a signature, so nobody is told that there is none.
        progress.is_unknown.store(true, Ordering::SeqCst);
        let entry = AuditEvent::LaunchCommitSigned(LaunchCommitSigned {
            app_id,
            operation,
            payload_sha256: signed.payload_sha256,
            key_fingerprint: signed.key_fingerprint,
        });
        grant.state().audit.append(entry).await?;
        let answer = json!({
            "signature": signed.signature,
            "commit": signed.commit,
            "public_key": signed.public_key,
        });
        Ok(SignatureAnswer { answer })
    };
    progress.sent(exchange.await)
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
        CallAction::Github { .. }
        | CallAction::Api { .. }
        | CallAction::Ssh { .. }
        | CallAction::Commit {} => None,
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

    /// Whether the GitHub App or the service whose policy has this digest is that of the approved
    /// call, where it goes.
    pub(super) fn is_destination(&self, policy: &str) -> bool {
        let now = destination(self.state().github.base(), &self.access.action, policy);
        now == self.guard.scope().destination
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
            // Nothing that is sent for these comes with an action of its own to compare.
            CallAction::Api { .. } | CallAction::Ssh { .. } | CallAction::Commit {} => {
                return false;
            }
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
        // A service is no use of the App.
        let rights = action.rights().ok_or(Failure::Denied)?;
        let reading = github::app_for(self.state(), repository, rights);
        in_time(reading).await?.ok_or(Failure::Denied)
    }

    /// Whether `branch` is the one of the approved push. That the project may still push to it is
    /// read by [`Self::github`], before anything is sent.
    pub(super) fn writable(&self, branch: &str) -> Result<(), Failure> {
        match &self.access.action {
            CallAction::Push { branch: approved } if approved == branch => Ok(()),
            CallAction::Push { .. }
            | CallAction::PushRefs {}
            | CallAction::Fetch {}
            | CallAction::Github { .. }
            | CallAction::Api { .. }
            | CallAction::Ssh { .. }
            | CallAction::Commit {} => Err(Failure::Denied),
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

    /// The app by a name of its own, as `ctl-` is of a controller, and the operation.
    pub(super) fn certificate_id(&self) -> Result<(AgentName, Id), Failure> {
        let (app, operation) = self.names();
        let app = Digest::of(format!("launcher:{app}").as_bytes());
        let agent = AgentName::try_from(format!("ctl-{}", &app.as_str()[..24]));
        Ok((agent.map_err(|_| Failure::Invalid)?, operation.clone()))
    }

    /// `error` says nothing that the target sent.
    pub(super) fn login_failed(&self, error: &impl std::fmt::Display) {
        self.progress.login.get_or_init(|| None);
        let (app, operation) = self.names();
        tracing::warn!(%app, %operation, %error, "logging in for a launcher's command failed");
    }

    /// `error` says nothing that the service sent, as there was no connection to it. An approval that
    /// ended before [`Step::Call`] refused that step, so only the step itself has marked the call.
    pub(super) fn not_connected(&self, error: &impl std::fmt::Display) {
        self.progress.is_unknown.store(false, Ordering::SeqCst);
        self.progress.login.get_or_init(|| None);
        let (app, operation) = self.names();
        tracing::warn!(%app, %operation, %error, "connecting to a service for a launcher's call failed");
    }

    /// `error` says nothing that the service sent, as nothing was sent to it. As for
    /// [`Self::not_connected`], only the step itself has marked the call.
    pub(super) fn not_prepared(&self, error: &impl std::fmt::Display) {
        self.progress.is_unknown.store(false, Ordering::SeqCst);
        let (app, operation) = self.names();
        tracing::warn!(%app, %operation, %error, "preparing a launcher's call to a service failed");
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
