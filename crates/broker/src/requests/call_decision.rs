//! What stands for a call of a trusted app before the owner is asked: whether its project may ask for
//! it, and which rule covers it. An app that asks for the call and one that only checks what asking
//! would give get the same answer, as [`Requests::judge`] makes it for both.

use warden_broker_proto::Id;
use warden_broker_proto::launch::call::{CallAction, CheckCalls, CheckedCall, RefusedCall};
use warden_broker_proto::operation::Digest;

use super::automatic::{AskedCall, Purpose, Rule};
use super::call_limits::CallLimit;
use super::{NotAsked, RequestError, Requests};
use crate::AppState;
use crate::launcher::call::check_action;
use crate::launcher::call::destination::{Sent, destination_to_ask};
use crate::launcher::enrolment::{self, Enrolled, Enrolment};
use crate::launcher::lookups::in_time;
use crate::load::AppLookups;

/// With what a call is judged.
#[derive(Clone, Copy)]
pub(super) struct Judging<'a> {
    pub(super) state: &'a AppState,
    /// They count what this has the backend read, whatever the purpose is.
    pub(super) lookups: &'a AppLookups,
    /// What the project of the call may ask for, if anything.
    pub(super) enrolment: Option<&'a Enrolment>,
    pub(super) now: i64,
    pub(super) purpose: Purpose,
}

/// What stands for a call.
pub(super) enum Judged<'a> {
    /// The project may not ask for it.
    NotEnrolled,
    /// The project may, by this row of its enrolment, and no rule approves the call.
    NoRule(&'a Enrolled),
    /// The project may, by the row `by`, and `rule` covers the call and is for its `destination`.
    Covered {
        by: &'a Enrolled,
        rule: Box<Rule>,
        destination: Digest,
    },
}

impl Requests {
    /// Judge `call`, which sends a service what is `sent`. The ID of its repository is what the
    /// enrolment says, whatever `call` has.
    ///
    /// The backend is read only for a call that a rule covers and has a use left for today.
    ///
    /// # Errors
    /// [`RequestError::CallLimited`] if the app has no lookup left; what else [`NotAsked`] has for a
    /// call without a destination; failures of the backend and of storage.
    pub(super) async fn judge<'a>(
        &self,
        judging: Judging<'a>,
        call: AskedCall<'_>,
        sent: Sent<'_>,
    ) -> Result<Judged<'a>, NotAsked> {
        let Judging {
            state,
            lookups,
            enrolment,
            now,
            purpose,
        } = judging;
        let by = enrolment.and_then(|enrolment| {
            let row = enrolment.covers(call.repository, call.action).ok()?;
            Some((enrolment, row))
        });
        let Some((enrolment, by)) = by else {
            return Ok(Judged::NotEnrolled);
        };
        let call = AskedCall {
            repository_id: by.repository_id,
            ..call
        };
        let rule = self.rule_for_launch_call(call, enrolment, purpose).await?;
        let Some(rule) = rule else {
            return Ok(Judged::NoRule(by));
        };
        if !self.take_call_of(&rule, purpose).await? {
            return Ok(Judged::NoRule(by));
        }
        let lookup = lookups.begin(call.app, now);
        let lookup = lookup.map_err(|full| RequestError::CallLimited(CallLimit::Lookups(full)))?;
        let destination = destination_to_ask(state, call.repository, call.action, sent).await;
        drop(lookup);
        let destination = destination?.digest;
        let rule = self.rule_going_to(rule, &destination, purpose).await?;
        Ok(rule.map_or(Judged::NoRule(by), |rule| Judged::Covered {
            by,
            rule: Box::new(rule),
            destination,
        }))
    }

    /// What would become of each call of `asked` if `app` asked for it now, by itself. Nobody is
    /// asked, and nothing is stored or changed. `None` if the app may ask for nothing in the project.
    ///
    /// Of a call to a service only the method and the path are known, so its policy can still refuse
    /// the query, the headers or the body.
    ///
    /// # Errors
    /// Those of [`Self::judge`] that say nothing of the call itself, for all of them, also if
    /// together they take too long.
    pub(crate) async fn check_calls(
        &self,
        state: &AppState,
        lookups: &AppLookups,
        (app, now): (&Id, i64),
        asked: &CheckCalls,
    ) -> Result<Option<Vec<CheckedCall>>, NotAsked> {
        let mut conn = self.pool.acquire().await.map_err(RequestError::from)?;
        let enrolment = enrolment::read(&mut conn, app, &asked.project).await?;
        drop(conn);
        let Some(enrolment) = enrolment else {
            return Ok(None);
        };
        let judging = Judging {
            state,
            lookups,
            enrolment: Some(&enrolment),
            now,
            purpose: Purpose::Check,
        };
        let checking = async {
            let mut checked = Vec::with_capacity(asked.calls.len());
            for action in &asked.calls {
                let one = Box::pin(self.check_one(judging, app, asked, action));
                checked.push(one.await?);
            }
            Ok::<_, NotAsked>(checked)
        };
        let checked = in_time(async { Ok(checking.await) }).await;
        checked.map_err(RequestError::from)?.map(Some)
    }

    /// As [`Self::check_calls`], for the one that does `action`.
    async fn check_one(
        &self,
        judging: Judging<'_>,
        app: &Id,
        asked: &CheckCalls,
        action: &CallAction,
    ) -> Result<CheckedCall, NotAsked> {
        let uncovered = |reason| CheckedCall {
            covered: false,
            rule: None,
            reason,
        };
        if check_action(&asked.repository, action).is_err() {
            return Ok(uncovered(None));
        }
        let call = AskedCall {
            app,
            project: &asked.project,
            session: asked.session.as_ref(),
            repository: &asked.repository,
            repository_id: None,
            action,
        };
        match self.judge(judging, call, Sent::default()).await {
            Ok(Judged::NotEnrolled) => Ok(uncovered(Some(RefusedCall::NotEnrolled))),
            Ok(Judged::NoRule(_)) => Ok(uncovered(Some(RefusedCall::NoRule))),
            Ok(Judged::Covered { rule, .. }) => Ok(CheckedCall {
                covered: true,
                rule: Some(rule.id),
                reason: None,
            }),
            Err(
                NotAsked::NotConfigured
                | NotAsked::NoService
                | NotAsked::NoTarget
                | NotAsked::NoKey
                | NotAsked::NotTaken(_),
            ) => Ok(uncovered(None)),
            Err(e @ (NotAsked::Conflict | NotAsked::Over(_) | NotAsked::Failed(_))) => Err(e),
        }
    }
}
