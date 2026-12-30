//! What stands for a call of a trusted app before the owner is asked: whether its project may ask for
//! it, and which rule covers it. An app that asks for the call and one that only checks what asking
//! would give get the same answer, as [`Requests::judge`] makes it for both.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use warden_broker_proto::Id;
use warden_broker_proto::launch::call::{CallAction, CheckCalls, CheckedCall, RefusedCall};
use warden_broker_proto::operation::Digest;

use super::automatic::{AskedCall, Purpose, Rule};
use super::call_limits::{CallLimit, Refused};
use super::{ActingApp, NotAsked, RequestError, Requests};
use crate::AppState;
use crate::launcher::call::check_action;
use crate::launcher::call::destination::{Found, Place, Sent};
use crate::launcher::enrolment::{self, Enrolled, Enrolment};
use crate::launcher::lookups::in_time;
use crate::load::{AppChecks, AppLookups};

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

/// What was read to judge calls of one app. Each thing is read once, when the first call needs it, so
/// calls that are judged with the same one are judged by the same rules and destinations. Nothing is
/// approved by it alone: that is checked again in the transaction that approves.
#[derive(Default)]
pub(super) struct Known {
    /// The enabled rules of the app.
    rules: Option<Vec<Rule>>,
    places: HashMap<Place, Found>,
}

impl Known {
    /// The enabled rules of `app`.
    async fn rules(&mut self, requests: &Requests, app: &Id) -> Result<&[Rule], RequestError> {
        Ok(match &mut self.rules {
            Some(rules) => rules,
            unread => unread.insert(requests.enabled_rules_of_app(app).await?),
        })
    }

    /// What the backend has for `place`. Reading it counts as a lookup of `app`.
    pub(super) async fn at(
        &mut self,
        Judging {
            state,
            lookups,
            now,
            ..
        }: Judging<'_>,
        app: &Id,
        place: Place,
    ) -> Result<&Found, NotAsked> {
        Ok(match self.places.entry(place) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(unread) => {
                let lookup = lookups.begin(app, now).map_err(CallLimit::Lookups);
                let lookup = lookup.map_err(RequestError::CallLimited)?;
                let found = unread.key().read(state).await;
                drop(lookup);
                unread.insert(found.map_err(RequestError::from)?)
            }
        })
    }
}

impl Requests {
    /// Judge `call`, which sends a service what is `sent`, by what is `known` of its app. The ID of
    /// its repository is what the enrolment says, whatever `call` has.
    ///
    /// The backend is read only for a call that a rule covers and has a use left for today.
    ///
    /// # Errors
    /// [`RequestError::CallLimited`] if the app has no lookup left; what else [`NotAsked`] has for a
    /// call without a destination; failures of the backend and of storage.
    pub(super) async fn judge<'a>(
        &self,
        judging: Judging<'a>,
        known: &mut Known,
        call: AskedCall<'_>,
        sent: Sent<'_>,
    ) -> Result<Judged<'a>, NotAsked> {
        let Judging {
            state,
            enrolment,
            purpose,
            ..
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
        let enabled = known.rules(self, call.app).await?;
        let rule = self.rule_for_launch_call(enabled, call, enrolment, purpose);
        let Some(rule) = rule.await? else {
            return Ok(Judged::NoRule(by));
        };
        if !self.take_call_of(&rule, purpose).await? {
            return Ok(Judged::NoRule(by));
        }
        let place = Place::of(call.repository, call.action);
        let found = known.at(judging, call.app, place).await?;
        let destination = found.destination(state, call.action, sent)?.digest;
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
    /// The check holds a place of the app in `checks` until it is answered or given up.
    ///
    /// # Errors
    /// [`RequestError::CallLimited`] if the app has no such place left; those of [`Self::judge`] that
    /// say nothing of the call itself, for all of them, also if together they take too long.
    pub(crate) async fn check_calls(
        &self,
        state: &AppState,
        (checks, lookups): (&AppChecks, &AppLookups),
        (app, now): (&ActingApp, i64),
        asked: &CheckCalls,
    ) -> Result<Option<Vec<CheckedCall>>, NotAsked> {
        let checked = match checks.try_acquire(&app.id) {
            Some(_place) => {
                self.check_in_place(state, lookups, (&app.id, now), asked)
                    .await
            }
            None => Err(RequestError::CallLimited(CallLimit::Checks).into()),
        };
        if let Err(NotAsked::Failed(RequestError::CallLimited(limit))) = &checked {
            self.record_refused_call(app, Refused::by(*limit)).await;
        }
        checked
    }

    /// As [`Self::check_calls`], once the check has its place.
    async fn check_in_place(
        &self,
        state: &AppState,
        lookups: &AppLookups,
        (app, now): (&Id, i64),
        asked: &CheckCalls,
    ) -> Result<Option<Vec<CheckedCall>>, NotAsked> {
        let checking = async {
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
            let mut known = Known::default();
            let mut checked = Vec::with_capacity(asked.calls.len());
            for action in &asked.calls {
                let one = Box::pin(self.check_one(judging, &mut known, (app, asked), action));
                checked.push(one.await?);
            }
            Ok::<_, NotAsked>(Some(checked))
        };
        let checked = in_time(async { Ok(checking.await) }).await;
        checked.map_err(RequestError::from)?
    }

    /// As [`Self::check_calls`], for the one that does `action`.
    async fn check_one(
        &self,
        judging: Judging<'_>,
        known: &mut Known,
        (app, asked): (&Id, &CheckCalls),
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
        match self.judge(judging, known, call, Sent::default()).await {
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
