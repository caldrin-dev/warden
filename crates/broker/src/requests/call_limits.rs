//! Limits on the calls that trusted apps ask for, so that a launcher cannot flood the owner, grow
//! the database or make the broker read its secret backend without bound.
//!
//! They are apart from those of agents in [`limits`](super::limits): the calls of an app count
//! against no agent, and the requests of agents against no app. The rows of an app are found by its
//! ID in `launcher_app`. How many calls of one app wait at all is bounded by the room that they are
//! held in: see [`Reviews`](crate::api::launch::Reviews). How many have the backend read at once is
//! bounded with the registrations of the app: see [`AppLookups`](crate::load::AppLookups).
//!
//! A call takes a [`Place`] before the backend is read. Until it is stored or fails, the place
//! counts as a call of its launch that waits. Of the calls that the app asked for lately it counts
//! as one whatever comes of it, as for an agent. Storing the call puts its row in the place's stead.
//! The places are in memory: a restart forgets only calls that failed. The rows are counted again in
//! the transaction that stores a call, so calls that are asked for at once cannot slip past them.
//!
//! A refused call stores nothing and rings nobody. Of the refusals of one app, the audit log gets
//! the first in a minute, and the count of the rest once the minute is over. Bytes that do not make
//! an approved call are counted the same way, apart from those.

use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sqlx::{PgConnection, Row as _};
use warden_broker_proto::launch::call::{CallAccess, RefusedCall};
use warden_broker_proto::{AppName, Id};

use super::{ActingApp, RequestError, Requests};
use crate::api::launch::APP_COUNT;
use crate::audit::{AuditEvent, CallsRefused};
use crate::audit_throttle::{Allowance, AuditThrottles, Summary, Tally, Throttle};
use crate::launcher::enrolment;
use crate::load::{CHECKS_PER_APP, LookupsFull};

/// Calls of one launch that may wait for the owner at once.
const WAITING: i64 = 8;

/// Calls that one app may ask for in [`WINDOW_SECS`].
const NEW: i64 = 128;

const WINDOW_SECS: i64 = 60;

/// How many calls of the app `$1` wait for the owner at `$3` for its launch `$2`, and how many the
/// app asked for after `$4` until then.
const TAKEN: &str = concat!(
    "SELECT (SELECT count(*) FROM requests \
             WHERE launcher_app = $1 AND agent = 'launcher:' || $1 AND status = 'pending' \
               AND expires_at > $3 AND ",
    super::grants::access_field!("body", "generation"),
    " = $2) AS waiting, \
            (SELECT count(*) FROM requests \
             WHERE launcher_app = $1 AND created_at > $4 AND created_at <= $3 AND ",
    super::operation::is_call_of_rule!(),
    " IS NOT TRUE) AS recent"
);

/// Why the owner is not asked about a call that its app may ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallLimit {
    /// Too many calls of the launch wait, or are about to.
    #[error(
        "{} calls of this launch wait already or are being asked for: ask again once one of them \
         is decided",
        WAITING
    )]
    Waiting,
    /// The app asked for too many calls lately, whatever became of them.
    #[error(
        "the launcher asked for {} calls in the last {} seconds, failed ones included: try again \
         later",
        NEW,
        WINDOW_SECS
    )]
    Rate,
    /// The broker holds as many calls of the app as it can.
    #[error(
        "too many calls of this launcher wait: at most {}, and 8 MiB of them. Ask again once some \
         are decided",
        APP_COUNT
    )]
    Held,
    /// The backend is read for as many calls and registrations as it can be.
    #[error(transparent)]
    Lookups(LookupsFull),
    /// The app checks what its rules cover as often at once as it may.
    #[error(
        "{} checks of the launcher are under way: try again once one is answered",
        CHECKS_PER_APP
    )]
    Checks,
}

/// What the rows say of the calls of an app at some time.
#[derive(Clone, Copy)]
struct Taken {
    /// Those of one launch that wait for the owner.
    waiting: i64,
    /// Those of all its launches in the last [`WINDOW_SECS`].
    recent: i64,
}

impl Taken {
    /// Of `app` and its launch `generation`, at `now`.
    async fn read(
        conn: &mut PgConnection,
        (app, generation): (&Id, &Id),
        now: i64,
    ) -> Result<Self, RequestError> {
        let row = sqlx::query(TAKEN)
            .bind(app.as_str())
            .bind(generation.as_str())
            .bind(now)
            .bind(since(now))
            .fetch_one(conn)
            .await?;
        Ok(Self {
            waiting: row.try_get("waiting")?,
            recent: row.try_get("recent")?,
        })
    }
}

/// The place of a call that is not stored.
struct Place {
    /// The launch that asks for it.
    generation: Id,
    taken_at: i64,
    /// Whether it may still be stored.
    is_open: bool,
}

/// The places of the calls of one app, by an ID of their own.
type OfApp = HashMap<Id, Place>;

/// The places of the calls of all apps.
#[derive(Default)]
pub(super) struct Places(Mutex<HashMap<Id, OfApp>>);

/// Whether what was done at `at` counts at `now`. What is dated after now does not, as the clock was
/// set back.
const fn is_recent(at: i64, now: i64) -> bool {
    at > since(now) && at <= now
}

const fn since(now: i64) -> i64 {
    now.saturating_sub(WINDOW_SECS)
}

/// Whether one more call fits at `now` beside `recent` stored ones and those `held`, without its
/// `own` place.
fn has_room(held: &OfApp, now: i64, recent: i64, own: Option<&Id>) -> bool {
    let others = held
        .iter()
        .filter(|(id, place)| is_recent(place.taken_at, now) && Some(*id) != own);
    i64::try_from(others.count()).is_ok_and(|others| recent.saturating_add(others) < NEW)
}

impl Places {
    fn lock(&self) -> MutexGuard<'_, HashMap<Id, OfApp>> {
        // Every update is one call to a map or sets one field, which leaves it whole.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take a place for a call of `app` for its launch `generation`, beside the calls that are
    /// `taken`. Whoever asks at the same time sees it, so all of them together stay within the
    /// limits. A call that is just being stored can count twice for a moment.
    ///
    /// The stored calls were counted before this takes the lock. A call that was stored and gave its
    /// place back in between counts in neither, so one more than the limit of a launch can have the
    /// backend read. The transaction that stores a call still refuses that one.
    fn take(&self, (app, generation): (&Id, &Id), now: i64, taken: Taken) -> Result<Id, CallLimit> {
        let mut places = self.lock();
        let held = places.entry(app.clone()).or_default();
        held.retain(|_, place| place.is_open || is_recent(place.taken_at, now));
        let open = held
            .values()
            .filter(|place| place.is_open && place.generation == *generation)
            .count();
        let waiting = i64::try_from(open).map(|open| taken.waiting.saturating_add(open));
        if waiting.is_ok_and(|waiting| waiting < WAITING) {
            if !has_room(held, now, taken.recent, None) {
                return Err(CallLimit::Rate);
            }
        } else {
            return Err(CallLimit::Waiting);
        }
        let id = Id::random();
        let place = Place {
            generation: generation.clone(),
            taken_at: now,
            is_open: true,
        };
        held.insert(id.clone(), place);
        drop(places);
        Ok(id)
    }

    /// Whether the call in the place `own` of `app` still fits beside `recent` stored ones.
    fn still_has_room(&self, app: &Id, now: i64, recent: i64, own: &Id) -> bool {
        let places = self.lock();
        places
            .get(app)
            .is_some_and(|held| has_room(held, now, recent, Some(own)))
    }

    /// The call in `place` of `app` will not be stored any more.
    fn close(&self, app: &Id, place: &Id) {
        let mut places = self.lock();
        if let Some(place) = places.get_mut(app).and_then(|held| held.get_mut(place)) {
            place.is_open = false;
        }
    }

    fn give_up(&self, app: &Id, place: &Id) {
        if let Some(held) = self.lock().get_mut(app) {
            held.remove(place);
        }
    }
}

/// What let a call in, which is checked again when it is stored. Once this is dropped, the call
/// counts no more as one that its launch asks for.
pub(super) struct Admitted {
    places: Arc<Places>,
    app: Id,
    /// Its place among the calls of its app.
    place: Id,
    /// The enrolment that lets the project ask for it.
    revision: i64,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        self.places.close(&self.app, &self.place);
    }
}

impl Admitted {
    /// Refuse to store `call` in the transaction of `conn` at `now` if it is over a limit, or its
    /// project may not ask for it by the same enrolment any more.
    ///
    /// # Errors
    /// [`RequestError::CallLimited`], [`RequestError::Rejected`], or storage failures.
    pub(super) async fn check(
        &self,
        conn: &mut PgConnection,
        call: &CallAccess,
        now: i64,
    ) -> Result<(), RequestError> {
        // No other call is stored meanwhile, so the rows alone say how many wait.
        let taken = Taken::read(conn, (&call.app, &call.generation), now).await?;
        if taken.waiting >= WAITING {
            return Err(RequestError::CallLimited(CallLimit::Waiting));
        }
        let places = &self.places;
        if !places.still_has_room(&self.app, now, taken.recent, &self.place) {
            return Err(RequestError::CallLimited(CallLimit::Rate));
        }
        let enrolment = enrolment::read(conn, &call.app, &call.project).await?;
        let row = enrolment
            .as_ref()
            .and_then(|enrolment| enrolment.covers(&call.repository, &call.action).ok());
        if row.is_none_or(|row| row.revision != self.revision) {
            let why = "what the project may ask for changed".to_owned();
            return Err(RequestError::Rejected(why));
        }
        Ok(())
    }

    /// Give the place back: the row of the call counts from now on, or nothing was done for it.
    pub(super) fn give_up(self) {
        self.places.give_up(&self.app, &self.place);
    }
}

/// What was refused of the calls of one app.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Refused {
    not_enrolled: u64,
    waiting: u64,
    room: u64,
    lookups: u64,
    rate: u64,
    mismatched: u64,
    no_rule: u64,
}

impl Refused {
    const NONE: Self = Self {
        not_enrolled: 0,
        waiting: 0,
        room: 0,
        lookups: 0,
        rate: 0,
        mismatched: 0,
        no_rule: 0,
    };

    /// Bytes handed over that do not make the approved call.
    const MISMATCHED: Self = Self {
        mismatched: 1,
        ..Self::NONE
    };

    /// A call that the project may not ask for.
    const NOT_ENROLLED: Self = Self {
        not_enrolled: 1,
        ..Self::NONE
    };

    /// One that no rule approves, and about which its app wants nobody asked.
    const NO_RULE: Self = Self {
        no_rule: 1,
        ..Self::NONE
    };

    pub(super) const fn because(reason: RefusedCall) -> Self {
        match reason {
            RefusedCall::NotEnrolled => Self::NOT_ENROLLED,
            RefusedCall::NoRule => Self::NO_RULE,
        }
    }

    pub(super) const fn by(limit: CallLimit) -> Self {
        let mut refused = Self::NONE;
        match limit {
            CallLimit::Waiting => refused.waiting = 1,
            CallLimit::Held => refused.room = 1,
            CallLimit::Lookups(_) | CallLimit::Checks => refused.lookups = 1,
            CallLimit::Rate => refused.rate = 1,
        }
        refused
    }
}

impl Tally for Refused {
    fn add(&mut self, other: Self) {
        self.not_enrolled = self.not_enrolled.saturating_add(other.not_enrolled);
        self.waiting = self.waiting.saturating_add(other.waiting);
        self.room = self.room.saturating_add(other.room);
        self.lookups = self.lookups.saturating_add(other.lookups);
        self.rate = self.rate.saturating_add(other.rate);
        self.mismatched = self.mismatched.saturating_add(other.mismatched);
        self.no_rule = self.no_rule.saturating_add(other.no_rule);
    }
}

/// An app, as the entries for its refusals name it.
type Named = (Id, AppName);

/// The limiters of the entries for what apps were refused: of the calls that they asked for, and
/// of bytes that they handed over for an approved one.
pub(super) struct CallRefusals {
    asked: Arc<Throttle<Named, Refused>>,
    handed_over: Arc<Throttle<Named, Refused>>,
}

fn entry((app_id, app): Named, refused: Refused) -> AuditEvent {
    AuditEvent::CallsRefused(CallsRefused {
        app_id,
        app,
        not_enrolled: refused.not_enrolled,
        waiting: refused.waiting,
        room: refused.room,
        lookups: refused.lookups,
        rate: refused.rate,
        mismatched: NonZeroU64::new(refused.mismatched),
        no_rule: NonZeroU64::new(refused.no_rule),
    })
}

/// [`CallRefusals`] whose counts are written with those of `throttles`.
pub(super) fn refusals(throttles: &AuditThrottles) -> Arc<CallRefusals> {
    let one_a_minute = Allowance {
        per_key: 1,
        overall: None,
    };
    let what = "a refused call of a trusted app";
    let limiter = || throttles.throttle(what, one_a_minute, Summary::PerKey(entry));
    Arc::new(CallRefusals {
        asked: limiter(),
        handed_over: limiter(),
    })
}

impl Requests {
    /// Take a place for a call of `app` for its launch `generation`, which the project may ask for
    /// by the enrolment `revision`.
    ///
    /// # Errors
    /// [`RequestError::CallLimited`], or storage failures, which also refuse it.
    pub(super) async fn admit_call(
        &self,
        (app, generation): (&Id, &Id),
        revision: i64,
    ) -> Result<Admitted, RequestError> {
        let mut conn = self.pool.acquire().await?;
        let now = self.clock.now();
        let taken = Taken::read(&mut conn, (app, generation), now).await?;
        let place = self.call_places.take((app, generation), now, taken);
        Ok(Admitted {
            place: place.map_err(RequestError::CallLimited)?,
            places: Arc::clone(&self.call_places),
            app: app.clone(),
            revision,
        })
    }

    /// How many more calls of `app` for its launch `generation` may wait, by taking a place for each
    /// until [`CallLimit::Waiting`] refuses one. Every place is given back.
    ///
    /// # Errors
    /// [`RequestError::CallLimited`] for another limit, or storage failures.
    #[cfg(feature = "testkit")]
    pub(crate) async fn call_places_left(
        &self,
        app: &Id,
        generation: &Id,
    ) -> Result<usize, RequestError> {
        let mut conn = self.pool.acquire().await?;
        let now = self.clock.now();
        let taken = Taken::read(&mut conn, (app, generation), now).await?;
        let mut held = Vec::new();
        let limit = loop {
            match self.call_places.take((app, generation), now, taken) {
                Ok(place) => held.push(place),
                Err(limit) => break limit,
            }
        };
        for place in &held {
            self.call_places.give_up(app, place);
        }
        match limit {
            CallLimit::Waiting => Ok(held.len()),
            other => Err(RequestError::CallLimited(other)),
        }
    }

    /// Record that `app` handed over bytes that do not make the call that was approved, and say
    /// whether to log that. An approval outlives such bytes, so its app can hand them over for as
    /// long as it lasts. These are counted apart from the calls that were refused, which cannot
    /// then keep the first of a minute from the log.
    pub(crate) async fn record_mismatched_call(&self, app: &ActingApp) -> bool {
        let named = (app.id.clone(), app.name.clone());
        let event = entry(named.clone(), Refused::MISMATCHED);
        let now = self.clock.now();
        self.call_refusals
            .handed_over
            .record(&self.audit, &named, now, Refused::MISMATCHED, event)
            .await
    }

    /// Record that a call of `app` was refused. That cannot change the outcome.
    pub(super) async fn record_refused_call(&self, app: &ActingApp, refused: Refused) {
        let named = (app.id.clone(), app.name.clone());
        let event = entry(named.clone(), refused);
        let now = self.clock.now();
        let is_written = self
            .call_refusals
            .asked
            .record(&self.audit, &named, now, refused, event)
            .await;
        // As often as the entries, so that refused calls cannot fill the server's log either.
        if is_written {
            tracing::warn!(app = %app.name, ?refused, "calls of a trusted app refused");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    const NOTHING: Taken = Taken {
        waiting: 0,
        recent: 0,
    };

    /// Take a place for a call of a launch of its own, beside `recent` stored calls of others.
    fn take(places: &Places, app: &Id, now: i64, recent: i64) -> Result<Id, CallLimit> {
        let waiting = 0;
        places.take((app, &Id::random()), now, Taken { waiting, recent })
    }

    #[test]
    fn a_call_that_is_not_stored_counts_for_a_minute() {
        let places = Places::default();
        let (app, other) = (Id::random(), Id::random());
        for _ in 0..NEW {
            let place = take(&places, &app, NOW, 0).unwrap();
            places.close(&app, &place);
        }
        assert_eq!(take(&places, &app, NOW, 0), Err(CallLimit::Rate));
        let late = NOW + WINDOW_SECS - 1;
        assert_eq!(take(&places, &app, late, 0), Err(CallLimit::Rate));
        assert!(take(&places, &other, NOW, 0).is_ok());
        // A clock set back does not hold them for longer.
        assert!(has_room(&places.lock()[&app], NOW - 1, 0, None));
        assert!(take(&places, &app, NOW + WINDOW_SECS, 0).is_ok());
    }

    #[test]
    fn a_stored_call_counts_once() {
        let places = Places::default();
        let app = Id::random();
        let place = take(&places, &app, NOW, NEW - 1).unwrap();
        assert_eq!(take(&places, &app, NOW, NEW - 1), Err(CallLimit::Rate));
        assert!(places.still_has_room(&app, NOW, NEW - 1, &place));
        assert!(!places.still_has_room(&app, NOW, NEW, &place));
        places.give_up(&app, &place);
        assert!(take(&places, &app, NOW, NEW - 1).is_ok());
    }

    /// Those that are asked for at once count before any of them is stored.
    #[test]
    fn a_launch_has_so_many_calls_stored_or_under_way() {
        let places = Places::default();
        let (app, launch, sibling) = (Id::random(), Id::random(), Id::random());
        let stored = Taken {
            waiting: 3,
            recent: 3,
        };
        let open: Vec<_> = (3..WAITING)
            .map(|_| places.take((&app, &launch), NOW, stored).unwrap())
            .collect();
        let full = Err(CallLimit::Waiting);
        assert_eq!(places.take((&app, &launch), NOW, stored), full);
        // However long the backend takes.
        let later = NOW + 2 * WINDOW_SECS;
        assert_eq!(places.take((&app, &launch), later, stored), full);
        assert!(places.take((&app, &sibling), NOW, NOTHING).is_ok());
        assert!(places.take((&Id::random(), &launch), NOW, NOTHING).is_ok());
        places.close(&app, &open[0]);
        assert!(places.take((&app, &launch), NOW, stored).is_ok());
        assert_eq!(places.take((&app, &launch), NOW, stored), full);
    }

    #[test]
    fn places_of_the_past_are_forgotten() {
        let places = Places::default();
        let app = Id::random();
        let over = take(&places, &app, NOW, 0).unwrap();
        places.close(&app, &over);
        take(&places, &app, NOW + WINDOW_SECS, 0).unwrap();
        assert_eq!(places.lock()[&app].len(), 1);
    }

    #[test]
    fn refusals_are_counted_by_what_refused_them() {
        let mut all = Refused::default();
        for (refused, times) in [
            (Refused::NOT_ENROLLED, 1),
            (Refused::by(CallLimit::Waiting), 2),
            (Refused::by(CallLimit::Held), 3),
            (Refused::by(CallLimit::Lookups(LookupsFull::App)), 4),
            (Refused::by(CallLimit::Rate), 5),
            (Refused::MISMATCHED, 6),
            (Refused::because(RefusedCall::NoRule), 7),
        ] {
            for _ in 0..times {
                all.add(refused);
            }
        }
        let expected = Refused {
            not_enrolled: 1,
            waiting: 2,
            room: 3,
            lookups: 4,
            rate: 5,
            mismatched: 6,
            no_rule: 7,
        };
        assert_eq!(all, expected);
    }
}
