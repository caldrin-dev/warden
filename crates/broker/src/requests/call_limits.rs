//! Limits on the calls that trusted apps ask for, so that a launcher cannot flood the owner, grow
//! the database or make the broker read its secret backend without bound.
//!
//! They are apart from those of agents in [`limits`](super::limits): the calls of an app count
//! against no agent, and the requests of agents against no app. The rows of an app are found by its
//! ID in `launcher_app`. How many calls of one app wait at all is bounded by the room that they are
//! held in: see [`Reviews`](crate::api::launch::Reviews).
//!
//! As for an agent, a call takes a place before the backend is read, and keeps it whatever comes of
//! it. Storing the call puts its row in the place's stead. The places are in memory: a restart
//! forgets only calls that failed. The rows are counted again in the transaction that stores a
//! call, so calls that are asked for at once cannot slip past them.
//!
//! A refused call stores nothing and rings nobody. Of the refusals of one app, the audit log gets
//! the first in a minute, and the count of the rest once the minute is over.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sqlx::{PgConnection, Row as _};
use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::{AppName, Id};

use super::{ActingApp, RequestError, Requests};
use crate::api::launch::APP_COUNT;
use crate::audit::{AuditEvent, CallsRefused};
use crate::audit_throttle::{Allowance, AuditThrottles, Summary, Tally, Throttle};
use crate::launcher::enrolment;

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
             WHERE launcher_app = $1 AND created_at > $4 AND created_at <= $3) AS recent"
);

/// Why the owner is not asked about a call that its app may ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallLimit {
    /// Too many calls of the launch wait.
    #[error(
        "{} calls of this launch wait already: ask again once one of them is decided",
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
}

/// The calls of apps that hold a place and are not stored, each with the time it was taken.
#[derive(Default)]
pub(super) struct Places(Mutex<HashMap<Id, HashMap<Id, i64>>>);

/// Whether what was done at `at` counts at `now`. What is dated after now does not, as the clock was
/// set back.
const fn is_recent(at: i64, now: i64) -> bool {
    at > since(now) && at <= now
}

const fn since(now: i64) -> i64 {
    now.saturating_sub(WINDOW_SECS)
}

impl Places {
    fn lock(&self) -> MutexGuard<'_, HashMap<Id, HashMap<Id, i64>>> {
        // Every update is one call to a map, which leaves it whole.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `app` has a place left at `now`, beside the `stored` calls and those that hold one.
    /// Its `own` counts for nothing.
    fn has_room(&self, app: &Id, now: i64, stored: i64, own: Option<&Id>) -> bool {
        let places = self.lock();
        let held = places.get(app).map_or(0, |held| {
            held.iter()
                .filter(|(place, at)| is_recent(**at, now) && Some(*place) != own)
                .count()
        });
        i64::try_from(held).is_ok_and(|held| stored.saturating_add(held) < NEW)
    }

    fn take(&self, app: &Id, now: i64) -> Id {
        let place = Id::random();
        let mut places = self.lock();
        let held = places.entry(app.clone()).or_default();
        held.retain(|_, at| is_recent(*at, now));
        held.insert(place.clone(), now);
        place
    }

    fn give_up(&self, app: &Id, place: &Id) {
        if let Some(held) = self.lock().get_mut(app) {
            held.remove(place);
        }
    }
}

/// What let a call in, which is checked again when it is stored.
pub(super) struct Admitted {
    /// Its place among the calls of its app.
    place: Id,
    /// The enrolment that lets the project ask for it.
    revision: i64,
}

/// Refuse one more call of `app` for its launch `generation` at `now`. Its `own` place counts for
/// nothing.
async fn check(
    conn: &mut PgConnection,
    places: &Places,
    (app, generation): (&Id, &Id),
    own: Option<&Id>,
    now: i64,
) -> Result<(), RequestError> {
    let taken = sqlx::query(TAKEN)
        .bind(app.as_str())
        .bind(generation.as_str())
        .bind(now)
        .bind(since(now))
        .fetch_one(conn)
        .await?;
    if taken.try_get::<i64, _>("waiting")? >= WAITING {
        return Err(RequestError::CallLimited(CallLimit::Waiting));
    }
    if !places.has_room(app, now, taken.try_get("recent")?, own) {
        return Err(RequestError::CallLimited(CallLimit::Rate));
    }
    Ok(())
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
        places: &Places,
        call: &CallAccess,
        now: i64,
    ) -> Result<(), RequestError> {
        let launch = (&call.app, &call.generation);
        check(conn, places, launch, Some(&self.place), now).await?;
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
}

/// What was refused of the calls of one app.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Refused {
    not_enrolled: u64,
    waiting: u64,
    rate: u64,
}

impl Refused {
    /// A call that the project may not ask for.
    pub(super) const NOT_ENROLLED: Self = Self {
        not_enrolled: 1,
        waiting: 0,
        rate: 0,
    };

    pub(super) const fn by(limit: CallLimit) -> Self {
        let (waiting, rate) = match limit {
            CallLimit::Waiting | CallLimit::Held => (1, 0),
            CallLimit::Rate => (0, 1),
        };
        Self {
            not_enrolled: 0,
            waiting,
            rate,
        }
    }
}

impl Tally for Refused {
    fn add(&mut self, other: Self) {
        self.not_enrolled = self.not_enrolled.saturating_add(other.not_enrolled);
        self.waiting = self.waiting.saturating_add(other.waiting);
        self.rate = self.rate.saturating_add(other.rate);
    }
}

/// An app, as the entries for its refusals name it.
type Named = (Id, AppName);

/// The limiter of the entries for refused calls of apps.
pub(super) type CallRefusals = Arc<Throttle<Named, Refused>>;

fn entry((app_id, app): Named, refused: Refused) -> AuditEvent {
    AuditEvent::CallsRefused(CallsRefused {
        app_id,
        app,
        not_enrolled: refused.not_enrolled,
        waiting: refused.waiting,
        rate: refused.rate,
    })
}

/// A [`CallRefusals`] whose counts are written with those of `throttles`.
pub(super) fn refusals(throttles: &AuditThrottles) -> CallRefusals {
    let one_a_minute = Allowance {
        per_key: 1,
        overall: None,
    };
    let what = "a refused call of a trusted app";
    throttles.throttle(what, one_a_minute, Summary::PerKey(entry))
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
        check(&mut conn, &self.call_places, (app, generation), None, now).await?;
        Ok(Admitted {
            place: self.call_places.take(app, now),
            revision,
        })
    }

    /// The call of `app` that was let in by `admitted` is stored, so its row counts from now on.
    pub(super) fn call_stored(&self, app: &Id, admitted: &Admitted) {
        self.call_places.give_up(app, &admitted.place);
    }

    /// Record that a call of `app` was refused. That cannot change the outcome.
    pub(super) async fn record_refused_call(&self, app: &ActingApp, refused: Refused) {
        let named = (app.id.clone(), app.name.clone());
        let event = entry(named.clone(), refused);
        let now = self.clock.now();
        let is_written = self
            .call_refusals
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

    #[test]
    fn a_call_that_is_not_stored_keeps_its_place_for_a_minute() {
        let places = Places::default();
        let (app, other) = (Id::random(), Id::random());
        for _ in 0..NEW {
            assert!(places.has_room(&app, NOW, 0, None));
            places.take(&app, NOW);
        }
        assert!(!places.has_room(&app, NOW, 0, None));
        assert!(!places.has_room(&app, NOW + WINDOW_SECS - 1, 0, None));
        assert!(places.has_room(&app, NOW + WINDOW_SECS, 0, None));
        assert!(places.has_room(&other, NOW, 0, None));
        // A clock set back does not hold them for longer.
        assert!(places.has_room(&app, NOW - 1, 0, None));
    }

    #[test]
    fn a_stored_call_counts_once() {
        let places = Places::default();
        let app = Id::random();
        let place = places.take(&app, NOW);
        assert!(places.has_room(&app, NOW, NEW - 2, None));
        assert!(!places.has_room(&app, NOW, NEW - 1, None));
        assert!(places.has_room(&app, NOW, NEW - 1, Some(&place)));
        assert!(!places.has_room(&app, NOW, NEW, Some(&place)));
        places.give_up(&app, &place);
        assert!(places.has_room(&app, NOW, NEW - 1, None));
        assert!(!places.has_room(&app, NOW, NEW, None));
    }

    #[test]
    fn places_of_the_past_are_forgotten() {
        let places = Places::default();
        let app = Id::random();
        places.take(&app, NOW);
        places.take(&app, NOW + WINDOW_SECS);
        assert_eq!(places.lock()[&app].len(), 1);
    }

    #[test]
    fn refusals_are_counted_by_what_refused_them() {
        let mut all = Refused::default();
        for refused in [
            Refused::NOT_ENROLLED,
            Refused::by(CallLimit::Waiting),
            Refused::by(CallLimit::Held),
            Refused::by(CallLimit::Rate),
        ] {
            all.add(refused);
        }
        let counted = (all.not_enrolled, all.waiting, all.rate);
        assert_eq!(counted, (1, 2, 1));
    }
}
