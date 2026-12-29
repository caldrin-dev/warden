//! [`AppLookups`]: what trusted apps can have the secret backend read, which approvals and signing
//! need as well.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use warden_broker_proto::Id;

/// The most lookups of one app at once.
pub const LOOKUPS_PER_APP: usize = 2;

/// The most lookups of all apps at once. More than one app can take, so that one that is slow or
/// hostile leaves places to the others.
pub const LOOKUPS: usize = 4;

/// The time in which [`RECENT_LOOKUPS`] counts, in seconds: that of the lease of a launch.
pub const LOOKUP_WINDOW: i64 = 900;

/// The most lookups that one app begins in [`LOOKUP_WINDOW`], whatever became of them: one for each
/// launch that it registers and for each call that it asks for. As many as it can register launches
/// in that time, so an app that asks for no calls and whose registrations work never meets this limit
/// first.
pub const RECENT_LOOKUPS: usize = 1024;

/// Counts the lookups that each trusted app has the secret backend make: those under way, and those
/// begun lately. Clones share the counts. They are in memory only, so a restart forgets them.
#[derive(Clone, Debug, Default)]
pub struct AppLookups(Arc<Mutex<HashMap<Id, OfApp>>>);

/// The lookups of one app.
#[derive(Debug, Default)]
struct OfApp {
    under_way: usize,
    /// When each of the last began: at most [`RECENT_LOOKUPS`].
    begun: Vec<i64>,
}

/// A lookup under way. Its place is given back when this is dropped, but it still counts as begun.
#[derive(Debug)]
pub struct AppLookup {
    all: AppLookups,
    app: Id,
}

/// Why an app may not begin a lookup now, in the words that it is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LookupsFull {
    /// It has [`LOOKUPS_PER_APP`] under way.
    #[error(
        "{} registrations or calls of the launcher are being prepared: try again once one is \
         answered",
        LOOKUPS_PER_APP
    )]
    App,
    /// All apps together have [`LOOKUPS`] under way.
    #[error(
        "too many registrations and calls of all launchers are being prepared: try again in a moment"
    )]
    Broker,
    /// It began [`RECENT_LOOKUPS`] in the last [`LOOKUP_WINDOW`].
    #[error(
        "the launcher tried to register a launch, or to ask for or use a call, {} times in the \
                 last {} seconds: try again later",
        RECENT_LOOKUPS,
        LOOKUP_WINDOW
    )]
    Window,
}

impl AppLookups {
    // Each update leaves the counts consistent, even if a holder of the lock panicked.
    fn apps(&self) -> MutexGuard<'_, HashMap<Id, OfApp>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count a lookup of `app` that begins at `now`. The caller holds what this returns until the
    /// backend was read. It counts from here on, also if the caller goes away or the backend fails.
    ///
    /// # Errors
    /// The limit that is reached. Nothing was counted then.
    pub fn begin(&self, app: &Id, now: i64) -> Result<AppLookup, LookupsFull> {
        let mut apps = self.apps();
        apps.retain(|_, of| {
            // One of a clock that ran ahead counts from now on, not until that time comes.
            of.begun.iter_mut().for_each(|at| *at = (*at).min(now));
            of.begun
                .retain(|at| *at > now.saturating_sub(LOOKUP_WINDOW));
            of.under_way > 0 || !of.begun.is_empty()
        });
        let under_way: usize = apps.values().map(|of| of.under_way).sum();
        if let Some(of) = apps.get(app) {
            if of.begun.len() >= RECENT_LOOKUPS {
                return Err(LookupsFull::Window);
            }
            if of.under_way >= LOOKUPS_PER_APP {
                return Err(LookupsFull::App);
            }
        }
        if under_way >= LOOKUPS {
            return Err(LookupsFull::Broker);
        }
        let of = apps.entry(app.clone()).or_default();
        of.under_way += 1;
        of.begun.push(now);
        Ok(AppLookup {
            all: self.clone(),
            app: app.clone(),
        })
    }
}

impl Drop for AppLookup {
    fn drop(&mut self) {
        if let Some(of) = self.all.apps().get_mut(&self.app) {
            of.under_way = of.under_way.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn each_app_has_its_places_and_all_have_some_together() {
        let lookups = AppLookups::default();
        let [a, b, c] = [(); 3].map(|()| Id::random());
        let first = lookups.begin(&a, NOW).unwrap();
        let _second = lookups.begin(&a, NOW).unwrap();
        assert_eq!(lookups.begin(&a, NOW).err(), Some(LookupsFull::App));
        let _others = [(); 2].map(|()| lookups.begin(&b, NOW).unwrap());
        assert_eq!(lookups.begin(&c, NOW).err(), Some(LookupsFull::Broker));
        drop(first);
        let _third = lookups.begin(&c, NOW).unwrap();
        assert_eq!(lookups.begin(&a, NOW).err(), Some(LookupsFull::Broker));
        // What was refused does not count.
        assert_eq!(lookups.apps()[&a].begun.len(), 2);
    }

    #[test]
    fn what_was_begun_counts_until_the_window_is_over() {
        let lookups = AppLookups::default();
        let [app, other] = [(); 2].map(|()| Id::random());
        drop(lookups.begin(&app, NOW).unwrap());
        for _ in 1..RECENT_LOOKUPS {
            drop(lookups.begin(&app, NOW + 1).unwrap());
        }
        for at in [NOW + 1, NOW + LOOKUP_WINDOW - 1] {
            assert_eq!(lookups.begin(&app, at).err(), Some(LookupsFull::Window));
        }
        drop(lookups.begin(&other, NOW + 1).unwrap());
        // Only the first is over.
        drop(lookups.begin(&app, NOW + LOOKUP_WINDOW).unwrap());
        let again = lookups.begin(&app, NOW + LOOKUP_WINDOW);
        assert_eq!(again.err(), Some(LookupsFull::Window));
    }

    #[test]
    fn an_app_is_forgotten_with_its_last_lookup() {
        let lookups = AppLookups::default();
        let [slow, gone, next] = [(); 3].map(|()| Id::random());
        let held = lookups.begin(&slow, NOW).unwrap();
        drop(lookups.begin(&gone, NOW).unwrap());
        drop(lookups.begin(&next, NOW + LOOKUP_WINDOW).unwrap());
        assert!(!lookups.apps().contains_key(&gone));
        // One that is under way keeps its place however long it takes.
        assert_eq!(lookups.apps()[&slow].under_way, 1);
        drop(held);
        drop(lookups.begin(&next, NOW + LOOKUP_WINDOW).unwrap());
        assert_eq!(lookups.apps().len(), 1);
    }

    #[test]
    fn a_clock_that_ran_ahead_blocks_no_app_for_longer_than_the_window() {
        let lookups = AppLookups::default();
        let app = Id::random();
        for _ in 0..RECENT_LOOKUPS {
            drop(lookups.begin(&app, NOW + 1_000_000).unwrap());
        }
        assert_eq!(lookups.begin(&app, NOW).err(), Some(LookupsFull::Window));
        assert!(lookups.begin(&app, NOW + LOOKUP_WINDOW).is_ok());
    }
}
