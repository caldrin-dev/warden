//! What trusted apps can hold of a route for the calls of their launches: [`AppBodies`] and
//! [`LaunchWaits`].

use warden_broker_proto::{AppName, Id};

use super::{BodyBudget, BodyReservation, BodyShare, BodyShares, Count, Counts};

/// Most status calls of one launch that wait at once: a quarter of those of its app, so that one
/// launch leaves places to its siblings.
pub const MAX_WAITS_PER_LAUNCH: usize = super::MAX_WAITS_PER_AGENT / 4;

/// Bytes that the bodies of one route may take while they are read and used, overall and per app.
/// An app that never sends its bodies to their end leaves room to the others.
#[derive(Clone, Debug)]
pub struct AppBodies {
    all: BodyBudget,
    shares: BodyShares,
}

/// Bytes reserved for one body of an app, given back when dropped.
#[derive(Debug)]
pub struct AppBody {
    // Only held, for their drop.
    _share: BodyShare,
    _reservation: BodyReservation,
}

impl AppBodies {
    /// A budget of `bytes` for all apps, of which each can have `share`. Both are rounded up to
    /// whole KiB.
    #[must_use]
    pub fn new(bytes: usize, share: usize) -> Self {
        Self {
            all: BodyBudget::new(bytes),
            shares: BodyShares::new(share),
        }
    }

    /// Reserve room for a body of `app` of at most `bytes`, or `None` if its share or the budget has
    /// not that much left.
    #[must_use]
    pub fn try_reserve(&self, app: &AppName, bytes: usize) -> Option<AppBody> {
        Some(AppBody {
            _share: self.shares.try_reserve(&app.signer(), bytes)?,
            _reservation: self.all.try_reserve(bytes)?,
        })
    }
}

/// Counts the status calls that wait for each launch. Launches of two apps can have the same
/// generation, so each is counted with the ID of its app.
#[derive(Clone, Debug)]
pub struct LaunchWaits(Counts<(Id, Id)>);

/// The place of a status call that waits, given back when dropped.
#[derive(Debug)]
pub struct LaunchWait {
    // Only held, for its drop.
    _count: Count<(Id, Id)>,
}

impl Default for LaunchWaits {
    fn default() -> Self {
        Self(Counts::new(MAX_WAITS_PER_LAUNCH))
    }
}

impl LaunchWaits {
    /// Take a place for a status call of `app`'s launch `generation`, or `None` if it has as many as
    /// allowed.
    #[must_use]
    pub fn try_acquire(&self, app: &Id, generation: &Id) -> Option<LaunchWait> {
        let count = self.0.try_take(&(app.clone(), generation.clone()), 1)?;
        Some(LaunchWait { _count: count })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_app_leaves_room_for_the_bodies_of_others() {
        let bodies = AppBodies::new(4 * 1024, 2 * 1024);
        let [a, b, c] = ["desk-app", "other-app", "third-app"].map(|name| name.parse().unwrap());
        let whole = bodies.try_reserve(&a, 2 * 1024).unwrap();
        assert!(bodies.try_reserve(&a, 1).is_none());
        let _other = bodies.try_reserve(&b, 1024).unwrap();
        // What does not fit into the budget takes nothing of the share.
        assert!(bodies.try_reserve(&c, 2 * 1024).is_none());
        drop(whole);
        assert!(bodies.try_reserve(&c, 2 * 1024).is_some());
        assert!(bodies.try_reserve(&a, 2 * 1024).is_some());
    }

    #[test]
    fn one_launch_leaves_places_to_its_siblings() {
        let waits = LaunchWaits::default();
        let [app, other, launch, sibling] = [(); 4].map(|()| Id::random());
        let mut held: Vec<_> = (0..MAX_WAITS_PER_LAUNCH)
            .map(|_| waits.try_acquire(&app, &launch).unwrap())
            .collect();
        assert!(waits.try_acquire(&app, &launch).is_none());
        assert!(waits.try_acquire(&app, &sibling).is_some());
        assert!(waits.try_acquire(&other, &launch).is_some());
        held.pop();
        assert!(waits.try_acquire(&app, &launch).is_some());
    }
}
