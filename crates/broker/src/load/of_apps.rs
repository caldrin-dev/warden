//! What trusted apps can hold of a route for the calls of their launches: [`AppBodies`],
//! [`LaunchWaits`], [`AppChecks`], [`OwnPlaces`] and [`AppCommands`]. [`AskStreams`] are those of its
//! approval screen.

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

/// Most checks of what rules cover that one app has under way at once: as many as its lookups.
pub const CHECKS_PER_APP: usize = super::LOOKUPS_PER_APP;

/// Counts the checks that each app has under way, by the ID of the app. Also one that has the secret
/// backend read nothing takes connections to the database, which approvals need as well.
#[derive(Clone, Debug)]
pub struct AppChecks(Counts<Id>);

/// The place of a check under way, given back when dropped.
#[derive(Debug)]
pub struct AppCheck {
    // Only held, for its drop.
    _count: Count<Id>,
}

impl Default for AppChecks {
    fn default() -> Self {
        Self(Counts::new(CHECKS_PER_APP))
    }
}

impl AppChecks {
    /// Take a place for a check of `app`, or `None` if it has as many as allowed.
    #[must_use]
    pub fn try_acquire(&self, app: &Id) -> Option<AppCheck> {
        let count = self.0.try_take(app, 1)?;
        Some(AppCheck { _count: count })
    }
}

/// Most lists of its own rules and requests that one app has read at once, and most of its rules that
/// it has stopped at once: as many as its lookups.
pub const OWN_PER_APP: usize = super::LOOKUPS_PER_APP;

/// Counts what each app has under way about its own rules and requests, by the ID of the app. Reading
/// and stopping are counted apart, so that an app which reads can still stop a rule. Either takes
/// connections to the database, and a stop its write lock, which approvals need as well.
#[derive(Clone, Debug)]
pub struct OwnPlaces(Counts<Id>);

/// The place of a list or a stop under way, given back when dropped.
#[derive(Debug)]
pub struct OwnPlace {
    // Only held, for its drop.
    _count: Count<Id>,
}

impl Default for OwnPlaces {
    fn default() -> Self {
        Self(Counts::new(OWN_PER_APP))
    }
}

impl OwnPlaces {
    /// Take a place for `app`, or `None` if it has as many as allowed.
    #[must_use]
    pub fn try_acquire(&self, app: &Id) -> Option<OwnPlace> {
        let count = self.0.try_take(app, 1)?;
        Some(OwnPlace { _count: count })
    }
}

/// Most streams of its asks that one app has open at once: one, and one that takes its place.
pub const STREAMS_PER_APP: usize = 2;

/// Counts the streams of asks that each app has open, by the ID of the app.
#[derive(Clone, Debug)]
pub struct AskStreams(Counts<Id>);

/// The place of an open stream, given back when dropped.
#[derive(Debug)]
pub struct AskStream {
    // Only held, for its drop.
    _count: Count<Id>,
}

impl Default for AskStreams {
    fn default() -> Self {
        Self(Counts::new(STREAMS_PER_APP))
    }
}

impl AskStreams {
    /// Take a place for a stream of `app`, or `None` if it has as many as allowed.
    #[must_use]
    pub fn try_acquire(&self, app: &Id) -> Option<AskStream> {
        let count = self.0.try_take(app, 1)?;
        Some(AskStream { _count: count })
    }

    /// Whether a stream of `app` is open.
    #[must_use]
    pub fn is_open(&self, app: &Id) -> bool {
        self.0.holds(app)
    }
}

/// Most commands over SSH that one app has run at once.
pub const COMMANDS_PER_APP: usize = 2;

/// Most that all apps have run at once: a quarter of the relayed sessions that may be open unless it
/// is configured otherwise, so that the agents keep the others.
pub const COMMANDS: usize = 4;

/// Counts the commands over SSH that run for trusted apps, by the ID of the app. One can run for
/// minutes, so it holds none of [`AppBodies`] meanwhile.
#[derive(Clone, Debug)]
pub struct AppCommands {
    all: Counts<()>,
    shares: Counts<Id>,
}

/// The place of a command that runs, given back when dropped.
#[derive(Debug)]
pub struct AppCommand {
    // Only held, for their drop.
    _share: Count<Id>,
    _count: Count<()>,
}

impl Default for AppCommands {
    fn default() -> Self {
        Self {
            all: Counts::new(COMMANDS),
            shares: Counts::new(COMMANDS_PER_APP),
        }
    }
}

impl AppCommands {
    /// Take a place for a command of `app`, or `None` if it has as many as allowed, or all have.
    #[must_use]
    pub fn try_acquire(&self, app: &Id) -> Option<AppCommand> {
        Some(AppCommand {
            _share: self.shares.try_take(app, 1)?,
            _count: self.all.try_take(&(), 1)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_app_leaves_places_to_the_commands_of_others() {
        let commands = AppCommands::default();
        let [app, other, third] = [(); 3].map(|()| Id::random());
        let two = [(); 2].map(|()| commands.try_acquire(&app).unwrap());
        assert!(commands.try_acquire(&app).is_none());
        let _others = [(); 2].map(|()| commands.try_acquire(&other).unwrap());
        // What does not fit into all takes nothing of the share.
        assert!(commands.try_acquire(&third).is_none());
        drop(two);
        let _thirds = [(); 2].map(|()| commands.try_acquire(&third).unwrap());
        assert!(commands.try_acquire(&app).is_none());
    }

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
