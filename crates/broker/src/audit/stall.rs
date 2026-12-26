//! Test support: hold audit appends until a test lets them go, for as long as the test
//! needs and with no time limit. A held append waits before its turn, with no connection
//! and no lock, as one of many that queue does. One that hangs in the database holds the
//! write lock as well, which stops every other writer, revocations included: for that, a
//! test takes the lock with `testkit::hold_write_lock`. Not built without the `testkit`
//! feature.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;

use super::AuditEvent;

/// Which entries a stall holds.
type Filter = fn(&AuditEvent) -> bool;

#[derive(Clone)]
pub(super) struct Stall {
    filter: Filter,
    released: watch::Receiver<bool>,
    waiting: Arc<watch::Sender<usize>>,
}

impl Stall {
    /// Wait until this is released.
    pub(super) async fn wait(mut self) {
        self.waiting.send_modify(|waiting| *waiting += 1);
        // An error means the stall is gone, which also lets the append go.
        drop(self.released.wait_for(|released| *released).await);
        self.waiting.send_modify(|waiting| *waiting -= 1);
    }
}

/// What an [`AuditLog`](super::AuditLog) checks before each append.
#[derive(Default)]
pub(super) struct Gate {
    stall: Mutex<Option<Stall>>,
}

impl Gate {
    /// Wait here if a stall holds `event`.
    pub(super) async fn pass(&self, event: &AuditEvent) {
        if let Some(stall) = self.on(event) {
            stall.wait().await;
        }
    }

    /// The stall that holds `event`, if any. The filter runs in the caller's task, so one
    /// that panics breaks off what wanted the entry.
    pub(super) fn on(&self, event: &AuditEvent) -> Option<Stall> {
        let stall = self.stall.lock().unwrap_or_else(PoisonError::into_inner);
        stall.clone().filter(|stall| (stall.filter)(event))
    }

    /// Hold every append whose entry `filter` picks, until the result is dropped.
    /// It replaces the stall in place, if any: appends from then on wait on the
    /// new one, and dropping the earlier one lets go only those it holds.
    pub(super) fn hold(self: &Arc<Self>, filter: Filter) -> AppendStall {
        let (release, released) = watch::channel(false);
        let waiting = Arc::new(watch::Sender::new(0));
        *self.stall.lock().unwrap_or_else(PoisonError::into_inner) = Some(Stall {
            filter,
            released,
            waiting: Arc::clone(&waiting),
        });
        AppendStall {
            gate: Arc::clone(self),
            release,
            waiting,
        }
    }
}

/// Appends are held while this lives; dropping it lets them all go.
pub struct AppendStall {
    gate: Arc<Gate>,
    release: watch::Sender<bool>,
    waiting: Arc<watch::Sender<usize>>,
}

impl AppendStall {
    /// Wait until `count` appends are being held at once.
    ///
    /// # Panics
    /// Never: this holds the sender it waits on.
    pub async fn until_holding(&self, count: usize) {
        let mut held = self.waiting.subscribe();
        #[expect(clippy::expect_used, reason = "the sender waited on lives in self")]
        held.wait_for(|waiting| *waiting >= count)
            .await
            .expect("the sender lives in self");
    }

    /// How many appends are being held now.
    #[must_use]
    pub fn holding(&self) -> usize {
        *self.waiting.borrow()
    }
}

impl Drop for AppendStall {
    fn drop(&mut self) {
        let mut current = self
            .gate
            .stall
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // A stall that replaced this one stays in place.
        if current
            .as_ref()
            .is_some_and(|stall| Arc::ptr_eq(&stall.waiting, &self.waiting))
        {
            *current = None;
        }
        drop(current);
        self.release.send_replace(true);
    }
}
