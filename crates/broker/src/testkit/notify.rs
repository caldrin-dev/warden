//! Notifiers for tests: one that records every doorbell, and two that always fail.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};

use crate::notify::{Doorbell, Notifier, NotifyError};
use crate::test_wait::HANG;

/// Records every doorbell and succeeds, except during an outage or when told to panic.
pub struct CapturingNotifier {
    is_out: AtomicBool,
    panics_next: AtomicBool,
    is_held: watch::Sender<bool>,
    rung: watch::Sender<Vec<Doorbell>>,
    tx: mpsc::UnboundedSender<Doorbell>,
    rx: tokio::sync::Mutex<Untaken>,
}

/// The doorbells that no test took yet.
struct Untaken {
    /// Those that [`CapturingNotifier::next_of`] passed over, which came before the others.
    passed: VecDeque<Doorbell>,
    rx: mpsc::UnboundedReceiver<Doorbell>,
}

impl Untaken {
    async fn arrival(&mut self) -> Doorbell {
        tokio::time::timeout(HANG, self.rx.recv())
            .await
            .expect("no doorbell arrived")
            .expect("capture channel closed")
    }
}

impl CapturingNotifier {
    /// An empty recorder.
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            is_out: AtomicBool::new(false),
            panics_next: AtomicBool::new(false),
            is_held: watch::Sender::new(false),
            rung: watch::Sender::new(Vec::new()),
            tx,
            rx: tokio::sync::Mutex::new(Untaken {
                passed: VecDeque::new(),
                rx,
            }),
        }
    }

    /// Fail every delivery with HTTP 503 and record none, until this is set back.
    pub fn set_outage(&self, is_out: bool) {
        self.is_out.store(is_out, Ordering::SeqCst);
    }

    /// Record each delivery but do not answer it, until this is set back.
    pub fn set_held(&self, is_held: bool) {
        self.is_held.send_replace(is_held);
    }

    /// Panic in the next delivery, whichever it is, and record nothing of it.
    pub fn panic_next(&self) {
        self.panics_next.store(true, Ordering::SeqCst);
    }

    /// Every doorbell rung so far, oldest first.
    #[must_use]
    pub fn rung(&self) -> Vec<Doorbell> {
        self.rung.borrow().clone()
    }

    /// Wait for at least `count` recorded deliveries, including earlier ones,
    /// without consuming a doorbell from [`Self::next`]. The caller bounds the wait.
    pub async fn wait_for_rings(&self, count: usize) {
        // The sender lives as long as this call.
        let _ = self
            .rung
            .subscribe()
            .wait_for(|log| log.len() >= count)
            .await;
    }

    /// Wait for the next doorbell not yet returned by `next`.
    ///
    /// # Panics
    /// If none arrives within [`HANG`].
    pub async fn next(&self) -> Doorbell {
        let mut untaken = self.rx.lock().await;
        match untaken.passed.pop_front() {
            Some(earlier) => earlier,
            None => untaken.arrival().await,
        }
    }

    /// Like [`Self::next`], for one whose title says that it is about `agent`. The others
    /// stay, so that several agents can ask at once.
    ///
    /// # Panics
    /// If none arrives within [`HANG`].
    pub async fn next_of(&self, agent: &str) -> Doorbell {
        let about = format!("warden: {agent} ");
        let mut untaken = self.rx.lock().await;
        let passed = &mut untaken.passed;
        if let Some(nth) = passed.iter().position(|d| d.title.starts_with(&about)) {
            return passed.remove(nth).expect("it was just found");
        }
        loop {
            let arrived = untaken.arrival().await;
            if arrived.title.starts_with(&about) {
                return arrived;
            }
            untaken.passed.push_back(arrived);
        }
    }

    /// The approval token at the end of a doorbell's link.
    ///
    /// # Panics
    /// If the link has no path segment.
    #[must_use]
    pub fn token(d: &Doorbell) -> String {
        d.url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .expect("approval link has a token segment")
            .to_owned()
    }
}

impl Default for CapturingNotifier {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Notifier for CapturingNotifier {
    fn name(&self) -> &'static str {
        "capture"
    }

    async fn ring(&self, d: &Doorbell) -> Result<&'static str, NotifyError> {
        assert!(
            !self.panics_next.swap(false, Ordering::SeqCst),
            "a delivery that panics, as the test asked"
        );
        if self.is_out.load(Ordering::SeqCst) {
            return Err(NotifyError::Status {
                notifier: self.name(),
                status: 503,
            });
        }
        self.rung.send_modify(|log| log.push(d.clone()));
        // The receiver lives as long as `self`, so sending cannot fail.
        let _ = self.tx.send(d.clone());
        // The sender lives as long as `self` too.
        let _ = self.is_held.subscribe().wait_for(|held| !held).await;
        Ok(self.name())
    }
}

/// Fails every delivery with HTTP 503.
pub struct FailingNotifier;

#[async_trait]
impl Notifier for FailingNotifier {
    fn name(&self) -> &'static str {
        "failing"
    }

    async fn ring(&self, _d: &Doorbell) -> Result<&'static str, NotifyError> {
        Err(NotifyError::Status {
            notifier: "failing",
            status: 503,
        })
    }
}

/// Fails every delivery with a transport error whose text is the one given, for
/// tests of what the audit log keeps of a long error.
pub struct LongErrorNotifier(pub String);

#[async_trait]
impl Notifier for LongErrorNotifier {
    fn name(&self) -> &'static str {
        "long-error"
    }

    async fn ring(&self, _d: &Doorbell) -> Result<&'static str, NotifyError> {
        Err(NotifyError::Request {
            notifier: "long-error",
            reason: self.0.clone(),
        })
    }
}
