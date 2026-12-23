//! The signals that stop a command that is waiting. They are listened for in
//! place of their default, which is to end the process on the spot.

use std::future::poll_fn;
use std::task::Poll;

use anyhow::{Context as _, Result};
use tokio::signal::unix::{Signal, SignalKind, signal};

/// The signals a command listens for. All of them mean the same to it.
pub(crate) struct Interruption(Vec<Signal>);

impl Interruption {
    /// Listen from now on for SIGINT, which Ctrl-C sends, and SIGTERM, with which
    /// a harness ends a command.
    ///
    /// # Errors
    /// If a signal cannot be listened for.
    pub(crate) fn listen() -> Result<Self> {
        Self::listen_for(&[SignalKind::interrupt(), SignalKind::terminate()])
    }

    /// As [`Self::listen`], and for the SIGHUP of a closed terminal too.
    ///
    /// # Errors
    /// As [`Self::listen`].
    pub(crate) fn listen_with_hangup() -> Result<Self> {
        Self::listen_for(&[
            SignalKind::interrupt(),
            SignalKind::terminate(),
            SignalKind::hangup(),
        ])
    }

    fn listen_for(kinds: &[SignalKind]) -> Result<Self> {
        let signals: std::io::Result<_> = kinds.iter().map(|kind| signal(*kind)).collect();
        Ok(Self(signals.context("cannot listen for signals")?))
    }

    /// Wait for the next of them.
    pub(crate) async fn recv(&mut self) {
        poll_fn(|cx| {
            if self.0.iter_mut().any(|s| s.poll_recv(cx).is_ready()) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}
