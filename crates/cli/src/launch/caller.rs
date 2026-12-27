//! Whether the tool still waits for the answer to its call.
//!
//! The end of its stream alone does not say so: a tool that has sent its call may close its
//! sending side and wait. Only the tool can hold its socket, because it cannot fork or pass
//! one on, so one that closed its side and has no such socket any more has left. So has one
//! that ended, whatever its connection shows.
//!
//! One that shut down both directions and keeps the socket cannot be told from one that waits.
//! It counts as waiting until it ends.

use std::{
    fmt::Write as _,
    io::ErrorKind,
    net::SocketAddr,
    os::fd::AsFd as _,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, ensure};
use futures_util::FutureExt as _;
use tokio::{io::Interest, net::TcpStream, sync::watch, time::sleep};

use super::{call::Call, lsof};

#[cfg(test)]
mod tests;

/// How many calls that may have changed something the end of a launch names.
const NAMED: usize = 10;

/// How often to look whether a tool that closed its sending side still holds its socket.
const LOOK: Duration = Duration::from_secs(1);

/// Why a call was not sent, when the tool caused it by leaving.
#[derive(Debug, thiserror::Error)]
pub(super) enum Gone {
    /// It left before this call was sent.
    #[error(
        "the command stopped waiting before its call was sent, so nothing was sent. {}. Run the \
         command again with a longer time limit, or with none",
        if *.told {
            "The request is over and can no longer be approved"
        } else {
            "The broker did not confirm that it ended the request: that ends with this launch, \
             or about two minutes after the last wait on it, and can then no longer be approved"
        }
    )]
    Unsent {
        /// Whether the broker confirmed the end of the request.
        told: bool,
    },
    /// It left another call, which was sent, and then made this one.
    #[error("the command left a call that was sent, so no further call of it is taken")]
    Afterwards,
}

/// The tool's end of one connection.
pub(super) struct Caller {
    /// A second descriptor of the connection, whose events are apart from those of the first.
    socket: TcpStream,
    listener: SocketAddr,
    peer: SocketAddr,
    pid: u32,
    /// Whether the tool ended.
    exited: watch::Receiver<bool>,
    /// The call of this connection, once it was read.
    pub(super) call: OnceLock<Call>,
    /// The status that the provider answered to the call of this connection.
    pub(super) answered: OnceLock<u16>,
}

impl Caller {
    /// The tool `pid` at the other end of `socket`. `exited` says when the tool has ended.
    pub(super) fn new(socket: &TcpStream, pid: u32, exited: watch::Receiver<bool>) -> Result<Self> {
        let second = socket.as_fd().try_clone_to_owned()?;
        Ok(Self {
            socket: TcpStream::from_std(second.into())?,
            listener: socket.local_addr()?,
            peer: socket.peer_addr()?,
            pid,
            exited,
            call: OnceLock::new(),
            answered: OnceLock::new(),
        })
    }

    pub(super) fn name(&self) -> &str {
        self.call.get().map_or("a call", |call| &call.name)
    }

    /// What to say of its call if that was answered and may have changed something. A provider
    /// that refuses a call, or sends it elsewhere, changed nothing.
    fn change(&self) -> Option<String> {
        let call = self.call.get().filter(|call| call.can_change)?;
        match self.answered.get() {
            Some(300..=499) => None,
            Some(status) => Some(format!("{} (answered {status})", call.name)),
            // A stream that ended well has no status.
            None => Some(call.name.clone()),
        }
    }

    /// Wait until the tool has left.
    pub(super) async fn gone(&self) {
        let mut exited = self.exited.clone();
        tokio::select! {
            biased;
            _ = exited.wait_for(|exited| *exited) => {}
            () = self.disconnected() => {}
        }
    }

    /// Wait until the tool has closed the connection.
    async fn disconnected(&self) {
        if self.closed().await.is_err() {
            // Without events nothing is known. The broker ends what nobody waits for.
            return std::future::pending().await;
        }
        while self.holds().await.unwrap_or(true) {
            sleep(LOOK).await;
        }
    }

    /// Whether the tool has left, as far as is known now.
    ///
    /// # Errors
    /// If it closed its side and its sockets cannot be read.
    pub(super) async fn left(&self) -> Result<bool> {
        if *self.exited.borrow() {
            return Ok(true);
        }
        match self.closed().now_or_never() {
            None => Ok(false),
            Some(closed) => {
                closed?;
                Ok(!self.holds().await?)
            }
        }
    }

    /// Wait until the tool has closed its sending side, or all of the connection.
    async fn closed(&self) -> std::io::Result<()> {
        while !self
            .socket
            .ready(Interest::READABLE)
            .await?
            .is_read_closed()
        {
            // What the tool sent is read elsewhere. Wait for the next event, not for that.
            let wait = || Err::<(), _>(ErrorKind::WouldBlock.into());
            let _ = self.socket.try_io(Interest::READABLE, wait);
        }
        Ok(())
    }

    /// Whether the tool has the connection open.
    async fn holds(&self) -> Result<bool> {
        let found = lsof(self.pid, self.listener, &[]).await?;
        // It exits with 1 when it finds nothing.
        ensure!(
            found.stderr.is_empty()
                && (found.status.success()
                    || found.status.code() == Some(1) && found.stdout.is_empty()),
            "cannot tell whether the command still waits"
        );
        let held = format!("n{}->{}", self.peer, self.listener);
        Ok(std::str::from_utf8(&found.stdout)?
            .lines()
            .any(|line| line == held))
    }
}

type Callers = Mutex<Vec<Arc<Caller>>>;

fn lock(callers: &Callers) -> MutexGuard<'_, Vec<Arc<Caller>>> {
    callers.lock().unwrap_or_else(PoisonError::into_inner)
}

fn has(callers: &Callers, caller: &Arc<Caller>) -> bool {
    lock(callers).iter().any(|one| Arc::ptr_eq(one, caller))
}

/// The calls of a launch that were sent.
#[derive(Default)]
pub(super) struct Sent {
    /// Those whose outcome is not known, or not yet.
    open: Callers,
    /// Those whose tool left before it had the answer.
    left: Callers,
    /// What the others that were answered may have changed. Their connections are not kept open.
    changes: Mutex<Vec<(Weak<Caller>, String)>>,
    /// Whether the agent was told that an answer lacks something.
    is_partial_told: AtomicBool,
}

impl Sent {
    /// The call of `caller` is about to be sent.
    pub(super) fn begin(&self, caller: &Arc<Caller>) {
        lock(&self.open).push(caller.clone());
    }

    /// The outcome of the call of `caller` is known.
    pub(super) fn finish(&self, caller: &Arc<Caller>) {
        lock(&self.open).retain(|one| !Arc::ptr_eq(one, caller));
        if !self.has_left(caller)
            && let Some(change) = caller.change()
        {
            self.changes().push((Arc::downgrade(caller), change));
        }
    }

    fn changes(&self) -> MutexGuard<'_, Vec<(Weak<Caller>, String)>> {
        self.changes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether an answer that lacks something is the first one of the launch.
    pub(super) fn is_first_partial(&self) -> bool {
        !self.is_partial_told.swap(true, Ordering::Relaxed)
    }

    /// Whether a call has no known outcome.
    pub(super) fn is_open(&self) -> bool {
        !lock(&self.open).is_empty()
    }

    /// The tool left before it had the answer to the call of `caller`.
    pub(super) fn leave(&self, caller: &Arc<Caller>) {
        if !self.has_left(caller) {
            lock(&self.left).push(caller.clone());
            // What became of it is said with those that were left, and only there.
            self.changes()
                .retain(|(one, _)| one.as_ptr() != Arc::as_ptr(caller));
        }
    }

    /// Whether the tool left the call of `caller`, as far as was noticed.
    pub(super) fn has_left(&self, caller: &Arc<Caller>) -> bool {
        has(&self.left, caller)
    }

    /// Whether the tool left any call, as far as was noticed.
    pub(super) fn has_left_any(&self) -> bool {
        !lock(&self.left).is_empty()
    }

    /// Look now whether the tool left any call, and record it. One of which that cannot be told
    /// counts as left.
    pub(super) async fn look(&self) -> bool {
        let open = lock(&self.open).clone();
        for caller in open {
            // The tool closes the connection of a call that ended well meanwhile, too.
            if caller.left().await.unwrap_or(true) && has(&self.open, &caller) {
                self.leave(&caller);
            }
        }
        self.has_left_any()
    }

    /// What to check before the command of a launch that failed is run again: the calls that the
    /// tool left, and the others that may have changed something.
    pub(super) fn to_check(&self) -> Option<String> {
        let outcomes: Vec<String> = lock(&self.left)
            .iter()
            .map(|caller| match caller.answered.get() {
                Some(status) => format!("the provider answered {status} to {}", caller.name()),
                None => format!("the outcome is unknown for {}", caller.name()),
            })
            .collect();
        let changes: Vec<String> = self
            .changes()
            .iter()
            .map(|(_, said)| said.clone())
            .collect();
        let mut said = Vec::new();
        if !outcomes.is_empty() {
            said.push(format!(
                "the call was sent, but the command stopped waiting before it had the answer: {}",
                outcomes.join(", ")
            ));
        }
        if !changes.is_empty() {
            let mut named = changes
                .iter()
                .take(NAMED)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            if let Some(more @ 1..) = changes.len().checked_sub(NAMED) {
                let _ = write!(named, " and {more} more");
            }
            said.push(format!(
                "before the launch failed, calls were answered that may have changed something: \
                 {named}"
            ));
        }
        if said.is_empty() {
            return None;
        }
        Some(format!(
            "{}. Check what was done before you run the command again, or it may be done twice",
            said.join(". Also, ")
        ))
    }
}
