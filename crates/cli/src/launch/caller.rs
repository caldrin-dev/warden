//! Whether the tool still waits for the answer to its call.
//!
//! The end of its stream alone does not say so: a tool that has sent its call may close its
//! sending side and wait. Only the tool can hold its socket, because it cannot fork or pass
//! one on, so one that closed its side and has no such socket any more has left.

use std::{io::ErrorKind, net::SocketAddr, os::fd::AsFd as _, time::Duration};

use anyhow::{Result, ensure};
use futures_util::FutureExt as _;
use tokio::{io::Interest, net::TcpStream, time::sleep};

use super::lsof;

/// How often to look whether a tool that closed its sending side still holds its socket.
const LOOK: Duration = Duration::from_secs(1);

/// The tool left before its call was sent.
#[derive(Debug, thiserror::Error)]
#[error(
    "the command stopped waiting before its call was sent, so nothing was sent{}",
    if *.told { "" } else {
        ". The broker did not confirm that it ended the request: that ends with this launch, or \
         about two minutes after the last wait on it"
    }
)]
pub(super) struct Gone {
    /// Whether the broker confirmed the end of the request.
    pub(super) told: bool,
}

/// The tool's end of one connection.
pub(super) struct Caller {
    /// A second descriptor of the connection, whose events are apart from those of the first.
    socket: TcpStream,
    listener: SocketAddr,
    peer: SocketAddr,
    pid: u32,
}

impl Caller {
    /// The tool `pid` at the other end of `socket`.
    pub(super) fn new(socket: &TcpStream, pid: u32) -> Result<Self> {
        let second = socket.as_fd().try_clone_to_owned()?;
        Ok(Self {
            socket: TcpStream::from_std(second.into())?,
            listener: socket.local_addr()?,
            peer: socket.peer_addr()?,
            pid,
        })
    }

    /// Wait until the tool has left.
    pub(super) async fn gone(&self) {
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
