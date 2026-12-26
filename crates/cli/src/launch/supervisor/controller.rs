//! A trusted host controller keeps its end of an anonymous socket open
//! while the verified caller, project and parent launch remain current.

use std::{
    io::stdin,
    os::{fd::AsFd, unix::net::UnixStream as Socket},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use rustix::process::{Pid, geteuid, getppid};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::{io::AsyncReadExt as _, net::UnixStream, process::Command, time::timeout};
use warden_broker_proto::{Id, launch::Request};

use super::Profile;
use crate::launch::broker::canonical;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    session: Id,
    generation: Id,
    project: Id,
    operation: Option<Request>,
}

pub(in crate::launch) struct Channel {
    socket: UnixStream,
    parent: Pid,
    pub(super) session: Id,
    pub(super) upfront: Option<Request>,
}

impl Channel {
    pub(super) async fn connect(profile: &Profile, managed: bool) -> Result<Option<Self>> {
        ensure!(
            managed == profile.controller.is_some(),
            "wrong launcher mode"
        );
        let Some(binary) = &profile.controller else {
            return Ok(None);
        };
        ensure!(
            binary.is_absolute()
                && binary.is_file()
                && binary.canonicalize()? == *binary
                && !binary.starts_with(&profile.checkout),
            "invalid controller enrollment"
        );
        timeout(
            Duration::from_secs(5),
            Self::receive(binary, &profile.project),
        )
        .await
        .context("controller handshake expired")?
        .map(Some)
    }

    async fn receive(binary: &Path, project: &Id) -> Result<Self> {
        let stream = Socket::from(stdin().as_fd().try_clone_to_owned()?);
        ensure!(
            stream.local_addr()?.is_unnamed() && stream.peer_addr()?.is_unnamed(),
            "expected anonymous controller socket"
        );
        stream.set_nonblocking(true)?;
        let mut socket = UnixStream::from_std(stream)?;
        let pid = getppid().context("controller ended")?;
        Self::verify_peer(&socket, pid)?;
        let length = usize::try_from(socket.read_u32().await?)?;
        ensure!(length <= 2 * 1024 * 1024, "controller frame too large");
        let mut bytes = zeroize::Zeroizing::new(vec![0; length]);
        socket.read_exact(&mut bytes).await?;
        let frame: Frame = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid controller frame"))?;
        ensure!(
            &frame.project == project
                && frame.session != frame.generation
                && &frame.session != project
                && &frame.generation != project,
            "wrong controller scope"
        );
        let identity = Command::new("/bin/ps")
            .env_clear()
            .kill_on_drop(true)
            .args(["-ww", "-p", &pid.as_raw_pid().to_string(), "-o", "comm="])
            .output()
            .await?;
        ensure!(
            identity.status.success()
                && identity.stdout.strip_suffix(b"\n")
                    == Some(binary.as_os_str().as_encoded_bytes())
                && getppid() == Some(pid),
            "controller executable changed"
        );
        let digest = Sha256::new()
            .chain_update(b"warden.controller.v1\0")
            .chain_update(project.as_str())
            .chain_update(frame.session.as_str())
            .chain_update(frame.generation.as_str())
            .finalize();
        let id = u128::from_be_bytes(digest[..16].try_into()?);
        let session = Id::try_from(format!("{id:032x}"))?;
        let channel = Self {
            socket,
            parent: pid,
            session,
            upfront: frame.operation.map(canonical).transpose()?,
        };
        channel.check()?;
        Ok(channel)
    }

    fn verify_peer(socket: &UnixStream, parent: Pid) -> Result<()> {
        let peer = socket.peer_cred()?;
        ensure!(
            parent != Pid::INIT
                && peer.pid() == Some(parent.as_raw_pid())
                && peer.uid() == geteuid().as_raw(),
            "wrong controller peer"
        );
        Ok(())
    }

    // Check the kernel directly after preparing authentication. A task can lose the peer
    // before the runtime delivers socket readiness to the supervisor.
    pub(in crate::launch) fn check(&self) -> Result<()> {
        Self::verify_peer(&self.socket, self.parent)?;
        ensure!(
            getppid() == Some(self.parent)
                && rustix::io::read(&self.socket, &mut [0]) == Err(rustix::io::Errno::AGAIN),
            "controller disconnected or sent unexpected data"
        );
        Ok(())
    }

    pub(in crate::launch) async fn disconnected(&self) {
        while self.socket.readable().await.is_ok() {
            if !matches!(self.socket.try_read(&mut [0]), Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
            {
                break;
            }
        }
    }
}
