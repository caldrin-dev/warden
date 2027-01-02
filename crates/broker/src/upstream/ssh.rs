//! One SSH exec channel. No external agent, forwarding, client-supplied
//! address, persistent control connection or reusable certificate.
use super::{
    Failure, Use,
    authority::{Compared, Step},
};
use crate::{
    policy::{LoginSecret, SshTarget},
    relay::{self, Login, Program},
    ssh_ca,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use getrandom::{SysRng, rand_core::UnwrapErr};
use russh::ChannelMsg;
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use std::{sync::Arc, time::Duration};
use warden_broker_proto::{TargetName, UnixUser};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OUTPUT: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    command: String,
    stdin_b64: Option<String>,
}

/// A command and what it reads, as every caller hands them over.
pub(crate) struct Command {
    text: String,
    stdin: Vec<u8>,
}

impl Command {
    /// The command that `bytes` make.
    ///
    /// # Errors
    /// [`Failure::Invalid`] if they make none that may run.
    pub(crate) fn read(bytes: &[u8]) -> Result<Self, Failure> {
        let input: Input = serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)?;
        if input.command.trim().is_empty()
            || input.command.len() > 32 * 1024
            || input.command.contains('\0')
        {
            return Err(Failure::Invalid);
        }
        let stdin = STANDARD
            .decode(input.stdin_b64.unwrap_or_default())
            .map_err(|_| Failure::Invalid)?;
        Ok(Self {
            text: input.command,
            stdin,
        })
    }

    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    pub(crate) fn stdin(&self) -> &[u8] {
        &self.stdin
    }
}

/// Whether warden can log in to `target`, which was asked for as `name`, as `user`.
pub(crate) fn takes(target: &SshTarget, name: &TargetName, user: &UnixUser) -> bool {
    &target.name == name && target.users.contains(user) && !target.host_keys.is_empty()
}

fn check<'a>(
    grant: &'a Use<'_>,
    target: &SshTarget,
    name: &TargetName,
    user: &UnixUser,
) -> Result<Compared<'a>, Failure> {
    if !takes(target, name, user) {
        return Err(Failure::Denied);
    }
    grant.same_destination(&target.destination_digest())
}

async fn login(
    grant: &Use<'_>,
    name: &TargetName,
    user: &UnixUser,
) -> Result<(SshTarget, Login), Failure> {
    let backend = &grant.state().backend;
    let accept = |target: &SshTarget| check(grant, target, name, user).is_ok();
    let (target, secret) = backend
        .ssh_target_for_login(name, &accept)
        .await?
        .ok_or(Failure::Denied)?;
    match secret {
        LoginSecret::Relay(credential) => Ok((target, Login::Relay(credential))),
        LoginSecret::Ca(ca) => {
            let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
                .map_err(|_| Failure::Unavailable)?;
            let (agent, id) = grant.certificate_id()?;
            let cert = ssh_ca::issue(
                &ca,
                &ssh_ca::IssueInput {
                    agent: &agent,
                    grant_id: &id,
                    target: name,
                    user,
                    public_key: key.public_key(),
                    now: grant.state().clock.now(),
                    not_after: grant.expires(),
                },
            )
            .map_err(|_| Failure::Unavailable)?;
            Ok((target, Login::Certificate(Arc::new(key), Box::new(cert))))
        }
    }
}

/// Run one command on the target `name` as `user`. The caller passes the `name` and `user`
/// that were approved, and has compared the bytes of `command` with what was approved: only
/// the destination is compared here.
pub(crate) async fn execute(
    grant: &Use<'_>,
    name: &TargetName,
    user: &UnixUser,
    command: Command,
) -> Result<Value, Failure> {
    let Command { text, stdin } = command;
    let (target, credential) = login(grant, name, user).await?;
    // The login compared it before it read the secret, and could keep no proof of that.
    let compared = check(grant, &target, name, user)?;
    grant.before_checked_send(Step::Before, &compared).await?;
    let connection = relay::connect_with(
        &target,
        user,
        credential,
        TIMEOUT,
        relay::TARGET_WINDOW_BYTES,
    )
    .await
    .map_err(|error| {
        grant.login_failed(&error);
        Failure::Unavailable
    })?;
    let _cutoff = connection.on_cancel();
    let current = grant.state().backend.ssh_target(name).await?;
    let compared = check(grant, &current, name, user)?;
    grant.before_checked_send(Step::Call, &compared).await?;
    let started = connection
        .start(None, &[], &Program::Exec(text.into_bytes()), TIMEOUT)
        .await
        .map_err(|_| Failure::Unavailable)?;
    let (channel, mut early, _cut, hangup) = started.into_parts();
    let (mut reader, writer) = channel.split();
    let send = async {
        if !stdin.is_empty() {
            writer
                .data_bytes(stdin)
                .await
                .map_err(|_| Failure::Unavailable)?;
        }
        writer.eof().await.map_err(|_| Failure::Unavailable)
    };
    let receive = async {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut status = None;
        loop {
            let message = if let Some(msg) = early.pop_front() {
                Some(msg)
            } else {
                reader.wait().await
            };
            match message {
                Some(ChannelMsg::Data { data }) => stdout.extend_from_slice(&data),
                Some(ChannelMsg::ExtendedData { ext: 1, data }) => stderr.extend_from_slice(&data),
                Some(ChannelMsg::ExitStatus { exit_status }) => status = Some(exit_status),
                Some(ChannelMsg::ExitSignal { .. }) => return Err(Failure::Unavailable),
                Some(ChannelMsg::Close) | None => break,
                _ => {}
            }
            if stdout.len() + stderr.len() > MAX_OUTPUT {
                return Err(Failure::Unavailable);
            }
        }
        let status = status.ok_or(Failure::Unavailable)?;
        Ok(
            json!({"status":status,"stdout_b64":STANDARD.encode(stdout),"stderr_b64":STANDARD.encode(stderr)}),
        )
    };
    let ((), response) = tokio::try_join!(send, receive)?;
    hangup.cut();
    Ok(response)
}
