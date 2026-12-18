//! One SSH exec channel. No external agent, forwarding, client-supplied
//! address, persistent control connection or reusable certificate.
use super::{Failure, Use};
use crate::{
    policy::{SshMode, SshTarget},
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
use warden_broker_proto::{AgentName, Id, TargetName, UnixUser};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OUTPUT: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    command: String,
    stdin_b64: Option<String>,
}

fn check(
    grant: &Use<'_>,
    target: &SshTarget,
    name: &TargetName,
    user: &UnixUser,
) -> Result<(), Failure> {
    if &target.name != name
        || !target.users.contains(user)
        || target.host_keys.is_empty()
        || target.destination_digest() != grant.entry.destination
    {
        return Err(Failure::Denied);
    }
    Ok(())
}

async fn login(
    grant: &Use<'_>,
    name: &TargetName,
    user: &UnixUser,
) -> Result<(SshTarget, Login), Failure> {
    let backend = &grant.state.backend;
    let target = backend.ssh_target(name).await?;
    check(grant, &target, name, user)?;
    match target.mode {
        SshMode::Relay => {
            let (fresh, cred) = backend.relay_target_with_credential(name).await?;
            check(grant, &fresh, name, user)?;
            Ok((fresh, Login::Relay(cred)))
        }
        SshMode::Cert => {
            let ca = backend.ssh_ca().await?;
            let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
                .map_err(|_| Failure::Unavailable)?;
            // These identifiers label only the broker-held certificate.
            // The normal agent and grant tables are never consulted.
            let name_hash = super::requests::digest(grant.delegate.as_str().as_bytes());
            let agent = AgentName::try_from(format!("ctl-{}", &name_hash[..24]))
                .map_err(|_| Failure::Invalid)?;
            let id = Id::try_from(grant.entry.intent.nonce.replace('-', ""))
                .map_err(|_| Failure::Invalid)?;
            let cert = ssh_ca::issue(
                &ca,
                &ssh_ca::IssueInput {
                    agent: &agent,
                    grant_id: &id,
                    target: name,
                    user,
                    public_key: key.public_key(),
                    now: grant.state.clock.now(),
                    not_after: grant.entry.intent.expires,
                },
            )
            .map_err(|_| Failure::Unavailable)?;
            Ok((target, Login::Certificate(Arc::new(key), Box::new(cert))))
        }
    }
}

pub(super) async fn execute(
    grant: &Use<'_>,
    name: &TargetName,
    user: &UnixUser,
    bytes: &[u8],
) -> Result<Value, Failure> {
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
    let (target, credential) = login(grant, name, user).await?;
    grant.live().await?;
    let connection = relay::connect_with(&target, user, credential, TIMEOUT)
        .await
        .map_err(|_| Failure::Unavailable)?;
    let _cutoff = connection.on_cancel();
    let current = grant.state.backend.ssh_target(name).await?;
    check(grant, &current, name, user)?;
    grant.live().await?;
    let started = connection
        .start(
            None,
            &[],
            &Program::Exec(input.command.into_bytes()),
            TIMEOUT,
        )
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
