//! A command on an SSH target: what of it can be asked for, and what its bytes make. The rules for
//! what may run are those of [`ssh::Command::read`] and [`ssh::takes`], as for every caller.

use warden_broker_proto::launch::call::{Call, Shown};
use warden_broker_proto::{TargetName, UnixUser};

use super::is_sized;
use crate::AppState;
use crate::api::PROXY_BODY_LIMIT;
use crate::policy::{PolicyError, SshTarget};
use crate::upstream::failure::Failure;
use crate::upstream::ssh;

/// What the bytes of a command have beside the command as JSON and the base64 of its input.
const FRAME: &str = r#"{"command":,"stdin_b64":""}"#;

/// The target `name`, if there is one and warden can log in there as `user`.
///
/// # Errors
/// Those of the backend.
pub(super) async fn target(
    state: &AppState,
    name: &TargetName,
    user: &UnixUser,
) -> Result<Option<SshTarget>, PolicyError> {
    match state.backend.ssh_target(name).await {
        Ok(target) => Ok(Some(target).filter(|target| ssh::takes(target, name, user))),
        Err(PolicyError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether bytes that are taken can make a call with `command` and the input `stdin`.
pub(super) fn is_possible(command: &str, stdin: &Shown) -> bool {
    let command = serde_json::to_string(command).map(|json| json.len());
    let input = usize::try_from(stdin.bytes).map(|bytes| bytes.div_ceil(3).saturating_mul(4));
    let (Ok(command), Ok(input)) = (command, input) else {
        return false;
    };
    is_sized(stdin) && input.saturating_add(command + FRAME.len()) <= PROXY_BODY_LIMIT
}

/// The command that `bytes` make for `target` and `user`, which the bytes do not name, and what a
/// person is shown of it.
///
/// # Errors
/// [`Failure::Invalid`] if they make none that can be shown.
pub(super) fn read(
    (target, user): (&TargetName, &UnixUser),
    bytes: &[u8],
) -> Result<(ssh::Command, Call), Failure> {
    // serde reads the fields from a list too, by their place.
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(Failure::Invalid);
    }
    let command = ssh::Command::read(bytes)?;
    let shown = Call::Ssh {
        target: target.clone(),
        user: user.clone(),
        command: command.text().to_owned(),
        stdin: Shown::of(command.stdin()),
    };
    shown.check().map_err(|_| Failure::Invalid)?;
    Ok((command, shown))
}
