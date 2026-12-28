//! The relay's host key, read as the server reads it when it starts.

use std::io;

use warden_broker_proto::doctor::Check;

use super::Environment;
use crate::config::Config;
use crate::relay::host_key::HostKeyError;

pub(super) const NAME: &str = "relay.host-key";

const GIVE_A_KEY: &str = "Give the server an unencrypted OpenSSH Ed25519 key in a file only it \
                          can read: the one it had, or a new one from `warden-server relay-key` \
                          if it had none.";

/// The check of the key, which only the relay has.
pub(super) async fn check(config: &Config, env: &dyn Environment) -> Option<Check> {
    config.relay.public_addr.as_ref()?;
    // The configuration has none without the other.
    let path = config.relay.host_key_file.as_deref()?;
    Some(match env.relay_host_key(path).await {
        Ok(fingerprint) => Check::pass(
            NAME,
            format!("{} holds the key {fingerprint}.", path.display()),
        ),
        Err(e) if depends_on_the_user(&e) => Check::fail(
            NAME,
            format!("{e}. A server that runs as the same user as doctor refuses to start."),
            format!(
                "Doctor ran as user {}. If the server runs as another, run doctor as that user, \
                 inside its container. Otherwise: {GIVE_A_KEY}",
                rustix::process::geteuid().as_raw()
            ),
        ),
        Err(e) => Check::fail(
            NAME,
            format!("{e}. The server refuses to start."),
            GIVE_A_KEY,
        ),
    })
}

/// Whether the file may be right for another user, such as the server's.
pub(super) fn depends_on_the_user(e: &HostKeyError) -> bool {
    match e {
        HostKeyError::Owner { .. } => true,
        HostKeyError::Io { source, .. } => source.kind() == io::ErrorKind::PermissionDenied,
        _ => false,
    }
}
