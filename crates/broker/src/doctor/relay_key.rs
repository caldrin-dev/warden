//! The relay's host key, read as the server reads it when it starts.

use std::io;

use warden_broker_proto::doctor::Check;

use super::Environment;
use crate::config::Config;
use crate::relay::host_key::HostKeyError;

const NAME: &str = "relay.host-key";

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
        // Doctor may run as another user than the server.
        Err(HostKeyError::Io { source, .. })
            if source.kind() == io::ErrorKind::PermissionDenied =>
        {
            Check::could_not_check(
                NAME,
                format!("Cannot read {}: {source}", path.display()),
                "Run doctor as the broker's user, inside its container.",
            )
        }
        Err(e) => Check::fail(
            NAME,
            format!("{e}. The server refuses to start."),
            "Give the server an unencrypted OpenSSH Ed25519 key in a file only it can read: the \
             one it had, or a new one from `warden-server relay-key`.",
        ),
    })
}
