//! The receipt key of approver devices, read as the server reads it when it starts.

use warden_broker_proto::doctor::Check;

use super::Environment;
use super::relay_key::depends_on_the_user;
use crate::approver::SETTING;
use crate::config::Config;

pub(super) const NAME: &str = "approver.receipt-key";

const GIVE_A_FILE: &str = "Give the server the unencrypted OpenSSH Ed25519 key in a file only it \
                           can read: the one it had, or a new one from `warden-server \
                           receipt-key` if it had none. Or leave the setting unset.";

/// The check of the key, which says so if there is none.
pub(super) async fn check(config: &Config, env: &dyn Environment) -> Check {
    let Some(path) = config.receipt_key_file.as_deref() else {
        return Check::pass(
            NAME,
            format!("{SETTING} is unset: approver devices are off."),
        );
    };
    match env.receipt_fingerprint(path).await {
        Ok(fingerprint) => Check::pass(
            NAME,
            format!("{} holds the key {fingerprint}.", path.display()),
        ),
        Err(e) if depends_on_the_user(&e) => Check::fail(
            NAME,
            format!("{e}. A server that runs as the same user as doctor refuses to start."),
            format!(
                "Doctor ran as user {}. If the server runs as another, run doctor as that user, \
                 inside its container. Otherwise: {GIVE_A_FILE}",
                rustix::process::geteuid().as_raw()
            ),
        ),
        Err(e) => Check::fail(
            NAME,
            format!("{e}. The server refuses to start."),
            GIVE_A_FILE,
        ),
    }
}
