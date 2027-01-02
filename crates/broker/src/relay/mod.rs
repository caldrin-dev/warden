//! SSH relay mode: for targets that cannot trust the warden CA, the broker
//! relays the agent's session and logs in to the target with a credential
//! that never leaves it.
//!
//! The agent authenticates to the relay with the ephemeral public key bound
//! into the request the owner approved; see
//! [`crate::requests::Requests::active_relay_grant`].

use crate::config::RelayAddress;

use self::host_key::RelayHostKey;

pub mod host_key;
mod onward;
mod read_ahead;
mod server;
mod session;
pub(crate) use onward::{Login, TARGET_WINDOW_BYTES, connect_with};
pub(crate) use session::{Program, SessionSlots, SlotHolder};

pub use server::{RelayLimits, RelayServer};
pub use session::{Buffers, Pace};
pub(crate) use session::{LiveSessionInfo, LiveSessions};

/// What a relay grant tells the agent: where the relay listens for it and
/// the relay's host key to pin. Public information only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEndpoint {
    /// Host name or IP address agents connect to.
    pub host: String,
    /// Port agents connect to.
    pub port: u16,
    /// The relay's host public key, OpenSSH format.
    pub host_key: String,
}

impl RelayEndpoint {
    /// The endpoint at public address `addr` with host key `key`.
    ///
    /// # Errors
    /// If the public key cannot be encoded.
    pub fn new(addr: &RelayAddress, key: &RelayHostKey) -> Result<Self, host_key::HostKeyError> {
        Ok(Self {
            host: addr.host.clone(),
            port: addr.port,
            host_key: key.public_key_openssh()?,
        })
    }
}

#[cfg(test)]
mod tests {
    /// russh leaves an algorithm out when its cargo feature is off, so a
    /// dependency change can narrow or widen this list without any error. Both
    /// sides of the relay use it, except that `onward` names its host key types.
    #[test]
    fn transport_algorithms() {
        fn names<T: AsRef<str>>(list: &[T]) -> Vec<&str> {
            list.iter().map(AsRef::as_ref).collect()
        }
        let offered = russh::Preferred::default();
        assert_eq!(
            names(&offered.kex),
            [
                "mlkem768x25519-sha256",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group18-sha512",
                "diffie-hellman-group17-sha512",
                "diffie-hellman-group16-sha512",
                "diffie-hellman-group15-sha512",
                "diffie-hellman-group14-sha256",
                "ext-info-c",
                "ext-info-s",
                "kex-strict-c-v00@openssh.com",
                "kex-strict-s-v00@openssh.com",
            ]
        );
        assert_eq!(
            names(&offered.cipher),
            [
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes256-ctr",
                "aes192-ctr",
                "aes128-ctr",
            ]
        );
        assert_eq!(
            names(&offered.mac),
            [
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512",
                "hmac-sha2-256",
            ]
        );
        assert_eq!(names(&offered.compression), ["none"]);
        assert_eq!(
            names(&offered.key),
            [
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-rsa",
            ]
        );
    }
}
