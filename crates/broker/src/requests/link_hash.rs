//! What the broker keeps of a link that it gave the owner.

use super::sha256_hex;

/// The stored hash of the token of a request's or a set's link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkHash(pub(super) String);

impl LinkHash {
    /// That of the link with `token`.
    #[must_use]
    pub fn of_token(token: &str) -> Self {
        Self(sha256_hex(token))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}
