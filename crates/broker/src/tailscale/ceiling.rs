//! What the parent identity holds: the most that warden can give a call.

use std::collections::BTreeSet;

/// The scopes and tags of a parent identity, as Tailscale said at `read_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ceiling {
    /// Its scopes.
    pub scopes: BTreeSet<String>,
    /// Its tags.
    pub tags: BTreeSet<String>,
    /// When it was read, Unix seconds.
    pub read_at: i64,
}
