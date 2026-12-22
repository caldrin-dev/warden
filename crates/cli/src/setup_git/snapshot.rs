//! What the configuration within reach said of signers before `warden setup git` wrote
//! anything, kept with its other records, so that undo can tell a signer from before from
//! one chosen since:
//!
//! ```text
//! [warden "signers"]
//!     before = WL8qkmoCVzQiPxZN0gYzXw 0bFq0PqJm9yD3a4mKq1xSg
//! ```
//!
//! One digest for each entry, in one value, so that git writes all or none. A digest, as
//! people share this file, and not always the others.

use std::collections::BTreeSet;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use sha2::{Digest as _, Sha256};

use super::reach::reach;
use super::signers::SHARED;
use super::{Setting, is_older};
use crate::git_settings::{Scope, set_values, values};

const BEFORE: &str = "warden.signers.before";

/// Digests of what was seen.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Snapshot(BTreeSet<String>);

impl Snapshot {
    fn digest(parts: [&str; 3]) -> String {
        // No part has a NUL in it: git's configuration and paths cannot.
        let digest = Sha256::digest(parts.join("\0"));
        let (half, _) = digest.split_at(digest.len() / 2);
        STANDARD_NO_PAD.encode(half)
    }

    /// Whether what `parts` say was seen.
    pub(super) fn has(&self, parts: [&str; 3]) -> bool {
        self.0.contains(&Self::digest(parts))
    }

    pub(super) fn add(&mut self, parts: [&str; 3]) {
        self.0.insert(Self::digest(parts));
    }
}

/// The snapshot as it is in a file.
pub(super) struct Recorded(Vec<String>);

impl Recorded {
    pub(super) fn read(scope: Scope) -> Result<Self> {
        values(scope, BEFORE).map(Self)
    }

    pub(super) const fn is_none(&self) -> bool {
        self.0.is_empty()
    }

    /// The snapshot from before the setup that `settings` are of, if there is one. An older
    /// version took none: one that is there is of another setup.
    pub(super) fn before(&self, settings: &[Setting]) -> Option<Snapshot> {
        let recorded = self.0.last().filter(|_| !is_older(settings))?;
        let digests = recorded.split_whitespace().map(ToOwned::to_owned);
        Some(Snapshot(digests.collect()))
    }

    /// Record what is within reach now, before a setup of `scope` over `settings` writes
    /// anything. While something of an earlier setup is there that a signer may rely on, what
    /// was recorded before that one stays, as one chosen since then may.
    pub(super) fn renew(&self, scope: Scope, settings: &[Setting]) -> Result<()> {
        if is_older(settings) {
            return self.remove(scope);
        }
        let mut shared = settings.iter().filter(|s| SHARED.contains(&s.name));
        if shared.any(|setting| !setting.record.is_none()) {
            return Ok(());
        }
        let now: Vec<String> = reach(scope, settings, None)?.seen.0.into_iter().collect();
        set_values(scope, BEFORE, &self.0, &[now.join(" ")])
    }

    pub(super) fn remove(&self, scope: Scope) -> Result<()> {
        set_values(scope, BEFORE, &self.0, &[])
    }
}
