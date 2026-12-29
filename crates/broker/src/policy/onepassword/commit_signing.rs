//! The commit signing item, read from 1Password Connect with the keys that its key must differ
//! from.

use std::time::Duration;

use ssh_key::PublicKey;

use super::{
    CA_TAG, COMMIT_SIGNING_TAG, ItemSummary, KeyItemError, OnePasswordConnect, key_in, with_tag,
};
use crate::policy::commit_signing_key::{compare_with_ca, compare_with_release_keys};
use crate::policy::release_signing::parse_tagger;
use crate::policy::{
    CaKey, CommitSigner, CommitSigningKey, CommitSigningPolicy, PolicyError, Tagger,
};

/// The longest the reads for one commit signature may take together. Each request has
/// its own timeout, but a slow Connect could answer each just within it: the agent's
/// client gives up after 50 seconds, and must hear the refusal before. The reads for
/// the approval of a commit signing request, a native controller's and those for who
/// signs have it too, each of its own.
const COMMIT_READ_LIMIT: Duration = Duration::from_secs(20);

/// What the commit signing item holds.
struct CommitItem {
    key: CommitSigningKey,
    /// Whose commits the key signs, or why the item does not say it. Signing does not ask.
    tagger: Result<Tagger, String>,
}

/// What one item list gave for a commit signature.
pub(super) struct CommitKeys {
    item: CommitItem,
    /// The SSH CA key: `None` if it was not asked for or there is none.
    ca: Option<Result<CaKey, PolicyError>>,
    /// The public half of every release signing key.
    release: Result<Vec<PublicKey>, PolicyError>,
}

impl CommitKeys {
    /// The commit signing key, and the release signing keys to compare it with.
    pub(super) fn with_release_keys(
        self,
    ) -> (CommitSigningKey, Result<Vec<PublicKey>, PolicyError>) {
        (self.item.key, self.release)
    }

    /// The commit signing key, and whether it is a key of its own.
    pub(super) fn compared(self) -> (CommitSigningKey, Result<(), PolicyError>) {
        let (item, own) = self.checked();
        (item.key, own)
    }

    fn checked(self) -> (CommitItem, Result<(), PolicyError>) {
        let Self { item, ca, release } = self;
        let own = ca
            .map_or(Ok(()), |ca| compare_with_ca(&item.key, ca))
            .and_then(|()| compare_with_release_keys(&item.key, release));
        (item, own)
    }
}

impl OnePasswordConnect {
    /// The commit signing item among `items`.
    async fn commit_item_among(&self, items: &[ItemSummary]) -> Result<CommitItem, PolicyError> {
        let read = self
            .tagged_item(items, COMMIT_SIGNING_TAG, "commit signing")
            .await
            .and_then(|(title, item)| Ok((key_in(&title, &item)?, title, item)));
        let (key, title, item) = match read {
            Ok(found) => found,
            Err(KeyItemError::Absent) => return Err(PolicyError::NoCommitSigningKey),
            Err(KeyItemError::Unusable(reason)) => {
                return Err(PolicyError::CommitSigningKey(reason));
            }
            Err(KeyItemError::Backend(e)) => return Err(e),
        };
        let key = CommitSigningKey::new(key).map_err(|e| match e {
            PolicyError::CommitSigningKey(reason) => {
                PolicyError::CommitSigningKey(format!("item \"{title}\": {reason}"))
            }
            other => other,
        })?;
        let tagger = parse_tagger(&title, &item.fields);
        Ok(CommitItem { key, tagger })
    }

    /// The commit signing key, from its item among `items`.
    pub(super) async fn commit_signing_key_among(
        &self,
        items: &[ItemSummary],
    ) -> Result<CommitSigningKey, PolicyError> {
        self.commit_item_among(items).await.map(|item| item.key)
    }

    /// The commit signing key and the keys to compare it with, the SSH CA key only if
    /// `with_ca`, all from one item list. Gives up after [`COMMIT_READ_LIMIT`].
    pub(super) async fn keys_for_a_commit(&self, with_ca: bool) -> Result<CommitKeys, PolicyError> {
        let read = async {
            let items = self.summaries().await?;
            let ca = async {
                match with_ca.then(|| with_tag(&items, CA_TAG)) {
                    None => None,
                    Some(Ok(tagged)) if tagged.is_empty() => None,
                    Some(Ok(_)) => Some(self.ssh_ca_among(&items).await),
                    Some(Err(e)) => Some(Err(e)),
                }
            };
            // A commit signing key that cannot be read ends this without waiting for
            // the other keys.
            let (item, (ca, release)) = tokio::try_join!(self.commit_item_among(&items), async {
                Ok(tokio::join!(ca, self.release_public_keys_among(&items)))
            })?;
            Ok(CommitKeys { item, ca, release })
        };
        tokio::time::timeout(COMMIT_READ_LIMIT, read)
            .await
            .unwrap_or_else(|_| {
                Err(PolicyError::Unavailable(format!(
                    "1Password Connect took more than {} s to give the signing keys",
                    COMMIT_READ_LIMIT.as_secs()
                )))
            })
    }

    /// Whose commits the key signs, if it is a key of its own. The key is dropped here.
    pub(super) async fn read_commit_signer(
        &self,
    ) -> Result<(CommitSigningPolicy, Result<CommitSigner, PolicyError>), PolicyError> {
        let (CommitItem { key, tagger }, own) = self.keys_for_a_commit(true).await?.checked();
        own?;
        let policy = key.policy()?;
        Ok((policy.clone(), CommitSigner::new(policy, tagger)))
    }
}
