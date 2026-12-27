//! The ceremony that decides several requests of a set with one passkey.

use warden_broker_proto::Id;
use webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential, RequestChallengeResponse};

use super::{Assertion, Ceremony, PasskeyError, Passkeys};
use crate::approval::sets::Entry;

/// What the owner decided on the page of a set, fixed when the ceremony begins: nothing of it
/// is taken from the browser again.
pub(in crate::approval) struct SetBinding {
    pub set: Id,
    /// SHA-256 (hex) of the token of the link the ceremony began on.
    pub token_hash: String,
    /// The choice for every request that waited, in the order of the set.
    pub entries: Vec<Entry>,
    /// Commits to the link, to each request, and to what the owner was shown and chose of it.
    pub digest: String,
    /// When the requests expire, Unix seconds.
    pub expires_at: i64,
}

/// A ceremony of a set taken out for finishing. It cannot be finished again.
pub(in crate::approval) struct SetCeremony {
    pub binding: SetBinding,
    state: PasskeyAuthentication,
}

impl Passkeys {
    /// Start a ceremony bound to `binding`, as [`Passkeys::begin_approval`] does for one
    /// request.
    pub(in crate::approval) async fn begin_set(
        &self,
        binding: SetBinding,
    ) -> Result<(Id, RequestChallengeResponse), PasskeyError> {
        self.begin_authentication(|state| Ceremony::Set { binding, state })
            .await
    }

    /// As [`Passkeys::take_approval`], for a set.
    pub(in crate::approval) fn take_set(&self, ceremony: &Id) -> Result<SetCeremony, PasskeyError> {
        match self.take(ceremony)? {
            Ceremony::Set { binding, state } => Ok(SetCeremony { binding, state }),
            _ => Err(PasskeyError::WrongCeremony),
        }
    }

    /// As [`Passkeys::finish_approval`], for a set.
    pub(in crate::approval) async fn finish_set(
        &self,
        ceremony: SetCeremony,
        cred: &PublicKeyCredential,
    ) -> Result<Assertion, PasskeyError> {
        self.finish_authentication(ceremony.state, cred).await
    }
}
