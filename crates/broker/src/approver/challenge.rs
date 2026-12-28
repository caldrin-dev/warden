//! The challenges that approver devices sign over. In memory only, each for one decision and for
//! [`CHALLENGE_SECS`].
//!
//! The broker keeps with a challenge all that the decision is about, as the owner chose it, and
//! builds the signed message from that. So a decision says nothing that has to be compared.

use std::sync::{Mutex, MutexGuard};

use warden_broker_proto::approver::{DecidedWindow, DecisionScope};
use warden_broker_proto::{Fingerprint, Id, Window};

use super::store::ApproverDevice;
use crate::approval::passkeys::ApprovalBinding;
use crate::requests::LinkHash;

/// How long a challenge can be used, in seconds. From the last of them on it is over.
const CHALLENGE_SECS: i64 = 120;

/// Challenges at once for one approver device. Another one takes the place of its oldest.
const MAX_PER_DEVICE: usize = 4;

/// Challenges at once, over all approver devices.
const MAX_CHALLENGES: usize = 64;

/// Why there is no challenge, as the app is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ApproverError {
    /// There is no place for another.
    #[error("too many decisions at once; try again in 2 minutes")]
    Busy,
    /// Never begun by this app, used, or over.
    #[error("no such challenge; start again")]
    NotFound,
    /// Randomness or the lock is unusable.
    #[error("internal error: {0}")]
    Internal(&'static str),
}

/// What a decision is about: what the approver device showed, and what the owner chose on it.
pub(crate) struct Chosen {
    /// The approver device, as it was enrolled when the challenge began.
    pub(crate) device: ApproverDevice,
    /// The app that carries the decision.
    pub(crate) app: Id,
    /// The request, all of it.
    pub(crate) request: Id,
    /// Its fingerprint.
    pub(crate) fingerprint: Fingerprint,
    /// The destination digest that the approval is bound to.
    pub(crate) destination: [u8; 32],
    /// The window that the request asks for.
    pub(crate) asked: Window,
    /// When the request expires, unix seconds.
    pub(crate) request_expires_at: i64,
    /// The window chosen, one of those that the statement offered.
    pub(crate) window: DecidedWindow,
    /// The scope chosen, one of those that the statement offered.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the route for decisions, which comes next"
        )
    )]
    pub(crate) scope: DecisionScope,
    /// SHA-256 of the text that the approver device showed.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the route for decisions, which comes next"
        )
    )]
    pub(crate) display_sha256: [u8; 32],
}

impl Chosen {
    /// What the approval is bound to, on `link`, which is the one that the request has when the
    /// decision comes: a new link for the owner is not another request.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "called by the route for decisions, which comes next"
        )
    )]
    pub(crate) fn binding(&self, link: LinkHash) -> ApprovalBinding {
        ApprovalBinding {
            request_id: self.request.clone(),
            link,
            window: match self.window {
                DecidedWindow::For(window) => window,
                // The approval of a call has the window that was asked, as on the approval page.
                DecidedWindow::None => self.asked,
            },
            fingerprint: self.fingerprint.clone(),
            destination_digest: hex::encode(self.destination),
            choice: None,
            request_expires_at: self.request_expires_at,
        }
    }
}

/// A challenge, and what it is for.
pub(crate) struct Challenge {
    /// What the decision is about.
    pub(crate) chosen: Chosen,
    /// The 256 random bits that the approver device signs.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the route for decisions, which comes next"
        )
    )]
    pub(crate) value: [u8; 32],
    issued_at: i64,
}

impl Challenge {
    /// Whether it can be used at `now`. Not before it was issued: a clock that was set back would
    /// make it last longer.
    fn is_live(&self, now: i64) -> bool {
        (0..CHALLENGE_SECS).contains(&now.saturating_sub(self.issued_at))
    }
}

/// What the app is told of a new challenge.
pub(crate) struct Begun {
    /// Its ID, which a decision names it by.
    pub(crate) id: Id,
    /// The 256 random bits that the approver device signs.
    pub(crate) value: [u8; 32],
    /// From when on it is over, unix seconds.
    pub(crate) expires_at: i64,
}

/// The challenges that can be used, the oldest first.
#[derive(Default)]
pub(crate) struct Challenges(Mutex<Vec<(Id, Challenge)>>);

impl std::fmt::Debug for Challenges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Challenges").finish_non_exhaustive()
    }
}

impl Challenges {
    /// Those that can be used at `now`.
    fn at(&self, now: i64) -> Result<MutexGuard<'_, Vec<(Id, Challenge)>>, ApproverError> {
        let mut kept = self
            .0
            .lock()
            .map_err(|_| ApproverError::Internal("challenge table lock poisoned"))?;
        kept.retain(|(_, challenge)| challenge.is_live(now));
        Ok(kept)
    }

    /// A new challenge for `chosen`. An approver device that has [`MAX_PER_DEVICE`] loses its
    /// oldest, and so does one that has any when every place is taken.
    ///
    /// # Errors
    /// [`ApproverError::Busy`] if others have all the places.
    pub(crate) fn begin(&self, chosen: Chosen, now: i64) -> Result<Begun, ApproverError> {
        // Both before the lock: without randomness an ID panics, which would poison it.
        let id = Id::random();
        let mut value = [0; 32];
        getrandom::fill(&mut value)
            .map_err(|_| ApproverError::Internal("OS random number generator unavailable"))?;
        let mut kept = self.at(now)?;
        let mut own = kept
            .iter()
            .enumerate()
            .filter(|(_, (_, challenge))| challenge.chosen.device.id == chosen.device.id)
            .map(|(place, _)| place);
        let (oldest, others) = (own.next(), own.count());
        let is_full = kept.len() >= MAX_CHALLENGES;
        match oldest {
            Some(oldest) if is_full || others + 1 >= MAX_PER_DEVICE => {
                kept.remove(oldest);
            }
            None if is_full => return Err(ApproverError::Busy),
            _ => {}
        }
        let challenge = Challenge {
            chosen,
            value,
            issued_at: now,
        };
        kept.push((id.clone(), challenge));
        Ok(Begun {
            id,
            value,
            expires_at: now.saturating_add(CHALLENGE_SECS),
        })
    }

    /// The challenge `id`, which the app `app` began. Used up by this call, whatever follows.
    ///
    /// # Errors
    /// [`ApproverError::NotFound`] if it was used, is over, or never was. Also for another app,
    /// which leaves it as it is: that app learns nothing, and cannot spend it.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "called by the route for decisions, which comes next"
        )
    )]
    pub(crate) fn take(&self, id: &Id, app: &Id, now: i64) -> Result<Challenge, ApproverError> {
        let mut kept = self.at(now)?;
        let place = kept
            .iter()
            .position(|(kept, challenge)| kept == id && challenge.chosen.app == *app)
            .ok_or(ApproverError::NotFound)?;
        Ok(kept.remove(place).1)
    }
}

#[cfg(test)]
mod tests;
