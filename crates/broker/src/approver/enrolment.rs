//! Enrolling an approver device, up to the owner's passkey. In memory only, and for 10 minutes.
//!
//! A trusted app carries the messages, and may change them. So both sides show or check a code
//! over what each of them has: the approver device's key, the broker's receipt key and a nonce of
//! each. The device commits to its key and nonce before it learns the broker's, and the broker
//! gives its own only for a commitment that it keeps, so that neither side, nor whoever is
//! between them, can look for values that give the code it wants. The owner types the code that
//! the device shows. What was changed on the way gives the broker another code, and then nothing
//! is found.
//!
//! The one way left is luck, at one in 2^40 for each enrolment that is started. An enrolment
//! that ended keeps its place until its time is over, so only [`MAX_ENROLMENTS`] can be tried
//! in 10 minutes.

use std::collections::HashMap;
use std::mem;
use std::sync::{Mutex, MutexGuard};

use subtle::ConstantTimeEq as _;
use warden_broker_proto::approver::{CheckCode, DeviceKey, commitment};
use warden_broker_proto::{AppName, Id, is_hidden_char};

use super::device_key::CheckedDeviceKey;

/// How long an enrolment can take, from its start to the owner's passkey, in seconds.
pub(crate) const ENROLMENT_SECS: i64 = 600;

/// Enrolments at once, over all apps, those that ended early included.
const MAX_ENROLMENTS: usize = 4;

/// Codes that belong to no enrolment, typed in [`ENROLMENT_SECS`], before no other is looked at.
const MAX_WRONG_CODES: usize = 5;

/// Longest label, in characters.
const LABEL_MAX: usize = 64;

/// Why an enrolment does not go on, as its app is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EnrolmentError {
    /// There is no place for another.
    #[error("too many enrolments at once; try again in 10 minutes")]
    Busy,
    /// Never started by this app, over, or ended.
    #[error("no such enrolment; start again")]
    NotFound,
    /// The key was revealed already.
    #[error("the key of this enrolment was revealed already")]
    NotPending,
    /// The key or nonce is not what the approver device committed to, or the key is none.
    #[error("the key does not match its commitment, so the enrolment ended; start again")]
    Mismatch,
    /// Randomness or the lock is unusable.
    #[error("internal error: {0}")]
    Internal(&'static str),
}

/// Why a typed code leads to no enrolment, as the owner is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CodeError {
    /// No enrolment has it.
    #[error(
        "no waiting phone has this code. Check that you typed it right. If you started more than 10 \
         minutes ago, or warden restarted since, start again on the phone. Otherwise the app may \
         have changed something: do not enroll this phone"
    )]
    Unknown,
    /// More than one enrolment had it, and none is left.
    #[error("two phones had this code, so both were refused; start again on the phone")]
    Ambiguous,
    /// Too many wrong codes.
    #[error("too many wrong codes; try again in 10 minutes")]
    TooMany,
    /// The lock is unusable.
    #[error("internal error: {0}")]
    Internal(&'static str),
}

/// What the passkey confirms: this key, of this enrolment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceBinding {
    /// The enrolment, whose ID the approver device gets.
    pub(crate) enrolment: Id,
    /// The key that the owner's code covered.
    pub(crate) key: CheckedDeviceKey,
}

/// An enrolment that waits for the owner, with what its page says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Waiting {
    /// What to confirm.
    pub(crate) binding: DeviceBinding,
    /// What the app calls the approver device.
    pub(crate) label: String,
    /// The app that carries the enrolment.
    pub(crate) app_id: Id,
    /// Its name.
    pub(crate) app: AppName,
}

/// What the broker answers to a commitment.
pub(crate) struct Started {
    /// The enrolment.
    pub(crate) id: Id,
    /// The broker's nonce.
    pub(crate) broker_nonce: [u8; 32],
    /// When it is over, unix seconds.
    pub(crate) expires_at: i64,
}

/// How far an enrolment is that the owner has not confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Progress {
    /// The broker waits for the key.
    Committed,
    /// The broker waits for the owner, or stores what the owner confirmed.
    Waiting,
}

enum State {
    Committed {
        commitment: [u8; 32],
        broker_nonce: [u8; 32],
    },
    Revealed {
        key: CheckedDeviceKey,
        code: CheckCode,
    },
    /// The owner confirmed it, and it is being stored. No code leads to it, and nothing but the
    /// [`Storing`] that stands for it ends it, not even its time.
    Storing {
        key: CheckedDeviceKey,
        code: CheckCode,
    },
    /// It keeps its place, and is as good as unknown.
    Ended,
}

struct Enrolment {
    app_id: Id,
    app: AppName,
    label: String,
    expires_at: i64,
    state: State,
}

impl Enrolment {
    /// What waits for the owner, if the key was revealed and is not being stored.
    fn waiting(&self, id: &Id) -> Option<Waiting> {
        let State::Revealed { key, .. } = &self.state else {
            return None;
        };
        Some(Waiting {
            binding: DeviceBinding {
                enrolment: id.clone(),
                key: key.clone(),
            },
            label: self.label.clone(),
            app_id: self.app_id.clone(),
            app: self.app.clone(),
        })
    }

    /// Whether its code is `typed`. How long this takes does not say how much of it is right.
    fn has_code(&self, typed: &str) -> bool {
        match &self.state {
            State::Revealed { code, .. } => {
                bool::from(code.to_string().as_bytes().ct_eq(typed.as_bytes()))
            }
            State::Committed { .. } | State::Storing { .. } | State::Ended => false,
        }
    }
}

#[derive(Default)]
struct Table {
    enrolments: HashMap<Id, Enrolment>,
    /// When each wrong code was typed.
    wrong_codes: Vec<i64>,
    /// The broker's nonce for every enrolment, in place of a random one.
    #[cfg(feature = "testkit")]
    fixed_nonce: Option<[u8; 32]>,
}

impl Table {
    fn forget_old(&mut self, now: i64) {
        self.enrolments.retain(|_, enrolment| {
            enrolment.expires_at > now || matches!(enrolment.state, State::Storing { .. })
        });
        self.wrong_codes
            .retain(|typed_at| typed_at.saturating_add(ENROLMENT_SECS) > now);
    }
}

/// The enrolments under way.
#[derive(Default)]
pub(crate) struct Enrolments(Mutex<Table>);

impl std::fmt::Debug for Enrolments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enrolments").finish_non_exhaustive()
    }
}

/// `label` as it is kept and shown, or `None` if it is empty, too long, or has a character that
/// the owner would not see.
pub(crate) fn label_shown(label: &str) -> Option<String> {
    let label = label.trim();
    let length = label.chars().count();
    ((1..=LABEL_MAX).contains(&length) && !label.chars().any(is_hidden_char))
        .then(|| label.to_owned())
}

impl Enrolments {
    /// The table at `now`, or `None` if a panic left it unusable.
    fn at(&self, now: i64) -> Option<MutexGuard<'_, Table>> {
        let mut table = self.0.lock().ok()?;
        table.forget_old(now);
        Some(table)
    }

    fn table(&self, now: i64) -> Result<MutexGuard<'_, Table>, EnrolmentError> {
        self.at(now)
            .ok_or(EnrolmentError::Internal("enrolment table lock poisoned"))
    }

    /// Keep `commitment` for the approver device that the app `app` with the ID `app_id` calls
    /// `label`, and only then give a nonce.
    pub(crate) fn start(
        &self,
        (app_id, app): (&Id, &AppName),
        label: String,
        commitment: [u8; 32],
        now: i64,
    ) -> Result<Started, EnrolmentError> {
        let mut table = self.table(now)?;
        if table.enrolments.len() >= MAX_ENROLMENTS {
            return Err(EnrolmentError::Busy);
        }
        let mut broker_nonce = [0; 32];
        getrandom::fill(&mut broker_nonce)
            .map_err(|_| EnrolmentError::Internal("OS random number generator unavailable"))?;
        #[cfg(feature = "testkit")]
        let broker_nonce = table.fixed_nonce.unwrap_or(broker_nonce);
        let id = Id::random();
        let expires_at = now.saturating_add(ENROLMENT_SECS);
        table.enrolments.insert(
            id.clone(),
            Enrolment {
                app_id: app_id.clone(),
                app: app.clone(),
                label,
                expires_at,
                state: State::Committed {
                    commitment,
                    broker_nonce,
                },
            },
        );
        Ok(Started {
            id,
            broker_nonce,
            expires_at,
        })
    }

    /// Take the key and the nonce that the enrolment `id` of the app `app_id` committed to, once.
    /// Any others end it. `receipt_key` is the public key that the app was given.
    pub(crate) fn reveal(
        &self,
        (id, app_id): (&Id, &Id),
        key: DeviceKey,
        device_nonce: &[u8; 32],
        receipt_key: &[u8; 32],
        now: i64,
    ) -> Result<(), EnrolmentError> {
        let mut table = self.table(now)?;
        let enrolment = table
            .enrolments
            .get_mut(id)
            .filter(|enrolment| enrolment.app_id == *app_id)
            .ok_or(EnrolmentError::NotFound)?;
        let (committed, broker_nonce) = match &enrolment.state {
            State::Committed {
                commitment,
                broker_nonce,
            } => (*commitment, *broker_nonce),
            State::Revealed { .. } | State::Storing { .. } => {
                return Err(EnrolmentError::NotPending);
            }
            State::Ended => return Err(EnrolmentError::NotFound),
        };
        // Kept only if all of it holds.
        enrolment.state = State::Ended;
        if commitment(&key, device_nonce) != committed {
            return Err(EnrolmentError::Mismatch);
        }
        let code = CheckCode::compute(&key, receipt_key, device_nonce, &broker_nonce);
        let key = CheckedDeviceKey::try_from(key).map_err(|_| EnrolmentError::Mismatch)?;
        enrolment.state = State::Revealed { key, code };
        Ok(())
    }

    /// How far the enrolment `id` of the app `app_id` is.
    pub(crate) fn progress(
        &self,
        (id, app_id): (&Id, &Id),
        now: i64,
    ) -> Result<Progress, EnrolmentError> {
        let table = self.table(now)?;
        let own = table.enrolments.get(id).filter(|e| e.app_id == *app_id);
        match own.map(|enrolment| &enrolment.state) {
            Some(State::Committed { .. }) => Ok(Progress::Committed),
            Some(State::Revealed { .. } | State::Storing { .. }) => Ok(Progress::Waiting),
            Some(State::Ended) | None => Err(EnrolmentError::NotFound),
        }
    }

    /// The enrolment whose code is `typed`. If several have it, which no chance explains, all of
    /// them end.
    pub(crate) fn with_code(&self, typed: &CheckCode, now: i64) -> Result<Waiting, CodeError> {
        let mut table = self
            .at(now)
            .ok_or(CodeError::Internal("enrolment table lock poisoned"))?;
        if table.wrong_codes.len() >= MAX_WRONG_CODES {
            return Err(CodeError::TooMany);
        }
        let typed = typed.to_string();
        let mut found: Vec<Waiting> = table
            .enrolments
            .iter()
            .filter(|(_, enrolment)| enrolment.has_code(&typed))
            .filter_map(|(id, enrolment)| enrolment.waiting(id))
            .collect();
        match (found.pop(), found.is_empty()) {
            (Some(only), true) => Ok(only),
            (Some(_), false) => {
                for enrolment in table.enrolments.values_mut() {
                    if enrolment.has_code(&typed) {
                        enrolment.state = State::Ended;
                    }
                }
                Err(CodeError::Ambiguous)
            }
            (None, _) => {
                table.wrong_codes.push(now);
                Err(CodeError::Unknown)
            }
        }
    }

    /// The enrolment of `binding`, if it still waits, with the same key.
    pub(crate) fn still_waiting(&self, binding: &DeviceBinding, now: i64) -> Option<Waiting> {
        let table = self.at(now)?;
        let id = &binding.enrolment;
        let waiting = table.enrolments.get(id)?.waiting(id)?;
        (waiting.binding == *binding).then_some(waiting)
    }

    /// Take the enrolment of `binding`, which is about to be stored, if it still waits with the
    /// same key. Until the answer is dropped, nothing else can use it or end it, and its app is
    /// told that it waits.
    pub(crate) fn consume(&self, binding: &DeviceBinding, now: i64) -> Option<Storing<'_>> {
        let mut table = self.at(now)?;
        let id = &binding.enrolment;
        let enrolment = table.enrolments.get_mut(id)?;
        if enrolment.waiting(id)?.binding != *binding {
            return None;
        }
        let State::Revealed { key, code } = mem::replace(&mut enrolment.state, State::Ended) else {
            return None;
        };
        enrolment.state = State::Storing { key, code };
        Some(Storing {
            enrolments: self,
            id: id.clone(),
            after: After::Ended,
        })
    }

    /// The enrolment `id` cannot go on. One that is being stored does: its transaction checks
    /// for itself whether it can.
    pub(crate) fn end(&self, id: &Id, now: i64) {
        if let Some(mut table) = self.at(now)
            && let Some(enrolment) = table.enrolments.get_mut(id)
            && !matches!(enrolment.state, State::Storing { .. })
        {
            enrolment.state = State::Ended;
        }
    }

    /// Give `nonce` to every enrolment from now on, so that a test can make two with one code.
    #[cfg(feature = "testkit")]
    pub(crate) fn fix_nonce(&self, nonce: [u8; 32]) {
        if let Ok(mut table) = self.0.lock() {
            table.fixed_nonce = Some(nonce);
        }
    }
}

/// What becomes of an enrolment that was being stored.
#[derive(Clone, Copy)]
enum After {
    /// It is stored, so it gives up its place: it took the owner's passkey.
    Stored,
    /// It waits for the owner again, until the time that it had.
    Waiting,
    /// It is over, and keeps its place.
    Ended,
}

/// An enrolment that is being stored. Dropping this ends it, unless it was said to be
/// [`stored`](Self::stored) or [`not stored`](Self::not_stored).
#[must_use]
pub(crate) struct Storing<'a> {
    enrolments: &'a Enrolments,
    id: Id,
    after: After,
}

impl Storing<'_> {
    /// It is stored, which whoever looks it up can see from now on.
    pub(crate) fn stored(mut self) {
        self.after = After::Stored;
    }

    /// It is certain that it was not stored and never will be by this try, so the owner can type
    /// its code again.
    pub(crate) fn not_stored(mut self) {
        self.after = After::Waiting;
    }
}

impl Drop for Storing<'_> {
    fn drop(&mut self) {
        let Ok(mut table) = self.enrolments.0.lock() else {
            return;
        };
        if matches!(self.after, After::Stored) {
            table.enrolments.remove(&self.id);
            return;
        }
        let Some(enrolment) = table.enrolments.get_mut(&self.id) else {
            return;
        };
        let was = mem::replace(&mut enrolment.state, State::Ended);
        if let (After::Waiting, State::Storing { key, code }) = (self.after, was) {
            enrolment.state = State::Revealed { key, code };
        }
    }
}

#[cfg(test)]
mod tests;
