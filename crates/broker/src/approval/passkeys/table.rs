//! The ceremonies that have begun, in memory only. Each serves once and for 120 s.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use warden_broker_proto::Id;
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration};

use super::{ApprovalBinding, CEREMONY_TTL_SECS, PasskeyError, SetBinding};
use crate::approver::enrolment::DeviceBinding;

/// Approval ceremonies one request can have at once; beginning another drops its
/// oldest. The owner needs one at a time, so a request cannot crowd out the others,
/// however often it is begun, and the newest prompt on it always works.
const MAX_CEREMONIES_PER_REQUEST: usize = 4;

/// Approval ceremonies kept at once, only to bound memory. A request that has ended
/// keeps its ceremonies until they expire, so what counts is the requests begun in the
/// last 120 s, 4 ceremonies each: with an agent's default 10 new requests per 10
/// minutes, that takes about 26 agents all spending their allowance at once.
const MAX_APPROVAL_CEREMONIES: usize = 1024;

/// Enrollment ceremonies kept at once, apart from approvals: each one spends a code
/// that only the server's command line makes.
const MAX_REGISTRATION_CEREMONIES: usize = 8;

/// What a ceremony decides, fixed when it begins.
pub(super) enum Ceremony {
    Registration {
        label: String,
        state: PasskeyRegistration,
    },
    Approval {
        binding: ApprovalBinding,
        state: PasskeyAuthentication,
    },
    AutomaticRule {
        digest: String,
        state: PasskeyAuthentication,
    },
    Set {
        binding: SetBinding,
        state: PasskeyAuthentication,
    },
    Device {
        binding: DeviceBinding,
        state: PasskeyAuthentication,
    },
}

impl Ceremony {
    /// The request, the set or the enrolment of an approver device that it decides, of which
    /// there can be several ceremonies.
    fn decided(&self) -> Option<&Id> {
        match self {
            Self::Device { binding, .. } => Some(&binding.enrolment),
            Self::Approval { binding, .. } => Some(&binding.request_id),
            Self::Set { binding, .. } => Some(&binding.set),
            Self::Registration { .. } | Self::AutomaticRule { .. } => None,
        }
    }
}

struct Pending {
    ceremony: Ceremony,
    expires_at: i64,
    /// Order of beginning: the clock has only whole seconds.
    begun: u64,
}

impl Pending {
    fn is_registration(&self) -> bool {
        matches!(self.ceremony, Ceremony::Registration { .. })
    }

    /// Whether it decides the request, or the set, with the id `decided`.
    fn is_approval_of(&self, decided: &Id) -> bool {
        self.ceremony.decided() == Some(decided)
    }
}

/// The ceremonies that have begun and are not finished.
#[derive(Default)]
pub(super) struct Ceremonies {
    pending: Mutex<HashMap<Id, Pending>>,
    begun: AtomicU64,
}

impl Ceremonies {
    fn lock(&self) -> Result<MutexGuard<'_, HashMap<Id, Pending>>, PasskeyError> {
        self.pending
            .lock()
            .map_err(|_| PasskeyError::Internal("ceremony table lock poisoned"))
    }

    /// Drop expired ceremonies and keep `ceremony`, if there is room for one of its kind.
    pub(super) fn insert(&self, ceremony: Ceremony, now: i64) -> Result<Id, PasskeyError> {
        let mut map = self.lock()?;
        map.retain(|_, p| p.expires_at > now);
        if let Some(decided) = ceremony.decided() {
            make_room_for_approval(&mut map, decided);
        }
        let full = if matches!(ceremony, Ceremony::Registration { .. }) {
            registrations(&map) >= MAX_REGISTRATION_CEREMONIES
        } else {
            map.len() - registrations(&map) >= MAX_APPROVAL_CEREMONIES
        };
        if full {
            return Err(PasskeyError::Busy);
        }
        let id = Id::random();
        map.insert(
            id.clone(),
            Pending {
                ceremony,
                expires_at: now + CEREMONY_TTL_SECS,
                begun: self.begun.fetch_add(1, Ordering::Relaxed),
            },
        );
        Ok(id)
    }

    /// Remove ceremony `id` (it is single use) and return it if it is still live at `now`.
    pub(super) fn take(&self, id: &Id, now: i64) -> Result<Ceremony, PasskeyError> {
        let pending = self
            .lock()?
            .remove(id)
            .ok_or(PasskeyError::CeremonyExpired)?;
        if pending.expires_at <= now {
            return Err(PasskeyError::CeremonyExpired);
        }
        Ok(pending.ceremony)
    }

    /// Drop ceremony `id`.
    pub(super) fn forget(&self, id: &Id) -> Result<(), PasskeyError> {
        self.lock()?.remove(id);
        Ok(())
    }

    /// Drop every ceremony that decides the request, or the set, with the id `decided`.
    pub(super) fn forget_all_of(&self, decided: &Id) -> Result<(), PasskeyError> {
        self.lock()?.retain(|_, p| !p.is_approval_of(decided));
        Ok(())
    }
}

fn registrations(map: &HashMap<Id, Pending>) -> usize {
    map.values().filter(|p| p.is_registration()).count()
}

/// Drop the oldest ceremonies of `request` until another one fits its limit.
fn make_room_for_approval(map: &mut HashMap<Id, Pending>, request: &Id) {
    let mut own: Vec<(u64, Id)> = map
        .iter()
        .filter(|(_, p)| p.is_approval_of(request))
        .map(|(id, p)| (p.begun, id.clone()))
        .collect();
    own.sort_unstable_by_key(|(begun, _)| *begun);
    let excess = (own.len() + 1).saturating_sub(MAX_CEREMONIES_PER_REQUEST);
    for (_, id) in own.into_iter().take(excess) {
        map.remove(&id);
    }
}
