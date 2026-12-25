//! Passkeys: enrollment with one-time codes, and approval ceremonies.
//!
//! webauthn-rs picks its own random challenge, so an approval is bound to
//! what the owner saw server-side: `begin` keeps the request (by token hash),
//! the chosen window and the request fingerprint next to the `WebAuthn` state,
//! keyed by a random ceremony id, for 120 s; `finish` verifies the assertion
//! against that state and hands back exactly what was stored. Ceremonies
//! live in memory only and are single use (removed on finish, success or
//! failure). User verification is required for registration and approval.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use url::Url;
use warden_broker_proto::{Fingerprint, Id, Window};
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Uuid, Webauthn,
    WebauthnBuilder, WebauthnError,
};

use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::json_fault::JsonFault;
use crate::requests::{CLOCK_WRONG, Choice, Clock, begin, note_if_not_applied, record};

/// How long a begun ceremony may be finished, in seconds.
pub const CEREMONY_TTL_SECS: i64 = 120;

/// How long an enrollment code stays valid, in seconds.
pub const ENROLLMENT_TTL_SECS: i64 = 600;

/// Characters in an enrollment code.
const CODE_LEN: usize = 12;

/// RFC 4648 base32 alphabet; 32 symbols, so `byte % 32` is uniform.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Longest passkey label, in characters.
const LABEL_MAX: usize = 64;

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

/// `WebAuthn` user handle of the owner. There is exactly one user, so it is a
/// constant; it identifies nothing beyond "the warden owner".
const OWNER_HANDLE: Uuid = Uuid::from_bytes(*b"warden-owner-key");

/// Why a passkey operation failed. Messages are safe to show the owner.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PasskeyError {
    /// The enrollment code is unknown, expired or already used.
    #[error("enrollment code is invalid, expired or already used")]
    BadCode,
    /// The label is empty, too long or has control characters.
    #[error("label must be 1 to 64 characters without control characters")]
    BadLabel,
    /// The ceremony is unknown (finished, expired or lost in a restart).
    #[error("this passkey prompt expired; tap again")]
    CeremonyExpired,
    /// The ceremony id belongs to the other kind of ceremony.
    #[error("this ceremony is not of the expected kind")]
    WrongCeremony,
    /// No passkey is enrolled, so nothing can approve.
    #[error("no passkey is enrolled; run `warden-server enroll` on the server")]
    NoPasskeys,
    /// The authenticator's response did not verify.
    #[error("passkey verification failed")]
    Verification(#[source] WebauthnError),
    /// The authenticator's signature counter did not increase: a possible
    /// cloned authenticator. Deliberately says no more than this.
    #[error("passkey refused: its signature counter went backwards")]
    CounterRegressed,
    /// The assertion was made with a credential that is not enrolled (any
    /// more).
    #[error("passkey verification failed: credential not enrolled")]
    UnknownCredential,
    /// This authenticator is already enrolled.
    #[error("this passkey is already enrolled")]
    AlreadyEnrolled,
    /// No such passkey.
    #[error("no such passkey")]
    NotFound,
    /// Too many ceremonies are in progress.
    #[error("too many passkey prompts in progress; try again in a minute")]
    Busy,
    /// The clock is unusable, so nothing can be given an end.
    #[error("{}", CLOCK_WRONG)]
    ClockWrong,
    /// The public URL cannot serve as a `WebAuthn` relying party.
    #[error("WebAuthn configuration rejected: {0}")]
    Config(#[source] WebauthnError),
    /// The database failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// The audit log could not record the change.
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// A stored credential could not be encoded or decoded.
    #[error(
        "stored passkey unreadable (id {}): {fault}",
        passkey.as_ref().map_or("unknown", Id::as_str)
    )]
    Encoding {
        /// Which passkey, for one read back from a row that names it.
        passkey: Option<Id>,
        /// What the parser may say.
        fault: JsonFault,
    },
    /// A local resource (randomness, a lock) is unusable.
    #[error("internal error: {0}")]
    Internal(&'static str),
}

impl From<serde_json::Error> for PasskeyError {
    fn from(e: serde_json::Error) -> Self {
        Self::Encoding {
            passkey: None,
            fault: JsonFault::from(&e),
        }
    }
}

/// The credential stored as `text` for the passkey `id`. An id that is damaged too is
/// not repeated.
fn read_credential(id: &str, text: &str) -> Result<Passkey, PasskeyError> {
    serde_json::from_str(text).map_err(|e| PasskeyError::Encoding {
        passkey: id.parse().ok(),
        fault: JsonFault::from(&e),
    })
}

/// What an approval ceremony is bound to, fixed when it begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalBinding {
    /// The request.
    pub request_id: Id,
    /// SHA-256 (hex) of the approval token the ceremony began on.
    pub token_hash: String,
    /// The window the owner chose.
    pub window: Window,
    /// Fingerprint of the request the owner was shown.
    pub fingerprint: Fingerprint,
    /// [`crate::requests::Destination::digest`] of the destination
    /// the owner was shown.
    pub destination_digest: String,
    /// What the owner kept of the request; `None` for all of it. `finish` works the
    /// access out from this again, and takes nothing about it from the browser.
    pub choice: Option<Choice>,
    /// When the request expires, Unix seconds.
    pub request_expires_at: i64,
}

/// An approval ceremony taken out for finishing (it cannot be finished
/// again): what `begin` bound it to, not yet verified.
pub struct ApprovalCeremony {
    binding: ApprovalBinding,
    state: PasskeyAuthentication,
}

impl ApprovalCeremony {
    /// What the ceremony was bound to when it began.
    #[must_use]
    pub fn binding(&self) -> &ApprovalBinding {
        &self.binding
    }
}

/// A stored passkey, as listed to the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyInfo {
    /// Passkey id.
    pub id: String,
    /// Owner-chosen label.
    pub label: String,
    /// Enrollment time, Unix seconds.
    pub created_at: i64,
}

enum Ceremony {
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
    ProxyOperation {
        digest: warden_broker_proto::operation::Digest,
        state: PasskeyAuthentication,
    },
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

    fn is_approval_of(&self, request: &Id) -> bool {
        matches!(&self.ceremony, Ceremony::Approval { binding, .. } if binding.request_id == *request)
    }
}

/// Passkey enrollment and approval ceremonies.
pub struct Passkeys {
    webauthn: Webauthn,
    pool: PgPool,
    audit: Arc<AuditLog>,
    clock: Arc<dyn Clock>,
    ceremonies: Mutex<HashMap<Id, Pending>>,
    begun: AtomicU64,
}

impl Passkeys {
    /// The service for relying party `public_url` (its host is the RP id,
    /// its origin the only accepted origin).
    ///
    /// # Errors
    /// [`PasskeyError::Config`] if `public_url` has no domain or is otherwise
    /// unusable as a relying party.
    pub fn new(
        pool: PgPool,
        audit: Arc<AuditLog>,
        public_url: &Url,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, PasskeyError> {
        let rp_id = public_url
            .domain()
            .ok_or(PasskeyError::Config(WebauthnError::Configuration))?;
        let origin = Url::parse(&public_url.origin().ascii_serialization())
            .map_err(|_| PasskeyError::Config(WebauthnError::Configuration))?;
        let ttl = Duration::from_secs(CEREMONY_TTL_SECS.unsigned_abs());
        let webauthn = WebauthnBuilder::new(rp_id, &origin)
            .and_then(|b| b.rp_name("warden").timeout(ttl).build())
            .map_err(PasskeyError::Config)?;
        Ok(Self {
            webauthn,
            pool,
            audit,
            clock,
            ceremonies: Mutex::new(HashMap::new()),
            begun: AtomicU64::new(0),
        })
    }

    /// Now, for whatever is kept until some time after it. Dated by an unusable clock,
    /// it would outlive the repair.
    fn usable_now(&self) -> Result<i64, PasskeyError> {
        self.clock.usable_now().ok_or(PasskeyError::ClockWrong)
    }

    /// Create a one-time enrollment code valid for 600 s: 12
    /// base32 characters, stored only as a SHA-256 hash. The code exists
    /// only if its creation was audited.
    ///
    /// # Errors
    /// [`PasskeyError::ClockWrong`]; randomness, storage or audit failures.
    pub async fn create_enrollment_code(&self) -> Result<String, PasskeyError> {
        let now = self.usable_now()?;
        let mut bytes = [0_u8; CODE_LEN];
        getrandom::fill(&mut bytes)
            .map_err(|_| PasskeyError::Internal("OS random number generator unavailable"))?;
        let code: String = bytes
            .iter()
            .map(|b| char::from(BASE32[usize::from(b % 32)]))
            .collect();
        let expires_at = now + ENROLLMENT_TTL_SECS;
        let transition = "creation of an enrollment code";
        let created = AuditEvent::EnrollmentCodeCreated { expires_at };
        record(&self.audit, vec![created], transition).await?;
        let applied: Result<(), PasskeyError> = async {
            let mut tx = begin(&self.pool).await?;
            sqlx::query("DELETE FROM enrollment_codes WHERE expires_at <= $1")
                .bind(now)
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO enrollment_codes (code_hash, expires_at) VALUES ($1, $2)")
                .bind(code_hash(&code))
                .bind(expires_at)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(())
        }
        .await;
        note_if_not_applied(&self.audit, &applied, transition).await;
        applied?;
        Ok(code)
    }

    /// Spend enrollment `code` and start registering a passkey named `label`. The
    /// code is spent only once the ceremony is ready, so an error here leaves it
    /// usable. A client that disconnects while the change commits, or before it has
    /// the answer, can still have spent it.
    ///
    /// # Errors
    /// [`PasskeyError::BadLabel`], [`PasskeyError::BadCode`],
    /// [`PasskeyError::Busy`], storage failures.
    pub async fn begin_registration(
        &self,
        code: &str,
        label: &str,
    ) -> Result<(Id, CreationChallengeResponse), PasskeyError> {
        let label = valid_label(label)?;
        let exclude = self
            .stored()
            .await?
            .iter()
            .map(|(_, passkey)| passkey.cred_id().clone())
            .collect::<Vec<CredentialID>>();
        let (options, state) = self
            .webauthn
            .start_passkey_registration(OWNER_HANDLE, "warden", "warden owner", Some(exclude))
            .map_err(PasskeyError::Verification)?;
        let mut tx = begin(&self.pool).await?;
        // Read only now: another writer may have held the lock past the code's expiry.
        let now = self.usable_now()?;
        let spent = sqlx::query(
            "UPDATE enrollment_codes SET used_at = $1 \
                         WHERE code_hash = $2 AND used_at IS NULL AND expires_at > $1",
        )
        .bind(now)
        .bind(code_hash(&normalize_code(code)))
        .execute(&mut *tx)
        .await?;
        if spent.rows_affected() != 1 {
            return Err(PasskeyError::BadCode);
        }
        let id = self.insert(Ceremony::Registration { label, state }, now)?;
        if let Err(e) = tx.commit().await {
            self.lock()?.remove(&id);
            return Err(e.into());
        }
        Ok((id, options))
    }

    /// Finish registration `ceremony` with the authenticator's response,
    /// store the passkey and audit it. Returns the new passkey's id.
    ///
    /// # Errors
    /// [`PasskeyError::CeremonyExpired`], [`PasskeyError::WrongCeremony`],
    /// [`PasskeyError::Verification`], [`PasskeyError::AlreadyEnrolled`],
    /// storage or audit failures.
    pub async fn finish_registration(
        &self,
        ceremony: &Id,
        cred: &RegisterPublicKeyCredential,
    ) -> Result<String, PasskeyError> {
        let Ceremony::Registration { label, state } = self.take(ceremony)? else {
            return Err(PasskeyError::WrongCeremony);
        };
        let passkey = self
            .webauthn
            .finish_passkey_registration(cred, &state)
            .map_err(PasskeyError::Verification)?;
        let id = Id::random().to_string();
        // Checked here so a refusal writes nothing, and again where it is stored.
        if self
            .stored()
            .await?
            .iter()
            .any(|(_, stored)| stored.cred_id() == passkey.cred_id())
        {
            return Err(PasskeyError::AlreadyEnrolled);
        }
        let credential = serde_json::to_string(&passkey)?;
        let transition = format!("enrollment of passkey {id}");
        let enrolled = AuditEvent::PasskeyEnrolled {
            passkey_id: id.clone(),
        };
        record(&self.audit, vec![enrolled], &transition).await?;
        let applied: Result<(), PasskeyError> = async {
            let mut tx = begin(&self.pool).await?;
            let existing = sqlx::query("SELECT id, credential FROM passkeys")
                .fetch_all(&mut *tx)
                .await?;
            for row in &existing {
                let stored = read_credential(row.try_get("id")?, row.try_get("credential")?)?;
                if stored.cred_id() == passkey.cred_id() {
                    return Err(PasskeyError::AlreadyEnrolled);
                }
            }
            // The counter column mirrors the one inside the credential from the
            // start (normally 0 at registration).
            sqlx::query(
                "INSERT INTO passkeys (id, label, credential, created_at, counter) \
                                 VALUES ($1, $2, $3, $4, COALESCE(json_extract($3, '$.cred.counter')::bigint, 0))",
            )
            .bind(&id)
            .bind(&label)
            .bind(&credential)
            .bind(self.clock.now())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(())
        }
        .await;
        note_if_not_applied(&self.audit, &applied, &transition).await;
        applied?;
        Ok(id)
    }

    /// Start an approval ceremony bound to `binding`, dropping the oldest one of the
    /// same request if it already has as many as a request may keep.
    ///
    /// # Errors
    /// [`PasskeyError::NoPasskeys`], [`PasskeyError::Busy`], storage failures.
    pub async fn begin_approval(
        &self,
        binding: ApprovalBinding,
    ) -> Result<(Id, RequestChallengeResponse), PasskeyError> {
        self.begin_authentication(|state| Ceremony::Approval { binding, state })
            .await
    }

    pub(crate) async fn begin_operation(
        &self,
        digest: warden_broker_proto::operation::Digest,
    ) -> Result<(Id, RequestChallengeResponse), PasskeyError> {
        self.begin_authentication(|state| Ceremony::ProxyOperation { digest, state })
            .await
    }

    pub(crate) async fn finish_operation(
        &self,
        id: &Id,
        expected: &warden_broker_proto::operation::Digest,
        credential: &PublicKeyCredential,
    ) -> Result<String, PasskeyError> {
        let Ceremony::ProxyOperation { digest, state } = self.take(id)? else {
            return Err(PasskeyError::WrongCeremony);
        };
        if digest != *expected {
            return Err(PasskeyError::WrongCeremony);
        }
        self.finish_authentication(state, credential).await
    }

    pub(super) async fn begin_automatic_rule(
        &self,
        digest: String,
    ) -> Result<(Id, RequestChallengeResponse), PasskeyError> {
        self.begin_authentication(|state| Ceremony::AutomaticRule { digest, state })
            .await
    }

    async fn begin_authentication(
        &self,
        ceremony: impl FnOnce(PasskeyAuthentication) -> Ceremony,
    ) -> Result<(Id, RequestChallengeResponse), PasskeyError> {
        let now = self.usable_now()?;
        let passkeys: Vec<Passkey> = self.stored().await?.into_iter().map(|(_, p)| p).collect();
        if passkeys.is_empty() {
            return Err(PasskeyError::NoPasskeys);
        }
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(PasskeyError::Verification)?;
        let id = self.insert(ceremony(state), now)?;
        Ok((id, options))
    }

    /// Drop every approval ceremony of `request`: its approval link was replaced,
    /// so none of them can finish.
    ///
    /// # Errors
    /// [`PasskeyError::Internal`] if the ceremony table is unusable.
    pub fn forget_request(&self, request: &Id) -> Result<(), PasskeyError> {
        self.lock()?.retain(|_, p| !p.is_approval_of(request));
        Ok(())
    }

    /// Take approval `ceremony` out for finishing, so that its binding can be
    /// checked before the assertion is: a ceremony is used up by this call,
    /// whatever follows.
    ///
    /// # Errors
    /// [`PasskeyError::CeremonyExpired`], [`PasskeyError::WrongCeremony`],
    /// [`PasskeyError::Internal`] if the ceremony table is unusable.
    pub fn take_approval(&self, ceremony: &Id) -> Result<ApprovalCeremony, PasskeyError> {
        match self.take(ceremony)? {
            Ceremony::Approval { binding, state } => Ok(ApprovalCeremony { binding, state }),
            _ => Err(PasskeyError::WrongCeremony),
        }
    }

    /// Verify the assertion for approval `ceremony` and return the id of the
    /// passkey that signed it. The passkey's stored counter is raised, never
    /// lowered: an assertion whose counter is not above it (the counter seen
    /// at `begin`, or the one stored when finishing) is refused and audited.
    ///
    /// # Errors
    /// [`PasskeyError::Verification`], [`PasskeyError::UnknownCredential`],
    /// [`PasskeyError::CounterRegressed`], storage failures.
    pub async fn finish_approval(
        &self,
        ceremony: ApprovalCeremony,
        cred: &PublicKeyCredential,
    ) -> Result<String, PasskeyError> {
        let ApprovalCeremony { state, .. } = ceremony;
        self.finish_authentication(state, cred).await
    }

    pub(super) async fn finish_automatic_rule(
        &self,
        id: &Id,
        expected_digest: &str,
        cred: &PublicKeyCredential,
    ) -> Result<String, PasskeyError> {
        let Ceremony::AutomaticRule { digest, state } = self.take(id)? else {
            return Err(PasskeyError::WrongCeremony);
        };
        if digest != expected_digest {
            return Err(PasskeyError::WrongCeremony);
        }
        self.finish_authentication(state, cred).await
    }

    async fn finish_authentication(
        &self,
        state: PasskeyAuthentication,
        cred: &PublicKeyCredential,
    ) -> Result<String, PasskeyError> {
        let result = match self.webauthn.finish_passkey_authentication(cred, &state) {
            Ok(result) => result,
            // webauthn-rs checks the counter against the snapshot taken at
            // `begin` (after verifying the signature): a counter at or below
            // it is the same possible clone as a regression against the
            // stored counter, and is refused and audited the same way.
            Err(WebauthnError::CredentialPossibleCompromise) => {
                let passkey_id = self
                    .stored()
                    .await?
                    .into_iter()
                    .find(|(_, passkey)| passkey.cred_id() == &cred.raw_id)
                    .map(|(id, _)| id)
                    .ok_or(PasskeyError::UnknownCredential)?;
                return Err(self.counter_regressed(&passkey_id).await);
            }
            Err(error) => return Err(PasskeyError::Verification(error)),
        };
        // Required by the ceremony's policy already; checked again here
        // because approval must never rest on presence alone.
        if !result.user_verified() {
            return Err(PasskeyError::Verification(WebauthnError::UserNotVerified));
        }
        let (passkey_id, mut passkey) = self
            .stored()
            .await?
            .into_iter()
            .find(|(_, passkey)| passkey.cred_id() == result.cred_id())
            .ok_or(PasskeyError::UnknownCredential)?;
        // Backup flags may change without the counter moving; the counter
        // itself is guarded in `store_counter`, not by this in-memory copy.
        passkey.update_credential(&result);
        self.store_counter(
            &passkey_id,
            &serde_json::to_string(&passkey)?,
            result.counter(),
        )
        .await?;
        Ok(passkey_id)
    }

    /// Store `credential` and `counter` for passkey `passkey_id` only if
    /// `counter` is above the stored one (or both are 0, as for passkeys that
    /// never count), in one statement so that concurrent approvals cannot
    /// lower it. Any other counter is a possible cloned authenticator:
    /// audited, nothing stored, and the approval must not proceed.
    ///
    /// # Errors
    /// [`PasskeyError::CounterRegressed`], [`PasskeyError::UnknownCredential`]
    /// if the passkey was removed meanwhile, storage and audit failures.
    async fn store_counter(
        &self,
        passkey_id: &str,
        credential: &str,
        counter: u32,
    ) -> Result<(), PasskeyError> {
        let counter = i64::from(counter);
        let stored = sqlx::query(
            "UPDATE passkeys SET credential = $1, counter = $2 \
                         WHERE id = $3 AND (counter < $2 OR (counter = 0 AND $2 = 0))",
        )
        .bind(credential)
        .bind(counter)
        .bind(passkey_id)
        .execute(&self.pool)
        .await?;
        if stored.rows_affected() == 1 {
            return Ok(());
        }
        let exists = sqlx::query("SELECT 1 FROM passkeys WHERE id = $1")
            .bind(passkey_id)
            .fetch_optional(&self.pool)
            .await?
            .is_some();
        if !exists {
            return Err(PasskeyError::UnknownCredential);
        }
        Err(self.counter_regressed(passkey_id).await)
    }

    /// Audit that passkey `passkey_id` signed with a counter that went
    /// backwards, and return the error that refuses the approval
    /// ([`PasskeyError::CounterRegressed`], or the audit failure).
    async fn counter_regressed(&self, passkey_id: &str) -> PasskeyError {
        match self
            .audit
            .append(AuditEvent::PasskeyCounterRegressed {
                passkey_id: passkey_id.to_owned(),
            })
            .await
        {
            Ok(()) => PasskeyError::CounterRegressed,
            Err(error) => PasskeyError::Audit(error),
        }
    }

    /// Every enrolled passkey with its id.
    async fn stored(&self) -> Result<Vec<(String, Passkey)>, PasskeyError> {
        sqlx::query("SELECT id, credential FROM passkeys ORDER BY created_at, id")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                let passkey = read_credential(&id, row.try_get("credential")?)?;
                Ok((id, passkey))
            })
            .collect()
    }

    fn lock(&self) -> Result<MutexGuard<'_, HashMap<Id, Pending>>, PasskeyError> {
        self.ceremonies
            .lock()
            .map_err(|_| PasskeyError::Internal("ceremony table lock poisoned"))
    }

    /// Drop expired ceremonies and keep `ceremony`, if there is room for one of its kind.
    fn insert(&self, ceremony: Ceremony, now: i64) -> Result<Id, PasskeyError> {
        let mut map = self.lock()?;
        map.retain(|_, p| p.expires_at > now);
        match &ceremony {
            Ceremony::Registration { .. } => {
                if registrations(&map) >= MAX_REGISTRATION_CEREMONIES {
                    return Err(PasskeyError::Busy);
                }
            }
            Ceremony::Approval { binding, .. } => {
                make_room_for_approval(&mut map, &binding.request_id);
                if map.len() - registrations(&map) >= MAX_APPROVAL_CEREMONIES {
                    return Err(PasskeyError::Busy);
                }
            }
            Ceremony::AutomaticRule { .. } | Ceremony::ProxyOperation { .. } => {
                if map.len() - registrations(&map) >= MAX_APPROVAL_CEREMONIES {
                    return Err(PasskeyError::Busy);
                }
            }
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

    /// Remove ceremony `id` (it is single use) and return it if still live.
    fn take(&self, id: &Id) -> Result<Ceremony, PasskeyError> {
        let pending = self
            .lock()?
            .remove(id)
            .ok_or(PasskeyError::CeremonyExpired)?;
        if pending.expires_at <= self.clock.now() {
            return Err(PasskeyError::CeremonyExpired);
        }
        Ok(pending.ceremony)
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

/// Every enrolled passkey, oldest first.
///
/// # Errors
/// Storage failures.
pub async fn list(pool: &PgPool) -> Result<Vec<PasskeyInfo>, PasskeyError> {
    sqlx::query("SELECT id, label, created_at FROM passkeys ORDER BY created_at, id")
        .fetch_all(pool)
        .await?
        .iter()
        .map(|row| {
            Ok(PasskeyInfo {
                id: row.try_get("id")?,
                label: row.try_get("label")?,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect()
}

/// Remove passkey `id` and audit it.
///
/// # Errors
/// [`PasskeyError::NotFound`], storage or audit failures.
pub async fn remove(pool: &PgPool, audit: &AuditLog, id: &str) -> Result<(), PasskeyError> {
    let exists = sqlx::query("SELECT 1 FROM passkeys WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    if exists.is_none() {
        return Err(PasskeyError::NotFound);
    }
    let transition = format!("removal of passkey {id}");
    let removed = AuditEvent::PasskeyRemoved {
        passkey_id: id.to_owned(),
    };
    record(audit, vec![removed], &transition).await?;
    let applied: Result<(), PasskeyError> = async {
        let mut tx = begin(pool).await?;
        let deleted = sqlx::query("DELETE FROM passkeys WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if deleted.rows_affected() == 0 {
            return Err(PasskeyError::NotFound);
        }
        tx.commit().await?;
        Ok(())
    }
    .await;
    note_if_not_applied(audit, &applied, &transition).await;
    applied
}

/// Codes are compared case-insensitively, ignoring spaces and dashes.
fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn code_hash(code: &str) -> String {
    hex::encode(Sha256::digest(code.as_bytes()))
}

fn valid_label(label: &str) -> Result<String, PasskeyError> {
    let label = label.trim();
    let length = label.chars().count();
    if length == 0 || length > LABEL_MAX || label.chars().any(char::is_control) {
        return Err(PasskeyError::BadLabel);
    }
    Ok(label.to_owned())
}

#[cfg(test)]
mod tests;
