//! Storing an approver device that the owner's passkey confirmed, and removing one. Only an
//! [`Assertion`] leads to the first. Removing ends trust, so it needs no passkey, and works
//! whatever state the clock and the audit log are in.

use std::sync::Arc;

use sqlx::PgPool;
use warden_broker_proto::{AppName, AppRole, Id};

use super::revocation::{commit_ending, end_access};
use super::{
    AuditOutcome, RequestError, Requests, StoredEntries, WriteTx, begin, commit_recorded, detached,
};
use crate::approval::passkeys::Assertion;
use crate::approver::ApproverState;
use crate::approver::enrolment::{Enrolments, Waiting};
use crate::approver::store::sha256;
use crate::audit::{ApproverDeviceEnrolled, ApproverDeviceRemoved, AuditEvent, Log};
use crate::identity::is_held;
use crate::notify::Doorbell;
use crate::operation::stop_without_approver;

/// Why an enrolment is refused when it ended or its time is over.
pub(crate) const OVER: &str =
    "this enrollment is over, so nothing was enrolled; start again on the phone";

/// Why an enrolment is refused when its app is no approval screen any more.
pub(crate) const NO_ROLE: &str = "the app that sent this phone is no approval screen any more, so \
                                  nothing was enrolled; approve its role, then start again on \
                                  the phone";

/// Why an enrolment is refused when its key was enrolled before.
const KNOWN_KEY: &str = "this phone's key was enrolled before, so nothing was enrolled; start \
                         again on the phone, with a new key";

/// Whether an enrolment that failed with `e` while it was being stored can be tried again: it is
/// certain that nothing was stored, and the fault is the broker's.
const fn may_try_again(e: &RequestError) -> bool {
    match e {
        RequestError::Rejected(_) => false,
        RequestError::Audit(cause) => !cause.is_unconfirmed(),
        _ => true,
    }
}

/// The app that does something itself: it denies a request, or removes an approver device whose
/// enrolment it carried.
pub(crate) struct ActingApp {
    pub(crate) id: Id,
    pub(crate) name: AppName,
}

/// Remove the approver device `id` at `now`, in one transaction with its entry to `log` and with the
/// end of the calls of trusted apps that it approved and that were not sent. Returns the entries that
/// wait and the requests for those calls.
///
/// # Errors
/// [`RequestError::NotFound`] if there is no such approver device for `by`, or it was removed;
/// storage failures. Nothing changes then.
async fn remove_to(
    log: Log,
    pool: &PgPool,
    id: &Id,
    by: Option<&ActingApp>,
    now: i64,
) -> Result<(StoredEntries, Vec<Id>), RequestError> {
    let mut tx = begin(pool).await?;
    let removed = sqlx::query(
        "UPDATE approver_devices SET removed_at = $1
         WHERE id = $2 AND removed_at IS NULL AND ($3::text IS NULL OR app_id = $3)",
    )
    .bind(now)
    .bind(id.as_str())
    .bind(by.map(|app| app.id.as_str()))
    .execute(&mut *tx)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(RequestError::NotFound);
    }
    let mut events = vec![AuditEvent::ApproverDeviceRemoved(ApproverDeviceRemoved {
        device_id: id.clone(),
        app: by.map(|app| app.name.clone()),
    })];
    let ended = stop_without_approver(&mut tx, now).await?;
    events.extend(ended.events);
    let entries = commit_ending(&log, tx, events, now).await?;
    Ok((entries, ended.requests))
}

/// Remove the approver device `id` at `now` without the audit log: the entry waits in the
/// database, and the caller then writes it with
/// [`write_entries`](crate::requests::write_entries). A running server looks at the approver
/// device again on its next call.
///
/// # Errors
/// [`RequestError::NotFound`] if there is no such approver device, or it was removed; storage
/// failures. Nothing changes then.
pub async fn remove_approver_device(
    pool: &PgPool,
    id: &Id,
    now: i64,
) -> Result<StoredEntries, RequestError> {
    let (entries, _) = remove_to(Log::Waiting, pool, id, None, now).await?;
    Ok(entries)
}

impl Requests {
    /// Trust the approver device of `waiting`, which learned the receipt key with the fingerprint
    /// `receipt_key`. The row and the audit entry are one commit, made only if the enrolment still
    /// waits in `approver`, the passkey of `assertion` is still enrolled and the app holds its
    /// role. Then the owner is told, in the background, whoever confirmed it.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the enrolment is over, the app lost its role or the key was
    /// enrolled before, [`RequestError::PasskeyRemoved`]; storage and audit failures. Nothing is
    /// stored then, except perhaps after [`AuditError::CommitUnknown`]. The enrolment is over after
    /// that one and after [`RequestError::Rejected`], and waits for its code again after any
    /// other.
    ///
    /// [`AuditError::CommitUnknown`]: crate::audit::AuditError::CommitUnknown
    pub(crate) async fn enrol_approver_device(
        &self,
        approver: Arc<ApproverState>,
        waiting: Waiting,
        receipt_key: String,
        assertion: Assertion,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        detached(&self.background, async move {
            let _change = this.recorded_change.lock().await;
            this.enrol_now(approver.enrolments(), &waiting, &receipt_key, assertion)
                .await?;
            this.tell_owner_enrolled(&waiting);
            Ok(())
        })
        .await
    }

    /// The caller holds the lock on recorded changes.
    async fn enrol_now(
        &self,
        enrolments: &Enrolments,
        waiting: &Waiting,
        receipt_key: &str,
        assertion: Assertion,
    ) -> Result<(), RequestError> {
        let Waiting {
            binding,
            label,
            app,
            ..
        } = waiting;
        let entry = |passkey_id: &str| {
            AuditEvent::ApproverDeviceEnrolled(ApproverDeviceEnrolled {
                device_id: binding.enrolment.clone(),
                label: label.clone(),
                key_sha256: hex::encode(sha256(&binding.key)),
                app: app.clone(),
                passkey_id: passkey_id.to_owned(),
            })
        };
        let (tx, passkey, events) = assertion
            .begin_recorded(&self.audit, &self.pool, |passkey| vec![entry(passkey)])
            .await?;
        // Read only now: waiting for the write lock may have taken long, and the enrolment may
        // have ended since. Once it is taken, nothing else can end it or use it.
        let now = self.clock.now();
        let Some(storing) = enrolments.consume(binding, now) else {
            return Err(RequestError::Rejected(OVER.to_owned()));
        };
        let stored = self
            .store_device(tx, events, waiting, receipt_key, &passkey, now)
            .await;
        match &stored {
            Ok(()) => storing.stored(),
            Err(e) if may_try_again(e) => storing.not_stored(),
            Err(_) => drop(storing),
        }
        stored
    }

    /// Store the approver device of `waiting` in `tx`, and commit it with `events`.
    async fn store_device(
        &self,
        mut tx: WriteTx,
        events: Vec<AuditEvent>,
        waiting: &Waiting,
        receipt_key: &str,
        passkey_id: &str,
        now: i64,
    ) -> Result<(), RequestError> {
        let Waiting {
            binding,
            label,
            app_id,
            ..
        } = waiting;
        if !is_held(&mut *tx, app_id, AppRole::ApprovalScreen, now).await? {
            return Err(RequestError::Rejected(NO_ROLE.to_owned()));
        }
        let added = sqlx::query(
            "INSERT INTO approver_devices
                 (id, kind, label, public_key, receipt_key, app_id, passkey_id, created_at)
             VALUES ($1, 'phone', $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(binding.enrolment.as_str())
        .bind(label)
        .bind(binding.key.wire().sec1().as_slice())
        .bind(receipt_key)
        .bind(app_id.as_str())
        .bind(passkey_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if added.rows_affected() == 0 {
            return Err(RequestError::Rejected(KNOWN_KEY.to_owned()));
        }
        commit_recorded(&self.audit, tx, events).await?;
        Ok(())
    }

    fn tell_owner_enrolled(&self, waiting: &Waiting) {
        let this = self.clone();
        let (label, app) = (waiting.label.clone(), waiting.app.clone());
        self.background.spawn(async move {
            let mut url = this.public_url.clone();
            if let Ok(mut path) = url.path_segments_mut() {
                path.pop_if_empty().push("devices");
            }
            let bell = Doorbell {
                title: "warden: a new approver device".to_owned(),
                message: format!(
                    "The app {app} calls it \"{label}\". If this was not you, remove it now."
                ),
                url,
            };
            if let Err(e) = this.notifier.ring(&bell).await {
                tracing::error!(error = %e, "could not tell the owner of a new approver device");
            }
        });
    }

    /// Remove the approver device `id`, for the owner or for the app `by`. The owner is told if
    /// the entry cannot be written.
    ///
    /// # Errors
    /// Those of [`remove_approver_device`].
    pub(crate) async fn remove_approver_device(
        &self,
        id: &Id,
        by: Option<ActingApp>,
    ) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let id = id.clone();
        detached(&self.background, async move {
            let (entries, ended) = end_access(&this.audit, |log| {
                remove_to(log, &this.pool, &id, by.as_ref(), this.clock.now())
            })
            .await?;
            for request in &ended {
                this.publish_ended(request);
            }
            let outcome = this.settle_entries(&entries).await;
            if outcome == AuditOutcome::Missing {
                this.tell_owner_unaudited(format!("Removing the approver device {id}"));
            }
            Ok(outcome)
        })
        .await
    }
}
