//! Approving a request into a grant: what is checked before the transaction, the entries
//! that are written with it, and what it changes. The approval of one request and of several
//! of a set go through the same three steps.

use warden_broker_proto::{AgentName, GrantAccess, GrantView, Id, Window};

use super::automatic::PreparedRules;
use super::decide::same_ids;
use super::transition::detached;
use super::trimmed::{self, Checked, Extent};
use super::{
    LinkHash, RequestError, Requests, WriteTx, commit_recorded, github_extras_of, github_overlap,
    parse, release_approval, renewal,
};
use crate::approver::display::keeps_passkey;
use crate::approver::proof::{Approver, Enrolled, Proof};
use crate::audit::AuditEvent;
use crate::ssh_ca;

/// What the owner approved of one request.
pub(super) struct Approval<'a> {
    window_secs: u32,
    grant: &'a GrantView,
    replaces: &'a [Id],
    extent: &'a Extent,
}

impl<'a> Approval<'a> {
    /// `grant` for `window`, of the `extent` the owner chose, ending the GitHub token grants
    /// `replaces`, which the owner's page showed.
    ///
    /// # Errors
    /// [`RequestError::Internal`] unless the grant spans exactly the approved window.
    pub(super) fn new(
        window: Window,
        grant: &'a GrantView,
        replaces: &'a [Id],
        extent: &'a Extent,
    ) -> Result<Self, RequestError> {
        let window_secs = u32::try_from(window.secs())
            .map_err(|_| RequestError::Internal("window length out of range"))?;
        if grant.not_after.checked_sub(grant.not_before) != Some(i64::from(window_secs)) {
            return Err(RequestError::Internal(
                "grant validity does not match the window",
            ));
        }
        Ok(Self {
            window_secs,
            grant,
            replaces,
            extent,
        })
    }
}

/// An approval that was checked, and that no transaction has applied yet.
pub(super) struct Prepared<'a> {
    id: Id,
    agent: AgentName,
    /// Of the token whose link the owner decides on.
    hash: &'a str,
    window_secs: u32,
    grant: &'a GrantView,
    view: String,
    checked: Option<Checked>,
    renews: Option<&'static str>,
    /// The entries after the `approved` one, one `grant_revoked` for each of `ending` among
    /// them.
    effects: Vec<AuditEvent>,
    /// The grants that this ends.
    ending: Vec<Id>,
    rules: Option<PreparedRules<'a>>,
}

impl Prepared<'_> {
    /// Leave out the grants in `ended`, which approvals before this one in the same
    /// transaction end already, and add the others that this one ends to them.
    pub(super) fn leave_ended(&mut self, ended: &mut Vec<Id>) {
        self.effects.retain(|event| {
            !matches!(event, AuditEvent::GrantRevoked { grant_id, .. } if ended.contains(grant_id))
        });
        self.ending.retain(|grant| !ended.contains(grant));
        ended.extend(self.ending.iter().cloned());
    }

    /// The entries of this approval by passkey `passkey_id`.
    pub(super) fn entries(&self, approver: &Approver) -> Vec<AuditEvent> {
        let rules = self.rules.iter().flat_map(|rules| rules.events(approver));
        std::iter::once(self.approved_event(approver))
            .chain(self.effects.iter().cloned())
            .chain(rules)
            .collect()
    }

    /// The `approved` entry. For a GitHub token and an API grant it holds what was asked too,
    /// whether or not all of it is granted.
    fn approved_event(&self, approver: &Approver) -> AuditEvent {
        let (github, api) = match &self.checked {
            Some(Checked::Github(github)) => (Some(github), None),
            Some(Checked::Api(api)) => (None, Some(api)),
            None => (None, None),
        };
        AuditEvent::Approved {
            methods: api.map(|checked| checked.granted.clone()),
            asked_methods: api.map(|checked| checked.asked.clone()),
            id: self.id.clone(),
            grant_id: self.grant.grant_id.clone(),
            window_secs: self.window_secs,
            passkey_id: approver.passkey_id().map(str::to_owned),
            approver_device_id: approver.device_id().cloned(),
            permissions: match &self.grant.access {
                GrantAccess::GithubToken(token) => Some(token.permissions.to_string()),
                _ => None,
            },
            repository_ids: github.map(|checked| checked.granted_ids.clone()),
            asked_permissions: github.map(|checked| checked.asked_permissions.clone()),
            asked_repository_ids: github.map(|checked| checked.asked_ids.clone()),
        }
    }
}

impl Requests {
    /// Approve the pending request behind `token` with `grant`, atomically:
    /// either the request flips to approved, the grant is stored and both
    /// are audited (with `cert_issued` for a grant holding a certificate), or
    /// nothing changes and the request stays pending. A grant's certificate
    /// reaches the agent only through the stored grant, so a certificate that
    /// could not be audited never leaves the broker.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] for an unknown token;
    /// [`RequestError::AlreadyDecided`] if the request is no longer pending,
    /// has expired or its agent was revoked; [`RequestError::PasskeyRemoved`] if the
    /// passkey of `assertion` is not enrolled any more; [`RequestError::Audit`] if an
    /// entry could not be written; [`RequestError::ReplacedChanged`] if the GitHub
    /// token grants this approval ends are not exactly `replaces`, the ones the
    /// owner's page showed and the passkey was bound to, or [`RequestError::Rejected`]
    /// if the grants of another kind it ends are not the ones recorded (nothing changes
    /// then).
    pub async fn mark_approved(
        &self,
        token: &str,
        window: Window,
        grant: GrantView,
        proof: impl Into<Proof>,
        replaces: &[Id],
    ) -> Result<(), RequestError> {
        let link = LinkHash::of_token(token);
        self.mark_approved_to(&link, window, grant, proof, replaces, Extent::Whole)
            .await
    }

    /// As [`Self::mark_approved`], for the request behind `link` and the `extent` the owner
    /// approved. A GitHub token `grant` that is not exactly that much of its request is
    /// refused before anything is written.
    pub(crate) async fn mark_approved_to(
        &self,
        link: &LinkHash,
        window: Window,
        grant: GrantView,
        proof: impl Into<Proof>,
        replaces: &[Id],
        extent: Extent,
    ) -> Result<(), RequestError> {
        let (this, proof) = (self.clone(), proof.into());
        let link = link.clone();
        let replaces = replaces.to_vec();
        detached(&self.background, async move {
            this.mark_approved_now(&link, window, grant, proof, &replaces, &extent)
                .await
        })
        .await
    }

    pub(super) async fn mark_approved_now(
        &self,
        link: &LinkHash,
        window: Window,
        grant: GrantView,
        proof: impl Into<Proof>,
        replaces: &[Id],
        extent: &Extent,
    ) -> Result<(), RequestError> {
        let (hash, proof) = (link.as_str(), proof.into());
        let approval = Approval::new(window, &grant, replaces, extent)?;
        let _change = self.recorded_change.lock().await;
        // The time is read only now: another change may have held the lock for long.
        // Checked here so an approval that cannot apply writes nothing; the
        // update in the transaction checks again.
        let (id, agent) = self.approvable(hash, self.clock.now()).await?;
        proof.check_device(&id, || keeps_passkey(&grant.access))?;
        let prepared = self.prepare_approval(id, agent, hash, approval).await?;
        let (mut tx, enrolled, events) = proof
            .begin_recorded((&self.audit, &self.pool), &*self.clock, |id| {
                prepared.entries(id)
            })
            .await?;
        let ended = self.apply_approval(&mut tx, &enrolled, &prepared).await?;
        commit_recorded(&self.audit, tx, events).await?;
        self.publish_approved(ended, &prepared);
        Ok(())
    }

    /// Check `approval` of request `id` of `agent`, whose link has the token hashed as `hash`.
    /// The caller holds the lock on recorded changes, and found that the request is pending.
    ///
    /// # Errors
    /// Those of [`Self::mark_approved`].
    pub(super) async fn prepare_approval<'a>(
        &self,
        id: Id,
        agent: AgentName,
        hash: &'a str,
        approval: Approval<'a>,
    ) -> Result<Prepared<'a>, RequestError> {
        let Approval {
            window_secs,
            grant,
            replaces,
            extent,
        } = approval;
        let view = serde_json::to_string(grant)?;
        let checked = self.check_extent(&id, grant, extent).await?;
        let renews = renewal::replaced_kind(&grant.access);
        let effects = self.approval_effects(&agent, grant, renews).await?;
        let ending = ended_by(&effects);
        // What the owner saw must be what ends: the digest bound `replaces`, and a
        // grant approved since then changes the answer. Only the page of a GitHub
        // token request lists them.
        if matches!(grant.access, GrantAccess::GithubToken(_)) && !same_ids(&ending, replaces) {
            return Err(RequestError::ReplacedChanged);
        }
        Ok(Prepared {
            rules: extent.rules().map(PreparedRules::new).transpose()?,
            id,
            agent,
            hash,
            window_secs,
            grant,
            view,
            checked,
            renews,
            effects,
            ending,
        })
    }

    /// Make the changes of `prepared` in `tx`, authorised by `passkey`. Returns the requests
    /// whose grants it ended.
    ///
    /// # Errors
    /// Those of [`Self::mark_approved`]. The caller must not commit `tx` then.
    pub(super) async fn apply_approval(
        &self,
        tx: &mut WriteTx,
        enrolled: &Enrolled,
        prepared: &Prepared<'_>,
    ) -> Result<Vec<Id>, RequestError> {
        let Prepared {
            id, agent, grant, ..
        } = prepared;
        let device = enrolled.approver().device_id();
        approve_row(tx, id, prepared.hash, device, self.clock.now()).await?;
        sqlx::query(
            "INSERT INTO grants \
                             (id, request_id, agent, window_secs, not_before, not_after, view) \
                             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(grant.grant_id.as_str())
        .bind(id.as_str())
        .bind(agent.as_str())
        .bind(i64::from(prepared.window_secs))
        .bind(grant.not_before)
        .bind(grant.not_after)
        .bind(&prepared.view)
        .execute(&mut **tx)
        .await?;
        trimmed::store(tx, id, prepared.checked.as_ref()).await?;
        let ended = self
            .end_replaced(tx, agent, grant, prepared.renews, &prepared.ending)
            .await?;
        if let Some(rules) = &prepared.rules {
            rules.store(tx, enrolled, self.clock.now()).await?;
            // Removing this rule should also end the grant the owner
            // approved alongside it. The original approval token hash
            // distinguishes this passkey decision from later matches.
            rules.link_grant(tx, id, &grant.grant_id).await?;
        }
        Ok(ended)
    }

    /// Tell whoever waits that `prepared` was committed, and ended the grants of `ended`.
    pub(super) fn publish_approved(&self, ended: Vec<Id>, prepared: &Prepared<'_>) {
        for request in ended {
            self.bus.publish(&request);
        }
        self.bus.publish(&prepared.id);
    }

    /// The request whose token is hashed as `hash`, and its agent, if it can be approved at
    /// `now`. The transaction that approves it checks again, in [`approve_row`].
    pub(super) async fn approvable(
        &self,
        hash: &str,
        now: i64,
    ) -> Result<(Id, AgentName), RequestError> {
        let Some(row) = sqlx::query(
            "SELECT id, agent FROM requests \
                         WHERE approval_token_hash = $1 AND status = 'pending' AND expires_at > $2 \
                         AND EXISTS (SELECT 1 FROM agents \
                                     WHERE agents.name = requests.agent AND agents.revoked_at IS NULL)",
        )
        .bind(hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Err(self.not_pending(hash).await);
        };
        Ok((parse(&row, "id")?, parse(&row, "agent")?))
    }

    /// End, in `tx`, the grants the stored `grant` of `agent` replaces: those of its
    /// release, of its kind when only one is held at a time (`renews`), or sharing a
    /// repository with it. They must be exactly `recorded`, the ones the approval wrote
    /// entries for. Returns their requests.
    async fn end_replaced(
        &self,
        tx: &mut WriteTx,
        agent: &AgentName,
        grant: &GrantView,
        renews: Option<&'static str>,
        recorded: &[Id],
    ) -> Result<Vec<Id>, RequestError> {
        let now = self.clock.now();
        if let Some(kind) = renews {
            return renewal::end_renewed(tx, agent, &grant.grant_id, kind, recorded, now).await;
        }
        match &grant.access {
            GrantAccess::Release(new) => {
                release_approval::insert_steps(tx, &grant.grant_id).await?;
                release_approval::end_replaced(tx, agent, &grant.grant_id, new, recorded, now).await
            }
            GrantAccess::GithubToken(new) => {
                github_overlap::end_overlapping(
                    tx,
                    agent,
                    &grant.grant_id,
                    &new.repositories,
                    github_extras_of(new)?.as_ref(),
                    recorded,
                    now,
                )
                .await
            }
            _ => Ok(Vec::new()),
        }
    }

    /// The entries written after the `approved` one of an approval, one `grant_revoked` for
    /// each grant it ends among them.
    async fn approval_effects(
        &self,
        agent: &AgentName,
        grant: &GrantView,
        renews: Option<&'static str>,
    ) -> Result<Vec<AuditEvent>, RequestError> {
        let mut events = Vec::new();
        if matches!(grant.access, GrantAccess::Ssh(_)) {
            events.push(AuditEvent::CertIssued {
                key_id: ssh_ca::key_id(agent, &grant.grant_id),
                grant_id: grant.grant_id.clone(),
                not_after: grant.not_after,
            });
        }
        if let Some(kind) = renews {
            events.extend(self.renewal_events(agent, kind).await?);
        }
        // A rerun's grant replaces the earlier one for the same release.
        events.extend(self.release_replaced_events(agent, &grant.access).await?);
        // A GitHub grant replaces only the agent's grants that share a repository and hold the same extras.
        events.extend(
            self.github_replaced_events(agent, &grant.grant_id, &grant.access)
                .await?,
        );
        Ok(events)
    }
}

/// Mark request `id` approved in `tx` at `now`, which is read after waiting for the write
/// lock. The token, hashed as `hash`, is checked again too: a link that was replaced
/// approves nothing. It is that of the request's own link, or of its set's. History names the
/// approver device `device`, if one approved the request.
///
/// # Errors
/// [`RequestError::AlreadyDecided`] if it is no longer pending.
pub(super) async fn approve_row(
    tx: &mut WriteTx,
    id: &Id,
    hash: &str,
    device: Option<&Id>,
    now: i64,
) -> Result<(), RequestError> {
    let approved = sqlx::query(
        "UPDATE requests SET status = 'approved', decided_at = $1, approver_device_id = $4 \
                         WHERE id = $2 AND (approval_token_hash = $3 OR set_token_hash = $3) \
                         AND status = 'pending' AND expires_at > $1 \
                         AND EXISTS (SELECT 1 FROM agents \
                                     WHERE agents.name = requests.agent AND agents.revoked_at IS NULL)",
    )
    .bind(now)
    .bind(id.as_str())
    .bind(hash)
    .bind(device.map(Id::as_str))
    .execute(&mut **tx)
    .await?;
    if approved.rows_affected() == 0 {
        return Err(RequestError::AlreadyDecided);
    }
    Ok(())
}

/// The grants `events` say are ended.
fn ended_by(events: &[AuditEvent]) -> Vec<Id> {
    events
        .iter()
        .filter_map(|event| match event {
            AuditEvent::GrantRevoked { grant_id, .. } => Some(grant_id.clone()),
            _ => None,
        })
        .collect()
}
