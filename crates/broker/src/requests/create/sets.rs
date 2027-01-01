//! Several permissions asked for at once. Each one that is missing becomes an ordinary
//! request. They are stored together, ring the owner once, take one place in the agent's
//! limits, and share the ID and the link of their set.

use warden_broker_proto::permissions::{Answer, MAX_NEEDS, Need};
use warden_broker_proto::request_set::{Requested, SetRequest, SetResponse};
use warden_broker_proto::{
    Access, AgentName, CreateRequest, CreatedResponse, Fingerprint, Id, fingerprint,
};

use super::super::ahead::{Grants, is_same_key};
use super::super::insert::{InSet, NewRow, check_key_unbound, created_event, store_row};
use super::super::limits::{self, Place};
use super::super::trusted_app::ON_ITS_OWN;
use super::super::{
    RequestError, Requests, Scope, approval_token, begin_recorded, commit_recorded, detached,
    github_permissions, sha256_hex,
};
use super::{Checked, INSERT_ATTEMPTS};
use crate::notify::set_doorbell;

/// One permission that has to be requested.
#[derive(Clone)]
struct Missing {
    /// Its place among the needs.
    need: usize,
    request: CreateRequest,
    /// Of the request as the agent sent it.
    fingerprint: Fingerprint,
    checked: Checked,
}

/// The answer for a need whose request is `created`.
fn answer(created: CreatedResponse) -> Requested {
    if created.automatic.is_some() {
        return Requested::Approved { id: created.id };
    }
    Requested::Waiting {
        id: created.id,
        fingerprint: created.fingerprint,
        created: created.created == Some(true),
        expires_at: created.expires_at,
        rule_note: created.rule_note,
    }
}

/// Why no approval could give it, for the agent, or `error` if that is not what it says: when
/// GitHub or the secret backend cannot be asked now, a later try can succeed.
fn impossible(error: RequestError) -> Result<Requested, RequestError> {
    match error {
        RequestError::Rejected(_)
        | RequestError::Misnamed(_)
        | RequestError::UnknownTarget(_)
        | RequestError::UnknownSecret(_)
        | RequestError::TargetInvalid { .. }
        | RequestError::SecretInvalid { .. } => Ok(Requested::Impossible {
            reason: error.to_string(),
        }),
        other => Err(other),
    }
}

/// Refuse two needs that cannot both be granted: they are the same request or have the same SSH
/// key, or approving one GitHub token would end the other.
fn check_apart(missing: &[Missing]) -> Result<(), RequestError> {
    for (at, one) in missing.iter().enumerate() {
        for other in &missing[..at] {
            if let (
                Access::Ssh { public_key, .. },
                Access::Ssh {
                    public_key: used, ..
                },
            ) = (&one.request.access, &other.request.access)
                && is_same_key(public_key, used)
            {
                return Err(RequestError::Rejected(format!(
                    "permissions {} and {} have the same public key: each needs its own",
                    other.need + 1,
                    one.need + 1
                )));
            }
            if one.checked.dedupe_key == other.checked.dedupe_key
                || replaces(&one.request.access, &other.request.access)
            {
                return Err(RequestError::Rejected(format!(
                    "permissions {} and {} would replace each other: ask for one that covers both",
                    other.need + 1,
                    one.need + 1
                )));
            }
        }
    }
    Ok(())
}

fn replaces(one: &Access, other: &Access) -> bool {
    let (Access::GithubToken(one), Access::GithubToken(other)) = (one, other) else {
        return false;
    };
    let extras = |github: &warden_broker_proto::GithubTokenAccess| {
        github_permissions::extras_slot(github.extra_permissions.as_ref())
    };
    extras(one) == extras(other)
        && one.repositories.iter().any(|repository| {
            other
                .repositories
                .iter()
                .any(|known| known.as_str().eq_ignore_ascii_case(repository.as_str()))
        })
}

impl Requests {
    /// Ask the owner for what `agent` lacks of `asked`, as the agent that signed with `key`.
    /// `accepts_partial` is as in [`Self::create_authenticated`]. A need that is requested
    /// already, that a rule approves or that warden cannot give is answered, and the others
    /// are requested together: all of them, or none.
    ///
    /// # Errors
    /// As [`Self::create`], and [`RequestError::Rejected`] for a need of a form that no request
    /// may have, or for two that would replace each other. No request waits for the owner then.
    pub(crate) async fn request_set(
        &self,
        agent: &AgentName,
        asked: &SetRequest,
        key: &str,
        accepts_partial: bool,
    ) -> Result<SetResponse, RequestError> {
        self.link_hosts.check(asked.link.as_ref())?;
        // It needs a decision of its own, on a page that says what the app can do.
        let mut needs = asked.needs.as_slice().iter();
        if needs.any(|need| matches!(need.access, Access::TrustedApp(_))) {
            return Err(RequestError::Rejected(ON_ITS_OWN.to_owned()));
        }
        let mut requests = asked
            .requests()
            .map_err(|e| RequestError::Rejected(e.to_string()))?;
        let as_sent: Vec<_> = requests.iter().map(|r| fingerprint(agent, r)).collect();
        let mut answers: Vec<Option<Requested>> = Vec::with_capacity(MAX_NEEDS);
        let grants = self.live_grants(agent, &asked.needs).await?;
        let once = self.reading_once();
        for (at, (need, request)) in asked.needs.as_slice().iter().zip(&mut requests).enumerate() {
            let numbered = |error| match error {
                RequestError::Rejected(reason) | RequestError::Misnamed(reason) => {
                    RequestError::Rejected(format!("permission {}: {reason}", at + 1))
                }
                other => other,
            };
            let access = once.with_role(agent, Some(key), need.access.clone()).await;
            request.access = access.map_err(numbered)?;
            let need = Need {
                access: request.access.clone(),
                secs: need.secs,
            };
            let known = once.known(agent, key, &need, &grants).await;
            answers.push(known.map_err(numbered)?);
        }
        let mut set = None;
        if answers.iter().any(Option::is_none) {
            let place = self.take_place(agent).await?;
            once.answer_held_releases(agent, &requests, &mut answers, key)
                .await?;
            if answers.iter().all(Option::is_some) {
                self.give_place_up(agent, place).await?;
            } else {
                // The policy is read for the others, so the place counts from here on, also if
                // they turn out to wait already. Storing a set puts its rows in its stead.
                let requests = requests.into_iter().zip(as_sent).collect();
                let missing = self
                    .missing(&once, agent, requests, &mut answers, key, place.shared())
                    .await?;
                set = self
                    .store_missing(agent, missing, &mut answers, place, accepts_partial)
                    .await?;
            }
        }
        let results = answers
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or(RequestError::Internal("a need without an answer"))?;
        Ok(SetResponse { set, results })
    }

    /// The answer for `need` if it is allowed for all of the asked time or requested already,
    /// from the database. That a rule allows the next releases of a repository is left to
    /// [`Self::answer_held_releases`].
    ///
    /// # Errors
    /// As [`Self::repeated`].
    async fn known(
        &self,
        agent: &AgentName,
        key: &str,
        need: &Need,
        grants: &Grants,
    ) -> Result<Option<Requested>, RequestError> {
        match Box::pin(self.check_need(agent, key, need, grants)).await {
            // `answer_held_releases` compares the rule with the release policy, which is not in
            // the database.
            Ok(Answer::Allowed { .. })
                if matches!(need.access, Access::ReleasePermission { .. }) =>
            {
                return Ok(None);
            }
            Ok(Answer::Allowed { until }) => return Ok(Some(Requested::Allowed { until })),
            // The checks of a real request say what becomes of it.
            Ok(Answer::Pending { .. } | Answer::NeedsApproval | Answer::Impossible { .. })
            | Err(RequestError::Rejected(_) | RequestError::KeyInUse | RequestError::Limited(_)) => {
            }
            Err(error) => return Err(error),
        }
        let repeated = self.repeated(agent, &need.access, Some(key)).await?;
        Ok(repeated.map(answer))
    }

    /// Answer each of `requests` for the next releases of a repository that has no answer yet and
    /// that a rule allows under the release policy as it is now, or else that waits already. The
    /// release policy is read only for one that a rule allows by what is stored of it.
    ///
    /// # Errors
    /// As [`Self::release_permission_held`] and [`Self::repeated`], but for a refusal: the checks
    /// of [`Self::missing`] say why it can never be given.
    async fn answer_held_releases(
        &self,
        agent: &AgentName,
        requests: &[CreateRequest],
        answers: &mut [Option<Requested>],
        key: &str,
    ) -> Result<(), RequestError> {
        for (request, answered) in requests.iter().zip(answers) {
            if answered.is_some() || !matches!(request.access, Access::ReleasePermission { .. }) {
                continue;
            }
            *answered = match self.release_permission_held(agent, key, request).await {
                Ok(Answer::Allowed { until }) => Some(Requested::Allowed { until }),
                // `known` left out the request that waits if a rule seemed to allow this.
                Ok(Answer::Pending { .. } | Answer::NeedsApproval | Answer::Impossible { .. })
                | Err(RequestError::Rejected(_)) => self
                    .repeated(agent, &request.access, Some(key))
                    .await?
                    .map(answer),
                Err(error) => return Err(error),
            };
        }
        Ok(())
    }

    /// Check each of `requests` that has no answer yet against the policy that `once` reads, and
    /// answer those that need no owner. Returns the others. Each comes with the fingerprint of what
    /// the agent sent.
    async fn missing(
        &self,
        once: &Self,
        agent: &AgentName,
        requests: Vec<(CreateRequest, Fingerprint)>,
        answers: &mut [Option<Requested>],
        key: &str,
        place: Place,
    ) -> Result<Vec<Missing>, RequestError> {
        let mut missing = Vec::new();
        for (need, (request, fingerprint)) in requests.into_iter().enumerate() {
            if answers[need].is_some() {
                continue;
            }
            match once.check_against_policy(agent, &request, place).await {
                Ok(checked) => missing.push(Missing {
                    need,
                    request,
                    fingerprint,
                    checked,
                }),
                Err(error) => {
                    if matches!(error, RequestError::Rejected(_)) {
                        self.remember_failed_request(agent, &request, Some(place), &error)
                            .await;
                    }
                    answers[need] = Some(impossible(error)?);
                }
            }
        }
        // Before a rule approves any of them.
        check_apart(&missing)?;
        self.check_keys_unbound(agent, &missing).await?;
        let mut waiting = Vec::new();
        for mut one in missing {
            let decided = self
                .try_automatic(agent, &one.request, Some(key), &mut one.checked)
                .await;
            match decided {
                Ok(None) => waiting.push(one),
                Ok(Some(created)) => answers[one.need] = Some(answer(created)),
                Err(error) => answers[one.need] = Some(impossible(error)?),
            }
        }
        Ok(waiting)
    }

    /// The transaction that stores them checks again.
    async fn check_keys_unbound(
        &self,
        agent: &AgentName,
        missing: &[Missing],
    ) -> Result<(), RequestError> {
        let mut conn = self.pool.acquire().await?;
        for one in missing {
            if let Access::Ssh {
                target, public_key, ..
            } = &one.request.access
            {
                check_key_unbound(&mut conn, agent, target, public_key, self.clock.now()).await?;
            }
        }
        Ok(())
    }

    /// Store `missing` as one set and ring the owner once. Returns the set, or `None` if all of
    /// them turned out to be requested already.
    async fn store_missing(
        &self,
        agent: &AgentName,
        mut missing: Vec<Missing>,
        answers: &mut [Option<Requested>],
        place: Place,
        accepts_partial: bool,
    ) -> Result<Option<Id>, RequestError> {
        for _ in 0..INSERT_ATTEMPTS {
            for one in &missing {
                // A stale pending row past its expiry must not hold the slot.
                self.expire_due(Scope::Dedupe(one.checked.dedupe_key.clone()))
                    .await?;
            }
            let change = self.recorded_change.lock().await;
            let mut left = Vec::with_capacity(missing.len());
            for one in missing {
                match self.pending_in_slot(&one.checked.dedupe_key).await? {
                    Some(existing) => answers[one.need] = Some(answer(existing)),
                    None => left.push(one),
                }
            }
            missing = left;
            if missing.is_empty() {
                return Ok(None);
            }
            // Insert and ring as one detached unit, as for a single request.
            let (this, agent, members) = (self.clone(), agent.clone(), missing.clone());
            let stored = detached(&self.background, async move {
                let stored = this
                    .insert_and_ring(&agent, &members, place, accepts_partial)
                    .await;
                drop(change);
                if let Err(RequestError::Limited(refusal)) = &stored {
                    this.record_refusal(&agent, *refusal).await;
                }
                stored
            })
            .await;
            match stored {
                Ok((set, created)) => {
                    for (one, created) in missing.iter().zip(created) {
                        answers[one.need] = Some(answer(created));
                    }
                    return Ok(Some(set));
                }
                // Another request took the slot of one of them meanwhile; look again.
                Err(RequestError::Db(sqlx::Error::Database(e))) if e.is_unique_violation() => {}
                Err(e) => return Err(e),
            }
        }
        Err(RequestError::Contended)
    }

    async fn insert_and_ring(
        &self,
        agent: &AgentName,
        members: &[Missing],
        place: Place,
        accepts_partial: bool,
    ) -> Result<(Id, Vec<CreatedResponse>), RequestError> {
        let token = approval_token()?;
        let link = self.owner_link("sets", &token)?;
        let set = Id::random();
        let created = self
            .insert_set(agent, members, &set, &token, place, accepts_partial)
            .await?;
        let subjects: Vec<&str> = members.iter().map(|m| m.checked.subject.as_str()).collect();
        let mut notice = set_doorbell(agent, &subjects, &members[0].request, link);
        let permissions = members
            .iter()
            .filter_map(|m| m.checked.permissions.as_ref())
            .map(|stored| stored.full.clone())
            .reduce(|all, more| all.union(&more));
        if let Some(permissions) = permissions {
            notice = notice.naming_sensitive(&permissions);
        }
        self.spawn_notify(created.iter().map(|one| one.id.clone()).collect(), notice);
        Ok((set, created))
    }

    /// Store `members` in one transaction, with their audit entries.
    async fn insert_set(
        &self,
        agent: &AgentName,
        members: &[Missing],
        set: &Id,
        token: &str,
        place: Place,
        accepts_partial: bool,
    ) -> Result<Vec<CreatedResponse>, RequestError> {
        self.require_active(agent).await?;
        // Checked here so that a refused set writes nothing; the transaction checks again.
        let mut conn = self.pool.acquire().await?;
        limits::check_set(&mut conn, &self.limits, agent, place, self.clock.now()).await?;
        drop(conn);
        let rows: Vec<(Id, _)> = members
            .iter()
            .map(|m| (Id::random(), m.fingerprint.clone()))
            .collect();
        let events = members
            .iter()
            .zip(&rows)
            .map(|(m, (id, fp))| {
                created_event(id, agent, None, fp, &m.checked.subject, &m.request, false)
            })
            .collect::<Vec<_>>();
        let mut tx = begin_recorded(&self.audit, &self.pool, &events).await?;
        let now = self.clock.now();
        limits::check_set(&mut tx, &self.limits, agent, place, now).await?;
        limits::give_up(&mut tx, agent, Some(place)).await?;
        let expires_at = self.pending_until(now);
        let set_token_hash = sha256_hex(token);
        for (position, (member, (id, fp))) in (0_i64..).zip(members.iter().zip(&rows)) {
            if let Access::Ssh {
                target, public_key, ..
            } = &member.request.access
            {
                // It also sees the keys of the members before this one.
                check_key_unbound(&mut tx, agent, target, public_key, now).await?;
            }
            let row = NewRow {
                id,
                fingerprint: fp,
                request: &member.request,
                dedupe_key: &member.checked.dedupe_key,
                // For the page of this request alone. The owner gets the link of the set, and
                // opening the request from the pending screen makes a new one.
                token: &approval_token()?,
                now,
                expires_at,
                accepts_partial,
                release: member.checked.release.as_ref(),
                resolution: None,
                app: None,
                permissions: member.checked.permissions.as_ref(),
                set: Some(InSet {
                    id: set,
                    position,
                    token_hash: &set_token_hash,
                }),
            };
            store_row(&mut tx, agent, &row).await?;
        }
        commit_recorded(&self.audit, tx, events).await?;
        Ok(rows
            .into_iter()
            .zip(members)
            .map(|((id, fingerprint), member)| CreatedResponse {
                id,
                fingerprint,
                created: Some(true),
                automatic: None,
                expires_at: Some(expires_at),
                rule_note: member.checked.rule_note.clone(),
            })
            .collect())
    }
}
