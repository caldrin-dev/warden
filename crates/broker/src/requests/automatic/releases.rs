//! The rule for the next releases of one repository, whatever their versions and commits, and how
//! many of them it has given.

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use warden_broker_proto::permissions::Answer;
use warden_broker_proto::release::{CommitId, ReleaseCount, ReleaseGrant, RepoName};
use warden_broker_proto::{Access, AgentName, CreateRequest, Id, Window};

use super::{ENABLED, NEEDS_REVIEW, PAUSED, Rule, RuleScope, RuleTarget};
use crate::audit::AuditEvent;
use crate::notify::Doorbell;
use crate::policy::{ManifestSpec, ReleaseAppKey, ReleaseSigningKey};
use crate::requests::github_permissions::extras_slot;
use crate::requests::limits::history_link;
use crate::requests::release::{self, policy_digest};
use crate::requests::{ReleaseFacts, RequestError, Requests};

/// SQL for how many grants the revision `$revision` of the rule `$rule` gave. A decision that lost
/// its grant counts; the request that asked for the rule does not.
macro_rules! releases_given {
    ($rule:literal, $revision:literal) => {
        concat!(
            "(SELECT count(*) FROM automatic_decisions d JOIN requests r ON r.id = d.request_id
              WHERE d.rule_id = ",
            $rule,
            " AND d.revision = ",
            $revision,
            " AND d.reused = 0 AND NOT ",
            asks_permission!(),
            ")"
        )
    };
}

/// What a rule for the next releases of a repository covers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleasesScope {
    pub repository: RepoName,
    /// How many releases this version of the rule approves.
    pub count: ReleaseCount,
    /// [`ReleasePolicy::digest`](crate::requests::ReleasePolicy::digest) as the owner saw it: the
    /// signing key, the tagger, the manifest, whether the broker publishes, and the App.
    pub destination_digest: String,
    pub key_fingerprint: String,
    /// The pattern of the manifest's file name, if the repository signs one.
    pub manifest: Option<String>,
    pub publish: bool,
}

impl ReleasesScope {
    /// The next `count` releases with `key` and `app` as they are now.
    pub(super) fn new(key: &ReleaseSigningKey, app: &ReleaseAppKey, count: ReleaseCount) -> Self {
        Self {
            repository: key.repository().clone(),
            count,
            destination_digest: policy_digest(key, app),
            key_fingerprint: key.fingerprint(),
            manifest: key.manifest().map(ManifestSpec::pattern).map(str::to_owned),
            publish: key.publish(),
        }
    }

    pub(super) fn slot(&self) -> (String, String) {
        slot_of(&self.repository)
    }
}

/// The slot of the rule for the releases of `repository`.
pub(super) fn slot_of(repository: &RepoName) -> (String, String) {
    let repository = repository.as_str().to_ascii_lowercase();
    (format!("releases:{repository}"), extras_slot(None))
}

/// How many of `count` releases are left after `given`, which is never less than none.
pub(super) fn left_of(count: ReleaseCount, given: i64) -> u8 {
    let left = i64::from(count.get()).saturating_sub(given);
    u8::try_from(left).unwrap_or(0)
}

/// How many releases the version of a rule with the `stored` scope approves, or `None` if that is not
/// a readable scope for releases.
pub(in crate::requests) fn approved_count(stored: &str) -> Option<ReleaseCount> {
    match RuleScope::decode(stored).ok()?.target {
        RuleTarget::Releases(scope) => Some(scope.count),
        RuleTarget::Installation { .. }
        | RuleTarget::Github(_)
        | RuleTarget::Exact(_)
        | RuleTarget::Operation(_)
        | RuleTarget::Call(_) => None,
    }
}

/// The title and the body of the notice that a rule approved `grant`, with `left` releases
/// left on it.
fn notice(agent: &AgentName, grant: &ReleaseGrant, left: u8) -> (String, String) {
    let ReleaseGrant {
        repository,
        tag,
        commit,
        ..
    } = grant;
    let left = match left {
        0 => "No release is left on it.".to_owned(),
        1 => "1 more release is left on it.".to_owned(),
        more => format!("{more} more releases are left on it."),
    };
    let mut message = format!(
        "Your rule approved {repository} {tag} at {:.7}. {left}",
        commit.as_str()
    );
    if !tag.as_str().is_ascii() {
        message.push_str(" The tag has characters that can look like others.");
    }
    (format!("warden: {agent} can release {tag}"), message)
}

/// The release that a request takes from a rule for several.
pub(super) struct Taken {
    /// The [`release::slot`] of the request: its agent, repository and tag.
    slot: String,
    commit: CommitId,
    /// How many releases the version of the rule approves.
    count: ReleaseCount,
}

impl Taken {
    pub(super) fn new(slot: String, commit: CommitId, count: ReleaseCount) -> Self {
        Self {
            slot,
            commit,
            count,
        }
    }
}

/// How many releases would be left after this one, or `None` if the rule with `id` and `revision`
/// cannot give it: none is left, or the same tag and commit had a grant.
/// Counted from what is stored, in the caller's transaction.
///
/// # Errors
/// Storage failures, and [`RequestError::Corrupt`] for a request that cannot be read.
pub(super) async fn left_after(
    conn: &mut PgConnection,
    id: &Id,
    revision: i64,
    taken: &Taken,
) -> Result<Option<u8>, RequestError> {
    if had_grant(conn, &taken.slot, &taken.commit).await? {
        return Ok(None);
    }
    let given = given(conn, id, revision).await?;
    Ok(left_of(taken.count, given).checked_sub(1))
}

/// How many releases the rule with `id` approved as its version `revision`, counted now.
pub(super) async fn given(
    conn: &mut PgConnection,
    id: &Id,
    revision: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(concat!("SELECT ", releases_given!("$1", "$2")))
        .bind(id.as_str())
        .bind(revision)
        .fetch_one(conn)
        .await
}

/// SQL for the requests of the release slot `$1` that had a grant.
pub(crate) const HAD_GRANT: &str = "SELECT r.body FROM requests r
     WHERE r.dedupe_key = $1
       AND (EXISTS(SELECT 1 FROM grants g WHERE g.request_id = r.id)
            OR EXISTS(SELECT 1 FROM automatic_decisions d
                      WHERE d.request_id = r.id AND d.reused = 0))";

/// Whether the release of `commit` in `slot`, which [`release::slot`] made, ever had a grant: from
/// the owner or from any rule. The decision of a rule that lost its grant counts too.
async fn had_grant(
    conn: &mut PgConnection,
    slot: &str,
    commit: &CommitId,
) -> Result<bool, RequestError> {
    let bodies: Vec<String> = sqlx::query_scalar(HAD_GRANT)
        .bind(slot)
        .fetch_all(conn)
        .await?;
    let mut had = false;
    for body in bodies {
        let Ok(CreateRequest {
            access: Access::Release { commit: given, .. },
            ..
        }) = serde_json::from_str(&body)
        else {
            return Err(RequestError::Corrupt(
                "a release that had a grant cannot be read".to_owned(),
            ));
        };
        had |= given == *commit;
    }
    Ok(had)
}

impl Requests {
    /// Tell the owner that a rule approved `request`, after its commit. A channel that fails
    /// stops nothing: the audit log says so and the request is in History.
    pub(super) async fn tell_owner_of_release(
        &self,
        request: &Id,
        agent: &AgentName,
        grant: &ReleaseGrant,
        left: u8,
    ) {
        let Some(mut url) = history_link(&self.public_url) else {
            tracing::error!("public URL cannot be a base; not sending a release notice");
            let event = AuditEvent::Error {
                context: "release notice".to_owned(),
                message: format!("{agent}: the public URL cannot hold a link"),
            };
            self.audit.append_late(event).await;
            return;
        };
        url.query_pairs_mut()
            .append_pair("request", request.as_str());
        let (title, message) = notice(agent, grant, left);
        let bell = Doorbell {
            title,
            message,
            url,
        };
        self.spawn_notify(vec![request.clone()], bell);
    }

    /// The enabled rule of `agent` with `key` for releases of `repository`.
    ///
    /// # Errors
    /// Storage failures, and a rule that cannot be read.
    pub(super) async fn releases_rule(
        &self,
        agent: &AgentName,
        key: &str,
        repository: &RepoName,
    ) -> Result<Option<Rule>, RequestError> {
        let rule = self.rule_in_slot(agent, slot_of(repository)).await?;
        Ok(rule.filter(|rule| rule.scope.is_usable(key, self.clock.now())))
    }

    /// What the rule for the releases of its repository answers for `access`: it allows a
    /// release that it would give a grant now, if it does not end before `end`.
    ///
    /// Only the database is read. Whether the commit is on the default branch, whether the tag is
    /// in place and whether the release policy changed since the owner saw it are found out by the
    /// real request, as for every rule, which then asks the owner.
    ///
    /// # Errors
    /// Storage failures, and a rule, a live grant or a count that cannot be read.
    pub(in crate::requests) async fn releases_ahead(
        &self,
        agent: &AgentName,
        key: &str,
        access: &Access,
        end: i64,
    ) -> Result<Option<Answer>, RequestError> {
        let Access::Release {
            repository,
            tag,
            commit,
        } = access
        else {
            return Ok(None);
        };
        let Some(rule) = self.releases_rule(agent, key, repository).await? else {
            return Ok(None);
        };
        let RuleTarget::Releases(releases) = &rule.scope.target else {
            return Ok(None);
        };
        // Only the owner replaces a live grant for the tag.
        if self.active_release(agent, repository, tag).await?.is_some() {
            return Ok(None);
        }
        let slot = release::slot(agent, repository, tag);
        let taken = Taken::new(slot, commit.clone(), releases.count);
        let mut conn = self.pool.acquire().await?;
        let left = left_after(&mut conn, &rule.id, rule.revision, &taken).await?;
        Ok(left.and_then(|_| rule.scope.answer_until(end)))
    }

    /// Why the rule for releases of this repository, if there is one in any state but removed, did
    /// not approve `access`.
    ///
    /// # Errors
    /// Storage failures, and a rule or a request that cannot be read.
    pub(in crate::requests) async fn release_rule_note(
        &self,
        agent: &AgentName,
        key: &str,
        access: &Access,
        facts: &ReleaseFacts,
    ) -> Result<Option<String>, RequestError> {
        let Access::Release {
            repository,
            tag,
            commit,
        } = access
        else {
            return Ok(None);
        };
        let states = [ENABLED, NEEDS_REVIEW, PAUSED];
        let Some(rule) = self
            .rule_in_state(agent, slot_of(repository), &states)
            .await?
        else {
            return Ok(None);
        };
        let why = if rule.needs_review() || rule.scope.key_fingerprint != key {
            "it waits for the owner's review"
        } else if !rule.is_enabled() {
            "the owner paused it"
        } else if rule
            .scope
            .window_at(Window::M15, self.clock.now())
            .is_none()
        {
            "it has ended"
        } else if !facts.on_default_branch {
            "the commit is not on the default branch"
        } else if facts.tag_in_place {
            "the tag is already in place"
        } else {
            let slot = release::slot(agent, repository, tag);
            let mut conn = self.pool.acquire().await?;
            if had_grant(&mut conn, &slot, commit).await? {
                "it gives one grant for each release, and this one had it"
            } else if rule.releases_left() == Some(0) {
                "no release is left on it"
            } else {
                "another grant for this tag is live, and only the owner replaces it"
            }
        };
        Ok(Some(format!(
            "the owner's rule for releases of this repository does not cover this: {why}"
        )))
    }
}

#[cfg(test)]
pub(crate) use tests::example;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requests::automatic::page_fixture;
    use crate::testkit::TestBroker;

    /// A rule for `count` releases, with the same fixed text each time.
    pub(crate) fn example(count: u8) -> ReleasesScope {
        ReleasesScope {
            repository: "example-owner/example-repo".parse().unwrap(),
            count: count.try_into().unwrap(),
            destination_digest: "4".repeat(64),
            key_fingerprint: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".to_owned(),
            manifest: Some("SHA256SUMS".to_owned()),
            publish: true,
        }
    }

    #[test]
    fn a_rule_for_releases_needs_an_end_date() {
        let mut scope = page_fixture().0.scope;
        scope.target = RuleTarget::Releases(example(2));
        scope.expires_at = None;
        assert_eq!(
            scope.validate(0).unwrap_err().to_string(),
            "a rule for releases needs an end date"
        );
        scope.expires_at = Some(3600);
        scope.validate(0).unwrap();
        // No room for a grant.
        assert!(scope.validate(3600).is_err());
    }

    #[test]
    fn the_slot_is_the_repository_whatever_its_case_and_number() {
        let mut other = example(5);
        other.repository = "Example-Owner/Example-Repo".parse().unwrap();
        assert_eq!(example(2).slot(), other.slot());
        assert_eq!(
            example(2).slot(),
            (
                "releases:example-owner/example-repo".to_owned(),
                "none".to_owned()
            )
        );
    }

    #[test]
    fn an_incomplete_scope_is_not_read() {
        let mut scope = page_fixture().0.scope;
        scope.target = RuleTarget::Releases(example(2));
        scope.expires_at = Some(3600);
        let whole = serde_json::to_value(&scope).unwrap();
        assert_eq!(RuleScope::decode(&whole.to_string()).unwrap(), scope);
        for field in [
            "repository",
            "count",
            "destination_digest",
            "key_fingerprint",
            "publish",
        ] {
            let mut cut = whole.clone();
            let target = cut["target"]["releases"].as_object_mut().unwrap();
            assert!(target.remove(field).is_some(), "{field}");
            assert!(RuleScope::decode(&cut.to_string()).is_err(), "{field}");
        }
        // Without its end it would never end.
        for field in ["agent", "key_fingerprint", "target", "cap", "expires_at"] {
            let mut cut = whole.clone();
            assert!(
                cut.as_object_mut().unwrap().remove(field).is_some(),
                "{field}"
            );
            assert!(RuleScope::decode(&cut.to_string()).is_err(), "{field}");
        }
        let mut endless = whole.clone();
        endless["expires_at"] = serde_json::Value::Null;
        assert!(RuleScope::decode(&endless.to_string()).is_err());
        for count in [0, 21] {
            let mut other = whole.clone();
            other["target"]["releases"]["count"] = count.into();
            assert!(RuleScope::decode(&other.to_string()).is_err(), "{count}");
        }
    }

    /// A grant to release `tag`.
    fn grant(tag: &str) -> ReleaseGrant {
        serde_json::from_value(serde_json::json!({
            "repository": "example-owner/example-repo",
            "tag": tag,
            "commit": "0123456789".repeat(4),
            "key_fingerprint": "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8",
            "steps": {"tag": true, "publish": true},
            "digest": "4".repeat(64),
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_notice_without_a_link_is_audited() {
        let broker = TestBroker::new().await;
        let mut requests = broker.state().requests.clone();
        requests.public_url = "mailto:owner@example.com".parse().unwrap();
        let agent = "build-agent".parse().unwrap();
        requests
            .tell_owner_of_release(&Id::random(), &agent, &grant("v1.2.3"), 1)
            .await;
        let errors = broker.audit_events("error").await;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0]["context"], "release notice");
        assert_eq!(
            errors[0]["message"],
            "build-agent: the public URL cannot hold a link"
        );
        assert_eq!(broker.capture.rung().len(), 0);
    }

    #[test]
    fn the_notice_counts_what_is_left_and_warns_of_look_alikes() {
        let agent: AgentName = "build-agent".parse().unwrap();
        for (tag, left, end) in [
            ("v1.2.3", 0, "No release is left on it."),
            ("v1.2.3", 1, "1 more release is left on it."),
            ("v1.2.3", 2, "2 more releases are left on it."),
            (
                "v1.2.3-\u{e9}",
                2,
                "2 more releases are left on it. The tag has characters that can look like others.",
            ),
        ] {
            assert_eq!(
                notice(&agent, &grant(tag), left),
                (
                    format!("warden: build-agent can release {tag}"),
                    format!(
                        "Your rule approved example-owner/example-repo {tag} at 0123456. {end}"
                    )
                )
            );
        }
    }

    #[test]
    fn what_is_left_is_never_less_than_none() {
        let mut rule = page_fixture().0;
        assert_eq!(rule.releases_left(), None);
        rule.scope.target = RuleTarget::Releases(example(3));
        for (given, left) in [(0, 3), (1, 2), (3, 0), (4, 0), (i64::MAX, 0)] {
            rule.releases_given = given;
            assert_eq!(rule.releases_left(), Some(left), "{given}");
        }
    }
}
