//! The rule for the next releases of one repository, whatever their versions and commits, and how
//! many of them it has given.

use serde::{Deserialize, Serialize};
use warden_broker_proto::release::{ReleaseCount, RepoName};

use crate::policy::{ManifestSpec, ReleaseAppKey, ReleaseSigningKey};
use crate::requests::github_permissions::extras_slot;
use crate::requests::release::policy_digest;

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

#[cfg(test)]
pub(crate) use tests::example;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requests::automatic::{RuleScope, RuleTarget, page_fixture};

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
        for count in [0, 21] {
            let mut other = whole.clone();
            other["target"]["releases"]["count"] = count.into();
            assert!(RuleScope::decode(&other.to_string()).is_err(), "{count}");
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
