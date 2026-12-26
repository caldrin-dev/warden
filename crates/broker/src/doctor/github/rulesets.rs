//! Whether a repository's tag rulesets leave release tags to the release App alone.
//!
//! Any token that reads the repository's metadata can read its rulesets, but GitHub shows
//! who may bypass one only to those who can change it. The release App must not be able
//! to, so doctor says where to look instead.

use serde::Deserialize;
use warden_broker_proto::doctor::Check;
use warden_broker_proto::release::RepoName;

use super::client::{AskError, Github, ReadToken, reason};
use crate::github_release::GithubError;

pub(super) const RULESET: &str = "github.release-ruleset";

/// How many rulesets are asked for: the most GitHub gives at once.
const LISTED: usize = 100;
/// The most tag rulesets read one by one.
const READ: usize = 10;

/// What a ruleset must restrict, by GitHub's names for the rules.
const RESTRICTED: [&str; 3] = ["creation", "update", "deletion"];

/// Patterns that match every usual release tag, which is `v` and three numbers with dots
/// between, maybe followed by `-` and more, and never a slash. The owner can approve a tag
/// of any name, and no repository says which it uses, so doctor judges only these.
const EVERY_RELEASE_TAG: [&str; 7] = [
    "~ALL",
    "refs/tags/*",
    "refs/tags/**",
    "refs/tags/**/*",
    "refs/tags/v*",
    "refs/tags/v[0-9]*",
    "refs/tags/v*.*.*",
];

#[derive(Deserialize)]
struct Listed {
    id: u64,
    target: String,
    enforcement: String,
}

#[derive(Deserialize)]
struct Ruleset {
    id: u64,
    conditions: Conditions,
    rules: Vec<Rule>,
    /// Absent when the App may not see it.
    bypass_actors: Option<Vec<Actor>>,
}

#[derive(Deserialize)]
struct Conditions {
    ref_name: RefName,
}

#[derive(Deserialize)]
struct RefName {
    include: Vec<String>,
    exclude: Vec<String>,
}

#[derive(Deserialize)]
struct Rule {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Actor {
    #[serde(rename = "actor_id")]
    id: Option<u64>,
    #[serde(rename = "actor_type")]
    kind: String,
    bypass_mode: String,
}

/// Whether a ruleset is about release tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coverage {
    Every,
    None,
    Unclear,
}

impl RefName {
    fn coverage(&self) -> Coverage {
        let patterns = || self.include.iter().map(String::as_str);
        if patterns().all(|pattern| !may_match(pattern)) {
            Coverage::None
        } else if patterns().any(|pattern| EVERY_RELEASE_TAG.contains(&pattern))
            && !self.exclude.iter().any(|pattern| may_match(pattern))
        {
            Coverage::Every
        } else {
            Coverage::Unclear
        }
    }
}

/// Whether `pattern` could match a release tag, judged by what comes before its first
/// special character.
fn may_match(pattern: &str) -> bool {
    if pattern == "~ALL" {
        return true;
    }
    let literal = pattern
        .split(['*', '?', '[', '\\'])
        .next()
        .unwrap_or_default();
    match literal.strip_prefix("refs/tags/") {
        Some(name) => name.is_empty() || name.starts_with('v'),
        None => "refs/tags/".starts_with(literal) && literal != pattern,
    }
}

/// The rulesets of `repo` that apply to its tags now, or `None` if there are more than
/// doctor reads: they are not judged in part.
async fn tag_rulesets(
    github: &Github<'_>,
    token: &ReadToken,
    repo: &RepoName,
) -> Result<Option<Vec<Ruleset>>, AskError> {
    let base = ["repos", repo.owner(), repo.name(), "rulesets"];
    let listed: Vec<Listed> = github
        .get(token.secret(), &base, &[("per_page", &LISTED.to_string())])
        .await?;
    let ids: Vec<u64> = listed
        .iter()
        .filter(|ruleset| ruleset.target == "tag" && ruleset.enforcement == "active")
        .map(|ruleset| ruleset.id)
        .collect();
    if listed.len() >= LISTED || ids.len() > READ {
        return Ok(None);
    }
    let mut rulesets = Vec::with_capacity(ids.len());
    for id in ids {
        let [repos, owner, name, segment] = base;
        let path = [repos, owner, name, segment, &id.to_string()];
        let ruleset: Ruleset = github.get(token.secret(), &path, &[]).await?;
        if ruleset.id != id {
            return Err(GithubError::Unreadable.into());
        }
        rulesets.push(ruleset);
    }
    Ok(Some(rulesets))
}

impl Ruleset {
    fn restricts(&self, rule: &str) -> bool {
        self.rules.iter().any(|r| r.kind == rule)
    }

    /// Whether the bypass list is shown and is not right for the release App, number `app`.
    ///
    /// The App has to create tags, and never updates or deletes one. So a ruleset that
    /// lets no one bypass it is right, and stricter, unless it restricts creation.
    fn has_wrong_bypass(&self, app: u64) -> bool {
        match self.bypass_actors.as_deref() {
            None => false,
            Some([]) => self.restricts("creation"),
            Some([only]) => {
                only.kind != "Integration" || only.id != Some(app) || only.bypass_mode != "always"
            }
            Some(_) => true,
        }
    }
}

/// The check for `repo`, whose releases the App number `app` makes.
pub(super) async fn check(
    github: &Github<'_>,
    token: &ReadToken,
    repo: &RepoName,
    app: u64,
) -> Check {
    let by_hand = format!(
        "The owner: in the browser, under Settings > Rules > Rulesets of {repo}, check that an \
         active tag ruleset for v* restricts creations, updates and deletions, and that its bypass \
         list holds the release App (App ID {app}) alone, as \"Always allow\"."
    );
    let rulesets = match tag_rulesets(github, token, repo).await {
        Ok(Some(rulesets)) => rulesets,
        Ok(None) => {
            return Check::could_not_check(
                RULESET,
                format!("{repo}: there are more rulesets than doctor reads."),
                by_hand,
            );
        }
        Err(e) => {
            return Check::could_not_check(
                RULESET,
                format!("{repo}: the rulesets could not be read: {}.", reason(&e)),
                by_hand,
            );
        }
    };
    judge(&rulesets, repo, app, &by_hand)
}

fn judge(rulesets: &[Ruleset], repo: &RepoName, app: u64, by_hand: &str) -> Check {
    let covering: Vec<&Ruleset> = rulesets
        .iter()
        .filter(|r| r.conditions.ref_name.coverage() == Coverage::Every)
        .filter(|r| RESTRICTED.iter().any(|rule| r.restricts(rule)))
        .collect();
    let wrong: Vec<String> = covering
        .iter()
        .filter(|r| r.has_wrong_bypass(app))
        .map(|r| r.id.to_string())
        .collect();
    if !wrong.is_empty() {
        return Check::fail(
            RULESET,
            format!(
                "{repo}: the bypass list is not the release App alone, as \"Always allow\", in the \
                 tag ruleset {}.",
                wrong.join(", ")
            ),
            by_hand,
        );
    }
    if rulesets
        .iter()
        .any(|r| r.conditions.ref_name.coverage() == Coverage::Unclear)
    {
        return Check::could_not_check(
            RULESET,
            format!(
                "{repo}: an active tag ruleset includes or excludes only some release tags, such as \
                 pre-releases, or uses patterns that doctor does not judge."
            ),
            by_hand,
        );
    }
    let missing: Vec<&str> = RESTRICTED
        .into_iter()
        .filter(|rule| !covering.iter().any(|r| r.restricts(rule)))
        .collect();
    if !missing.is_empty() {
        return Check::fail(
            RULESET,
            format!(
                "{repo}: no active tag ruleset covers release tags (v*) for: {}.",
                missing.join(", ")
            ),
            format!(
                "The owner: in the browser, under Settings > Rules > Rulesets of {repo}, add an \
                 active tag ruleset for v* that restricts creations, updates and deletions, with \
                 the release App (App ID {app}) as its only bypass actor, as \"Always allow\"."
            ),
        );
    }
    if covering.iter().any(|r| r.bypass_actors.is_none()) {
        return Check::could_not_check(
            RULESET,
            format!(
                "{repo}: an active tag ruleset restricts creating, updating and deleting release \
                 tags. GitHub shows who may bypass it only to those who can change it, which the \
                 release App must not be able to."
            ),
            by_hand,
        );
    }
    Check::pass(
        RULESET,
        format!(
            "{repo}: release tags are restricted, and nothing but the release App may bypass that."
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::{Coverage, RefName};

    #[test]
    fn a_pattern_counts_only_when_it_covers_every_release_tag() {
        let cases: [(&[&str], &[&str], Coverage); 11] = [
            (&["refs/tags/v*"], &[], Coverage::Every),
            (&["~ALL"], &[], Coverage::Every),
            (
                &["refs/tags/nightly-*", "refs/tags/*"],
                &[],
                Coverage::Every,
            ),
            (&["refs/tags/v*"], &["refs/tags/nightly-*"], Coverage::Every),
            (&["refs/tags/v*"], &["refs/tags/v0.*"], Coverage::Unclear),
            (&["refs/tags/v*"], &["refs/tags/*-rc*"], Coverage::Unclear),
            (&["refs/tags/v1.*"], &[], Coverage::Unclear),
            (&["refs/**"], &[], Coverage::Unclear),
            (&["refs/tags/nightly-*"], &[], Coverage::None),
            (&["refs/heads/main"], &[], Coverage::None),
            (&[], &[], Coverage::None),
        ];
        for (include, exclude, expected) in cases {
            let owned = |list: &[&str]| list.iter().map(|p| (*p).to_owned()).collect();
            let names = RefName {
                include: owned(include),
                exclude: owned(exclude),
            };
            assert_eq!(names.coverage(), expected, "{include:?} {exclude:?}");
        }
    }
}
