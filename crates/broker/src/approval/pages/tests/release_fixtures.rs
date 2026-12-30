//! Fixtures for the release pages, and the pages they make for the checks that
//! render every page and for the screenshots.

use maud::Html;
use warden_broker_proto::release::{CommitId, ReleaseGrant, ReleaseTag, RepoName};
use warden_broker_proto::{Access, CreateRequest, GrantAccess, Window};

use super::{NOW, active, agent, approve, fingerprint, goal, grants, history, id, idle};
use crate::requests::{
    ActiveGrant, Destination, HistoryEntry, LinkHosts, PendingEntry, PendingView, ReleaseFacts,
    ReleasePolicy, ReleaseProgress,
};

pub(super) const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
pub(super) const KEY: &str = "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8";

pub(super) fn release_request() -> CreateRequest {
    CreateRequest {
        goal: goal("Release 1.2.3 of the example project"),
        access: Access::Release {
            repository: RepoName::try_from("example-owner/example-repo".to_owned()).unwrap(),
            tag: ReleaseTag::try_from("v1.2.3".to_owned()).unwrap(),
            commit: CommitId::try_from(COMMIT.to_owned()).unwrap(),
        },
        window: Window::D1,
        session: None,
        link: None,
    }
}

pub(super) fn release_policy() -> ReleasePolicy {
    ReleasePolicy {
        repository: RepoName::try_from("example-owner/example-repo".to_owned()).unwrap(),
        key_fingerprint: KEY.to_owned(),
        manifest: Some("example-1.2.3-SHA256SUMS".to_owned()),
        publish: true,
        key_digest: "1".repeat(64),
        app_digest: "2".repeat(64),
        settings: crate::requests::ReleaseSettings {
            tagger_name: "Release Bot".to_owned(),
            tagger_email: "release@example.com".to_owned(),
            manifest: None,
            app_id: "987654".to_owned(),
        },
    }
}

pub(super) fn release_facts(changelog: Option<&str>) -> ReleaseFacts {
    ReleaseFacts {
        commit_title: "Add the release workflow".to_owned(),
        commit_date: "2026-11-07T10:30:00Z".to_owned(),
        on_default_branch: true,
        changelog: changelog.map(str::to_owned),
        changelog_cut: false,
        tag_in_place: false,
        previous_tag: Some(ReleaseTag::try_from("v1.2.2".to_owned()).unwrap()),
    }
}

pub(super) const CHANGELOG: &str = "### Added\n\n- The release workflow.\n- A `--dry-run` flag.\n\n### Fixed\n\n- A crash when the manifest is empty.";

pub(super) fn release_view(facts: ReleaseFacts) -> PendingView {
    PendingView {
        is_left: false,
        id: id(1),
        agent: agent("build-agent"),
        fingerprint: fingerprint(1),
        request: release_request(),
        destination: Destination::Release(release_policy()),
        expires_at: NOW + 240,
        release: Some(facts),
        github: None,
        api: None,
        operation: None,
    }
}

pub(super) fn release_grants(progress: ReleaseProgress) -> Vec<ActiveGrant> {
    let policy = release_policy();
    let mut grant = active(
        11,
        release_request(),
        GrantAccess::Release(ReleaseGrant {
            repository: policy.repository.clone(),
            tag: ReleaseTag::try_from("v1.2.3".to_owned()).unwrap(),
            commit: CommitId::try_from(COMMIT.to_owned()).unwrap(),
            off_default_branch: false,
            key_fingerprint: policy.key_fingerprint.clone(),
            steps: policy.steps(false),
            digest: policy.digest(),
        }),
    );
    grant.not_after = NOW + 20 * 3600;
    grant.release = Some(progress);
    vec![grant]
}

pub(super) const HALFWAY: ReleaseProgress = ReleaseProgress {
    tag: true,
    manifest: false,
    publish: false,
};

/// A release of a commit that is not on the default branch, at `tag`.
pub(super) fn unmerged_view(tag: &str) -> PendingView {
    let mut facts = release_facts(Some(CHANGELOG));
    facts.on_default_branch = false;
    let mut view = release_view(facts);
    if let Access::Release { tag: asked, .. } = &mut view.request.access {
        *asked = tag.parse().unwrap();
    }
    view
}

/// The grant for [`unmerged_view`] of `tag`.
pub(super) fn unmerged_grants(tag: &str) -> Vec<ActiveGrant> {
    let mut grants = release_grants(HALFWAY);
    if let GrantAccess::Release(grant) = &mut grants[0].access {
        grant.off_default_branch = true;
        grant.tag = tag.parse().unwrap();
    }
    grants
}

/// The longest tag there can be, with nowhere to break it but between any two characters.
fn longest_tag() -> String {
    let start = "@example-organisation/command-line-tools@10.0.0-canary.20261226.1-";
    format!("{start}{}", "x".repeat(245 - start.len()))
}

fn pending_entry() -> PendingEntry {
    PendingEntry {
        id: id(11),
        agent: agent("build-agent"),
        fingerprint: fingerprint(11),
        request: release_request(),
        destination: Some(Destination::Release(release_policy())),
        expires_at: NOW + 240,
        is_left: false,
    }
}

/// The pages of a release request and grant.
pub(super) fn release_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let mut in_place = release_facts(Some(CHANGELOG));
    in_place.tag_in_place = true;
    let mut hostile = release_facts(Some(
        "<script>alert(1)</script> & \u{1b}[31mred\u{1b}[0m\n\u{202e}gnp.exe\n\u{2026}(cut)",
    ));
    hostile.changelog_cut = true;
    hostile.commit_title = "<b>Fix</b> \u{1b}[2J the build".to_owned();
    let mut untitled = release_facts(None);
    untitled.commit_title = String::new();
    let unmerged = unmerged_grants("hotfix/v1.2.4");
    let long = unmerged_grants(&longest_tag());
    vec![
        (
            "approve-release-no-title",
            approve(&release_view(untitled), &hosts, NOW),
        ),
        (
            "approve-release",
            approve(&release_view(release_facts(Some(CHANGELOG))), &hosts, NOW),
        ),
        (
            "approve-release-tag-in-place",
            approve(&release_view(in_place), &hosts, NOW),
        ),
        (
            "approve-release-no-changelog",
            approve(&release_view(release_facts(None)), &hosts, NOW),
        ),
        (
            "approve-release-hostile",
            approve(&release_view(hostile), &hosts, NOW),
        ),
        (
            "approve-release-unmerged",
            approve(&unmerged_view("hotfix/v1.2.4"), &hosts, NOW),
        ),
        (
            "grants-release-unmerged",
            grants(&unmerged, &idle(&unmerged), &hosts, NOW, 0),
        ),
        (
            "approve-release-long-tag",
            approve(&unmerged_view(&longest_tag()), &hosts, NOW),
        ),
        (
            "grants-release-long-tag",
            grants(&long, &idle(&long), &hosts, NOW, 0),
        ),
        (
            "pending-release",
            super::super::pending(&[pending_entry()], &hosts, NOW),
        ),
        (
            "grants-release",
            grants(
                &release_grants(HALFWAY),
                &idle(&release_grants(HALFWAY)),
                &hosts,
                NOW,
                0,
            ),
        ),
        (
            "history-release",
            history(
                &[HistoryEntry {
                    id: id(11),
                    agent: agent("build-agent"),
                    fingerprint: fingerprint(11),
                    request: release_request(),
                    status: "approved".to_owned(),
                    created_at: NOW - 600,
                    granted_secs: Some(86_400),
                    details: crate::requests::history::Details::default(),
                }],
                &hosts,
            ),
        ),
    ]
}
