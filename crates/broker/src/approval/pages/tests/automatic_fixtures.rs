//! The pages of automatic approval rules and of the grants they made.

use maud::Html;
use warden_broker_proto::{Id, Window};

use super::super::{access, automatic, history};
use super::{NOW, active_grants, github_fixtures, history_entries, id, pending, ssh_destination};
use crate::policy::SshMode;
use crate::requests::automatic::{BoundKey, Rule, RulePlan, RuleVersion};
use crate::requests::{HistoryEntry, LinkHosts, LinkedRule};

/// The first version of `rule`, behind a decision.
pub(super) const fn linked(rule: Id) -> LinkedRule {
    LinkedRule { rule, revision: 1 }
}

pub(super) fn remembered_ssh_pages() -> Vec<(&'static str, Html)> {
    use crate::requests::automatic::{
        CurrentSettings, ExactDetails, ExactScope, RuleTarget, page_fixture,
    };
    let (mut rule, mut plan) = page_fixture();
    let mut grant = active_grants().pop().unwrap();
    grant.auto_approved = true;
    grant.automatic_rule = Some(linked(rule.id.clone()));
    grant.not_before = NOW - 180;
    grant.not_after = NOW + 720;
    let view = pending(
        grant.agent.clone(),
        grant.request.clone(),
        ssh_destination(SshMode::Relay),
    );
    rule.scope.target = RuleTarget::Exact(ExactScope {
        provider_limit: None,
        access: view.request.access.clone(),
        destination_digest: view.destination_digest(),
        details: ExactDetails::Ssh {
            relay: true,
            host: "switch-01.lan".to_owned(),
            port: 22,
        },
    });
    plan.scopes = vec![rule.scope.clone()];
    let saved = automatic::saved(std::slice::from_ref(&rule), NOW);
    let mut stopped = rule;
    stopped.state = "needs_review".to_owned();
    let mut current = plan.clone();
    current.scopes[0].cap = Window::H4;
    if let RuleTarget::Exact(exact) = &mut current.scopes[0].target {
        exact.destination_digest = "2".repeat(64);
        exact.details = ExactDetails::Ssh {
            relay: true,
            host: "switch-02.lan".to_owned(),
            port: 2222,
        };
    }
    let current = current.replacing(
        stopped.clone(),
        CurrentSettings::Ssh {
            host_keys: vec![format!("SHA256:{}", "Ab3".repeat(14) + "x")],
        },
    );
    let mut release = stopped.clone();
    if let RuleTarget::Exact(exact) = &mut release.scope.target {
        exact.access = warden_broker_proto::Access::Release {
            repository: "example-owner/example-repo".parse().unwrap(),
            tag: "v1.2.3".parse().unwrap(),
            commit: "1".repeat(40).parse().unwrap(),
        };
        exact.details = ExactDetails::Release {
            facts_digest: "3".repeat(64),
            manifest: Some("SHA256SUMS".to_owned()),
            publish: true,
            tag_in_place: false,
            off_default_branch: false,
        };
    }
    let mut pages = changed_reviews(&plan, &stopped, &release);
    pages.extend([
        (
            "automatic-changed",
            automatic::review(&current, "reviewed", "{}", None),
        ),
        (
            "automatic-changed-request",
            automatic::review(
                &current,
                "reviewed",
                "{}",
                Some((Window::M15, &view, "fixture")),
            ),
        ),
        (
            "automatic-edit-stopped",
            automatic::page(&[], &[], Some(&stopped), NOW, None),
        ),
        (
            "automatic-stopped",
            automatic::page(&[release, stopped], &[], None, NOW, None),
        ),
        (
            "automatic-ssh",
            automatic::review(
                &plan,
                "reviewed",
                "{}",
                Some((Window::M15, &view, "fixture")),
            ),
        ),
        (
            "access-ssh",
            access(&[grant], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
    ]);
    pages
}

/// The reviews of rules that stopped, one for each way the page tells what changed.
fn changed_reviews(plan: &RulePlan, stopped: &Rule, release: &Rule) -> Vec<(&'static str, Html)> {
    vec![
        ("automatic-changed-release", changed_release(plan, release)),
        ("automatic-changed-nomad", changed_nomad(plan, stopped)),
        ("automatic-changed-api", changed_api(plan, stopped)),
        ("automatic-changed-key", changed_key(plan, release)),
    ]
}

/// The review of a rule for a release that stopped as the agent's key changed.
fn changed_key(plan: &RulePlan, release: &Rule) -> Html {
    let mut new = plan.clone();
    new.scopes = vec![release.scope.clone()];
    new.scopes[0].key_fingerprint = format!("SHA256:{}", "Cd4".repeat(14) + "y");
    let current = crate::requests::automatic::CurrentSettings::NotRead;
    let new = new.replacing(release.clone(), current);
    automatic::review(&new, "reviewed", "{}", None)
}

/// The replacement of a release rule of which only the key's item or the App changed.
fn changed_release(plan: &RulePlan, release: &Rule) -> Html {
    use crate::requests::automatic::{CurrentSettings, ExactDetails, RuleTarget};

    let mut old = release.clone();
    if let RuleTarget::Exact(exact) = &mut old.scope.target
        && let ExactDetails::Release { manifest, .. } = &mut exact.details
    {
        *manifest = None;
    }
    let mut new = plan.clone();
    new.scopes = vec![old.scope.clone()];
    if let RuleTarget::Exact(exact) = &mut new.scopes[0].target {
        exact.destination_digest = "6".repeat(64);
    }
    let policy = super::release_fixtures::release_policy();
    let current = CurrentSettings::Release {
        signing_key: policy.key_fingerprint,
        settings: policy.settings,
    };
    automatic::review(&new.replacing(old, current), "reviewed", "{}", None)
}

/// The same release can leave the default branch, when that branch is rewritten.
#[test]
fn a_review_says_that_the_code_is_no_longer_merged() {
    use crate::requests::automatic::{ExactDetails, ExactScope, RuleTarget, page_fixture};
    use warden_broker_proto::Access;

    let release = |off_default_branch| {
        let mut scope = page_fixture().0.scope;
        scope.target = RuleTarget::Exact(ExactScope {
            access: Access::Release {
                repository: "example-owner/example-repo".parse().unwrap(),
                tag: "v1.2.3".parse().unwrap(),
                commit: "1".repeat(40).parse().unwrap(),
            },
            destination_digest: "2".repeat(64),
            details: ExactDetails::Release {
                facts_digest: "3".repeat(64),
                manifest: None,
                publish: true,
                tag_in_place: false,
                off_default_branch,
            },
            provider_limit: None,
        });
        scope
    };
    let changes = |old, new| {
        crate::approval::pages::rule_changes::section(&release(old), &release(new), None, None)
            .into_string()
    };
    let row = "Merged into the default branch";
    assert!(changes(false, true).contains(row));
    assert!(!changes(true, true).contains(row));
}

/// The review of a Nomad rule, of whose settings the page can show none.
fn changed_nomad(plan: &RulePlan, stopped: &Rule) -> Html {
    use crate::requests::automatic::{ExactDetails, ExactScope, RuleTarget};
    use warden_broker_proto::ApiGrant;

    let digest = "7".repeat(64);
    let mut old = stopped.clone();
    old.scope.target = RuleTarget::Exact(ExactScope {
        provider_limit: Some(Window::M15),
        access: super::api_request(super::goal("Check health"), &["GET"]).access,
        destination_digest: digest.clone(),
        details: ExactDetails::Api(ApiGrant {
            secret: "scheduler".parse().unwrap(),
            origin: "https://nomad.example.com".to_owned(),
            methods: vec!["GET".to_owned()],
            path_prefix: "/warden/nomad/health".to_owned(),
            header: "x-nomad-token".to_owned(),
            digest,
        }),
    });
    let mut new = plan.clone();
    new.scopes = vec![old.scope.clone()];
    if let RuleTarget::Exact(exact) = &mut new.scopes[0].target {
        exact.destination_digest = "8".repeat(64);
    }
    // A provider's settings cannot be shown.
    automatic::review(&new.replacing(old, None), "reviewed", "{}", None)
}

/// The review of an API rule of which only settings that the rule does not store changed.
fn changed_api(plan: &RulePlan, stopped: &Rule) -> Html {
    use crate::requests::automatic::{CurrentSettings, ExactDetails, ExactScope, RuleTarget};

    let digest = "4".repeat(64);
    let mut old = stopped.clone();
    old.scope.target = RuleTarget::Exact(ExactScope {
        provider_limit: None,
        access: super::api_request(super::goal("Read devices"), &["GET"]).access,
        destination_digest: digest.clone(),
        details: ExactDetails::Api(warden_broker_proto::ApiGrant {
            secret: "home-api".parse().unwrap(),
            origin: "https://api.example.com".to_owned(),
            methods: vec!["GET".to_owned()],
            path_prefix: "/v1/devices/".to_owned(),
            header: "authorization".to_owned(),
            digest,
        }),
    });
    let mut new = plan.clone();
    new.scopes = vec![old.scope.clone()];
    if let RuleTarget::Exact(exact) = &mut new.scopes[0].target {
        exact.destination_digest = "5".repeat(64);
    }
    let current = CurrentSettings::Api {
        header: "authorization: Token {{secret}}".to_owned(),
        methods: "GET, POST".to_owned(),
        path_prefix: "/v1/".to_owned(),
        pinned_ca: vec![["A1"; 32].join(":")],
    };
    automatic::review(&new.replacing(old, current), "reviewed", "{}", None)
}

fn installation_review() -> Html {
    let (_, mut plan) = crate::requests::automatic::page_fixture();
    plan.scopes[0].target = crate::requests::automatic::RuleTarget::Installation {
        file_owner: Some("example-owner".to_owned()),
        installation_id: 1234,
        app_digest: "example".to_owned(),
        permissions: crate::requests::automatic::InstallationPermissions::Selected(
            warden_broker_proto::github_permissions::PermissionSet::parse("pull_requests:write")
                .unwrap(),
        ),
        full_reach: true,
    };
    automatic::review(&plan, "reviewed", "{}", None)
}

fn file_settings() -> Html {
    let entry: crate::requests::automatic::FileEntry = toml::from_str(
        "agent='build-agent'\nowner='example-owner'\nmode='selected'\npermissions='pull_requests:write'"
    ).unwrap();
    automatic::page(&[], &[], None, NOW, Some(&[entry]))
}

fn picked_review(mut picked: RulePlan) -> Html {
    if let crate::requests::automatic::RuleTarget::Github(target) = &mut picked.scopes[0].target {
        use warden_broker_proto::github_permissions::PermissionSet;

        target.repositories[0].name = "orchard/harvest".parse().unwrap();
        let extras =
            PermissionSet::parse("new_permission_2027:read,organization_projects:admin").unwrap();
        target.permissions = PermissionSet::parse("contents:write,pull_requests:read")
            .unwrap()
            .union(&extras);
        target.extras = Some(extras);
    }
    automatic::review(&picked, "reviewed", "{}", None)
}

/// The review and the card of a rule for an agent with a bearer key.
pub(super) fn plain_token_pages() -> Vec<(&'static str, Html)> {
    let (mut rule, mut plan) = crate::requests::automatic::page_fixture();
    rule.scope.key_fingerprint = format!("token:{}", "Ef5".repeat(14) + "z");
    plan.scopes = vec![rule.scope.clone()];
    let request = github_fixtures::extras_view("checks:read");
    let approval = Some((Window::M15, &request, "fixture"));
    vec![
        (
            "automatic-token-review",
            automatic::review(&plan, "reviewed", "{}", None),
        ),
        (
            "automatic-token-combined",
            automatic::review(&plan, "reviewed", "{}", approval),
        ),
        ("automatic-token-version", version(&rule)),
        (
            "automatic-token-saved",
            automatic::page(std::slice::from_ref(&rule), &[], None, NOW, None),
        ),
        ("automatic-token-revoked", {
            let mut revoked = rule;
            revoked.key = BoundKey::Revoked;
            automatic::page(&[revoked], &[], None, NOW, None)
        }),
    ]
}

/// The page of the version that `rule` has now.
fn version(rule: &Rule) -> Html {
    let version = RuleVersion {
        scope: rule.scope.clone(),
        key: rule.key,
        enabled: rule.state == "enabled",
    };
    automatic::version(&rule.id, rule.revision, &version, NOW)
}

pub(super) fn automatic_pages() -> Vec<(&'static str, Html)> {
    use crate::requests::history::AutomaticDecision;

    let (rule, plan) = crate::requests::automatic::page_fixture();
    let agent = crate::agents::AgentInfo {
        name: rule.scope.agent.clone(),
        created_at: NOW - 86_400,
        revoked_at: None,
        auth: crate::agents::AuthKind::SshKey,
        fingerprint: Some(rule.scope.key_fingerprint.clone()),
    };
    let settings = automatic::page(
        std::slice::from_ref(&rule),
        std::slice::from_ref(&agent),
        None,
        NOW,
        None,
    );
    let reviewed = automatic::review(&plan, "reviewed", "{}", None);
    let mut scheduled = plan.clone();
    if let crate::requests::automatic::RuleTarget::Github(target) = &mut scheduled.scopes[0].target
    {
        let profile = warden_broker_proto::github_token::ReadProfile::Reviews;
        target.scheduled = Some(profile);
        target.permissions = profile.permissions().unwrap();
        target.extras = None;
    }
    let version = version(&rule);
    let saved = automatic::saved(std::slice::from_ref(&rule), NOW);
    let crate::requests::automatic::RuleTarget::Github(github) = &rule.scope.target else {
        unreachable!()
    };
    let request = github_fixtures::extras_view("checks:read");
    let combined = automatic::review(
        &plan,
        "reviewed",
        "{}",
        Some((Window::M15, &request, "fixture")),
    );
    let mut grant = github_fixtures::github_grant(
        12,
        warden_broker_proto::github_token::GrantScope::repositories(vec![
            github.repositories[0].clone(),
        ])
        .unwrap(),
    );
    grant.automatic_rule = Some(linked(rule.id.clone()));
    grant.auto_approved = true;
    grant.not_before = NOW - 120;
    grant.not_after = NOW + 780;
    let mut past = history_entries();
    past.insert(
        0,
        HistoryEntry {
            id: id(12),
            agent: grant.agent.clone(),
            fingerprint: grant.fingerprint.clone(),
            request: grant.request.clone(),
            status: "approved".to_owned(),
            created_at: NOW - 120,
            granted_secs: Some(900),
            details: crate::requests::history::Details {
                automatic: Some(AutomaticDecision {
                    linked: linked(rule.id),
                    reused: false,
                }),
                grant: Some(grant.grant_id.clone()),
                grant_expires: Some(NOW + 780),
                ..Default::default()
            },
        },
    );
    vec![
        ("automatic-settings", settings),
        ("automatic-installation", installation_review()),
        ("automatic-file", file_settings()),
        (
            "automatic-read-settings",
            automatic::page(&[], std::slice::from_ref(&agent), None, NOW, None),
        ),
        (
            "automatic-read-review",
            automatic::review(&scheduled, "reviewed", "{}", None),
        ),
        ("automatic-review", reviewed),
        ("automatic-picked", picked_review(plan)),
        ("automatic-combined", combined),
        (
            "access-saved-only",
            access(&[], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
        ("automatic-version", version),
        (
            "grants-automatic",
            access(&[grant], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
        ("history-automatic", history(&past, &LinkHosts::default())),
    ]
}
