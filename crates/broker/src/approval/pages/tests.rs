//! Fixtures for the page tests, every page rendered with them, and the tests
//! that name the page module's own items.
//!
//! The fixtures live here, in the parent of the per-page test modules under
//! `tests/`, so every one of those modules can use them without widening their
//! visibility.

mod accessibility;
mod approve_page;
mod format;
mod github_extras_page;
mod github_fixtures;
mod github_page;
mod grants_page;
mod history_page;
mod layout;
mod release_fixtures;
mod release_page;
mod self_contained;
mod wrong_clock_page;

use http::{HeaderName, Method};
use maud::Html;
use url::Url;
use warden_broker_proto::{
    Access, AgentName, ApiGrant, CommitSigningGrant, CreateRequest, Fingerprint, Goal, GrantAccess,
    Id, RelayGrant, SecretName, SshGrant, TargetName, UnixUser, Window,
};

use super::super::{LiveGrant, LiveProxyCall, LiveRelaySession};
use super::{
    approve, cancelled, enroll, grants, history, internal_error, not_found, not_pending,
    unavailable,
};
use crate::policy::{
    ApiSecretPolicy, CommitSigningPolicy, Listing, SshMode, SshTarget, ValueFormat,
};
use crate::requests::{
    ActiveGrant, Destination, HistoryEntry, LinkHosts, PendingEntry, PendingView,
};

const NOW: i64 = 1_800_000_000;

fn id(n: u8) -> Id {
    Id::try_from(format!("{n:032x}")).unwrap()
}

fn agent(name: &str) -> AgentName {
    AgentName::try_from(name.to_owned()).unwrap()
}

fn fingerprint(n: u8) -> Fingerprint {
    Fingerprint::try_from(format!("ab{n:02x}-cd{n:02x}-ef{n:02x}")).unwrap()
}

/// 300 characters of goal text, the longest realistic wrapping case.
fn long_goal() -> Goal {
    let text = "Rotate the build cache credentials and verify the nightly pipeline \
        still reaches the artifact store, then compare the checksum manifest \
        against the previous release before publishing the signed tarballs to \
        the mirror and notifying the maintainers in the release channel, as \
        agreed in the plan, today.";
    let goal = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        goal.chars().count(),
        300,
        "fixture must stay 300 characters"
    );
    Goal::try_from(goal).unwrap()
}

/// The longest agent name the protocol allows (32 characters).
fn long_agent() -> AgentName {
    let name = format!("a{}", "b-c".repeat(10) + "d");
    assert_eq!(name.len(), 32);
    agent(&name)
}

fn goal(text: &str) -> Goal {
    Goal::try_from(text.to_owned()).unwrap()
}

fn ssh_request(goal: Goal, window: Window) -> CreateRequest {
    CreateRequest {
        session: None,
        link: None,
        goal,
        access: Access::Ssh {
            target: TargetName::try_from("switch-01".to_owned()).unwrap(),
            user: UnixUser::try_from("deploy".to_owned()).unwrap(),
            public_key: "ssh-ed25519 AAAA".to_owned(),
        },
        window,
    }
}

fn api_request(goal: Goal, methods: &[&str]) -> CreateRequest {
    CreateRequest {
        session: None,
        link: None,
        goal,
        access: Access::Api {
            secret: SecretName::try_from("home-api".to_owned()).unwrap(),
            methods: Some(methods.iter().map(|m| (*m).to_owned()).collect()),
            path_prefix: Some("/v1/devices/".to_owned()),
        },
        window: Window::H1,
    }
}

fn ssh_destination(mode: SshMode) -> Destination {
    Destination::Ssh(SshTarget {
        name: TargetName::try_from("switch-01".to_owned()).unwrap(),
        host: "switch-01.lan".to_owned(),
        port: 22,
        mode,
        users: vec![UnixUser::try_from("deploy".to_owned()).unwrap()],
        max_window: Window::H4,
        host_keys: Vec::new(),
        listing: Listing::Full,
    })
}

fn api_destination() -> Destination {
    Destination::Api(ApiSecretPolicy {
        name: SecretName::try_from("home-api".to_owned()).unwrap(),
        origin: Url::parse("https://api.example.com").unwrap().origin(),
        header: HeaderName::from_static("authorization"),
        format: ValueFormat::default(),
        methods: vec![Method::GET, Method::HEAD, Method::POST, Method::DELETE],
        path_prefix: "/v1/".to_owned(),
        ca_pem: None,
        max_window: Window::H1,
        listing: Listing::Full,
    })
}

fn signing_request() -> CreateRequest {
    CreateRequest {
        goal: goal("Sign my commits on the warden repository"),
        access: Access::CommitSigning {},
        window: Window::D30,
        session: None,
        link: None,
    }
}

fn signing_destination() -> Destination {
    Destination::CommitSigning(CommitSigningPolicy {
        public_key: "ssh-ed25519 AAAA".to_owned(),
        key_fingerprint: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".to_owned(),
    })
}

fn signing_grants() -> Vec<ActiveGrant> {
    let mut grant = active(
        9,
        signing_request(),
        GrantAccess::CommitSigning(CommitSigningGrant {
            key_fingerprint: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".to_owned(),
            digest: "0".repeat(64),
        }),
    );
    grant.not_after = NOW + 26 * 86_400;
    vec![grant]
}

fn pending(agent: AgentName, request: CreateRequest, destination: Destination) -> PendingView {
    PendingView {
        id: id(1),
        agent,
        fingerprint: fingerprint(1),
        request,
        destination,
        expires_at: NOW + 240,
        release: None,
        github: None,
    }
}

fn api_grant(methods: &[&str]) -> ApiGrant {
    ApiGrant {
        secret: SecretName::try_from("home-api".to_owned()).unwrap(),
        origin: "https://api.example.com".to_owned(),
        methods: methods.iter().map(|m| (*m).to_owned()).collect(),
        path_prefix: "/v1/devices/".to_owned(),
        header: "authorization".to_owned(),
        digest: "0".repeat(64),
    }
}

fn active(n: u8, request: CreateRequest, access: GrantAccess) -> ActiveGrant {
    ActiveGrant {
        grant_id: id(n),
        agent: agent("build-agent"),
        fingerprint: fingerprint(n),
        request,
        access,
        not_before: NOW - 300,
        not_after: NOW + 1800,
        release: None,
        auto_approved: false,
        automatic_rule: None,
    }
}

fn active_grants() -> Vec<ActiveGrant> {
    let ssh = ssh_request(goal("Deploy the nightly build"), Window::M30);
    vec![
        active(
            2,
            ssh.clone(),
            GrantAccess::Ssh(SshGrant {
                certificate: "ssh-ed25519-cert-v01@openssh.com AAAA".to_owned(),
                host: "switch-01.lan".to_owned(),
                port: 22,
                user: UnixUser::try_from("deploy".to_owned()).unwrap(),
                host_keys: Vec::new(),
            }),
        ),
        active(
            3,
            api_request(long_goal(), &["GET"]),
            GrantAccess::Api(api_grant(&["GET", "HEAD"])),
        ),
        active(
            4,
            api_request(goal("Update a device"), &["POST"]),
            GrantAccess::Api(api_grant(&["GET", "POST"])),
        ),
        active(
            5,
            ssh,
            GrantAccess::Relay(RelayGrant {
                target: TargetName::try_from("switch-01".to_owned()).unwrap(),
                user: UnixUser::try_from("deploy".to_owned()).unwrap(),
                relay_host: "relay.lan".to_owned(),
                relay_port: 2222,
                relay_host_key: "ssh-ed25519 AAAA".to_owned(),
                digest: "0".repeat(64),
            }),
        ),
    ]
}

/// No activity under any of `grants`.
fn idle(grants: &[ActiveGrant]) -> Vec<LiveGrant<'static>> {
    grants
        .iter()
        .map(|grant| LiveGrant {
            grant_id: grant.grant_id.clone(),
            relay_sessions: Vec::new(),
            proxy_calls: Vec::new(),
        })
        .collect()
}

/// A relay grant with two sessions open, an API grant with a call in
/// flight (a long path, the wrapping case) and a certificate grant.
fn live_grants_fixture() -> (Vec<ActiveGrant>, Vec<LiveGrant<'static>>) {
    let mut all = active_grants();
    let grants = vec![all.remove(3), all.remove(2), all.remove(0)];
    let live = vec![
        LiveGrant {
            grant_id: grants[0].grant_id.clone(),
            relay_sessions: vec![
                LiveRelaySession {
                    started_at: NOW - 1260,
                    bytes_to_target: 1_234,
                    bytes_from_target: 3_456_789,
                    idle_secs: 750,
                },
                LiveRelaySession {
                    started_at: NOW - 95,
                    bytes_to_target: 512,
                    bytes_from_target: 48_200,
                    idle_secs: 2,
                },
            ],
            proxy_calls: Vec::new(),
        },
        LiveGrant {
            grant_id: grants[1].grant_id.clone(),
            relay_sessions: Vec::new(),
            proxy_calls: vec![LiveProxyCall {
                method: "POST",
                path: "/v1/devices/switch-01/interfaces/port-24/statistics/history/daily-summary",
                started_at: NOW - 4,
            }],
        },
        LiveGrant {
            grant_id: grants[2].grant_id.clone(),
            relay_sessions: Vec::new(),
            proxy_calls: Vec::new(),
        },
    ];
    (grants, live)
}

fn history_entries() -> Vec<HistoryEntry> {
    let entry = |n: u8, agent: AgentName, request, status: &str, granted_secs| HistoryEntry {
        id: id(n),
        agent,
        fingerprint: fingerprint(n),
        request,
        status: status.to_owned(),
        created_at: NOW - i64::from(n) * 600,
        granted_secs,
        details: crate::requests::history::Details::default(),
    };
    vec![
        entry(
            6,
            long_agent(),
            api_request(long_goal(), &["GET"]),
            "approved",
            Some(900),
        ),
        entry(
            7,
            agent("build-agent"),
            ssh_request(goal("Deploy the nightly build"), Window::H1),
            "denied",
            None,
        ),
        entry(
            8,
            agent("build-agent"),
            api_request(goal("Update a device"), &["POST"]),
            "expired",
            None,
        ),
    ]
}

/// A long SSH request, a read-only and a modifying API request, and one
/// whose current policy could not be read.
fn pending_entries() -> Vec<PendingEntry> {
    let entry = |n: u8, agent: AgentName, request, destination| PendingEntry {
        id: id(n),
        agent,
        fingerprint: fingerprint(n),
        request,
        destination,
        expires_at: NOW + 60 * i64::from(n),
    };
    vec![
        entry(
            2,
            long_agent(),
            ssh_request(long_goal(), Window::H1),
            Some(ssh_destination(SshMode::Relay)),
        ),
        entry(
            5,
            agent("build-agent"),
            api_request(goal("Read device status"), &["GET"]),
            Some(api_destination()),
        ),
        entry(
            8,
            agent("build-agent"),
            api_request(goal("Restart switch-01"), &["GET", "POST"]),
            Some(api_destination()),
        ),
        entry(
            9,
            agent("home-agent"),
            ssh_request(goal("Deploy the nightly build"), Window::M30),
            None,
        ),
    ]
}

/// `request` with a session label and a link, as long as they get in practice.
fn stated(mut request: CreateRequest) -> CreateRequest {
    request.session = Some("release-work on the nightly pipeline".parse().unwrap());
    request.link = Some(
        "https://git.example.com/acme/home-lab/pull/1234"
            .parse()
            .unwrap(),
    );
    request
}

/// The list a fixture's links are on.
fn stated_hosts() -> LinkHosts {
    LinkHosts::parse("git.example.com").unwrap()
}

/// The pages that show a session label and a link, one on a host off the list.
fn stated_pages() -> Vec<(&'static str, Html)> {
    let hosts = stated_hosts();
    let mut request = stated(ssh_request(goal("Deploy the nightly build"), Window::M30));
    let approve_page = approve(
        &pending(
            agent("build-agent"),
            request.clone(),
            ssh_destination(SshMode::Cert),
        ),
        &hosts,
        NOW,
    );
    let mut entries = pending_entries();
    entries.truncate(2);
    entries[0].request = stated(ssh_request(goal("Deploy the nightly build"), Window::H1));
    entries[1].request = stated(api_request(goal("Read device status"), &["GET"]));
    let mut active = active_grants();
    active.truncate(2);
    active[0].request = request.clone();
    active[1].request = stated(api_request(goal("Read device status"), &["GET"]));
    let mut past = history_entries();
    past[1].request = request.clone();
    request.link = Some("https://other.example.org/session".parse().unwrap());
    past[2].request = request.clone();
    let off_list = approve(
        &pending(
            agent("build-agent"),
            request,
            ssh_destination(SshMode::Cert),
        ),
        &hosts,
        NOW,
    );
    vec![
        ("approve-stated", approve_page),
        ("approve-stated-off-list", off_list),
        ("pending-stated", super::pending(&entries, &hosts, NOW)),
        (
            "grants-stated",
            grants(&active, &idle(&active), &hosts, NOW, 0),
        ),
        ("history-stated", history(&past, &hosts)),
    ]
}

/// The pages of a commit signing grant.
fn commit_signing_pages() -> Vec<(&'static str, Html)> {
    vec![
        (
            "approve-commit-signing",
            approve(
                &pending(
                    agent("build-agent"),
                    signing_request(),
                    signing_destination(),
                ),
                &LinkHosts::default(),
                NOW,
            ),
        ),
        (
            "grants-commit-signing",
            grants(
                &signing_grants(),
                &idle(&signing_grants()),
                &LinkHosts::default(),
                NOW,
                0,
            ),
        ),
        (
            "history-commit-signing",
            history(
                &[HistoryEntry {
                    id: id(9),
                    agent: agent("build-agent"),
                    fingerprint: fingerprint(9),
                    request: signing_request(),
                    status: "approved".to_owned(),
                    created_at: NOW - 600,
                    granted_secs: Some(2_592_000),
                    details: crate::requests::history::Details::default(),
                }],
                &LinkHosts::default(),
            ),
        ),
    ]
}

/// Pages showing the longest spelling, five of the longest words: what the
/// layouts must hold without clipping.
fn longest_fingerprint_pages() -> Vec<(&'static str, Html)> {
    let longest = || Fingerprint::try_from("0522-b233-6c22".to_owned()).unwrap();
    let hosts = LinkHosts::default();
    let mut view = pending(
        agent("build-agent"),
        ssh_request(goal("Deploy the nightly build"), Window::M30),
        ssh_destination(SshMode::Relay),
    );
    view.fingerprint = longest();
    let mut active = active_grants();
    for grant in &mut active {
        grant.fingerprint = longest();
    }
    let mut past = history_entries();
    for entry in &mut past {
        entry.fingerprint = longest();
    }
    let mut waiting = pending_entries();
    for entry in &mut waiting {
        entry.fingerprint = longest();
    }
    vec![
        ("approve-longest-fingerprint", approve(&view, &hosts, NOW)),
        (
            "grants-longest-fingerprint",
            grants(&active, &idle(&active), &hosts, NOW, 0),
        ),
        ("history-longest-fingerprint", history(&past, &hosts)),
        (
            "pending-longest-fingerprint",
            super::pending(&waiting, &hosts, NOW),
        ),
    ]
}

/// The pages of each kind of access added after the first three.
fn kind_pages() -> impl Iterator<Item = (&'static str, Html)> {
    commit_signing_pages()
        .into_iter()
        .chain(github_fixtures::github_token_pages())
        .chain(github_fixtures::github_extras_pages())
        .chain(release_fixtures::release_pages())
        .chain(longest_fingerprint_pages())
        .chain(automatic_pages())
        .chain(remembered_ssh_pages())
        .chain(wrong_clock_page::wrong_clock_pages())
}

fn remembered_ssh_pages() -> Vec<(&'static str, Html)> {
    use crate::requests::automatic::{ExactDetails, ExactScope, RuleTarget, page_fixture};
    let (mut rule, mut plan) = page_fixture();
    let mut grant = active_grants().pop().unwrap();
    grant.auto_approved = true;
    grant.automatic_rule = Some(rule.id.clone());
    grant.not_before = NOW - 180;
    grant.not_after = NOW + 720;
    let view = pending(
        grant.agent.clone(),
        grant.request.clone(),
        ssh_destination(SshMode::Relay),
    );
    rule.scope.target = RuleTarget::Exact(ExactScope {
        access: view.request.access.clone(),
        destination_digest: view.destination_digest(),
        details: ExactDetails::Ssh {
            relay: true,
            host: "switch-01.lan".to_owned(),
            port: 22,
        },
    });
    plan.scopes = vec![rule.scope.clone()];
    let saved = super::automatic::saved(&[rule], NOW);
    vec![
        (
            "automatic-ssh",
            super::automatic::review(
                &plan,
                "reviewed",
                "{}",
                Some((Window::M15, &view, "fixture")),
            ),
        ),
        (
            "access-ssh",
            super::access(&[grant], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
    ]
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
    };
    super::automatic::review(&plan, "reviewed", "{}", None)
}

fn file_settings() -> Html {
    let entry: crate::requests::automatic::FileEntry = toml::from_str(
        "agent='build-agent'\nowner='example-owner'\nmode='selected'\npermissions='pull_requests:write'"
    ).unwrap();
    super::automatic::page(&[], &[], None, NOW, Some(&[entry]))
}

fn picked_review(mut picked: crate::requests::automatic::RulePlan) -> Html {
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
    super::automatic::review(&picked, "reviewed", "{}", None)
}

fn automatic_pages() -> Vec<(&'static str, Html)> {
    use crate::requests::history::AutomaticDecision;

    let (rule, plan) = crate::requests::automatic::page_fixture();
    let agent = crate::agents::AgentInfo {
        name: rule.scope.agent.clone(),
        created_at: NOW - 86_400,
        revoked_at: None,
        auth: crate::agents::AuthKind::SshKey,
        fingerprint: Some(rule.scope.key_fingerprint.clone()),
    };
    let settings = super::automatic::page(
        std::slice::from_ref(&rule),
        std::slice::from_ref(&agent),
        None,
        NOW,
        None,
    );
    let reviewed = super::automatic::review(&plan, "reviewed", "{}", None);
    let mut scheduled = plan.clone();
    if let crate::requests::automatic::RuleTarget::Github(target) = &mut scheduled.scopes[0].target
    {
        let profile = warden_broker_proto::github_token::ReadProfile::Reviews;
        target.scheduled = Some(profile);
        target.permissions = profile.permissions().unwrap();
        target.extras = None;
    }
    let version = super::automatic::version(&rule.id, rule.revision, &rule.scope);
    let saved = super::automatic::saved(std::slice::from_ref(&rule), NOW);
    let crate::requests::automatic::RuleTarget::Github(github) = &rule.scope.target else {
        unreachable!()
    };
    let request = github_fixtures::extras_view("checks:read");
    let combined = super::automatic::review(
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
    grant.automatic_rule = Some(rule.id.clone());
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
                    rule: rule.id,
                    revision: 1,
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
            super::automatic::page(&[], std::slice::from_ref(&agent), None, NOW, None),
        ),
        (
            "automatic-read-review",
            super::automatic::review(&scheduled, "reviewed", "{}", None),
        ),
        ("automatic-review", reviewed),
        ("automatic-picked", picked_review(plan)),
        ("automatic-combined", combined),
        (
            "access-saved-only",
            super::access(&[], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
        ("automatic-version", version),
        (
            "grants-automatic",
            super::access(&[grant], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
        ("history-automatic", history(&past, &LinkHosts::default())),
    ]
}

/// Every page with fixture data, named for the screenshot script.
fn pages() -> Vec<(&'static str, Html)> {
    let long = long_goal();
    // The editable field preserves a request outside the presets.
    let mut modify = api_request(long.clone(), &["GET", "POST", "DELETE"]);
    modify.window = Window::H4;
    let active = active_grants();
    let (live_grants, live) = live_grants_fixture();
    vec![
        (
            "approve-ssh-cert",
            approve(
                &pending(
                    long_agent(),
                    ssh_request(long.clone(), Window::H1),
                    ssh_destination(SshMode::Cert),
                ),
                &LinkHosts::default(),
                NOW,
            ),
        ),
        (
            "approve-ssh-relay",
            approve(
                &pending(
                    agent("build-agent"),
                    ssh_request(goal("Deploy the nightly build"), Window::M30),
                    ssh_destination(SshMode::Relay),
                ),
                &LinkHosts::default(),
                NOW,
            ),
        ),
        (
            "approve-api-read-only",
            approve(
                &pending(
                    agent("build-agent"),
                    api_request(goal("Read device status"), &["GET"]),
                    api_destination(),
                ),
                &LinkHosts::default(),
                NOW,
            ),
        ),
        (
            "approve-api-modify",
            approve(
                &pending(long_agent(), modify, api_destination()),
                &LinkHosts::default(),
                NOW,
            ),
        ),
        ("not-pending", not_pending()),
        ("cancelled", cancelled()),
        ("not-found", not_found()),
        ("unavailable", unavailable("The broker is starting up.")),
        ("internal-error", internal_error()),
        (
            "grants-empty",
            grants(&[], &[], &LinkHosts::default(), NOW, 0),
        ),
        (
            "grants-empty-unwritten",
            grants(&[], &[], &LinkHosts::default(), NOW, 2),
        ),
        (
            "grants",
            grants(&active, &idle(&active), &LinkHosts::default(), NOW, 0),
        ),
        (
            "grants-unwritten",
            grants(&active, &idle(&active), &LinkHosts::default(), NOW, 2),
        ),
        (
            "grants-live",
            grants(&live_grants, &live, &LinkHosts::default(), NOW, 0),
        ),
        ("history-empty", history(&[], &LinkHosts::default())),
        (
            "history",
            history(&history_entries(), &LinkHosts::default()),
        ),
        ("enroll", enroll()),
        (
            "pending-empty",
            super::pending(&[], &LinkHosts::default(), NOW),
        ),
        (
            "pending",
            super::pending(&pending_entries(), &LinkHosts::default(), NOW),
        ),
        // The screenshots show the viewport only: these two first.
        (
            "pending-modify-and-outage",
            super::pending(&pending_entries()[2..], &LinkHosts::default(), NOW),
        ),
    ]
    .into_iter()
    .chain(stated_pages())
    .chain(kind_pages())
    .chain(stacked_pages())
    .collect()
}

/// Towers of combining marks above and below, as a request stored before they
/// were refused may hold them: `marks` of each.
fn stacked<T: serde::de::DeserializeOwned>(before: &str, marks: usize, after: &str) -> T {
    let text = format!(
        "{before}{}{}{after}",
        "\u{30d}".repeat(marks),
        "\u{329}".repeat(marks)
    );
    serde_json::from_value(text.into()).unwrap()
}

fn stacked_request() -> CreateRequest {
    let mut request = ssh_request(goal("replaced below"), Window::M30);
    request.goal = stacked("Deploy the Z", 40, " nightly build");
    request.session = Some(stacked("release Z", 20, " work"));
    request
}

/// The pages that show an agent's free text, with text that would draw over its
/// neighbours if it were not clipped.
fn stacked_pages() -> Vec<(&'static str, Html)> {
    let hosts = stated_hosts();
    let view = pending(
        agent("build-agent"),
        stacked_request(),
        ssh_destination(SshMode::Cert),
    );
    let mut entries = pending_entries();
    entries.truncate(2);
    for entry in &mut entries {
        entry.request = stacked_request();
    }
    let mut grant = active_grants().remove(0);
    grant.request = stacked_request();
    let mut history_entry = history_entries().remove(1);
    history_entry.request = stacked_request();
    vec![
        ("approve-stacked-marks", approve(&view, &hosts, NOW)),
        (
            "pending-stacked-marks",
            super::pending(&entries, &hosts, NOW),
        ),
        (
            "grants-stacked-marks",
            grants(std::slice::from_ref(&grant), &[], &hosts, NOW, 0),
        ),
        ("history-stacked-marks", history(&[history_entry], &hosts)),
    ]
}

/// The class the stylesheet clips at, so that marks stay inside the text's own box.
#[test]
fn free_text_from_an_agent_is_in_a_clipped_box() {
    let request = stacked_request();
    let goal = format!("<bdi class=\"said\">{}</bdi>", request.goal);
    let session = format!("<bdi class=\"said\">{}</bdi>", request.session.unwrap());
    for (name, page) in stacked_pages() {
        let html = page.into_string();
        assert!(html.contains(&goal), "{name}: {html}");
        assert!(html.contains(&session), "{name}: {html}");
    }
}

/// What makes the class clip, and the script's rows that carry it.
#[test]
fn the_stylesheet_clips_free_text_and_the_script_uses_its_class() {
    let css = include_str!("../warden.css");
    let (_, rest) = css.split_once("\n.said{").unwrap();
    let (rule, _) = rest.split_once('}').unwrap();
    let declared: Vec<&str> = rule.split(';').collect();
    // `overflow` does nothing on an inline box.
    for declaration in ["display:inline-block", "max-width:100%", "overflow:clip"] {
        assert!(declared.contains(&declaration), "{declaration}: {rule}");
    }
    let script = include_str!("../warden.js");
    assert!(
        script.contains("el('bdi', 'said', `${call.method} ${call.path}`)"),
        "a call in flight is shown without the class"
    );
}

/// The class that gives a link its colour in both schemes and a full-height target.
#[test]
fn standalone_links_on_the_automatic_pages_are_styled() {
    let settings = super::automatic::page(&[], &[], None, NOW, None).into_string();
    assert!(
        settings.contains(r#"<a class="text-link" href="/grants">Back to Access</a>"#),
        "{settings}"
    );
}

#[test]
fn pending_cards_offer_both_decisions_and_never_guess_at_the_scope() {
    let entries = pending_entries();
    let html = super::pending(&entries, &LinkHosts::default(), NOW).into_string();
    assert_eq!(html.matches("<section class=\"card pending\"").count(), 4);
    assert_eq!(html.matches("Review</button>").count(), 4, "{html}");
    assert_eq!(html.matches(">Deny</button>").count(), 4, "{html}");
    for entry in &entries {
        assert!(html.contains(entry.fingerprint.as_str()), "{html}");
        assert!(html.contains(&entry.fingerprint.words()), "{html}");
    }
    assert!(
        html.contains(r#"<bdi class="said">Restart switch-01</bdi>"#),
        "{html}"
    );
    assert!(html.contains("Can modify: POST"), "{html}");
    // No link to a token, and no form: everything goes through a POST.
    assert!(!html.contains("/approve/"), "{html}");
    assert!(!html.contains("<form"), "{html}");

    // With the policy unreadable the card does not say read-only or not.
    let unread = super::pending(&entries[3..], &LinkHosts::default(), NOW).into_string();
    assert!(unread.contains("could not be read"), "{unread}");
    assert!(!unread.contains("Read-only"), "{unread}");
    assert!(!unread.contains("Can modify"), "{unread}");

    let html = super::pending(&[], &LinkHosts::default(), NOW).into_string();
    assert!(html.contains("Nothing waiting"), "{html}");
    // The empty state refreshes too, and has room for what a denial said.
    assert!(html.contains(r#"data-pending="empty""#), "{html}");
    assert!(html.contains(r#"<p class="result" id="result""#), "{html}");
    assert!(html.contains("/static/warden.js"), "{html}");
    assert_eq!(
        html.matches(r#"<a href="/pending" aria-current="page">"#)
            .count(),
        2,
        "{html}"
    );
}

#[test]
fn badges_say_read_only_or_what_can_modify() {
    let read_only = super::read_only_badge().into_string();
    assert!(
        read_only.starts_with(r#"<strong class="badge readonly"><svg "#),
        "{read_only}"
    );
    assert!(
        read_only.ends_with("</svg> Read-only</strong>"),
        "{read_only}"
    );
    let modify = super::can_modify_badge("POST, <PUT>").into_string();
    assert!(
        modify.starts_with(r#"<strong class="badge modify"><svg "#),
        "{modify}"
    );
    assert!(
        modify.ends_with("</svg> Can modify: POST, &lt;PUT&gt;</strong>"),
        "{modify}"
    );
}

/// The page must also be true where the code was printed by something other than
/// `warden-server enroll`.
#[test]
fn enrollment_page_covers_a_code_already_shown_in_a_terminal() {
    let html = enroll().into_string();
    assert!(
        html.contains("Enter the enrollment code from your terminal."),
        "{html}"
    );
    assert!(
        html.contains("On a server, <code>warden-server enroll</code> prints one."),
        "{html}"
    );
}
