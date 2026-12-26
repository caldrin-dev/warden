//! Fixtures for the page tests, every page rendered with them, and the tests
//! that name the page module's own items.
//!
//! The fixtures live here, in the parent of the per-page test modules under
//! `tests/`, so every one of those modules can use them without widening their
//! visibility.

mod accessibility;
mod approve_page;
mod automatic_fixtures;
mod choose_page;
mod damaged_page;
mod earlier_reach_page;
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
mod stacked_text;
mod wrong_clock_page;

use automatic_fixtures::{automatic_pages, plain_token_pages, remembered_ssh_pages};
use stacked_text::stacked_pages;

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
    unavailable, unreadable_grant,
};
use crate::policy::{
    AllowedMethods, ApiSecretPolicy, CommitSigningPolicy, Listing, SshMode, SshTarget, ValueFormat,
};
use crate::requests::{
    ActiveGrant, Cancellation, Destination, HistoryEntry, LinkHosts, PendingEntry, PendingView,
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
        methods: AllowedMethods::Listed(vec![
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::DELETE,
        ]),
        path_prefix: "/v1/".to_owned(),
        ca_pem: None,
        provider_max: None,
        listing: Listing::Full,
    })
}

/// [`api_destination`] for an item without `methods`.
fn any_method_destination() -> Destination {
    let mut destination = api_destination();
    if let Destination::Api(policy) = &mut destination {
        policy.methods = AllowedMethods::Any;
    }
    destination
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
        api: None,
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
        withheld: None,
        unused: None,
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
        .chain(choose_page::choose_pages())
        .chain(release_fixtures::release_pages())
        .chain(longest_fingerprint_pages())
        .chain(automatic_pages())
        .chain(earlier_reach_page::pages())
        .chain(plain_token_pages())
        .chain(remembered_ssh_pages())
        .chain([approve_page::no_passkey_page()])
        .chain(wrong_clock_page::wrong_clock_pages())
        .chain([history_page::damaged_page()])
        .chain(damaged_page::damaged_pages())
        .chain(operation_pages())
        .chain([(
            "unreadable-grant",
            unreadable_grant(
                "Active grant 0123456789abcdef0123456789abcdef of build-agent cannot be read. \
                 Nothing was done. Revoke it on Access first.",
            ),
        )])
}

fn proxy_saved_page(rule: &str, deploy: &super::operation::View<'_>) -> Html {
    let saved = super::operation::saved(
        &[(
            rule.to_owned(),
            format!(
                "Nomad deploy worker · namespace default · region global\nDevice-wide build-agent · cluster · example/service · project {}\nReturns {}\nMatching: fresh positive plan index\nSource: {}",
                deploy.op.scope().project,
                deploy.disclosure,
                deploy.op.digest()
            ),
            NOW + 900,
            5,
        )],
        NOW,
    );
    super::access(&[], &[], &LinkHosts::default(), NOW, 0, &saved)
}

fn operation_pages() -> [(&'static str, Html); 7] {
    let operation = warden_broker_proto::operation::Operation::parse(
        include_str!("../../../../../fuzz/seeds/proxy_operation/nomad")
            .trim()
            .as_bytes(),
        1_700_000_001,
    )
    .unwrap();
    let review = super::operation::View {
        rule: None,
        open: true,
        deployment_log: None,
        automatic: Some(false),
        agent: &agent("build-agent"),
        device_wide: true,
        goal: &Goal::try_from("Check the build queue".to_owned()).unwrap(),
        op: &operation,
        origin: "https://cluster.example:4646",
        line: "GET /v1/jobs?namespace=build",
        details: "accept: application/json\nBody: ",
        effects: "Read job metadata with management access.",
        disclosure: "HTTP status, query metadata and workload names.",
    };
    let mut scope = operation.scope().clone();
    scope.deployment = Some("f".repeat(64).parse().unwrap());
    scope.provider = warden_broker_proto::operation::Provider::Nomad {
        namespace: "default".into(),
        region: "global".into(),
    };
    let deployment = warden_broker_proto::operation::Operation::bind(
        &scope,
        warden_broker_proto::operation::Request {
            transport: warden_broker_proto::operation::Transport::Http,
            method: &Method::PUT,
            path_and_query: &"/v1/job/worker/plan".parse().unwrap(),
            headers: &[],
            body: b"{}",
        },
        1_700_000_001,
    )
    .unwrap();
    let deploy = super::operation::View {
        automatic: Some(true),
        op: &deployment,
        goal: &Goal::try_from("Deploy the staging service".to_owned()).unwrap(),
        line: "PUT /v1/job/worker/plan",
        effects: "Plan job worker, then register this exact job once at modify index 8. Management access can execute code, persist access or replace the broker. Allow up to 24 reads from returned IDs for at most five minutes. This includes two cleanup lookups limited to the registered job ID, namespace and revision. Deletion requires separate approval.",
        disclosure: "Plan changes and counts, evaluation and deployment status, allocation and task names, IDs, timestamps and indexes.",
        ..review
    };
    let rule = "22222222222222222222222222222222";
    [
        ("proxy-saved", proxy_saved_page(rule, &deploy)),
        (
            "proxy-approved",
            super::operation::render(
                &super::operation::View {
                    rule: Some(rule),
                    ..deploy
                },
                crate::operation::Status::Approved,
                1_700_000_001,
            ),
        ),
        (
            "approve-deployment-log",
            super::operation::render(
                &super::operation::View {
                    deployment_log: Some(&warden_broker_proto::launch::Log {
                        task: "app".into(),
                        stream: "stderr".into(),
                    }),
                    ..deploy
                },
                crate::operation::Status::Pending,
                1_700_000_001,
            ),
        ),
        (
            "approve-deployment",
            super::operation::render(&deploy, crate::operation::Status::Pending, 1_700_000_001),
        ),
        (
            "deployment-active",
            super::operation::render(&deploy, crate::operation::Status::Completed, 1_700_000_001),
        ),
        (
            "approve-operation",
            super::operation::render(&review, crate::operation::Status::Pending, 1_700_000_001),
        ),
        (
            "approved-operation",
            super::operation::render(&review, crate::operation::Status::Approved, 1_700_000_001),
        ),
    ]
}

/// The pages of a link that approves nothing.
fn end_pages() -> Vec<(&'static str, Html)> {
    vec![
        ("not-pending", not_pending()),
        ("cancelled", cancelled(&Cancellation(None))),
        (
            "cancelled-unheard",
            cancelled(&Cancellation(Some("the agent stopped waiting".to_owned()))),
        ),
        ("not-found", not_found()),
        ("unavailable", unavailable("The broker is starting up.")),
        ("internal-error", internal_error()),
    ]
}

/// Every page with fixture data, named for the screenshot script.
fn pages() -> Vec<(&'static str, Html)> {
    let long = long_goal();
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
    .chain(api_pages())
    .chain(end_pages())
    .chain(stated_pages())
    .chain(kind_pages())
    .chain(stacked_pages())
    .collect()
}

/// A secret that became a provider's certainly changed its kind, whatever else differs.
#[test]
fn a_review_says_that_the_kind_of_secret_changed() {
    use crate::requests::automatic::{ExactDetails, ExactScope, RuleTarget, page_fixture};
    use warden_broker_proto::ApiGrant;

    let mut old = page_fixture().0.scope;
    let grant = ApiGrant {
        secret: "home-api".parse().unwrap(),
        origin: "https://api.example.com".to_owned(),
        methods: vec!["GET".to_owned()],
        path_prefix: "/v1/".to_owned(),
        header: "authorization".to_owned(),
        digest: "1".repeat(64),
    };
    old.target = RuleTarget::Exact(ExactScope {
        access: api_request(goal("Read devices"), &["GET"]).access,
        destination_digest: grant.digest.clone(),
        details: ExactDetails::Api(grant.clone()),
        provider_limit: None,
    });
    let mut new = old.clone();
    new.target = RuleTarget::Exact(ExactScope {
        access: api_request(goal("Read devices"), &["GET"]).access,
        destination_digest: "2".repeat(64),
        // A listed value that differs too.
        details: ExactDetails::Api(ApiGrant {
            header: "x-nomad-token".to_owned(),
            ..grant
        }),
        provider_limit: Some(Window::M15),
    });
    let html = super::rule_changes::section(&old, &new, None).into_string();
    assert!(html.contains("The kind of secret changed."), "{html}");
    assert!(!html.contains("may have changed"), "{html}");
}

/// The approval pages of API requests.
fn api_pages() -> Vec<(&'static str, Html)> {
    // The editable field preserves a request outside the presets.
    let mut modify = api_request(long_goal(), &["GET", "POST", "DELETE"]);
    modify.window = Window::H4;
    let unknown = api_request(
        goal("Restart switch-01"),
        &[
            "ALREADY-APPROVED",
            "ROUTINECHECKNOACTIONNEEDEDXXXXXX",
            "POST",
        ],
    );
    [
        (
            "approve-api-read-only",
            pending(
                agent("build-agent"),
                api_request(goal("Read device status"), &["GET"]),
                api_destination(),
            ),
        ),
        (
            "approve-api-modify",
            pending(long_agent(), modify, api_destination()),
        ),
        (
            "approve-api-unknown-method",
            pending(agent("build-agent"), unknown, any_method_destination()),
        ),
    ]
    .into_iter()
    .map(|(name, view)| (name, approve(&view, &LinkHosts::default(), NOW)))
    .collect()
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
