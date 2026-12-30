//! Picking up after a `warden request` that is gone: listing what is pending
//! on the broker, and starting to use what the owner approved meanwhile.
//!
//! An api grant needs nothing but the agent's own login, so it can be collected
//! later. An SSH grant cannot: `warden request ssh` makes its key for the run and
//! keeps it only in memory, by design (see `docs/threat-model.md`), so the key is
//! lost with the run.

use anyhow::Result;
use ssh_key::{HashAlg, PublicKey};
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::github_permissions::GrantedPermissions;
use warden_broker_proto::output::println;
use warden_broker_proto::{
    Access, GrantAccess, GrantView, Id, ListedGrant, PendingRequest, SessionLabel,
};

use crate::client::Client;
use crate::needs::{APP_CALL, calls_command};
use crate::request::{announce, api_scope};
use crate::{EXIT_ERROR, EXIT_NO_GRANT, Exit, agent, client, http, local_time};

/// The ids of the grants recorded on this machine. A record that cannot be read
/// counts for nothing here; `warden status` shows it as unreadable.
pub(crate) fn local_grant_ids() -> Result<Vec<Id>> {
    let ssh = agent::load_grants(&agent::grants_dir()?)
        .into_iter()
        .filter_map(|(_, record)| record.ok().map(|r| r.grant_id));
    let api = http::load()?
        .into_iter()
        .filter_map(|(_, record)| record.ok().map(|r| r.grant_id));
    Ok(ssh.chain(api).collect())
}

/// What `warden status` adds to a live grant of this agent that is not recorded
/// on this machine, which is empty for one that is.
pub(crate) fn elsewhere_note(grant: &GrantView, local: &[Id]) -> String {
    let id = &grant.grant_id;
    if local.contains(id) {
        return String::new();
    }
    match grant.access {
        GrantAccess::Api(_) => {
            format!("  (not on this machine; to use it: warden request collect {id})")
        }
        GrantAccess::Ssh(_) | GrantAccess::Relay(_) => format!(
            "  (not on this machine; if the `warden request` for it is gone, so is its key: \
             warden revoke {id}, with the `--session` that run was given, if any)"
        ),
        // The broker signs under the grant: there is nothing to have on a machine.
        GrantAccess::CommitSigning(_) | GrantAccess::GithubToken(_) | GrantAccess::Release(_) => {
            String::new()
        }
    }
}

/// One line of `warden status` about an api grant recorded here. The origin,
/// methods and path are plain strings from the broker, kept as they came, so the
/// line is made safe to print.
pub(crate) fn api_record_line(record: &http::ApiRecord) -> String {
    sanitize(&format!(
        "  api:{} {} under {}  {}  grant {}  until {}",
        record.secret,
        record.methods.join(","),
        record.path_prefix,
        record.origin,
        record.grant_id,
        local_time(record.not_after)
    ))
}

/// One line of `warden status` about a live grant on the broker, with what its
/// request said. The label and the goal are an agent's text, and one stored
/// before the rules for new text may hold separators, so the line is made safe to
/// print. The goal comes last: nothing after it can be mistaken for warden's words.
pub(crate) fn listed_grant_line(listed: &ListedGrant, local: &[Id]) -> String {
    let grant = broker_grant_line(&listed.grant, local);
    let session = session_field(listed.session.as_ref());
    let goal = listed
        .goal
        .as_ref()
        .map_or_else(String::new, |goal| format!("  goal: {goal}"));
    sanitize(&format!("{grant}{session}{goal}"))
}

/// The session label in a line of `warden status`, quoted: an agent chose it, and two
/// spaces in it must not start what looks like another field.
fn session_field(label: Option<&SessionLabel>) -> String {
    label.map_or_else(String::new, |label| {
        format!("  session: {:?}", label.to_string())
    })
}

/// The part of [`listed_grant_line`] about the grant itself, given the grants
/// `local` to this machine. Hosts, key fingerprints and api scopes are plain
/// strings from the broker, so it is made safe to print.
fn broker_grant_line(grant: &GrantView, local: &[Id]) -> String {
    let subject = match &grant.access {
        GrantAccess::Ssh(ssh) => format!("{}@{}:{}", ssh.user, ssh.host, ssh.port),
        GrantAccess::Api(api) => format!(
            "api:{} {} under {}",
            api.secret,
            api.methods.join(","),
            api.path_prefix
        ),
        GrantAccess::Relay(relay) => format!("{}@{} via relay", relay.user, relay.target),
        GrantAccess::CommitSigning(signing) => {
            format!("commit signing with {}", signing.key_fingerprint)
        }
        GrantAccess::GithubToken(token) if token.scheduled.is_some() => {
            let names = token
                .repositories
                .list()
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "scheduled GitHub reads for {names} ({})",
                token.permissions.as_str()
            )
        }
        GrantAccess::GithubToken(token) => {
            let line = token.repositories.summary();
            match token
                .extra_permissions
                .as_ref()
                .and_then(GrantedPermissions::without_metadata)
            {
                Some(extras) => format!("{line} +{extras}"),
                None => line,
            }
        }
        GrantAccess::Release(release) => {
            format!("release {} of {}", release.tag, release.repository)
        }
    };
    let left_out = grant
        .withheld
        .as_deref()
        .and_then(warden_broker_proto::Withheld::summary)
        .map_or_else(String::new, |left_out| format!("  not granted: {left_out}"));
    sanitize(&format!(
        "  {subject}  grant {}  until {}{left_out}{}",
        grant.grant_id,
        local_time(grant.not_after),
        elsewhere_note(grant, local)
    ))
}

/// The access of a pending request, in one line. Names are validated when they
/// are parsed; the rest of an api scope is not, so it is made safe to print.
fn access_summary(access: &Access) -> String {
    match access {
        Access::Ssh { target, user, .. } => format!("ssh {user}@{target}"),
        Access::Api {
            secret,
            methods,
            path_prefix,
        } => {
            let methods = methods
                .as_ref()
                .map_or_else(|| "read-only".to_owned(), |m| sanitize(&m.join(",")));
            match path_prefix {
                Some(path) => format!("api:{secret} {methods} under {}", sanitize(path)),
                None => format!("api:{secret} {methods}"),
            }
        }
        Access::CommitSigning {} => "commit signing".to_owned(),
        Access::GithubToken(github) => github.summary(),
        Access::Release {
            repository,
            tag,
            commit,
        } => format!("release {tag} of {repository} --commit {commit}"),
        Access::Operation(call) => sanitize(&call.summary()),
        Access::Call(_) => APP_CALL.to_owned(),
        Access::ReleasePermission { repository, count } => {
            format!("release {repository} --next {count}")
        }
        Access::Permission(permission) => calls_command(permission),
        Access::TrustedApp(asked) => {
            // The fingerprint names the key as the owner sees it.
            let key = PublicKey::from_openssh(&asked.public_key).map_or_else(
                |_| "that cannot be read".to_owned(),
                |key| key.fingerprint(HashAlg::Sha256).to_string(),
            );
            let role = asked.role.as_str();
            format!("app {} --role {role} with key {key}", asked.app)
        }
    }
}

/// One line about a pending request. It holds all that the fingerprint depends on,
/// so that the same command can be written again from it. A goal may hold line and
/// paragraph separators, and a stored request with one must stay readable, so the
/// line is made safe to print here, where an agent's text must not pass for a line
/// of its own.
fn pending_line(request: &PendingRequest) -> String {
    let session = session_field(request.session.as_ref());
    let link = request
        .link
        .as_ref()
        .map_or_else(String::new, |link| format!("  link: {link}"));
    let window = match request.access {
        // It is approved for one use: its window has no meaning.
        Access::Operation(_) | Access::Call(_) => String::new(),
        _ => format!(" for {}", request.window),
    };
    sanitize(&format!(
        "  {}{window}  request {}  fingerprint {} ({})  made {}  expires {}{session}{link}  goal: {}",
        access_summary(&request.access),
        request.id,
        request.fingerprint.words(),
        request.fingerprint,
        local_time(request.created_at),
        local_time(request.expires_at),
        request.goal,
    ))
}

/// The `warden status` section on the agent's pending requests.
///
/// # Errors
/// If the broker cannot be reached or refuses.
pub(crate) async fn print_pending(client: &Client) -> Result<()> {
    match client.pending().await? {
        Some(requests) => {
            println!("pending requests:");
            for request in &requests {
                println!("{}", pending_line(request));
            }
        }
        None => println!("pending requests: this broker cannot list them; it needs an upgrade"),
    }
    Ok(())
}

/// What collecting `grant_id` comes to, given this agent's `live` grants and the
/// grants `local` to this machine.
enum Collected {
    AlreadyHere(GrantView),
    NewApiRecord(GrantView, http::ApiRecord),
    /// A live grant that works with nothing on this machine, so nothing is written.
    NothingToCollect(String),
}

fn plan(grant_id: &Id, live: Vec<GrantView>, local: &[Id]) -> Result<Collected, String> {
    let Some(grant) = live.into_iter().find(|g| g.grant_id == *grant_id) else {
        return Err(format!(
            "no live grant {grant_id} for this agent: it expired, was revoked or is not yours. \
             `warden status` lists your grants and pending requests"
        ));
    };
    if local.contains(grant_id) {
        return Ok(Collected::AlreadyHere(grant));
    }
    match &grant.access {
        GrantAccess::Api(api) => {
            let record = http::ApiRecord::new(grant_id.clone(), api, grant.not_after);
            Ok(Collected::NewApiRecord(grant, record))
        }
        GrantAccess::Ssh(_) | GrantAccess::Relay(_) => Err(format!(
            "grant {grant_id} cannot be collected: its key was made by the `warden request ssh` \
             that asked for it and kept only in that run's memory. If that run is gone, so is the \
             key, and nothing can use this grant. End it with `warden revoke {grant_id}`, adding \
             the `--session` that run was given, if any, then make a new request if the task still needs the access"
        )),
        GrantAccess::CommitSigning(_) => Ok(Collected::NothingToCollect(format!(
            "grant {grant_id} has nothing to collect: it is live, and the broker signs under it, \
             so it needs nothing on this machine. Once `warden setup git` has run here, `git \
             commit` uses it"
        ))),
        GrantAccess::GithubToken(_) => Ok(Collected::NothingToCollect(format!(
            "grant {grant_id} has nothing to collect: it is live, and the broker mints GitHub \
             tokens under it, so it needs nothing on this machine. Once `warden setup github` has \
             run here, git and gh use it"
        ))),
        GrantAccess::Release(_) => Ok(Collected::NothingToCollect(format!(
            "grant {grant_id} has nothing to collect: it is live, and the broker makes the \
             release under it, so it needs nothing on this machine"
        ))),
    }
}

/// `warden request collect`: record a live api grant of this agent on this
/// machine, so `warden http` can use it. This gives no access the agent did not
/// have: the grant is already approved and answers to the agent's login anywhere.
///
/// # Errors
/// [`Exit`] with [`EXIT_NO_GRANT`] when no usable grant can be collected, which
/// calls for a new request, and with [`EXIT_ERROR`] for a commit signing or GitHub
/// token grant, which does not; a failed call or write.
pub(crate) async fn collect(grant_id: &Id) -> Result<()> {
    let (_, client) = client()?;
    let live = client.grants().await?;
    let grant = match plan(grant_id, live, &local_grant_ids()?) {
        Ok(Collected::AlreadyHere(grant)) => grant,
        Ok(Collected::NewApiRecord(grant, record)) => {
            http::save(&record)?;
            grant
        }
        Ok(Collected::NothingToCollect(message)) => {
            return Err(Exit::new(EXIT_ERROR, message).into());
        }
        Err(message) => return Err(Exit::new(EXIT_NO_GRANT, message).into()),
    };
    let scope = match &grant.access {
        GrantAccess::Api(api) => Some(api_scope(api)),
        _ => None,
    };
    announce(&grant, scope.as_deref())
}

#[cfg(test)]
mod tests {
    use warden_broker_proto::github_permissions::GrantedPermissions;
    use warden_broker_proto::github_token::{GrantRepository, GrantScope};
    use warden_broker_proto::release::RepoName;
    use warden_broker_proto::{
        ApiGrant, CommitSigningGrant, GithubTokenAccess, GithubTokenGrant, GrantAccess, GrantView,
        Id, ListedGrant, RelayGrant, Window,
    };

    use super::{
        Collected, access_summary, api_record_line, broker_grant_line, elsewhere_note,
        pending_line, plan,
    };
    use crate::http::ApiRecord;
    use warden_broker_proto::{Access, PendingRequest};

    fn api_grant() -> GrantView {
        GrantView {
            grant_id: Id::random(),
            not_before: 100,
            not_after: 200,
            withheld: None,
            access: GrantAccess::Api(ApiGrant {
                secret: "home-api".parse().unwrap(),
                origin: "https://api.example.com".to_owned(),
                methods: vec!["GET".to_owned()],
                path_prefix: "/".to_owned(),
                header: "Authorization".to_owned(),
                digest: "d".repeat(64),
            }),
        }
    }

    fn relay_grant() -> GrantView {
        GrantView {
            grant_id: Id::random(),
            not_before: 100,
            not_after: 200,
            withheld: None,
            access: GrantAccess::Relay(RelayGrant {
                target: "switch-01".parse().unwrap(),
                user: "build-agent".parse().unwrap(),
                relay_host: "warden.example.ts.net".to_owned(),
                relay_port: 2222,
                relay_host_key: "ssh-ed25519 AAAA".to_owned(),
                digest: "d".repeat(64),
            }),
        }
    }

    #[test]
    fn an_api_grant_is_collected_and_records_its_scope() {
        let grant = api_grant();
        let id = grant.grant_id.clone();
        let Ok(Collected::NewApiRecord(_, record)) = plan(&id, vec![grant], &[]) else {
            panic!("expected a new record");
        };
        assert_eq!(record.grant_id, id);
        assert_eq!(record.not_after, 200);
    }

    #[test]
    fn a_grant_already_here_is_not_recorded_again() {
        for grant in [api_grant(), relay_grant()] {
            let id = grant.grant_id.clone();
            assert!(matches!(
                plan(&id, vec![grant], std::slice::from_ref(&id)),
                Ok(Collected::AlreadyHere(_))
            ));
        }
    }

    #[test]
    fn an_ssh_grant_from_a_lost_run_says_the_key_is_gone_and_how_to_end_it() {
        let grant = relay_grant();
        let id = grant.grant_id.clone();
        let Err(message) = plan(&id, vec![grant], &[]) else {
            panic!("expected a refusal");
        };
        assert!(
            message.contains("kept only in that run's memory"),
            "{message}"
        );
        assert!(
            message.contains(&format!("warden revoke {id}")),
            "{message}"
        );
    }

    #[test]
    fn a_github_token_grant_has_nothing_to_collect_and_no_note() {
        let grant = GrantView {
            grant_id: Id::random(),
            not_before: 100,
            not_after: 200,
            withheld: None,
            access: GrantAccess::GithubToken(GithubTokenGrant {
                scheduled: None,
                app_id: "123456".to_owned(),
                installation_id: 7,
                digest: "d".repeat(64),
                repositories: GrantScope::Legacy,
                permissions: GrantedPermissions::legacy(),
                extra_permissions: None,
            }),
        };
        assert_eq!(elsewhere_note(&grant, &[]), "");
        assert!(broker_grant_line(&grant, &[]).contains("github token (all repositories)"));
        let id = grant.grant_id.clone();
        let Ok(Collected::NothingToCollect(message)) = plan(&id, vec![grant], &[]) else {
            panic!("expected nothing to collect");
        };
        assert!(message.contains(&id.to_string()), "{message}");
        assert!(message.contains("warden setup github"), "{message}");
        assert_eq!(
            access_summary(&Access::GithubToken(GithubTokenAccess::default())),
            "github token (all repositories)"
        );
    }

    fn github_grant_view(repositories: GrantScope) -> GrantView {
        GrantView {
            grant_id: Id::random(),
            not_before: 100,
            not_after: 200,
            withheld: None,
            access: GrantAccess::GithubToken(GithubTokenGrant {
                scheduled: None,
                app_id: "123456".to_owned(),
                installation_id: 7,
                digest: "d".repeat(64),
                repositories,
                permissions: GrantedPermissions::legacy(),
                extra_permissions: None,
            }),
        }
    }

    fn repository(id: u64, name: &str) -> GrantRepository {
        GrantRepository {
            name: RepoName::try_from(name.to_owned()).unwrap(),
            id,
        }
    }

    #[test]
    fn status_line_names_repositories() {
        let scoped = GrantScope::repositories(vec![
            repository(1001, "example-owner/example-repo"),
            repository(1002, "example-owner/homebrew-tap"),
        ])
        .unwrap();
        let grant = github_grant_view(scoped);
        let line = broker_grant_line(&grant, &[]);
        assert!(
            line.starts_with(
                "  github token for example-owner/example-repo, example-owner/homebrew-tap  grant "
            ),
            "{line}"
        );
        let legacy = broker_grant_line(&github_grant_view(GrantScope::Legacy), &[]);
        assert!(
            legacy.contains("github token (all repositories)"),
            "{legacy}"
        );
    }

    /// The status line of a legacy-scope GitHub grant asked for `extras`.
    fn line_with_extras(extras: Option<&str>) -> String {
        let mut grant = github_grant_view(GrantScope::Legacy);
        if let GrantAccess::GithubToken(token) = &mut grant.access {
            token.extra_permissions = extras.map(|e| GrantedPermissions::parse(e).unwrap());
        }
        broker_grant_line(&grant, &[])
    }

    #[test]
    fn status_line_shows_extras() {
        let line = line_with_extras(Some("checks:read,workflows:write"));
        assert!(
            line.contains("github token (all repositories) +checks:read,workflows:write  grant "),
            "{line}"
        );
        // No extras, or only the metadata every set has, shows none.
        assert!(!line_with_extras(Some("metadata:read")).contains(" +"));
        assert!(!line_with_extras(None).contains(" +"));
    }

    #[test]
    fn access_summary_names_repositories() {
        let access = GithubTokenAccess::new(
            vec![RepoName::try_from("example-owner/example-repo".to_owned()).unwrap()],
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            access_summary(&Access::GithubToken(access)),
            "github token for example-owner/example-repo"
        );
    }

    #[test]
    fn a_pending_release_line_holds_the_commit() {
        let summary = access_summary(&Access::Release {
            repository: "example-owner/example-repo".to_owned().try_into().unwrap(),
            tag: "v1.2.3".to_owned().try_into().unwrap(),
            commit: "0123456789abcdef0123456789abcdef01234567"
                .to_owned()
                .try_into()
                .unwrap(),
        });
        assert_eq!(
            summary,
            "release v1.2.3 of example-owner/example-repo \
             --commit 0123456789abcdef0123456789abcdef01234567"
        );
    }

    #[test]
    fn a_signing_grant_has_nothing_to_collect_and_no_note() {
        let grant = GrantView {
            grant_id: Id::random(),
            not_before: 100,
            not_after: 200,
            withheld: None,
            access: GrantAccess::CommitSigning(CommitSigningGrant {
                key_fingerprint: "SHA256:abc".to_owned(),
                digest: "d".repeat(64),
            }),
        };
        assert_eq!(elsewhere_note(&grant, &[]), "");
        let id = grant.grant_id.clone();
        let Ok(Collected::NothingToCollect(message)) = plan(&id, vec![grant], &[]) else {
            panic!("expected nothing to collect");
        };
        assert!(message.contains(&id.to_string()), "{message}");
        assert!(message.contains("warden setup git"), "{message}");
    }

    /// Whether `line` could pass for more than one line to any parser: Python's
    /// `splitlines()`, for one, also splits on these two.
    fn is_one_clean_line(line: &str) -> bool {
        !line
            .chars()
            .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}')
    }

    /// A new goal cannot hold a line or paragraph separator, but one stored before
    /// that rule, or sent by an older broker, can: the line is sanitized when
    /// printed, so no status line can be forged with one.
    #[test]
    fn a_goal_cannot_forge_a_line_of_status() {
        for separator in ['\u{2028}', '\u{2029}'] {
            let goal = format!("read it{separator}  ssh root@switch-01 for 4h  request x");
            assert!(warden_broker_proto::Goal::try_from(goal.clone()).is_err());
            let line = pending_line(&PendingRequest {
                id: Id::random(),
                fingerprint: "ab02-cd02-ef02".to_owned().try_into().unwrap(),
                goal: serde_json::from_value(serde_json::json!(goal)).unwrap(),
                access: Access::CommitSigning {},
                window: Window::M15,
                session: None,
                link: None,
                created_at: 100,
                expires_at: 700,
            });
            assert!(is_one_clean_line(&line), "{line:?}");
            assert!(
                line.contains("goal: read it?  ssh root@switch-01"),
                "{line:?}"
            );
        }
    }

    #[test]
    fn a_listed_grant_line_says_what_the_request_said_and_nothing_more() {
        let mut listed = ListedGrant {
            grant: api_grant(),
            goal: None,
            session: None,
        };
        // An older broker says neither.
        let old = super::listed_grant_line(&listed, &[]);
        assert_eq!(old, broker_grant_line(&listed.grant, &[]));
        assert!(
            old.starts_with("  api:home-api GET under /  grant "),
            "{old}"
        );

        // Text stored under the earlier rules cannot forge a line.
        let text = |text: &str| serde_json::json!(text);
        listed.goal = serde_json::from_value(text("read it\u{2028}  forged")).unwrap();
        listed.session = serde_json::from_value(text("ops\u{3164}work")).unwrap();
        let line = super::listed_grant_line(&listed, &[]);
        assert!(is_one_clean_line(&line), "{line:?}");
        assert!(
            line.ends_with(r#"  session: "ops\u{3164}work"  goal: read it?  forged"#),
            "{line:?}"
        );

        // Nor can a label pass for the field after it.
        listed.session = Some("a\"  goal: b".parse().unwrap());
        let line = super::listed_grant_line(&listed, &[]);
        assert!(
            line.ends_with(r#"  session: "a\"  goal: b"  goal: read it?  forged"#),
            "{line}"
        );
    }

    #[test]
    fn an_origin_from_the_broker_cannot_reach_the_terminal_raw() {
        let mut grant = api_grant();
        let GrantAccess::Api(api) = &mut grant.access else {
            panic!("expected an api grant");
        };
        api.origin = "https://api.example.com\u{1b}[2J\n\u{2028}  forged".to_owned();
        let record = ApiRecord::new(grant.grant_id.clone(), api, grant.not_after);
        let line = api_record_line(&record);
        assert!(is_one_clean_line(&line), "{line:?}");
        assert!(line.contains("https://api.example.com"), "{line:?}");
        assert!(line.contains(&grant.grant_id.to_string()), "{line:?}");
    }

    #[test]
    fn a_broker_grant_line_is_made_safe_and_keeps_its_note() {
        let mut signing = GrantView {
            grant_id: Id::random(),
            not_before: 100,
            not_after: 200,
            withheld: None,
            access: GrantAccess::CommitSigning(CommitSigningGrant {
                key_fingerprint: "SHA256:abc\u{1b}[2J\u{2029}forged".to_owned(),
                digest: "d".repeat(64),
            }),
        };
        let line = broker_grant_line(&signing, &[]);
        assert!(is_one_clean_line(&line), "{line:?}");
        assert!(line.contains("commit signing with SHA256:abc"), "{line:?}");
        signing.access = api_grant().access;
        let line = broker_grant_line(&signing, &[]);
        assert!(line.contains("warden request collect"), "{line:?}");
    }

    #[test]
    fn a_pending_signing_request_says_what_it_is_for() {
        assert_eq!(access_summary(&Access::CommitSigning {}), "commit signing");
    }

    #[test]
    fn a_grant_that_is_not_live_is_refused() {
        let Err(message) = plan(&Id::random(), vec![api_grant()], &[]) else {
            panic!("expected a refusal");
        };
        assert!(message.contains("no live grant"), "{message}");
    }

    #[test]
    fn only_grants_missing_here_get_a_note_and_it_fits_their_kind() {
        let api = api_grant();
        assert_eq!(
            elsewhere_note(&api, std::slice::from_ref(&api.grant_id)),
            ""
        );
        assert!(elsewhere_note(&api, &[]).contains("warden request collect"));
        assert!(elsewhere_note(&relay_grant(), &[]).contains("so is its key"));
    }

    #[test]
    fn an_api_scope_from_the_broker_cannot_reach_the_terminal_raw() {
        let summary = access_summary(&Access::Api {
            secret: "home-api".parse().unwrap(),
            methods: Some(vec!["POST\u{1b}[2J".to_owned()]),
            path_prefix: Some("/api/\u{1b}]0;x\u{7}".to_owned()),
        });
        assert!(!summary.chars().any(char::is_control), "{summary:?}");
        assert!(summary.starts_with("api:home-api POST"), "{summary:?}");
    }

    #[test]
    fn the_scope_collect_prints_cannot_reach_the_terminal_raw() {
        let scope = crate::request::api_scope(&ApiGrant {
            secret: "home-api".parse().unwrap(),
            origin: "https://api.example.com\u{1b}[2J".to_owned(),
            methods: vec!["POST\u{1b}[2J".to_owned(), "GET\u{202e}".to_owned()],
            path_prefix: "/api/\u{1b}]0;x\u{7}\n".to_owned(),
            header: "Authorization".to_owned(),
            digest: "d".repeat(64),
        });
        assert_eq!(scope, warden_broker_proto::doctor::sanitize(&scope));
        assert!(!scope.chars().any(char::is_control), "{scope:?}");
        assert!(!scope.contains('\u{202e}'), "{scope:?}");
        assert!(scope.starts_with("scope: can modify: POST"), "{scope:?}");
        assert!(scope.contains("https://api.example.com"), "{scope:?}");
    }

    #[test]
    fn a_pending_line_names_what_an_agent_needs_to_act() {
        let line = pending_line(&PendingRequest {
            id: Id::random(),
            fingerprint: "ab02-cd02-ef02".to_owned().try_into().unwrap(),
            goal: "read the thermostat".to_owned().try_into().unwrap(),
            access: Access::Api {
                secret: "home-api".parse().unwrap(),
                methods: None,
                path_prefix: None,
            },
            window: Window::M15,
            session: Some("build-work".to_owned().try_into().unwrap()),
            link: Some("https://git.example.com/a".to_owned().try_into().unwrap()),
            created_at: 100,
            expires_at: 700,
        });
        for part in [
            "api:home-api read-only for 15m",
            "(ab02-cd02-ef02)",
            "session: \"build-work\"",
            "link: https://git.example.com/a",
            "goal: read the thermostat",
        ] {
            assert!(line.contains(part), "{line}");
        }
    }
}
