//! Unit tests of the wire types.

use crate::github_permissions::GrantedPermissions;
use crate::github_token::GithubTokenResponse;
use crate::github_token::GrantScope;
use crate::release::{ReleaseCount, RepoName};
use crate::request_set::Requested;
use crate::{
    Access, AgentName, ApiGrant, CreateRequest, CreatedResponse, Fingerprint, Goal, GrantAccess,
    GrantView, Id, InfoResponse, ListedGrant, RelayGrant, RequestStatus, SecretName, SessionLabel,
    SessionLink, SshGrant, TargetName, UnixUser, Window, fingerprint, is_read_only,
    modifying_methods, signing, under_prefix,
};
use crate::{GithubTokenAccess, GithubTokenGrant};

fn sample_request() -> CreateRequest {
    CreateRequest {
        goal: Goal::try_from("deploy the thing".to_owned()).unwrap(),
        access: Access::Ssh {
            target: TargetName::try_from("pi".to_owned()).unwrap(),
            user: UnixUser::try_from("alice".to_owned()).unwrap(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample".to_owned(),
        },
        window: Window::M30,
        session: None,
        link: None,
    }
}

#[test]
fn agent_name_rejects_uppercase_and_long() {
    assert!(AgentName::try_from("bot-1".to_owned()).is_ok());
    assert!(AgentName::try_from("Bot".to_owned()).is_err());
    assert!(AgentName::try_from("-a".to_owned()).is_err());
    assert!(AgentName::try_from(String::new()).is_err());
    assert!(AgentName::try_from("a".repeat(32)).is_ok());
    assert!(AgentName::try_from("a".repeat(33)).is_err());
    assert!(serde_json::from_str::<AgentName>("\"BAD\"").is_err());
    assert!(TargetName::try_from("A".to_owned()).is_err());
}

#[test]
fn unix_user_rules() {
    assert!(UnixUser::try_from("_svc-1".to_owned()).is_ok());
    assert!(UnixUser::try_from("1abc".to_owned()).is_err());
    assert!(UnixUser::try_from("Root".to_owned()).is_err());
    assert!(serde_json::from_str::<UnixUser>("\"a b\"").is_err());
}

#[test]
fn goal_rejects_empty_and_501_chars() {
    assert!(Goal::try_from(String::new()).is_err());
    assert!(Goal::try_from("   ".to_owned()).is_err());
    assert!(Goal::try_from("x".repeat(500)).is_ok());
    assert!(Goal::try_from("x".repeat(501)).is_err());
    assert!(Goal::try_from("é".repeat(500)).is_ok());
    assert!(Goal::try_from("a\nb".to_owned()).is_err());
    assert!(Goal::try_from("a\u{0}b".to_owned()).is_err());
    assert_eq!(Goal::try_from("  hi  ".to_owned()).unwrap().as_str(), "hi");
    assert!(serde_json::from_str::<Goal>("\"\"").is_err());
}

#[test]
fn goal_rejects_bidi_overrides() {
    for c in [
        '\u{202A}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2069}',
    ] {
        assert!(
            Goal::try_from(format!("deploy {c}tset{c} now")).is_err(),
            "U+{:04X} accepted",
            u32::from(c)
        );
    }
}

#[test]
fn goal_rejects_zero_width_and_other_format_chars() {
    for c in [
        '\u{200B}',
        '\u{200C}',
        '\u{200D}',
        '\u{200E}',
        '\u{200F}',
        '\u{FEFF}',
        '\u{00AD}',
        '\u{2060}',
        '\u{E0001}',
    ] {
        assert!(
            Goal::try_from(format!("de{c}ploy")).is_err(),
            "U+{:04X} accepted",
            u32::from(c)
        );
    }
    // Ordinary non-ASCII text is still fine.
    assert!(Goal::try_from("redémarrer le job 🚀 日本".to_owned()).is_ok());
}

#[test]
fn goal_rejects_line_separators_and_blank_fillers() {
    for c in [
        '\u{2028}',
        '\u{2029}',
        '\u{115F}',
        '\u{1160}',
        '\u{3164}',
        '\u{FFA0}',
        '\u{2800}',
        '\u{034F}',
        '\u{180E}',
        '\u{206A}',
        '\u{FE00}',
        '\u{E0100}',
    ] {
        assert!(
            Goal::try_from(format!("tidy tests{c}Session stated by the agent: x")).is_err(),
            "U+{:04X} accepted",
            u32::from(c)
        );
    }
}

#[test]
fn goal_edge_format_chars_are_rejected_not_trimmed() {
    // Trimming removes only Unicode White_Space; a zero-width or BOM
    // character at either edge is not whitespace, so the goal is rejected
    // rather than silently trimmed.
    assert!(Goal::try_from("\u{200B}deploy".to_owned()).is_err());
    assert!(Goal::try_from("deploy\u{FEFF}".to_owned()).is_err());
    assert!(Goal::try_from(" \u{202E} deploy ".to_owned()).is_err());
    // Real whitespace at the edges is still trimmed.
    assert_eq!(
        Goal::try_from("\u{3000}deploy\u{00A0}".to_owned())
            .unwrap()
            .as_str(),
        "deploy"
    );
}

#[test]
fn window_roundtrips_with_legacy_wire_spellings_and_new_durations() {
    for (text, secs) in [
        ("1m", 60),
        ("15m", 900),
        ("30m", 1800),
        ("1h", 3600),
        ("4h", 14_400),
        ("1d", 86_400),
        ("7d", 604_800),
        ("30d", 2_592_000),
        ("90d", 7_776_000),
        ("1d2h3m", 93_780),
        ("365d", 31_536_000),
    ] {
        let json = format!("\"{text}\"");
        let parsed = text.parse::<Window>().unwrap();
        assert_eq!(Window::from_secs(secs).unwrap(), parsed);
        assert_eq!(parsed.secs(), u64::try_from(secs).unwrap());
        assert_eq!(serde_json::from_str::<Window>(&json).unwrap(), parsed);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
    }
    assert_eq!("24h".parse(), Ok(Window::D1));
    assert!("59m".parse::<Window>().unwrap() < Window::H1);
}

#[test]
fn window_rejects_out_of_range_or_invalid_durations() {
    for text in [
        "",
        "0m",
        "59s",
        "-1m",
        "+1m",
        "2",
        "2H",
        "1.5h",
        " 1h",
        "1h ",
        "1m2h",
        "1h1h",
        "365d1m",
        "366d",
        "4294967296m",
        "4294967295d",
    ] {
        assert!(text.parse::<Window>().is_err(), "{text:?}");
        let value = serde_json::Value::String(text.to_owned());
        assert!(serde_json::from_value::<Window>(value).is_err(), "{text:?}");
    }
    for secs in [-1, 0, 59, 61, 31_536_060, i64::MAX] {
        assert!(Window::from_secs(secs).is_err(), "{secs}");
    }
}

#[test]
fn commit_signing_access_serde_shape() {
    let access = Access::CommitSigning {};
    let json = serde_json::to_string(&access).unwrap();
    assert_eq!(json, r#"{"kind":"commit_signing"}"#);
    assert_eq!(serde_json::from_str::<Access>(&json).unwrap(), access);
}

#[test]
fn id_validation_and_random() {
    let id = Id::random();
    assert_eq!(id.as_str().len(), 32);
    assert!(
        id.as_str()
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_ne!(id, Id::random());
    assert!(Id::try_from("A".repeat(32)).is_err());
    assert!(Id::try_from("a".repeat(31)).is_err());
    assert!(serde_json::from_str::<Id>("\"zz\"").is_err());
}

#[test]
fn fingerprint_is_stable() {
    let agent = AgentName::try_from("bot".to_owned()).unwrap();
    let fp = fingerprint(&agent, &sample_request());
    assert_eq!(fp.as_str(), "b65b-9812-eb72");
    assert_eq!(fp, fingerprint(&agent, &sample_request()));
    let mut other = sample_request();
    other.window = Window::H1;
    assert_ne!(fp, fingerprint(&agent, &other));
    assert!(serde_json::from_str::<Fingerprint>("\"nope\"").is_err());
}

/// A request without a label or link hashes as it did before they existed,
/// so a request stored or made by an older CLI keeps its fingerprint.
#[test]
fn absent_session_and_link_leave_the_wire_form_and_fingerprint_alone() {
    let json = serde_json::to_string(&sample_request()).unwrap();
    assert!(!json.contains("session"), "{json}");
    assert!(!json.contains("link"), "{json}");
    let read: CreateRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(read, sample_request());
}

#[test]
fn session_and_link_are_part_of_the_fingerprint_and_come_last() {
    let agent = AgentName::try_from("bot".to_owned()).unwrap();
    let plain = fingerprint(&agent, &sample_request());
    let mut labelled = sample_request();
    labelled.session = Some(SessionLabel::try_from("one".to_owned()).unwrap());
    let one = fingerprint(&agent, &labelled);
    assert_ne!(plain, one);
    labelled.session = Some(SessionLabel::try_from("two".to_owned()).unwrap());
    assert_ne!(one, fingerprint(&agent, &labelled));
    let mut linked = sample_request();
    linked.link = Some(SessionLink::try_from("https://git.example.com/a".to_owned()).unwrap());
    let a = fingerprint(&agent, &linked);
    assert_ne!(plain, a);
    linked.link = Some(SessionLink::try_from("https://git.example.com/b".to_owned()).unwrap());
    assert_ne!(a, fingerprint(&agent, &linked));
    linked.session = labelled.session;
    let json = serde_json::to_string(&linked).unwrap();
    assert!(
        json.ends_with(r#""window":"30m","session":"two","link":"https://git.example.com/b"}"#),
        "{json}"
    );
    assert_eq!(
        serde_json::from_str::<CreateRequest>(&json).unwrap(),
        linked
    );
}

#[test]
fn a_bad_session_or_link_refuses_the_whole_request() {
    let json = serde_json::to_string(&sample_request()).unwrap();
    for extra in [
        r"'session':''",
        r"'session':'a\nb'",
        r"'link':'http://example.com/'",
        r"'link':'https://user:pw@example.com/'",
    ] {
        let extra = extra.replace('\'', "\"");
        let body = format!("{},{extra}}}", json.trim_end_matches('}'));
        assert!(
            serde_json::from_str::<CreateRequest>(&body).is_err(),
            "{body}"
        );
    }
}

#[test]
fn status_serde_shape() {
    assert_eq!(
        serde_json::to_string(&RequestStatus::Denied).unwrap(),
        r#"{"status":"denied"}"#
    );
    assert_eq!(
        serde_json::to_string(&RequestStatus::Pending).unwrap(),
        r#"{"status":"pending"}"#
    );
    assert_eq!(
        serde_json::to_string(&RequestStatus::Cancelled).unwrap(),
        r#"{"status":"cancelled"}"#
    );
    let e = RequestStatus::Error {
        message: "boom".to_owned(),
    };
    assert_eq!(
        serde_json::to_string(&e).unwrap(),
        r#"{"status":"error","message":"boom"}"#
    );
    let approved = RequestStatus::Approved(GrantView {
        grant_id: Id::random(),
        not_before: 1,
        not_after: 2,
        withheld: None,
        access: GrantAccess::Ssh(SshGrant {
            certificate: "cert".to_owned(),
            host: "pi".to_owned(),
            port: 22,
            user: UnixUser::try_from("alice".to_owned()).unwrap(),
            host_keys: vec!["k".to_owned()],
        }),
    });
    let json = serde_json::to_string(&approved).unwrap();
    assert!(json.starts_with(r#"{"status":"approved","grant_id":"#));
    assert_eq!(
        serde_json::from_str::<RequestStatus>(&json).unwrap(),
        approved
    );
}

#[test]
fn api_access_serde_shape() {
    let access = Access::Api {
        secret: SecretName::try_from("github".to_owned()).unwrap(),
        methods: None,
        path_prefix: None,
    };
    assert_eq!(
        serde_json::to_string(&access).unwrap(),
        r#"{"kind":"api","secret":"github"}"#
    );
    assert_eq!(
        serde_json::from_str::<Access>(r#"{"kind":"api","secret":"github"}"#).unwrap(),
        access
    );
    assert!(serde_json::from_str::<Access>(r#"{"kind":"api","secret":"Bad"}"#).is_err());
}

#[test]
fn api_request_serde_roundtrip_with_scope() {
    let access = Access::Api {
        secret: SecretName::try_from("github".to_owned()).unwrap(),
        methods: Some(vec!["GET".to_owned(), "POST".to_owned()]),
        path_prefix: Some("/v1/repos".to_owned()),
    };
    let json = serde_json::to_string(&access).unwrap();
    assert_eq!(
        json,
        r#"{"kind":"api","secret":"github","methods":["GET","POST"],"path_prefix":"/v1/repos"}"#
    );
    assert_eq!(serde_json::from_str::<Access>(&json).unwrap(), access);
}

#[test]
fn scope_fields_absent_keep_fingerprint() {
    // The request a 0.3 CLI sends (hash of its JSON checked by hand): the
    // new fields are absent from the encoding, so the fingerprint is the
    // one 0.3 computed.
    let agent = AgentName::try_from("bot".to_owned()).unwrap();
    let req = CreateRequest {
        goal: Goal::try_from("read the repos".to_owned()).unwrap(),
        access: serde_json::from_str(r#"{"kind":"api","secret":"github"}"#).unwrap(),
        window: Window::M15,
        session: None,
        link: None,
    };
    assert_eq!(
        serde_json::to_string(&req.access).unwrap(),
        r#"{"kind":"api","secret":"github"}"#
    );
    assert_eq!(fingerprint(&agent, &req).as_str(), "ae38-25c4-2428");
}

#[test]
fn read_only_methods() {
    let m = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(is_read_only(&m(&["GET"])));
    assert!(is_read_only(&m(&["HEAD", "GET"])));
    assert!(!is_read_only(&m(&["GET", "POST"])));
    assert!(!is_read_only(&m(&["OPTIONS"])));
    assert!(!is_read_only(&m(&[])));
}

#[test]
fn modifying_methods_names_what_is_not_read_only() {
    let m = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(modifying_methods(&m(&["GET", "HEAD"])), [] as [&str; 0]);
    assert_eq!(
        modifying_methods(&m(&["GET", "POST", "PUT"])),
        ["POST", "PUT"]
    );
    assert_eq!(modifying_methods(&m(&["OPTIONS"])), ["OPTIONS"]);
    assert_eq!(modifying_methods(&m(&[])), ["unverified scope"]);
}

#[test]
fn under_prefix_is_segment_aware() {
    assert!(under_prefix("/api", "/api"));
    assert!(under_prefix("/api/x", "/api"));
    assert!(!under_prefix("/apiary", "/api"));
    assert!(under_prefix("/api/", "/api/"));
    assert!(under_prefix("/api/x", "/api/"));
    assert!(!under_prefix("/api", "/api/"));
    assert!(under_prefix("/anything", "/"));
}

#[test]
fn grant_access_serde_tagged() {
    let api = GrantAccess::Api(ApiGrant {
        secret: SecretName::try_from("github".to_owned()).unwrap(),
        origin: "https://api.example.com".to_owned(),
        methods: vec!["GET".to_owned()],
        path_prefix: "/v1/".to_owned(),
        header: "Authorization".to_owned(),
        digest: "ab".repeat(32),
    });
    let json = serde_json::to_string(&api).unwrap();
    assert!(json.starts_with(r#"{"kind":"api","secret":"github""#));
    assert_eq!(serde_json::from_str::<GrantAccess>(&json).unwrap(), api);

    let ssh = GrantAccess::Ssh(SshGrant {
        certificate: "cert".to_owned(),
        host: "pi".to_owned(),
        port: 22,
        user: UnixUser::try_from("alice".to_owned()).unwrap(),
        host_keys: vec!["k".to_owned()],
    });
    let json = serde_json::to_string(&ssh).unwrap();
    assert!(json.starts_with(r#"{"kind":"ssh","certificate":"cert""#));
    assert_eq!(serde_json::from_str::<GrantAccess>(&json).unwrap(), ssh);

    let view = GrantView {
        grant_id: Id::random(),
        not_before: 1,
        not_after: 2,
        withheld: None,
        access: api,
    };
    let json = serde_json::to_string(&view).unwrap();
    assert!(json.contains(r#""access":{"kind":"api""#));
    assert_eq!(serde_json::from_str::<GrantView>(&json).unwrap(), view);
}

#[test]
fn a_listed_grant_reads_across_versions() {
    let grant = GrantView {
        grant_id: Id::random(),
        not_before: 1,
        not_after: 2,
        withheld: None,
        access: GrantAccess::CommitSigning(crate::CommitSigningGrant {
            key_fingerprint: "SHA256:abc".to_owned(),
            digest: "d".repeat(64),
        }),
    };
    let listed = ListedGrant {
        grant: grant.clone(),
        goal: Some("sign the release commits".to_owned().try_into().unwrap()),
        session: Some("release-work".to_owned().try_into().unwrap()),
    };
    let json = serde_json::to_string(&listed).unwrap();
    assert_eq!(serde_json::from_str::<ListedGrant>(&json).unwrap(), listed);
    // An older CLI reads the newer broker's answer as the grant it knows.
    assert_eq!(serde_json::from_str::<GrantView>(&json).unwrap(), grant);
    // This CLI reads an older broker's answer.
    let old = serde_json::to_string(&grant).unwrap();
    assert_eq!(
        serde_json::from_str::<ListedGrant>(&old).unwrap(),
        ListedGrant {
            grant,
            goal: None,
            session: None
        }
    );
}

#[test]
fn relay_grant_serde_tagged() {
    let relay = GrantAccess::Relay(RelayGrant {
        target: TargetName::try_from("nas".to_owned()).unwrap(),
        user: UnixUser::try_from("backup".to_owned()).unwrap(),
        relay_host: "warden.example.ts.net".to_owned(),
        relay_port: 2222,
        relay_host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample".to_owned(),
        digest: "cd".repeat(32),
    });
    let json = serde_json::to_string(&relay).unwrap();
    assert_eq!(
        json,
        format!(
            r#"{{"kind":"relay","target":"nas","user":"backup","relay_host":"warden.example.ts.net","relay_port":2222,"relay_host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample","digest":"{}"}}"#,
            "cd".repeat(32)
        )
    );
    assert_eq!(serde_json::from_str::<GrantAccess>(&json).unwrap(), relay);
    // Names are validated on the way in.
    let bad = json.replace(r#""target":"nas""#, r#""target":"Bad Name""#);
    assert!(serde_json::from_str::<GrantAccess>(&bad).is_err());

    let view = GrantView {
        grant_id: Id::random(),
        not_before: 1,
        not_after: 2,
        withheld: None,
        access: relay,
    };
    let json = serde_json::to_string(&view).unwrap();
    assert!(json.contains(r#""access":{"kind":"relay","target":"nas""#));
    assert_eq!(serde_json::from_str::<GrantView>(&json).unwrap(), view);
}

#[test]
fn secret_name_rules() {
    assert!(SecretName::try_from("github".to_owned()).is_ok());
    assert!(SecretName::try_from("a".repeat(32)).is_ok());
    assert!(SecretName::try_from("a".repeat(33)).is_err());
    assert!(SecretName::try_from("Git".to_owned()).is_err());
    assert!(SecretName::try_from("-a".to_owned()).is_err());
    assert!(SecretName::try_from(String::new()).is_err());
    assert!(serde_json::from_str::<SecretName>("\"A B\"").is_err());
}

#[test]
fn ssh_fingerprint_unchanged() {
    let agent = AgentName::try_from("bot".to_owned()).unwrap();
    assert_eq!(
        fingerprint(&agent, &sample_request()).as_str(),
        "b65b-9812-eb72"
    );
    let json = serde_json::to_string(&sample_request().access).unwrap();
    assert_eq!(
        json,
        r#"{"kind":"ssh","target":"pi","user":"alice","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample"}"#
    );
}

#[test]
fn info_response_wire_shape() {
    let json =
        r#"{"protocols":["warden-request-v1"],"audience":"40ad20029e94984d193159667b296d8a"}"#;
    let info: InfoResponse = serde_json::from_str(json).unwrap();
    assert_eq!(info.protocols, [signing::PROTOCOL]);
    assert!(!info.scoped_github_tokens);
    assert_eq!(
        serde_json::to_string(&info).unwrap(),
        r#"{"protocols":["warden-request-v1"],"audience":"40ad20029e94984d193159667b296d8a","scoped_github_tokens":false,"github_token_permissions":false,"launch_protocol":0,"trusted_apps":false}"#
    );
    assert!(serde_json::from_str::<InfoResponse>(r#"{"protocols":[],"audience":"nope"}"#).is_err());
}

#[test]
fn create_request_wire_shape() {
    let json = serde_json::to_string(&sample_request()).unwrap();
    assert!(json.contains(r#""access":{"kind":"ssh","target":"pi""#));
    assert_eq!(
        serde_json::from_str::<CreateRequest>(&json).unwrap(),
        sample_request()
    );
}

#[test]
fn github_token_access_serde_shape() {
    let access = Access::GithubToken(GithubTokenAccess::default());
    let json = serde_json::to_string(&access).unwrap();
    assert_eq!(json, r#"{"kind":"github_token"}"#);
    assert_eq!(serde_json::from_str::<Access>(&json).unwrap(), access);
}

#[test]
fn github_token_grant_serde_shape() {
    let grant = GrantAccess::GithubToken(GithubTokenGrant {
        scheduled: None,
        app_id: "12345".to_owned(),
        installation_id: 678,
        digest: "ab12".to_owned(),
        repositories: GrantScope::Legacy,
        permissions: GrantedPermissions::legacy(),
        extra_permissions: None,
    });
    let value = serde_json::to_value(&grant).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "kind": "github_token",
            "app_id": "12345",
            "installation_id": 678,
            "digest": "ab12",
            "permissions": "contents:write,issues:write,metadata:read,pull_requests:write",
        })
    );
    assert_eq!(serde_json::from_value::<GrantAccess>(value).unwrap(), grant);
}

#[test]
fn github_token_response_debug_redacts() {
    let response = GithubTokenResponse {
        token: "ghs_supersecretvalue".to_owned(),
        expires_at: 1_700_000_000,
        grant_id: Id::random(),
        repository: RepoName::try_from("example-owner/example-repo".to_owned()).unwrap(),
        repository_id: 1001,
        permissions: None,
        lost: Vec::new(),
    };
    let debug = format!("{response:?}");
    assert!(!debug.contains("ghs_supersecretvalue"), "{debug}");
    assert!(debug.contains("<redacted>"));
    let json = serde_json::to_string(&response).unwrap();
    assert!(json.contains(r#""token":"ghs_supersecretvalue""#));
    assert_eq!(
        serde_json::from_str::<GithubTokenResponse>(&json)
            .unwrap()
            .token,
        "ghs_supersecretvalue"
    );
}

/// A broker older than the `created` flag leaves it out, and a CLI older than it
/// ignores it: both still read the answer.
#[test]
fn created_flag_is_optional_on_the_wire() {
    let id = "0".repeat(32);
    let old: CreatedResponse = serde_json::from_str(&format!(
        r#"{{"id":"{id}","fingerprint":"42d5-403c-c2f0"}}"#
    ))
    .unwrap();
    assert_eq!(old.created, None);
    assert_eq!(old.rule_note, None);
    let new = CreatedResponse {
        created: Some(false),
        ..old
    };
    let json = serde_json::to_string(&new).unwrap();
    assert_eq!(
        json,
        format!(r#"{{"id":"{id}","fingerprint":"42d5-403c-c2f0","created":false}}"#)
    );
    assert_eq!(serde_json::from_str::<CreatedResponse>(&json).unwrap(), new);
}

#[test]
fn the_rule_note_of_a_waiting_request_is_optional_on_the_wire() {
    let bare = format!(
        r#"{{"result":"waiting","id":"{}","fingerprint":"42d5-403c-c2f0","created":true}}"#,
        "0".repeat(32)
    );
    let mut waiting: Requested = serde_json::from_str(&bare).unwrap();
    assert_eq!(serde_json::to_string(&waiting).unwrap(), bare);
    let Requested::Waiting { rule_note, .. } = &mut waiting else {
        panic!("{waiting:?}")
    };
    assert_eq!(*rule_note, None);
    *rule_note = Some("no release is left on it".to_owned());
    let noted = serde_json::to_string(&waiting).unwrap();
    assert!(
        noted.ends_with(r#","rule_note":"no release is left on it"}"#),
        "{noted}"
    );
    assert_eq!(serde_json::from_str::<Requested>(&noted).unwrap(), waiting);
}

#[test]
fn a_number_of_releases_is_from_1_to_20() {
    for (text, taken) in [
        ("0", false),
        ("1", true),
        ("20", true),
        ("21", false),
        ("-1", false),
        ("+1", false),
        ("1.5", false),
        ("", false),
    ] {
        assert_eq!(text.parse::<ReleaseCount>().is_ok(), taken, "{text}");
    }
    for (wire, taken) in [
        ("0", false),
        ("1", true),
        ("20", true),
        ("21", false),
        (r#""2""#, false),
        ("256", false),
    ] {
        assert_eq!(
            serde_json::from_str::<ReleaseCount>(wire).is_ok(),
            taken,
            "{wire}"
        );
    }
}

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

#[test]
fn release_access_round_trips() {
    let json = format!(
        r#"{{"kind":"release","repository":"example-owner/example-repo","tag":"v1.2.3","commit":"{COMMIT}"}}"#
    );
    let access: Access = serde_json::from_str(&json).unwrap();
    let Access::Release {
        repository,
        tag,
        commit,
    } = &access
    else {
        panic!("not a release: {access:?}");
    };
    assert_eq!(repository.as_str(), "example-owner/example-repo");
    assert_eq!(tag.as_str(), "v1.2.3");
    assert_eq!(commit.as_str(), COMMIT);
    assert_eq!(serde_json::to_string(&access).unwrap(), json);
}

#[test]
fn release_access_refuses_bad_fields() {
    let make = |repository: &str, tag: &str, commit: &str| {
        serde_json::json!({
            "kind": "release", "repository": repository, "tag": tag, "commit": commit,
        })
        .to_string()
    };
    assert!(serde_json::from_str::<Access>(&make("example-owner/r", "v1.2.3", COMMIT)).is_ok());
    for bad in [
        make("nope", "v1.2.3", COMMIT),
        make("example-owner/r", "v1..3", COMMIT),
        make("example-owner/r", "v1.2.3", "abc"),
        make("example-owner/r", "v1.2.3", &COMMIT.to_uppercase()),
        r#"{"kind":"release","repository":"example-owner/r","tag":"v1.2.3"}"#.to_owned(),
    ] {
        assert!(serde_json::from_str::<Access>(&bad).is_err(), "{bad}");
    }
}
