//! The pages of calls to Tailscale, one of each kind that looks different, and what they say.

use maud::Html;
use warden_broker_proto::operation::{Provider, Transport};

use super::super::{approve, history, pending as pending_page};
use super::operation_fixtures::{
    ANSWERED, Call, access, active, past, rule_pages as pages_of, stored, view, waiting,
};
use super::operation_words::{Shown, assert_all_say_the_same, shown_as};
use super::{LinkHosts, NOW, goal};
use crate::api::launch::Texts;
use crate::operation::permission::{Action, summary};
use crate::operation::tailscale::{self, KNOWN, TAILNET, call};
use crate::requests::automatic::Eligibility;
use crate::requests::call_outcome::{CallOutcome, Sent};
use crate::requests::{ActiveOperations, HistoryEntry, OperationState};

const ANSWER: &str = "HTTP status and the whole answer of Tailscale.";

const ALL_TAGS: &str = "Sent with every tag that warden can give in this tailnet.";

const CAN_HAVE_ALL_TAGS: &str = "Can be sent with every tag that warden can give in this tailnet.";

const MORE_FOR_LOGS: &str = "To set where logs go, the token also holds the scopes device_invites and policy_file, which can invite people to a device and replace the policy file. Tailscale asks for both if logs go to a private endpoint, and warden cannot tell whether they do.";

const MAY_BE_REFUSED: &str = "Tailscale may refuse this: it takes invites from a person’s own token only, and warden’s is not one.";

const READ: Call = Call {
    transport: Transport::Http,
    method: "GET",
    path: "/api/v2/tailnet/-/devices",
    tailscale: Some(""),
    texts: Texts {
        line: "GET /api/v2/tailnet/-/devices",
        job: None,
        details: "accept: application/json\nBody: ",
        effects: ALL_TAGS,
        disclosure: ANSWER,
    },
    deployment: false,
};

const READ_POLICY: Call = Call {
    path: "/api/v2/tailnet/-/acl",
    texts: Texts {
        line: "GET /api/v2/tailnet/-/acl",
        effects: "",
        ..READ.texts
    },
    ..READ
};

const DELETE_DEVICE: Call = Call {
    method: "DELETE",
    path: "/api/v2/device/n1234CNTRL",
    texts: Texts {
        line: "DELETE /api/v2/device/n1234CNTRL",
        ..READ.texts
    },
    ..READ
};

const REPLACE_POLICY: Call = Call {
    method: "POST",
    path: "/api/v2/tailnet/-/acl",
    tailscale: Some(r#"{"grants":[]}"#),
    texts: Texts {
        line: "POST /api/v2/tailnet/-/acl",
        effects: "",
        details: "content-type: application/json\nif-match: \\\"e0b2816b418\\\"\nBody: {\\\"grants\\\":[]}",
        ..READ.texts
    },
    ..READ
};

const AUTH_KEY: Call = Call {
    method: "POST",
    path: "/api/v2/tailnet/-/keys",
    tailscale: Some(
        r#"{"capabilities":{"devices":{"create":{"ephemeral":true,"tags":["tag:ci"]}}},"expirySeconds":3600}"#,
    ),
    texts: Texts {
        line: "POST /api/v2/tailnet/-/keys",
        details: "content-type: application/json\nBody: {\\\"capabilities\\\":{\\\"devices\\\":{\\\"create\\\":{\\\"ephemeral\\\":true,\\\"tags\\\":[\\\"tag:ci\\\"]}}},\\\"expirySeconds\\\":3600}",
        effects: "An auth key that adds devices with tag:ci. It works once. Its devices are removed when they go offline. They need approval if the tailnet asks for it. It ends after 3600 seconds.",
        disclosure: "HTTP status and the whole answer of Tailscale, with the new key.",
        ..READ.texts
    },
    ..READ
};

const FEDERATED_BODY: &str = r#"{"keyType":"federated","scopes":["dns","policy_file"],"tags":["tag:ci"],"issuer":"https://issuer.example.org","subject":"repo:example/service:*","audience":"example","customClaimRules":{"environment":"production"}}"#;

const FEDERATED_DETAILS: &str = r#"content-type: application/json
Body: {\"keyType\":\"federated\",\"scopes\":[\"dns\",\"policy_file\"],\"tags\":[\"tag:ci\"],\"issuer\":\"https://issuer.example.org\",\"subject\":\"repo:example/service:*\",\"audience\":\"example\",\"customClaimRules\":{\"environment\":\"production\"}}"#;

const FEDERATED: Call = Call {
    tailscale: Some(FEDERATED_BODY),
    texts: Texts {
        details: FEDERATED_DETAILS,
        effects: "A federated identity. Issuer https://issuer.example.org. Subject repo:example/service:*. Audience example. Claim environment is production. It has the scopes dns, policy_file and the tags tag:ci. The scope policy_file lets its holder decide who can reach what. It does not end by itself. The token of this call holds these scopes and tags too.",
        disclosure: ANSWER,
        ..AUTH_KEY.texts
    },
    ..AUTH_KEY
};

const CHANGE_CREDENTIAL: Call = Call {
    method: "PUT",
    path: "/api/v2/tailnet/-/keys/k1CNTRL",
    texts: Texts {
        line: "PUT /api/v2/tailnet/-/keys/k1CNTRL",
        effects: "It becomes a federated identity. Issuer https://issuer.example.org. Subject repo:example/service:*. Audience example. Claim environment is production. It has the scopes dns, policy_file and the tags tag:ci. The scope policy_file lets its holder decide who can reach what. It does not end by itself. The token of this call holds these scopes and tags too.",
        ..FEDERATED.texts
    },
    ..FEDERATED
};

const STREAM_LOGS: Call = Call {
    method: "PUT",
    path: "/api/v2/tailnet/-/logging/network/stream",
    tailscale: Some("{}"),
    texts: Texts {
        line: "PUT /api/v2/tailnet/-/logging/network/stream",
        details: "content-type: application/json\nBody: {}",
        effects: MORE_FOR_LOGS,
        ..READ.texts
    },
    ..READ
};

const DELETE_OWN_LOGIN: Call = Call {
    method: "DELETE",
    path: "/api/v2/tailnet/-/keys/TexampleCNTRL-kparentCNTRL",
    texts: Texts {
        line: "DELETE /api/v2/tailnet/-/keys/TexampleCNTRL-kparentCNTRL",
        ..READ.texts
    },
    ..READ
};

const INVITE_USER: Call = Call {
    method: "POST",
    path: "/api/v2/tailnet/-/user-invites",
    tailscale: Some("[]"),
    texts: Texts {
        line: "POST /api/v2/tailnet/-/user-invites",
        details: "content-type: application/json\nBody: []",
        effects: MAY_BE_REFUSED,
        ..READ.texts
    },
    ..READ
};

const UNKNOWN: Call = Call {
    method: "DELETE",
    path: "/api/v2/tailnet/-",
    texts: Texts {
        line: "DELETE /api/v2/tailnet/-",
        effects: "",
        disclosure: "HTTP status and the whole answer of Tailscale, which can hold a new secret.",
        ..READ.texts
    },
    ..READ
};

const LOG_IN: Call = Call {
    method: "POST",
    path: "/api/v2/oauth/token-exchange",
    tailscale: Some("client_id=example&jwt=example"),
    texts: Texts {
        line: "POST /api/v2/oauth/token-exchange",
        details: "content-type: application/x-www-form-urlencoded\nBody: client_id=example&jwt=example",
        effects: "Warden sends no token of its own with this, and cannot tell what the credential allows.",
        disclosure: "HTTP status and the whole answer of Tailscale, which can hold a real token.",
        ..READ.texts
    },
    ..READ
};

const WHY: &str = "Clean up after the nightly build";

fn page(call: &Call) -> Html {
    approve(
        &view(call, goal(WHY), false, None),
        &LinkHosts::default(),
        NOW,
    )
}

/// An answered call whose identity is not known to be deleted.
fn still_works() -> CallOutcome {
    CallOutcome {
        token_until: Some(NOW + 3000),
        ..ANSWERED
    }
}

/// A call that was not sent, as the parent identity had lost a scope that it needs.
fn not_given() -> CallOutcome {
    CallOutcome {
        sent: Sent::Refused(Some(403)),
        missing: Some("devices:core".to_owned()),
        ..ANSWERED
    }
}

/// The approval pages, and the lists with a call of each.
pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let calls = [
        &READ,
        &READ_POLICY,
        &DELETE_DEVICE,
        &REPLACE_POLICY,
        &AUTH_KEY,
        &APPROVE_SERVICE_DEVICE,
        &UNKNOWN,
    ];
    let waits = (30..).zip(calls);
    let waits: Vec<_> = waits
        .map(|(n, call)| waiting(n, stored(call), WHY))
        .collect();
    let approved = (40..).zip(calls);
    let approved = ActiveOperations {
        readable: approved
            .map(|(n, call)| active(n, stored(call), WHY, OperationState::Ready))
            .collect(),
        unreadable: Vec::new(),
        passes: Vec::new(),
    };
    let mut over = calls.map(|call| past(stored(call), WHY, "approved", Some(ANSWERED)));
    let of = |entry: &mut HistoryEntry, call| entry.details.call = Some(call);
    of(&mut over[0], still_works());
    of(&mut over[2], not_given());
    vec![
        ("approve-tailscale-read", page(&READ)),
        (
            "approve-tailscale-saved-rule",
            approve::for_identity(
                &view(&READ, goal(WHY), false, None),
                approve::TOKEN,
                &hosts,
                NOW,
                Eligibility::SavedOperation,
            ),
        ),
        ("approve-tailscale-read-policy", page(&READ_POLICY)),
        ("approve-tailscale-delete-device", page(&DELETE_DEVICE)),
        ("approve-tailscale-replace-policy", page(&REPLACE_POLICY)),
        ("approve-tailscale-auth-key", page(&AUTH_KEY)),
        ("approve-tailscale-federated", page(&FEDERATED)),
        (
            "approve-tailscale-change-credential",
            page(&CHANGE_CREDENTIAL),
        ),
        ("approve-tailscale-own-login", page(&DELETE_OWN_LOGIN)),
        ("approve-tailscale-stream-logs", page(&STREAM_LOGS)),
        ("approve-tailscale-invite-user", page(&INVITE_USER)),
        ("approve-tailscale-log-in", page(&LOG_IN)),
        ("approve-tailscale-unknown", page(&UNKNOWN)),
        ("pending-tailscale", pending_page(&waits, &hosts, NOW)),
        ("grants-tailscale", access(&approved, 4, NOW)),
        ("history-tailscale", history(&over, &hosts)),
    ]
}

/// The review of a rule for each call.
pub(super) fn rule_pages() -> Vec<(&'static str, Html)> {
    let review = |call| {
        let [review, ..] = pages_of(call, None);
        review
    };
    let [.., saved] = pages_of(&AUTH_KEY, None);
    vec![
        ("operation-rule-tailscale-read", review(&READ)),
        ("operation-rule-tailscale-read-policy", review(&READ_POLICY)),
        (
            "operation-rule-tailscale-delete-device",
            review(&DELETE_DEVICE),
        ),
        (
            "operation-rule-tailscale-replace-policy",
            review(&REPLACE_POLICY),
        ),
        ("operation-rule-tailscale-auth-key", review(&AUTH_KEY)),
        ("operation-rule-tailscale-auth-key-saved", saved),
        ("operation-rule-tailscale-federated", review(&FEDERATED)),
        ("operation-rule-tailscale-stream-logs", review(&STREAM_LOGS)),
        (
            "operation-rule-tailscale-service",
            review(&APPROVE_SERVICE_DEVICE),
        ),
        ("operation-rule-tailscale-log-in", review(&LOG_IN)),
        ("operation-rule-tailscale-unknown", review(&UNKNOWN)),
    ]
}

/// The pages of the call `line` with `body`.
fn shown(line: &str, body: &str) -> Shown {
    let policy = call(line, body).expect("a call");
    shown_as(line, policy.provider, policy.permission, None)
}

/// Each page of the call that [`KNOWN`] has for `action` says what it `does`, and warns of
/// `danger` in red or is marked as one that only reads.
fn assert_says(action: &tailscale::Action, does: &str, danger: Option<&str>) {
    let (line, body, ..) = KNOWN
        .iter()
        .find(|(_, _, known, _)| known == action)
        .expect("a call for every action");
    for (name, page) in shown(line, body).2 {
        assert!(
            page.contains(&format!("<span>{does}</span>")),
            "{line} {name}: {page}"
        );
        assert!(
            page.contains(danger.unwrap_or("Read-only")),
            "{line} {name}"
        );
        let red = danger.is_some() && name != "history";
        assert_eq!(page.contains("danger-note"), red, "{line} {name}");
    }
}

#[test]
fn every_page_says_the_same_of_a_call_to_tailscale() {
    let known = KNOWN.iter().map(|(line, body, ..)| (*line, *body));
    let others = [
        ("DELETE /api/v2/tailnet/-", ""),
        ("POST /api/v2/oauth/token-exchange", "client_id=a"),
    ];
    for (line, body) in known.chain(others) {
        assert_all_say_the_same(line, &shown(line, body));
    }
}

/// The tailnet of the target is on each page, and says nothing of a credential of the tool.
#[test]
fn a_login_of_the_tool_says_whose_it_is_and_what_comes_back() {
    let [review, ..] = pages_of(&LOG_IN, None);
    for page in [page(&LOG_IN), review] {
        let page = page.into_string();
        for said in [
            "a real token",
            "Warden does not limit it and cannot end it.",
            "The credential can be for another tailnet.",
            "Warden sends no token of its own with this",
            "not warden’s",
            "danger-note",
        ] {
            assert!(page.contains(said), "{said}: {page}");
        }
    }
}

#[test]
fn a_call_on_a_device_says_what_becomes_of_it() {
    use tailscale::Action::{DeleteDevice, ListDevices, SetDeviceRoutes, SetDeviceTags};
    assert_says(&ListDevices, "List the devices", None);
    assert_says(
        &DeleteDevice,
        "Remove a device from the network",
        Some("Cuts this device off. It has to join the network again."),
    );
    assert_says(
        &SetDeviceRoutes,
        "Set which traffic goes through a device",
        Some("Can send the traffic of other devices through this one."),
    );
    assert_says(
        &SetDeviceTags,
        "Set the tags of a device",
        Some("Tags decide what this device may reach, and who may reach it."),
    );
}

#[test]
fn a_change_of_dns_says_that_lookups_can_go_elsewhere() {
    use tailscale::Action::{ChangeDns, ReadDns};
    assert_says(&ReadDns, "Read the DNS settings", None);
    assert_says(
        &ChangeDns,
        "Change the DNS settings",
        Some("Can send the lookups of every device elsewhere."),
    );
}

#[test]
fn a_new_policy_says_that_it_decides_everything() {
    use tailscale::Action::{ReadPolicy, ReplacePolicy, ValidatePolicy};
    assert_says(&ReadPolicy, "Read the policy file", None);
    assert_says(
        &ValidatePolicy,
        "Check a policy file without saving it",
        None,
    );
    assert_says(
        &ReplacePolicy,
        "Replace the policy file",
        Some("Decides who can reach what in the whole network, and who owns which tag."),
    );
}

#[test]
fn a_new_way_in_says_who_can_join() {
    use tailscale::Action::{CreateAuthKey, InviteDevice, InviteUser, ListKeys};
    assert_says(&ListKeys, "List the keys, without their secrets", None);
    assert_says(
        &CreateAuthKey,
        "Create an auth key",
        Some("Lets new devices join the network. The session receives the key."),
    );
    assert_says(
        &InviteDevice,
        "Invite people to use a device",
        Some("Lets people from outside use this device."),
    );
    assert_says(
        &InviteUser,
        "Invite people to the network",
        Some("Lets new people join the network, also as admins."),
    );
}

#[test]
fn a_standing_credential_says_that_warden_cannot_end_it() {
    use tailscale::Action::{ChangeCredential, CreateFederatedIdentity, CreateOauthClient};
    let outside = "Creates access that lives outside warden and that warden cannot end";
    for (action, does) in [
        (CreateOauthClient, "Create an OAuth client"),
        (CreateFederatedIdentity, "Create a federated identity"),
    ] {
        assert_says(&action, does, Some(outside));
    }
    assert_says(
        &ChangeCredential,
        "Change an OAuth client or a federated identity",
        Some("Can widen access that lives outside warden and that warden cannot end."),
    );
}

/// The page of a call that makes or changes a credential says whom it lets in and what they can
/// do, and that a part of it can be out of sight.
#[test]
fn a_credential_page_says_what_it_is_or_becomes() {
    for shown in [&FEDERATED, &CHANGE_CREDENTIAL, &AUTH_KEY] {
        let Texts { line, effects, .. } = shown.texts;
        let policy = call(line, shown.tailscale.unwrap()).unwrap();
        assert_eq!(policy.effects, effects);
        let page = page(shown).into_string();
        assert!(page.contains(effects), "{page}");
        let length = line.len() + effects.len();
        let said = format!("This call has {length} characters. Scroll to read all of it.");
        assert!(page.contains(&said), "{said}: {page}");
    }
    // What is said of these is warden's own text, so only the call itself counts.
    assert!(!page(&READ).into_string().contains("Scroll to read"));
    for shown in [&STREAM_LOGS, &INVITE_USER] {
        let page = page(shown).into_string();
        let said = format!("This call has {} characters.", shown.texts.line.len());
        assert!(page.contains(&said), "{said}: {page}");
    }
}

/// The agent chooses how long the line is, and the warning stays in sight.
#[test]
fn the_warning_of_a_rule_comes_before_a_long_line() {
    let red = |page: &str| page.find("danger-note").expect("a warning");
    let line = |page: &str| page.find("<h2><bdi>build-agent</bdi> can").expect("a rule");
    for page in pages_of(&FEDERATED, None) {
        let page = page.into_string();
        assert!(red(&page) < line(&page), "{page}");
        // A page can have the rule twice, each time with one warning.
        let rules = page.matches("can create any number of").count();
        assert_eq!(page.matches("danger-note").count(), rules, "{page}");
    }
    for page in pages_of(&DELETE_DEVICE, None) {
        let page = page.into_string();
        assert!(line(&page) < red(&page), "{page}");
    }
}

/// A rule for one identity is for no other issuer or subject, and says what its scopes give.
#[test]
fn a_rule_for_a_federated_identity_names_whom_it_is_for() {
    for page in pages_of(&FEDERATED, None) {
        let page = page.into_string();
        for said in [
            "can create any number of federated identities with <bdi>issuer=https://issuer.example.org;subject=repo:example/service:*;audience=example;claims=environment=production;scopes=dns,policy_file;tags=tag:ci</bdi></h2>",
            "The scope policy_file lets its holder decide who can reach what.",
        ] {
            assert!(page.contains(said), "{said}: {page}");
        }
        assert!(!page.contains("any issuer"), "{page}");
    }
}

#[test]
fn a_change_of_a_person_says_what_they_get_or_lose() {
    use tailscale::Action::{ChangeUserRole, ListUsers, SuspendUser};
    assert_says(&ListUsers, "List the users", None);
    assert_says(
        &ChangeUserRole,
        "Change the role of a user",
        Some("Can make this user an admin, or take that away."),
    );
    assert_says(
        &SuspendUser,
        "Suspend a user",
        Some("Cuts this user and their devices off."),
    );
}

#[test]
fn a_change_of_where_data_goes_says_so() {
    use tailscale::Action::{ChangeLogStreaming, CreateWebhook, ReadWebhooks};
    assert_says(&ReadWebhooks, "Read the webhooks", None);
    assert_says(
        &CreateWebhook,
        "Create a webhook",
        Some(
            "Can send events of the network elsewhere. The session receives the webhook’s secret.",
        ),
    );
    assert_says(
        &ChangeLogStreaming,
        "Change where logs are sent",
        Some("Can send the logs elsewhere, or stop them."),
    );
}

#[test]
fn a_change_of_settings_says_that_checks_can_go() {
    use tailscale::Action::{ChangeService, ChangeSettings, ReadSettings};
    assert_says(&ReadSettings, "Read the settings of the tailnet", None);
    assert_says(
        &ChangeSettings,
        "Change the settings of the tailnet",
        Some("Can turn off checks, such as the approval of new devices."),
    );
    assert_says(
        &ChangeService,
        "Create or change a service, or set which devices serve it",
        Some("Can send the traffic of this service to other devices."),
    );
}

/// Such a read is no danger, and still tells more than others do.
#[test]
fn a_read_of_the_policy_a_log_or_invites_says_what_it_shows() {
    for (line, note) in [
        (
            "GET /api/v2/tailnet/-/acl",
            "Shows who can reach what in the whole network.",
        ),
        (
            "GET /api/v2/tailnet/-/logging/configuration",
            "Shows who changed what in the network.",
        ),
        (
            "GET /api/v2/tailnet/-/logging/network",
            "Shows which devices talked to each other, and when.",
        ),
        (
            "GET /api/v2/device/n1CNTRL/device-invites",
            "The answer has the invite links. Whoever has one can use the device.",
        ),
        (
            "GET /api/v2/tailnet/-/user-invites",
            "The answer has the invite links. Whoever has one can join the network.",
        ),
    ] {
        let (_, _, pages, rule) = shown(line, "");
        for page in pages.iter().map(|(_, page)| page).chain(&rule) {
            assert!(page.contains(note), "{line}: {page}");
            assert!(page.contains("Read-only"), "{line}: {page}");
            assert!(!page.contains("danger-note"), "{line}: {page}");
        }
    }
}

#[test]
fn history_says_what_can_still_work_and_what_was_not_given() {
    let until = jiff::Timestamp::from_second(NOW + 3000).unwrap();
    let until = until.strftime("%Y-%m-%d %H:%M UTC");
    for (call, said) in [
        (
            still_works(),
            format!("Completed. Its token may still work until {until}."),
        ),
        (
            not_given(),
            "Not sent: warden may not give devices:core in Tailscale. Nothing was changed. You can \
             ask again once warden's parent identity there has it."
                .to_owned(),
        ),
    ] {
        let entry = past(stored(&READ), WHY, "approved", Some(call));
        let page = history(&[entry], &LinkHosts::default()).into_string();
        assert!(page.contains(&said), "{said}: {page}");
    }
}

#[test]
fn an_unknown_call_says_it_gets_the_whole_ceiling() {
    let said = "Unknown to warden: sent with all that warden can give in this tailnet, except \
                the scopes that reach federated identities. Can change anything there and return \
                secrets. Can create access that warden cannot end, such as an OAuth client.";
    let (_, _, pages, rule) = shown(UNKNOWN.texts.line, "");
    for page in pages.iter().map(|(_, page)| page).chain(&rule) {
        assert!(page.contains(said), "{page}");
    }
    for page in rule {
        let sentence = "can send <code>DELETE <bdi>/api/v2/tailnet/-</bdi></code> with any query \
                        and content</h2>";
        assert!(page.contains(sentence), "{page}");
    }
}

/// The page and the rule of a call to Tailscale name its tailnet, and nothing of Nomad.
#[test]
fn a_page_names_the_tailnet() {
    for call in [&READ, &DELETE_DEVICE, &AUTH_KEY, &UNKNOWN] {
        let page = page(call).into_string();
        let tailnet = format!("Tailnet <bdi>{TAILNET}</bdi>");
        assert!(page.contains(&tailnet), "{page}");
        let [rule, ..] = pages_of(call, None);
        let rule = rule.into_string();
        let on = format!("On <bdi>tailnet-01</bdi> · tailnet <bdi>{TAILNET}</bdi>");
        assert!(rule.contains(&on), "{rule}");
        for said in ["Nomad", "amespace", "egion"] {
            assert!(!page.contains(said), "{said}: {page}");
            assert!(!rule.contains(said), "{said}: {rule}");
        }
    }
}

const DELETE_KEY: Call = Call {
    method: "DELETE",
    path: "/api/v2/tailnet/-/keys/k1CNTRL",
    texts: Texts {
        line: "DELETE /api/v2/tailnet/-/keys/k1CNTRL",
        ..READ.texts
    },
    ..READ
};

const APPROVE_SERVICE_DEVICE: Call = Call {
    method: "POST",
    path: "/api/v2/tailnet/-/services/svc:web/device/n1CNTRL/approved",
    tailscale: Some("{}"),
    texts: Texts {
        line: "POST /api/v2/tailnet/-/services/svc:web/device/n1CNTRL/approved",
        ..READ.texts
    },
    ..READ
};

/// The page of a call says what else its token has, or that the call may not work. So do Pending,
/// Access and every page of a rule, which know the action alone.
#[test]
fn every_page_says_what_else_there_is_to_know() {
    let said = [ALL_TAGS, CAN_HAVE_ALL_TAGS, MORE_FOR_LOGS, MAY_BE_REFUSED];
    for (shown, of_call, of_action) in [
        (&READ, Some(ALL_TAGS), Some(ALL_TAGS)),
        (&DELETE_DEVICE, Some(ALL_TAGS), Some(ALL_TAGS)),
        (&DELETE_KEY, Some(ALL_TAGS), Some(ALL_TAGS)),
        // The path decides, and none of the others has it.
        (
            &APPROVE_SERVICE_DEVICE,
            Some(ALL_TAGS),
            Some(CAN_HAVE_ALL_TAGS),
        ),
        (&STREAM_LOGS, Some(MORE_FOR_LOGS), Some(MORE_FOR_LOGS)),
        (&INVITE_USER, Some(MAY_BE_REFUSED), Some(MAY_BE_REFUSED)),
        (&READ_POLICY, None, None),
        (&REPLACE_POLICY, None, None),
        (&AUTH_KEY, None, None),
        (&UNKNOWN, None, None),
    ] {
        let line = shown.texts.line;
        let policy = call(line, shown.tailscale.unwrap()).unwrap();
        assert_eq!(policy.effects, shown.texts.effects, "{line}");
        let hosts = LinkHosts::default();
        let pending = pending_page(&[waiting(2, stored(shown), WHY)], &hosts, NOW);
        let calls = ActiveOperations {
            readable: vec![active(11, stored(shown), WHY, OperationState::Ready)],
            unreadable: Vec::new(),
            passes: Vec::new(),
        };
        let [review, edited, saved] = pages_of(shown, None);
        for (name, page, told) in [
            ("approve", page(shown), of_call),
            ("pending", pending, of_action),
            ("access", access(&calls, 4, NOW), of_action),
            ("review", review, of_action),
            ("edited", edited, of_action),
            ("saved", saved, of_action),
        ] {
            let page = page.into_string();
            if let Some(told) = told {
                assert!(page.contains(told), "{line} {name}: {page}");
            }
            // The review also has the sentence of the call that it is made from.
            for other in said.iter().filter(|said| {
                Some(**said) != told && (name != "review" || Some(**said) != of_call)
            }) {
                assert!(!page.contains(other), "{line} {name}: {page}");
            }
        }
    }
}

#[test]
fn a_key_page_lists_what_the_key_can_do_and_that_the_session_receives_it() {
    let policy = call(AUTH_KEY.texts.line, AUTH_KEY.tailscale.unwrap()).unwrap();
    assert_eq!(policy.disclosure, AUTH_KEY.texts.disclosure);
    assert_eq!(policy.effects, AUTH_KEY.texts.effects);
    let page = page(&AUTH_KEY).into_string();
    assert!(page.contains(&policy.effects), "{page}");
    assert!(page.contains("The session receives the key."), "{page}");
}

#[test]
fn a_rule_for_a_key_names_the_same_line() {
    let policy = call(AUTH_KEY.texts.line, AUTH_KEY.tailscale.unwrap()).unwrap();
    let line = policy.permission.resource.unwrap();
    assert_eq!(
        line,
        "tags=tag:ci;reusable=no;ephemeral=yes;preauthorized=no;seconds=3600"
    );
    for page in pages_of(&AUTH_KEY, None) {
        let page = page.into_string();
        let sentence = format!("can create any number of auth keys with <bdi>{line}</bdi></h2>");
        assert!(page.contains(&sentence), "{page}");
        assert!(page.contains("The session receives the key."), "{page}");
    }
}

/// An action that another version stored stays one of Tailscale.
#[test]
fn a_stored_action_of_tailscale_that_cannot_be_read_is_unknown() {
    let mut kept = stored(&READ);
    kept.action = serde_json::json!({"tailscale": "list_everything"});
    let Action::Tailscale(action) = Action::of(&kept) else {
        panic!("an action of Tailscale")
    };
    let (method, path) = (READ.method.to_owned(), READ.path.to_owned());
    assert_eq!(action, tailscale::Action::Unclassified { method, path });
    let tailnet = TAILNET.to_owned();
    assert_eq!(kept.provider, Provider::Tailscale { tailnet });
    assert_eq!(
        summary(&kept),
        "Tailscale call on tailnet-01 to send a call that warden does not know: GET \
         /api/v2/tailnet/-/devices"
    );
}
