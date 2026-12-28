//! Calls that create or change a key, whose body says what they do.

use std::collections::BTreeSet;

use super::super::Action;
use super::*;

const CHANGE: &str = "PUT /api/v2/tailnet/-/keys/k1CNTRL";

/// The line of the new key that `body` asks for.
fn line_of(body: &str) -> Option<String> {
    known(KEYS, body).map(|(_, line)| line.expect("a key has a line"))
}

/// What the page says of the call `line` with `body`, which warden knows.
fn told(line: &str, body: &str) -> String {
    assert_ne!(known(line, body), None, "{body}");
    call(line, body).unwrap().effects
}

/// The scopes and the tags of the token of a call that warden knows.
fn token(line: &str, body: &str) -> (Vec<&'static str>, Tags) {
    match call(line, body).unwrap().needs {
        Needs::Known { scopes, tags } => (scopes, tags),
        Needs::Ceiling | Needs::Nothing => panic!("{line} {body} is unknown"),
    }
}

/// The body of a credential of `kind` with `scopes`, and `more` fields.
fn credential(kind: &str, scopes: &[&str], more: &str) -> String {
    let scopes = serde_json::to_string(scopes).unwrap();
    format!(r#"{{"keyType":"{kind}","scopes":{scopes}{more}}}"#)
}

#[test]
fn an_auth_key_is_named_by_its_capabilities() {
    let found = call(KEYS, AUTH_KEY).unwrap();
    assert_eq!(found.permission.resource.as_deref(), Some(AUTH_LINE));
    assert_eq!(
        found.effects,
        "An auth key that adds devices with tag:ci, tag:web. It works once. Its devices are \
         removed when they go offline. They need approval if the tailnet asks for it. It ends \
         after 3600 seconds. Description: ci runners."
    );
    // The kind, a flag and what else is left out have the meaning that Tailscale gives them.
    let least = r#"{"capabilities":{"devices":{"create":{"tags":["tag:ci"]}}}}"#;
    let line = "tags=tag:ci;reusable=no;ephemeral=no;preauthorized=no";
    assert_eq!(line_of(least).as_deref(), Some(line));
    let spelled = r#"{"keyType":"auth","capabilities":{"devices":{"create":
        {"reusable":false,"tags":["tag:ci"]}}},"description":""}"#;
    assert_eq!(line_of(spelled).as_deref(), Some(line));
}

/// Tailscale makes no key without a tag for an identity, and no identity with one of these scopes
/// and without a tag. The owner would approve a call that cannot work.
#[test]
fn a_key_without_the_tag_that_tailscale_asks_for_is_refused_with_the_reason() {
    let identity = r#","issuer":"https://issuer.example.org","subject":"a","audience":"b""#;
    for (line, body) in [
        (KEYS, r#"{"capabilities":{"devices":{}}}"#.to_owned()),
        (
            KEYS,
            r#"{"capabilities":{"devices":{"create":{"tags":[]}}}}"#.to_owned(),
        ),
        (KEYS, credential("client", &["auth_keys"], "")),
        (KEYS, credential("client", &["devices:core", "dns"], "")),
        (KEYS, credential("federated", &["auth_keys"], identity)),
        (CHANGE, credential("client", &["auth_keys"], "")),
        (CHANGE, credential("federated", &["devices:core"], identity)),
    ] {
        let Err(refused) = call(line, &body) else {
            panic!("{line} {body} is taken")
        };
        let said = refused.to_string();
        assert!(said.contains("names no tag"), "{line} {body}: {said}");
    }
    let tagged = credential("client", &["auth_keys"], r#","tags":["tag:ci"]"#);
    assert!(call(KEYS, &tagged).is_ok());
}

#[test]
fn a_different_lifetime_is_a_different_resource() {
    let mut lines = BTreeSet::from([line_of(AUTH_KEY).unwrap()]);
    for (before, after) in [
        ("3600", "3601"),
        (r#""expirySeconds":3600,"#, ""),
        (r#""reusable":false"#, r#""reusable":true"#),
        (r#""ephemeral":true"#, r#""ephemeral":false"#),
        (r#""preauthorized":false"#, r#""preauthorized":true"#),
        ("tag:web", "tag:db"),
        (r#""tag:web","#, ""),
    ] {
        let body = AUTH_KEY.replacen(before, after, 1);
        assert!(lines.insert(line_of(&body).unwrap()), "{after}");
    }
    let same = AUTH_KEY.replacen(r#""tag:web","tag:ci""#, r#""tag:ci","tag:web","tag:ci""#, 1);
    assert_eq!(line_of(&same).as_deref(), Some(AUTH_LINE));
}

#[test]
fn an_unknown_field_makes_it_unclassified() {
    for (body, before, after) in [
        (AUTH_KEY, r#""keyType""#, r#""other":1,"keyType""#),
        (AUTH_KEY, r#""keyType""#, r#""KeyType""#),
        (AUTH_KEY, r#""devices""#, r#""other":{},"devices""#),
        (AUTH_KEY, r#""create""#, r#""delete":{},"create""#),
        (AUTH_KEY, r#""reusable""#, r#""other":1,"reusable""#),
        // Documented, but no line or rule would say so.
        (
            AUTH_KEY,
            r#""reusable""#,
            r#""nodeAttributes":{"custom:a":1},"reusable""#,
        ),
        // A wrong type.
        (AUTH_KEY, "3600", "3600.0"),
        (AUTH_KEY, "3600", r#""3600""#),
        (AUTH_KEY, "3600", "-1"),
        (AUTH_KEY, "3600", "0"),
        (AUTH_KEY, "false", r#""no""#),
        (AUTH_KEY, r#"["tag:web","tag:ci"]"#, r#""tag:ci""#),
        // A value that does not show as it is, or that the line could be read wrong with.
        (AUTH_KEY, "tag:web", "web"),
        (AUTH_KEY, "tag:web", "tag:a;seconds=1"),
        (AUTH_KEY, "tag:web", "tag:a,tag:b"),
        (AUTH_KEY, "tag:web", "tag:"),
        (AUTH_KEY, "ci runners", "ci. It works once"),
        (CLIENT, r#""dns""#, r#""dns;tags=tag:a""#),
        (CLIENT, r#"["dns","devices:core:read"]"#, "[]"),
        (FEDERATED, "repo:example", "repo example"),
        (FEDERATED, "repo:example", "repo\\u202eexample"),
        (FEDERATED, r#""main""#, "1"),
        (FEDERATED, r#""subject":"repo:example/service:*","#, ""),
        (FEDERATED, r#""issuer":"https://issuer.example.org","#, ""),
    ] {
        assert!(body.contains(before), "{before}");
        assert_eq!(line_of(&body.replacen(before, after, 1)), None, "{after}");
    }
    for body in [
        "",
        "{}",
        "[]",
        "null",
        r#"{"capabilities":{}}"#,
        r#"{"capabilities":{"devices":[]}}"#,
        // A list of the values of the fields, in their order.
        r#"["auth",null,{"devices":{}},null,null,null,null,null,null,null]"#,
        r#"{"capabilities":{"devices":{"create":[true,true,true,[]]}}}"#,
    ] {
        assert_eq!(line_of(body), None, "{body}");
    }
    assert_eq!(line_of(&format!("{AUTH_KEY} {{}}")), None);
}

#[test]
fn two_key_types_make_it_unclassified() {
    for (body, kind) in [
        (AUTH_KEY, "client"),
        (AUTH_KEY, "federated"),
        (AUTH_KEY, "other"),
        (CLIENT, "auth"),
        (CLIENT, "federated"),
        (FEDERATED, "auth"),
        (FEDERATED, "client"),
    ] {
        let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
        body["keyType"] = kind.into();
        assert_eq!(line_of(&body.to_string()), None, "{body}");
    }
    // The fields of two kinds, whichever the body names.
    for (body, more) in [
        (AUTH_KEY, r#""scopes":["dns"]"#),
        (AUTH_KEY, r#""tags":["tag:ci"]"#),
        (AUTH_KEY, r#""issuer":"https://issuer.example.org""#),
        (CLIENT, r#""capabilities":{"devices":{}}"#),
        (CLIENT, r#""subject":"a""#),
        (CLIENT, r#""expirySeconds":60"#),
        (FEDERATED, r#""capabilities":{"devices":{}}"#),
        (FEDERATED, r#""expirySeconds":60"#),
    ] {
        let both = body.replacen('{', &format!("{{{more},"), 1);
        assert_eq!(line_of(&both), None, "{both}");
    }
    // Without a kind it is an auth key.
    assert_eq!(
        line_of(&CLIENT.replacen(r#""keyType":"client","#, "", 1)),
        None
    );
}

/// Tailscale lists such tokens among its keys, and documents no way to create one here.
#[test]
fn an_api_token_is_unclassified() {
    for body in [
        r#"{"keyType":"api","scopes":["dns:read"]}"#,
        r#"{"keyType":"api","scopes":["dns:read"],"expirySeconds":600}"#,
        r#"{"keyType":"api"}"#,
    ] {
        assert_eq!(known(KEYS, body), None, "{body}");
        assert_eq!(known(CHANGE, body), None, "{body}");
    }
    assert!(!Action::names().contains("api_token"));
}

#[test]
fn duplicate_json_keys_are_unclassified() {
    for (body, before, after) in [
        (
            AUTH_KEY,
            r#""keyType":"auth""#,
            r#""keyType":"auth","keyType":"auth""#,
        ),
        (
            AUTH_KEY,
            r#""expirySeconds":3600"#,
            r#""expirySeconds":60,"expirySeconds":3600"#,
        ),
        (
            AUTH_KEY,
            r#""reusable":false"#,
            r#""reusable":true,"reusable":false"#,
        ),
        (AUTH_KEY, r#""devices":{"#, r#""devices":{},"devices":{"#),
        (CLIENT, r#""scopes":["#, r#""scopes":["all"],"scopes":["#),
        (
            CLIENT,
            r#""scopes":["#,
            r#""\u0073copes":["all"],"scopes":["#,
        ),
        (
            FEDERATED,
            r#""branch":"main""#,
            r#""branch":"*","branch":"main""#,
        ),
    ] {
        assert!(body.contains(before), "{before}");
        assert_eq!(line_of(&body.replacen(before, after, 1)), None, "{after}");
    }
}

#[test]
fn a_federated_identity_shows_its_issuer_and_subject_in_effects() {
    assert_eq!(
        told(KEYS, FEDERATED),
        "A federated identity. Issuer https://issuer.example.org. Subject \
         repo:example/service:*. Claim branch is main. It has the scopes dns and no tag. It does \
         not end by itself. The token of this call holds these scopes and tags too."
    );
    let audience = FEDERATED.replacen('{', r#"{"audience":"example-audience","#, 1);
    assert!(told(KEYS, &audience).contains(" Audience example-audience."));
}

/// A rule is for one exact identity: whoever another issuer vouches for would get in too.
#[test]
fn another_issuer_subject_audience_or_claim_is_another_resource() {
    assert_eq!(line_of(FEDERATED).as_deref(), Some(FEDERATED_LINE));
    let mut lines = BTreeSet::from([FEDERATED_LINE.to_owned()]);
    for (before, after) in [
        ("issuer.example.org", "other.example.org"),
        ("example/service:*", "example/other:*"),
        (r#""main""#, r#""*""#),
        (r#""branch""#, r#""environment""#),
        (r#"{"branch":"main"}"#, "{}"),
        (r#""scopes""#, r#""audience":"a","scopes""#),
        (r#""scopes""#, r#""audience":"b","scopes""#),
        (r#""scopes""#, r#""tags":["tag:ci"],"scopes""#),
        // What separates the parts of a line cannot make one look like another.
        ("service:*", "service:*;audience=a"),
        ("service:*", "service:*%3Baudience%3Da"),
        (r#""main""#, r#""main,environment=a""#),
        (r#""main""#, r#""main","environment":"a""#),
        (r#""branch":"main""#, r#""branch=main":"a""#),
        (r#""branch":"main""#, r#""branch":"main=a""#),
    ] {
        assert!(FEDERATED.contains(before), "{before}");
        let body = FEDERATED.replacen(before, after, 1);
        assert!(lines.insert(line_of(&body).unwrap()), "{after}");
    }
    // An agent that asks ahead with any of these lines names the same identity.
    for line in &lines {
        let action = Action::CreateFederatedIdentity;
        assert_eq!(action.check(Some(line), &on_tailnet()), Ok(()), "{line}");
    }
    let two = |claims: &str| line_of(&FEDERATED.replacen(r#""branch":"main""#, claims, 1));
    let sorted = two(r#""actor":"a","branch":"main""#);
    assert_eq!(two(r#""branch":"main","actor":"a""#), sorted);
    assert!(sorted.unwrap().contains("claims=actor=a,branch=main;"));
}

/// Tailscale lets an identity give only the scopes and the tags that it has itself.
#[test]
fn a_token_that_makes_a_credential_has_all_that_it_gives() {
    let tags = || Tags::Named(vec!["tag:ci".to_owned()]);
    let tagged = FEDERATED.replacen('{', r#"{"tags":["tag:ci"],"audience":"a","#, 1);
    let client = vec!["devices:core:read", "dns", "oauth_keys"];
    for line in [KEYS, CHANGE] {
        assert_eq!(token(line, CLIENT), (client.clone(), tags()), "{line}");
        let found = token(line, &tagged);
        assert_eq!(found, (vec!["dns", "federated_keys"], tags()), "{line}");
    }
    let untagged = (vec!["dns", "federated_keys"], Tags::None);
    assert_eq!(token(KEYS, FEDERATED), untagged);
    let itself = credential("client", &["oauth_keys"], "");
    assert_eq!(token(KEYS, &itself), (vec!["oauth_keys"], Tags::None));
}

#[test]
fn a_changed_credential_says_what_it_becomes() {
    assert_eq!(
        told(CHANGE, CLIENT),
        "It becomes an OAuth client. It has the scopes devices:core:read, dns and the tags \
         tag:ci. It does not end by itself. The token of this call holds these scopes and tags \
         too."
    );
    let whole = FEDERATED.replacen('{', r#"{"tags":[],"audience":"a","#, 1);
    assert_eq!(
        told(CHANGE, &whole),
        "It becomes a federated identity. Issuer https://issuer.example.org. Subject \
         repo:example/service:*. Audience a. Claim branch is main. It has the scopes dns and no \
         tag. It does not end by itself. The token of this call holds these scopes and tags too."
    );
    // Tailscale does not say what becomes of a part that the call leaves out.
    let short = r#"{"keyType":"federated","scopes":["all"],"issuer":"https://other.example.org",
        "subject":"*","audience":"a"}"#;
    let said = told(CHANGE, short);
    for part in [
        "Issuer https://other.example.org. Subject *.",
        "The call names no claim, so it checks none or keeps its own.",
        "It has the scopes all. The call names no tag, so it has none or keeps its own.",
        "The scope all lets its holder change anything in the tailnet",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let empty = short.replacen('{', r#"{"customClaimRules":{},"#, 1);
    assert_eq!(told(CHANGE, &empty), said);
    // The rule is for one credential, whatever it becomes.
    let named = Some((Action::ChangeCredential, Some("k1CNTRL".to_owned())));
    assert_eq!(known(CHANGE, short), named);
    assert_eq!(known(CHANGE, CLIENT), named);
}

#[test]
fn a_change_that_warden_cannot_read_is_unclassified() {
    let no_kind = CLIENT.replacen(r#""keyType":"client","#, "", 1);
    for body in [
        "",
        "{}",
        "[]",
        AUTH_KEY,
        // Tailscale changes an identity only with its audience.
        FEDERATED,
        &no_kind,
        &CLIENT.replacen('{', r#"{"other":1,"#, 1),
        &CLIENT.replacen('{', r#"{"expirySeconds":60,"#, 1),
        &CLIENT.replacen('{', r#"{"scopes":["all"],"#, 1),
    ] {
        assert_eq!(known(CHANGE, body), None, "{body}");
    }
}

/// Every scope that a description names, and those that it names elsewhere.
#[test]
fn the_scopes_that_warden_knows_are_those_that_tailscale_publishes() {
    let mut published: BTreeSet<&str> = operations()
        .into_iter()
        .flat_map(|(_, _, scopes)| scopes)
        .collect();
    // The examples of the file have the first two, and Tailscale's page on trust credentials the
    // others.
    published.extend(["all", "all:read", "dns", "dns:read"]);
    let known: BTreeSet<&str> = scopes::LISTED.iter().copied().collect();
    assert_eq!(known, published);
    for name in published {
        let body = credential("client", &[name], r#","tags":["tag:ci"]"#);
        assert!(line_of(&body).is_some(), "{name}");
    }
    for name in ["anything", "dns:write", "ALL", "all:", "devices"] {
        let body = credential("client", &[name], r#","tags":["tag:ci"]"#);
        assert_eq!(line_of(&body), None, "{name}");
    }
}

#[test]
fn a_broad_scope_says_what_its_holder_can_do() {
    for (scope, can) in [
        (
            "all",
            "change anything in the tailnet and make more credentials",
        ),
        (
            "all:read",
            "read everything in the tailnet, also the policy file and the logs",
        ),
        ("auth_keys", "make keys that add devices"),
        ("oauth_keys", "make, change and delete OAuth clients"),
        (
            "federated_keys",
            "make, change and delete federated identities",
        ),
        ("policy_file", "decide who can reach what"),
        (
            "users",
            "change the role of a person, also to admin, and suspend or delete them",
        ),
        (
            "devices:core",
            "let devices with its tags into the network or remove them, and change their tags",
        ),
        ("api_access_tokens", "end the access tokens of people"),
        (
            "oauth_apps",
            "decide which apps people can sign in to with Tailscale",
        ),
        (
            "tailnets",
            "create more tailnets, each with an OAuth client that controls it",
        ),
    ] {
        let body = credential("client", &["dns", scope], r#","tags":["tag:ci"]"#);
        let words = format!("The scope {scope} lets its holder {can}.");
        for line in [KEYS, CHANGE] {
            let said = told(line, &body);
            assert!(said.contains(&words), "{said}");
            assert_eq!(said.matches("lets its holder").count(), 1, "{said}");
        }
        // A rule has no body, and its line has the scopes.
        let line = line_of(&body);
        let more = Action::CreateOauthClient.more(line.as_deref());
        assert_eq!(more, Some(words));
    }
    assert!(!told(KEYS, CLIENT).contains("lets its holder"));
    let line = line_of(CLIENT);
    assert_eq!(Action::CreateOauthClient.more(line.as_deref()), None);
}

/// More than these would push what matters off the screen.
#[test]
fn a_body_that_lists_too_much_is_unclassified() {
    let tags = |count: usize| {
        let tags: Vec<String> = (0..count).map(|n| format!("tag:t{n}")).collect();
        serde_json::to_string(&tags).unwrap()
    };
    let claims = |count: usize| {
        let claims: Vec<String> = (0..count).map(|n| format!(r#""c{n}":"a""#)).collect();
        claims.join(",")
    };
    let with_tags = |count| credential("client", &["dns"], &format!(r#","tags":{}"#, tags(count)));
    let with_claims = |count| FEDERATED.replacen(r#""branch":"main""#, &claims(count), 1);
    let with_scopes =
        |count| credential("client", &scopes::LISTED[..count], r#","tags":["tag:ci"]"#);
    let auth = |count| AUTH_KEY.replacen(r#"["tag:web","tag:ci"]"#, &tags(count), 1);
    for (most, body) in [
        (20, &with_tags as &dyn Fn(usize) -> String),
        (20, &with_scopes),
        (20, &auth),
        (10, &with_claims),
    ] {
        assert!(line_of(&body(most)).is_some(), "{}", body(most));
        assert_eq!(line_of(&body(most + 1)), None, "{}", body(most + 1));
    }
}
