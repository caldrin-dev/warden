//! A call to a service. Its bytes say the query, the headers and the body, and what is stored the
//! service, the method and the path: a lie about any of them is found, whichever side has it.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::*;

/// A call that has every part, with a body that is shown.
fn call() -> Call {
    Call::Api {
        service: "status-api".parse().unwrap(),
        method: "POST".to_owned(),
        path: "/v1/status/a".to_owned(),
        query: "on=1".to_owned(),
        headers: headers(&[("x-note", "a note"), ("x-more", "more")]),
        body: Shown::of(b"a body"),
    }
}

fn headers(of: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
    of.iter().map(owned).collect()
}

/// What an app hands over for `call`, whose body is `body`.
fn payload(call: &Call, body: &str) -> Value {
    let Call::Api { query, headers, .. } = call else {
        panic!("not a call to a service")
    };
    json!({"query": query, "headers": headers, "body_b64": STANDARD.encode(body)})
}

/// Hand over `bytes` for the call that the owner approved as `claimed`, and that is stored as one
/// that does what `stored` does.
fn verify(claimed: &Call, stored: &Call, bytes: &[u8]) -> Result<Verified<api::Call>, Failure> {
    let mut access = CallAccess {
        app: Id::random(),
        project: Id::random(),
        project_label: "service".parse().unwrap(),
        repository: service(),
        repository_id: None,
        session: Id::random(),
        generation: Id::random(),
        action: claimed.action(),
        digest: Digest::of(bytes),
    };
    let approved = access.commitment(claimed).unwrap();
    access.action = stored.action();
    assert!(verify_service(&access, None, bytes).is_err());
    let verified = verify_service(&access, Some(&approved), bytes)?;
    assert_eq!(verified.commitment, approved);
    Ok(verified)
}

#[track_caller]
fn refused(what: &str, claimed: &Call, stored: &Call, sent: &Value) {
    let verified = verify(claimed, stored, &bytes(sent));
    assert!(matches!(verified, Err(Failure::Invalid)), "{what}");
}

#[test]
fn the_bytes_of_an_honest_description_make_its_call_to_a_service() {
    let empty = Call::Api {
        service: "status-api".parse().unwrap(),
        method: "GET".to_owned(),
        path: "/v1/status".to_owned(),
        query: String::new(),
        headers: Vec::new(),
        body: Shown::of(b""),
    };
    for (claimed, body) in [(call(), "a body"), (hidden(&call()), "a body"), (empty, "")] {
        let verified = verify(&claimed, &claimed, &bytes(&payload(&claimed, body)));
        let verified = verified.map_err(|_| "refused").unwrap();
        // What was left out stays left out.
        assert!(verified.shown == claimed);
        assert_eq!(verified.call.body().unwrap(), body.as_bytes());
    }
}

#[test]
fn a_call_to_a_service_that_differs_in_one_part_is_not_the_approved_one() {
    let is = call();
    for (what, pointer, other, body) in [
        ("query", "/query", json!("on=0"), "a body"),
        ("no query", "/query", json!(""), "a body"),
        ("name of a header", "/headers/0/0", json!("x-not"), "a body"),
        ("value of a header", "/headers/1/1", json!("less"), "a body"),
        (
            "one header less",
            "/headers",
            json!([["x-note", "a note"]]),
            "a body",
        ),
        (
            "order of the headers",
            "/headers",
            json!([["x-more", "more"], ["x-note", "a note"]]),
            "a body",
        ),
        ("body", "/body", json!(Shown::of(b"b body")), "b body"),
        ("no body", "/body", json!(Shown::of(b"")), ""),
    ] {
        let differs = with(&is, pointer, other);
        let (sent, other_sent) = (payload(&is, "a body"), payload(&differs, body));
        refused(what, &differs, &differs, &sent);
        refused(what, &is, &is, &other_sent);
        // With only the size and the hash of the body.
        if body == "a body" || what == "body" {
            refused(what, &hidden(&differs), &differs, &sent);
        }
        refused(what, &hidden(&is), &is, &other_sent);
        assert!(
            verify(&differs, &differs, &bytes(&other_sent)).is_ok(),
            "{what}"
        );
    }

    // The bytes are the same for all of these.
    let sent = payload(&is, "a body");
    for (pointer, other) in [
        ("/service", json!("home-api")),
        ("/method", json!("PUT")),
        ("/path", json!("/v1/status/b")),
    ] {
        let differs = with(&is, pointer, other);
        refused(pointer, &differs, &is, &sent);
        refused(pointer, &is, &differs, &sent);
    }
}

#[test]
fn bytes_that_make_no_call_to_a_service_are_refused() {
    let is = call();
    let sent = payload(&is, "a body");
    let list = json!([sent["query"], sent["headers"], sent["body_b64"]]);
    refused("a list of the fields", &is, &is, &list);
    for (what, field, value) in [
        ("not base64", "body_b64", json!("a body")),
        ("an unknown field", "path", json!("/v1/status/a")),
        ("no headers", "headers", json!(null)),
    ] {
        let mut changed = sent.clone();
        changed[field] = value;
        refused(what, &is, &is, &changed);
    }
    let github = honest(&issue(r#"{"title":"t"}"#));
    refused("a call of GitHub", &is, &github, &sent);

    // Blanks change nothing that is sent, so only the limit refuses these.
    let mut long = bytes(&sent);
    long.resize(PROXY_BODY_LIMIT, b' ');
    assert!(verify(&is, &is, &long).is_ok());
    long.push(b' ');
    assert!(verify(&is, &is, &long).is_err());
}
