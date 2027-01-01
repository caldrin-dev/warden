use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt as _;
use hyper::{
    StatusCode,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use tokio::io::AsyncWriteExt as _;
use warden_broker_proto::launch::Reply;

use super::{Gone, Refused, Rules, denial, kept, preview, response};
use crate::launch::{provider::Auth, tls};

const NOMAD: Option<&str> = None;
const TAILNET: Option<&str> = Some("example.ts.net");

/// What the launcher keeps of the header `name` of a call to `tailnet`.
fn sent(tailnet: Option<&str>, name: &str, value: &str) -> anyhow::Result<Vec<(String, String)>> {
    let mut headers = HeaderMap::new();
    let name: HeaderName = name.parse().unwrap();
    headers.insert(name, HeaderValue::from_str(value).unwrap());
    kept(&headers, false, Rules::of(tailnet))
}

/// The broker is told the host of the tunnel, which is also the only one that a call in it may name.
#[tokio::test]
async fn a_call_to_aws_keeps_its_host() {
    const NAME: &str = "iam.amazonaws.com";
    let endpoint = tls::tests::aws();
    for (host, is_kept) in [(NAME, true), ("ec2.eu-west-1.amazonaws.com", false)] {
        let (channel, client) = tls::tests::tunnel(&endpoint, "iam.amazonaws.com:443", NAME).await;
        let call = format!("GET /?Action=ListUsers HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let mut client = client.unwrap();
        client.write_all(call.as_bytes()).await.unwrap();
        let captured = preview(channel.unwrap()).await;
        assert_eq!(captured.is_ok(), is_kept, "{host}");
        if let Ok(request) = captured {
            assert_eq!(request.host.as_deref(), Some(NAME));
            assert_eq!(request.path_and_query, "/?Action=ListUsers");
        }
    }
}

/// Whatever the tool has for a credential, also a real one.
#[test]
fn authorization_is_dropped_for_tailscale_and_never_bound() {
    for credential in ["Bearer tskey-api-warden-placeholder", "Basic dHNrZXk6", "x"] {
        let kept = sent(TAILNET, "authorization", credential).unwrap();
        assert_eq!(kept, []);
    }
}

#[test]
fn authorization_still_fails_a_nomad_call() {
    assert!(sent(NOMAD, "authorization", "Bearer x").is_err());
}

#[test]
fn a_cookie_is_still_refused() {
    for tailnet in [NOMAD, TAILNET] {
        for name in ["cookie", "proxy-authorization", "x-nomad-token"] {
            assert!(sent(tailnet, name, "x").is_err(), "{tailnet:?} {name}");
        }
    }
}

/// Python and Node offer several, and take an answer without any.
#[test]
fn a_tool_for_tailscale_may_offer_any_compression_but_must_take_none() {
    for (offered, nomad, tailscale) in [
        ("gzip", true, true),
        ("gzip, identity", true, true),
        ("gzip, deflate, br", false, true),
        ("br;q=1.0, *;q=0.5", false, true),
        ("gzip, identity;q=0", false, false),
        ("gzip, *; q=0", false, false),
        ("identity;q=0.000", false, false),
        ("gzip, identity;q=1", false, true),
        ("gzip, *;q=0.5", false, true),
        // What is named counts, and not what stands for the rest.
        ("identity;q=0.5, *;q=0", false, true),
        ("identity;q=0, *;q=1", false, false),
        ("identity, identity;q=0", false, false),
        ("identity;q=high", false, false),
    ] {
        for (tailnet, taken) in [(NOMAD, nomad), (TAILNET, tailscale)] {
            let kept = sent(tailnet, "accept-encoding", offered);
            assert_eq!(kept.is_ok(), taken, "{tailnet:?} {offered}");
            assert!(kept.is_ok_and(|kept| kept.is_empty()) || !taken);
        }
    }
}

/// Tailscale's policy file is changed safely with these.
#[test]
fn if_match_is_kept_and_etag_returned() {
    let kept = sent(TAILNET, "if-match", "\"a1\"").unwrap();
    assert_eq!(kept, [("if-match".to_owned(), STANDARD.encode("\"a1\""))]);
    let answer = |tailnet, name: &str| {
        let headers = ["content-type", "retry-after", name];
        let headers = headers.map(|name| (name.to_owned(), STANDARD.encode("1")));
        let reply = Reply {
            status: 200,
            headers: headers.to_vec(),
            body_b64: String::new(),
        };
        response(reply, Rules::of(tailnet), "GET", "/")
    };
    assert_eq!(answer(TAILNET, "etag").unwrap().headers()["etag"], "1");
    assert!(answer(NOMAD, "etag").is_err());
    assert!(answer(TAILNET, "x-nomad-index").is_err());
    assert!(answer(NOMAD, "x-nomad-index").is_ok());
}

/// A stock client prints the status and the body of what it takes for the provider's answer.
#[tokio::test]
async fn a_tool_reads_why_the_broker_refused_its_call_and_nothing_of_other_failures() {
    let refused = |status, retry_after| {
        let reason = Some("too many".to_owned());
        anyhow::Error::from(Refused::new(status, reason, retry_after))
    };
    let limit = StatusCode::TOO_MANY_REQUESTS;
    let denied = StatusCode::FORBIDDEN;
    let unsent = || Gone::Unsent { told: true }.into();
    let after_send = Refused::after_send(refused(limit, Some(412)));
    assert!(!after_send.to_string().contains("refused"), "{after_send}");
    for (why, is_sent, status, wait) in [
        (refused(limit, Some(412)), false, limit, Some("412")),
        // The limit is on new calls, whatever became of the others.
        (refused(limit, None), true, limit, None),
        (refused(denied, Some(5)), false, denied, None),
        (refused(denied, None), true, StatusCode::BAD_GATEWAY, None),
        // One that may have been sent must not be tried again, whatever the broker answers.
        (after_send, true, StatusCode::BAD_GATEWAY, None),
        (anyhow::anyhow!("internal"), false, denied, None),
        (unsent(), true, denied, None),
    ] {
        let has_reason = why.is::<Refused>();
        // The client libraries for AWS would repeat a call that may have been sent.
        let at_aws = denial(&why, is_sent, Auth::Aws).status();
        let expected = Some(status).filter(|status| *status != StatusCode::BAD_GATEWAY);
        assert_eq!(at_aws, expected.unwrap_or(denied), "{why}");
        let answer = denial(&why, is_sent, Auth::None);
        assert_eq!(answer.status(), status, "{why}");
        let told = answer.headers().get("retry-after").cloned();
        assert_eq!(told.as_ref().and_then(|v| v.to_str().ok()), wait, "{why}");
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(body.contains("too many"), has_reason, "{why}: {body}");
        assert_eq!(body.is_empty(), !has_reason, "{why}: {body}");
    }
}
