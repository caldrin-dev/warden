//! What the adapter checks by itself, whatever the broker checks around it, and how it finds the
//! credential of a call in an answer.

use std::net::Ipv4Addr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use http::uri::PathAndQuery;
use http::{HeaderValue, Method};
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;
use warden_broker_proto::Id;
use warden_broker_proto::launch::{MAY_BE_SENT, WAS_SENT};
use warden_broker_proto::operation::{Principal, Provider, Scope, Transport};

use super::*;
use crate::operation::{Error, Ledger};
use crate::testkit::aws::{FakeAws, ROLE, Seen};
use crate::testkit::{TEST_START, TestBroker, tailscale};

const FORM: &str = "application/x-www-form-urlencoded";
const BODY: &str = "Action=DescribeInstances&Version=2016-11-15";

/// Give `read` the call to EC2 with `body`.
async fn with_call<T>(body: &str, read: impl AsyncFnOnce(Request<'_>) -> T) -> T {
    let headers = [
        ("content-type", FORM),
        (super::super::SCOPE_REGION, "eu-west-1"),
        (super::super::SCOPE_SERVICE, "ec2"),
    ];
    let headers = headers.map(|(name, value)| {
        (
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        )
    });
    let headers: Vec<_> = headers.iter().map(|(name, value)| (name, value)).collect();
    let request = Request {
        transport: Transport::Http,
        method: &Method::POST,
        host: Some("ec2.eu-west-1.amazonaws.com"),
        path_and_query: &PathAndQuery::from_static("/"),
        headers: &headers,
        body: body.as_bytes(),
    };
    read(request).await
}

/// A broker with the AWS target `build`, whose launch never ends.
struct Setup {
    broker: TestBroker,
    aws: FakeAws,
}

impl Setup {
    async fn new() -> Self {
        let broker = TestBroker::new().await;
        broker.add_agent("worker").await;
        let keys = tailscale::issuer().jwks(None).unwrap();
        let aws = FakeAws::start_at(&keys, broker.clock.clone()).await;
        aws.role(ROLE, "warden:aws:build");
        broker
            .backend
            .set_aws("build", Some(aws.target_with("build", &[])));
        Self { broker, aws }
    }

    /// The scope of the call with [`BODY`], as a proposal makes it.
    async fn scope(&self) -> Scope {
        let target = self.aws.target("build");
        let found = with_call(BODY, async |call| classify(call, &target)).await;
        let found = found.unwrap_or_else(|why| panic!("{why}"));
        Scope {
            audience: self.broker.state().audience.clone(),
            principal: Principal::Agent("worker".parse().unwrap()),
            session: Id::random(),
            generation: Id::random(),
            project: Id::random(),
            repository: "example/service".parse().unwrap(),
            target: Some(target.name.clone()),
            provider: Some(found.provider),
            destination: target.destination.parse().unwrap(),
            authority: found.authority,
            output: found.output,
            operation: Id::random(),
            nonce: Id::random(),
            issued: TEST_START,
            call: None,
            deployment: None,
            dispatch_before: TEST_START + 300,
            end_before: TEST_START + 900,
        }
    }

    /// Approve the call with [`BODY`] as `scope` says it is, and have the adapter send that with
    /// `body`.
    async fn send(&self, scope: &Scope, body: &str) -> Result<Reply, Error> {
        let operation = with_call(BODY, async |call| {
            Operation::bind(scope, call, TEST_START).unwrap()
        });
        let operation = operation.await;
        self.broker.approve_call(&operation).await.unwrap();
        let ledger = Ledger::new(self.broker.state());
        let dispatch = with_call(BODY, async |call| {
            ledger.consume(&operation, scope, call).await.unwrap()
        });
        let dispatch = dispatch.await;
        with_call(body, async |call| {
            let live = || async { Some(scope.clone()) };
            dispatch
                .run(live, async |guard| execute(guard, call).await)
                .await
        })
        .await
    }

    /// How many logins arrived, and how many calls to a service.
    fn seen(&self) -> (usize, usize) {
        let is_login = |call: &Seen| call.form("WebIdentityToken").is_some();
        let (logins, calls): (Vec<_>, Vec<_>) = self.aws.calls().into_iter().partition(is_login);
        (logins.len(), calls.len())
    }
}

#[tokio::test]
async fn a_call_that_is_not_what_was_approved_gets_no_login() {
    let setup = Setup::new().await;
    let other = || "9".repeat(64).parse().unwrap();
    let approved = setup.scope().await;
    let sent = setup.send(&approved, BODY).await;
    assert!(sent.is_ok_and(|reply| reply.status == 200));
    assert_eq!(setup.seen(), (1, 1));

    let more = format!("{BODY}&MaxResults=5");
    for (what, body) in [
        ("destination", BODY),
        ("provider", BODY),
        ("authority", BODY),
        ("output", BODY),
        ("bytes", &more),
    ] {
        let mut scope = setup.scope().await;
        match (what, &mut scope.provider) {
            ("destination", _) => scope.destination = other(),
            ("provider", Some(Provider::Aws { region, .. })) => "eu-central-1".clone_into(region),
            ("authority", _) => scope.authority = other(),
            ("output", _) => scope.output = other(),
            _ => {}
        }
        let sent = setup.send(&scope, body).await.map(|reply| reply.status);
        assert!(matches!(sent, Err(Error::NotPrepared)), "{what}: {sent:?}");
        assert_eq!(setup.seen(), (1, 1), "{what}");
    }
}

#[tokio::test]
async fn a_target_that_changes_during_the_login_gets_no_call() {
    let setup = Setup::new().await;
    let scope = setup.scope().await;
    let change = async {
        let regions = [("regions", "eu-west-1 eu-central-1")];
        let target = setup.aws.target_with("build", &regions);
        setup.broker.backend.set_aws("build", Some(target));
    };
    let held = setup.aws.hold_login();
    let (sent, ()) = tokio::join!(setup.send(&scope, BODY), held.during(change));
    let sent = sent.map(|reply| reply.status);
    assert!(matches!(sent, Err(Error::NotPrepared)), "{sent:?}");
    assert_eq!(setup.seen(), (1, 0));
}

#[tokio::test]
async fn an_approval_that_ends_during_the_login_sends_no_call() {
    let setup = Setup::new().await;
    let scope = setup.scope().await;
    let state = setup.broker.state();
    let end = async {
        let id: String = sqlx::query_scalar("SELECT request_id FROM proxy_operations")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        let id = id.parse().unwrap();
        state.requests.revoke_operation(&id).await.unwrap();
    };
    let held = setup.aws.hold_login();
    let (sent, ()) = tokio::join!(setup.send(&scope, BODY), held.during(end));
    let sent = sent.map(|reply| reply.status);
    assert!(
        matches!(sent, Err(Error::NoAnswer(NoAnswer::Over))),
        "{sent:?}"
    );
    assert_eq!(setup.seen().1, 0);
}

/// Warden does not know how much of such a call left, also if the connection breaks while the call is
/// written.
#[tokio::test]
async fn a_call_without_any_answer_may_have_been_sent() {
    let listen = async || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client = github_http::builder(None).unwrap().https_only(false);
    let client = client.build().unwrap();
    // More than fits in the buffers of a connection that nobody reads.
    let post = |to: &TcpListener| {
        let address = to.local_addr().unwrap();
        client
            .post(format!("http://{address}/"))
            .body(vec![0; 32 << 20])
    };

    let gone = listen().await;
    let refused = post(&gone);
    drop(gone);
    let refused = refused.send().await.unwrap_err();

    let silent = listen().await;
    let late = post(&silent).timeout(Duration::from_millis(20));
    let late = late.send().await.unwrap_err();

    let breaking = listen().await;
    let (broken, ()) = tokio::join!(post(&breaking).send(), async {
        let (mut socket, _) = breaking.accept().await.unwrap();
        socket.read_exact(&mut [0]).await.unwrap();
    });

    for (why, expected) in [
        (refused, NoAnswer::Unreachable),
        (late, NoAnswer::TimedOut),
        (broken.unwrap_err(), NoAnswer::Lost),
    ] {
        let found = unanswered(&why);
        assert_eq!(found, expected, "{why:?}");
        let said = found.words("AWS");
        assert!(said.starts_with(MAY_BE_SENT), "{said}");
    }
    assert!(NoAnswer::Cut.words("AWS").starts_with(WAS_SENT));
}

/// `text` as a service may write it in a text, and with its case in the name of a header.
fn spellings(text: &str) -> Vec<(&'static str, String)> {
    let each = |write: fn(u8) -> String| text.bytes().map(write).collect::<String>();
    let within = |lead: &str| STANDARD.encode(format!("{lead}{text}, and more"));
    vec![
        ("itself", text.to_owned()),
        ("percent", each(|byte| format!("%{byte:02X}"))),
        ("JSON", each(|byte| format!("\\u{byte:04x}"))),
        ("HTML", each(|byte| format!("&#{byte};"))),
        ("HTML in hex", each(|byte| format!("&#x{byte:x};"))),
        ("base64", STANDARD.encode(text)),
        ("base64 without padding", STANDARD_NO_PAD.encode(text)),
        ("base64 for URLs", URL_SAFE.encode(text)),
        (
            "base64 for URLs without padding",
            URL_SAFE_NO_PAD.encode(text),
        ),
        ("in base64 from 0", within("")),
        ("in base64 from 1", within("a")),
        ("in base64 from 2", within("ab")),
    ]
}

#[test]
fn the_credential_of_a_call_is_found_in_every_usual_encoding() {
    let held = |text: &str| Zeroizing::new(text.to_owned());
    let session = Session {
        access_key_id: held("ASIAIOSFODNN7EXAMPLE"),
        secret_access_key: held("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
        token: held("IQoJb3JpZ2luX2VjEXAMPLE/token+of==a+session"),
    };
    let call = reqwest::Client::new().get("https://iam.amazonaws.com/?Action=ListUsers");
    let credentials = session.credentials();
    let call = signed(
        call.body("").build().unwrap(),
        "us-east-1",
        "iam",
        credentials,
        TEST_START,
    );
    let call = call.unwrap_or_else(|_| panic!("it cannot be signed"));
    let authorization = call.headers()["authorization"].to_str().unwrap().to_owned();
    let (_, signature) = authorization.split_once("Signature=").unwrap();
    assert_eq!(signature.len(), 64);
    let secrets = Secrets::of(&session, &call).unwrap();
    let is_withheld = |headers: &[(&str, &str)], body: &[u8]| {
        let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
        let answer = Reply {
            status: 200,
            headers: headers.iter().map(owned).collect(),
            body: Zeroizing::new(body.to_vec()),
        };
        secrets.without(answer).is_none()
    };
    assert!(!is_withheld(&[("x-amz-a", "b")], b"nothing"));

    // Hex means the same in either case.
    let upper = signature.to_ascii_uppercase();
    let mixed: String = signature
        .chars()
        .enumerate()
        .map(|(at, digit)| match at % 2 {
            0 => digit.to_ascii_uppercase(),
            _ => digit,
        })
        .collect();
    assert!(mixed != signature && mixed != upper);
    assert!(is_withheld(&[], mixed.as_bytes()), "mixed case: body");
    assert!(
        is_withheld(&[("x-amz-a", &*mixed)], b""),
        "mixed case: value"
    );

    for (what, secret) in [
        ("signature in upper case", &*upper),
        ("signature", signature),
        ("header", &*authorization),
        ("token", session.token.as_str()),
        ("key", session.secret_access_key.as_str()),
    ] {
        for (how, text) in spellings(secret) {
            let body = format!("<a>{text}</a>");
            assert!(is_withheld(&[], body.as_bytes()), "{what}, {how}: body");
            let value = [("x-amz-a", &*text)];
            assert!(is_withheld(&value, b""), "{what}, {how}: value");
            // As the HTTP stack gives it, if it can be one.
            if let Ok(name) = HeaderName::try_from(format!("x-amz-{text}")) {
                let name = [(name.as_str(), "a")];
                assert!(is_withheld(&name, b""), "{what}, {how}: name");
            }
        }
        let utf16: Vec<u16> = secret.encode_utf16().collect();
        let utf32: Vec<u32> = secret.chars().map(u32::from).collect();
        for (how, wide) in [
            (
                "UTF-16LE",
                utf16.iter().flat_map(|u| u.to_le_bytes()).collect(),
            ),
            (
                "UTF-16BE",
                utf16.iter().flat_map(|u| u.to_be_bytes()).collect(),
            ),
            (
                "UTF-32LE",
                utf32.iter().flat_map(|u| u.to_le_bytes()).collect(),
            ),
            (
                "UTF-32BE",
                utf32
                    .iter()
                    .flat_map(|u| u.to_be_bytes())
                    .collect::<Vec<u8>>(),
            ),
        ] {
            assert!(is_withheld(&[], &wide), "{what}, {how}");
        }
    }
}
