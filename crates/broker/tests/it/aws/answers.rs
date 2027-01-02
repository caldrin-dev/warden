//! What the session gets of an answer of AWS, and which ones it does not get at all.

use futures_util::future::join_all;
use http::StatusCode;
use warden_broker::proxy::ProxyLimits;
use warden_broker::testkit::TestBroker;

use super::calls::{Calls, body, headers, instances, request};

/// The longest answer that is passed on.
const MAX: usize = 1024 * 1024;

struct Answer<'a> {
    headers: &'a [(&'a str, &'a str)],
    body: &'a str,
    /// What the audit log says of it.
    why: &'a str,
}

/// Have the calls of `calls` answered with each of `answers`, and check that the session gets none
/// of it, that nothing is sent again, and that the owner can find why.
async fn withheld(calls: &Calls, answers: &[Answer<'_>]) {
    for (index, answer) in answers.iter().enumerate() {
        let (headers, why) = (answer.headers, answer.why);
        calls.aws.answer_with(203, headers, answer.body);
        let sent = calls.run(&instances()).await;
        assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE, "{why}");
        for (which, part) in ["session-token", "yyyy", "Signature", "Not sent"]
            .into_iter()
            .enumerate()
        {
            assert!(
                !sent.body.contains(part),
                "answer {index}, {why}: part {which}"
            );
        }
        for part in ["The call was sent to AWS", "withheld", why] {
            assert!(sent.body.contains(part), "{index}, {part}: {}", sent.body);
        }
        assert_eq!(calls.seen().1.len(), index + 1, "{why}");
        let noted = calls.broker.audit_events("error").await;
        assert_eq!(noted.len(), index + 1, "answer {index}, {why}");
        let noted = noted[index]["message"].as_str().unwrap();
        assert!(
            noted.contains(why) && noted.contains("203"),
            "answer {index}, {why}"
        );
        for (which, secret) in ["session-token", "yyyy"].into_iter().enumerate() {
            assert!(
                !noted.contains(secret),
                "answer {index}, {why}: secret {which}"
            );
        }
    }
    // Once the approvals are over.
    calls.broker.clock.advance(3600);
    let history = calls.history().await;
    let unknown = history.matches("outcome unknown").count();
    assert!(unknown >= answers.len(), "{history}");
}

#[tokio::test]
async fn an_answer_that_repeats_a_secret_of_its_call_is_withheld() {
    const WHY: &str = "repeats the credential";
    let calls = Box::pin(Calls::new(&[])).await;
    let mut answers = Vec::new();
    for (in_body, in_header) in [
        ("<a>Signature=<signature></a>", "<signature>"),
        ("<a><token></a>", "a <token>"),
        ("<a><secret></a>", "<secret>"),
    ] {
        answers.push((vec![], in_body));
        answers.push((vec![("x-amz-meta-a", in_header)], ""));
    }
    for name in ["x-amz-<signature>", "x-amz-<token>", "x-amz-<secret>"] {
        answers.push((vec![(name, "a")], ""));
    }
    let answers: Vec<_> = answers
        .iter()
        .map(|(headers, body)| Answer {
            headers,
            body,
            why: WHY,
        })
        .collect();
    withheld(&calls, &answers).await;
}

/// The headers of the answer to a `HEAD` are all that there is of it.
#[tokio::test]
async fn an_answer_to_a_head_that_repeats_the_token_is_withheld() {
    let calls = Box::pin(Calls::new(&[])).await;
    let to = ("HEAD", "s3.eu-west-1.amazonaws.com", "/reports");
    calls
        .aws
        .answer_with(200, &[("x-amz-meta-a", "<token>")], "");
    let sent = calls.run(&request(to, ("s3", "eu-west-1"), &[], "")).await;
    assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!sent.body.contains("session-token"));
}

#[tokio::test]
async fn an_answer_that_cannot_be_passed_on_whole_is_withheld() {
    let calls = Box::pin(Calls::new(&[])).await;
    let too_long = "a".repeat(MAX + 1);
    let answer = |headers, body, why| Answer { headers, body, why };
    let answers = [
        answer(&[], &too_long, "larger than 1 MiB"),
        answer(&[("content-encoding", "gzip")], "a", "encoded"),
        answer(&[("x-amz-meta-a", "caf\u{e9}")], "a", "not UTF-8"),
    ];
    withheld(&calls, &answers).await;
}

#[tokio::test]
async fn an_answer_is_passed_on_up_to_the_lower_of_both_limits() {
    let limits = ProxyLimits {
        max_response_bytes: 4,
        ..ProxyLimits::default()
    };
    let rows = [(ProxyLimits::default(), MAX), (limits, 4)];
    let rows = rows.map(async |(limits, limit)| {
        let said = if limit == MAX { "1 MiB" } else { "4 bytes" };
        let made = TestBroker::with_sessions(2, TestBroker::with_proxy_limits(limits));
        let broker = Box::pin(made).await;
        let calls = Box::pin(Calls::of(broker, &[])).await;
        let whole = "a".repeat(limit);
        calls.aws.answer_next(200, &whole);
        let sent = calls.run(&instances()).await;
        assert_eq!(sent.status, StatusCode::OK, "{limit}");
        assert!(body(&sent) == whole, "{limit}");
        calls.aws.answer_next(200, &format!("{whole}a"));
        let sent = calls.run(&instances()).await;
        assert_eq!(sent.status, StatusCode::SERVICE_UNAVAILABLE, "{limit}");
        assert!(sent.body.contains(said), "{}", sent.body);
    });
    join_all(rows).await;
}

/// AWS names the key in some of its errors, and the rest of those is of use.
#[tokio::test]
async fn an_answer_that_echoes_the_id_of_the_key_is_returned_without_it() {
    let calls = Box::pin(Calls::new(&[])).await;
    let named = [("x-amz-meta-a", "by <key id>")];
    calls.aws.answer_with(403, &named, "no user <key id> here");
    let sent = calls.run(&instances()).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert_eq!(body(&sent), "no user [REDACTED] here");
    let header = ("x-amz-meta-a".to_owned(), "by [REDACTED]".to_owned());
    assert!(headers(&sent).contains(&header), "{}", sent.body);
}

/// Warden follows no redirect and tries nothing again, whatever AWS says.
#[tokio::test]
async fn a_redirect_and_a_failure_of_the_service_are_answers() {
    let calls = Box::pin(Calls::new(&[])).await;
    let elsewhere = ("location", "https://ec2.eu-central-1.amazonaws.com/");
    for (index, (status, given)) in [(307, elsewhere), (500, ("retry-after", "0"))]
        .into_iter()
        .enumerate()
    {
        calls.aws.answer_with(status, &[given], "");
        let sent = calls.run(&instances()).await;
        assert_eq!(sent.json()["status"], status, "{}", sent.body);
        let given = (given.0.to_owned(), given.1.to_owned());
        assert!(headers(&sent).contains(&given), "{}", sent.body);
        assert_eq!(calls.seen().1.len(), index + 1, "{status}");
    }
}
