//! What the owner reads of the headers and the body of a call.

use http::{HeaderName, HeaderValue};

use super::super::{Body, Excerpt, Sent};
use super::{Call, FORM, JSON, call, cbor, ec2, json};

fn sent(call: &Call) -> Sent {
    let action = call.found().permission.action;
    call.shown(&action).sent.expect("a call to AWS")
}

/// The text of the body with how much of it is shown, or the size of one that is no text.
fn body(call: &Call) -> Result<(String, usize, usize), usize> {
    match sent(call).body.expect("a body") {
        Body::Text(part) => Ok((part.text.to_string(), part.shown, part.total)),
        Body::Bytes(size) => Err(size),
    }
}

fn text(call: &Call) -> String {
    body(call).expect("a text").0
}

fn s3(body: &str) -> Call {
    let host = "s3.eu-west-1.amazonaws.com";
    let put = call("PUT", host, "/bucket?policy", ("s3", "eu-west-1"));
    // What some tools say of any body.
    put.with("content-type", FORM).body(body)
}

#[test]
fn a_form_is_its_fields_without_escapes_in_the_order_sent() {
    let policy = "Action=PutUserPolicy&UserName=a+b&PolicyDocument=%7B%22Effect%22%3A%22Allow%22%7D\
                  &Empty=&Bare&Caf%C3%A9=%C3%A9";
    let iam = call("POST", "iam.amazonaws.com", "/", ("iam", "us-east-1"))
        .with("content-type", FORM)
        .body(policy);
    assert_eq!(
        text(&iam),
        "Action = PutUserPolicy\nUserName = a b\nPolicyDocument = {\"Effect\":\"Allow\"}\n\
         Empty =\nBare =\nCafé = é"
    );
}

/// A field cannot draw another one, or hide a part of itself.
#[test]
fn what_does_not_show_as_itself_in_a_form_is_written_out() {
    for (value, line) in [
        ("a%0AForce+=+true", r"Name = a\u{a}Force = true"),
        ("a%E2%80%AEb", r"Name = a\u{202e}b"),
        ("a%E2%80%8Bb", r"Name = a\u{200b}b"),
        ("a%00%1B%5B2J", r"Name = a\u{0}\u{1b}[2J"),
        ("a+++b", r"Name = a \u{20}\u{20}b"),
        ("a%5Cu%7Ba%7D", r"Name = a\u{5c}u{a}"),
        // Only the bytes that are no text are written as bytes, which no text can imitate.
        ("%7B%22a%22%3A%22%FF%C3%22%7D", r#"Name = {"a":"\xff\xc3"}"#),
        (r"a%5Cxff", r"Name = a\u{5c}xff"),
        ("a%EF%BF%BDb", "Name = a\u{fffd}b"),
        ("100%25+%zz", "Name = 100% %zz"),
    ] {
        let form = ec2(&format!("Action=StopInstances&Name={value}"));
        assert_eq!(text(&form), format!("Action = StopInstances\n{line}"));
    }
    // The first ` = ` of a line is where its value starts.
    let form = ec2("Action=StopInstances&InstanceId.1+%3D+i-aaa=x&a=b=c");
    assert_eq!(
        text(&form),
        "Action = StopInstances\nInstanceId.1 \\u{3d} i-aaa = x\na = b=c"
    );
}

#[test]
fn json_and_other_texts_are_shown_as_they_are() {
    let build = |body: &str| json("codebuild", "CodeBuild_20161006.StartBuild").body(body);
    for (sent, shown) in [
        (
            r#"{"projectName":"nightly","a":"C:\\x\n"}"#,
            r#"{"projectName":"nightly","a":"C:\\x\n"}"#,
        ),
        ("{\n  \"a\": 1\n}\n", "{\n  \"a\": 1\n}"),
        (
            "{\"a\":\"\u{202e}b\u{200b}\"}",
            r#"{"a":"\u{202e}b\u{200b}"}"#,
        ),
        // No gap looks like the end.
        ("{\n\n\n\"a\":1}", "{\n\\u{a}\n\\u{a}\n\"a\":1}"),
        // Nor is it said to be another one.
        ("{\n  \n\"a\":1}", "{\n\\u{20}\\u{20}\n\"a\":1}"),
        // Outside JSON, a backslash could be one of warden's.
        (r"{\u{a}", r"{\u{5c}u{a}"),
    ] {
        assert_eq!(text(&build(sent)), shown);
    }
    // AWS reads these as they are, so an escape in them is one.
    for body in ["<Acl a=\"b\">\n <Id>x</Id>\n</Acl>", "a=%41&b=%42"] {
        assert_eq!(text(&s3(body)), body);
    }
}

#[test]
fn a_body_that_is_no_text_is_only_its_size() {
    let build = || json("codebuild", "CodeBuild_20161006.StartBuild");
    for (call, size) in [
        (build().bytes(b"\x1f\x8b\x08\xff"), 4),
        (build().with("content-encoding", "gzip").body("{}"), 2),
        (
            cbor("/service/GraniteServiceVersion20100801/operation/PutMetricData").body("abc"),
            3,
        ),
    ] {
        assert_eq!(body(&call), Err(size));
    }
    let plain = build().with("content-encoding", "identity").body("{}");
    assert_eq!(text(&plain), "{}");
    let bare = call(
        "GET",
        "ec2.eu-west-1.amazonaws.com",
        "/?Action=DescribeInstances",
        ("ec2", "eu-west-1"),
    );
    assert!(sent(&bare).body.is_none());
}

/// It is cut between two characters, and never within an escape of a form.
#[test]
fn a_long_body_says_how_much_of_it_is_shown() {
    let object = |filler: &str, count| s3(&filler.repeat(count));
    assert_eq!(body(&object("x", 1000)), Ok(("x".repeat(1000), 1000, 1000)));
    assert_eq!(body(&object("x", 1001)), Ok(("x".repeat(1000), 1000, 1001)));
    assert_eq!(body(&object("€", 400)), Ok(("€".repeat(333), 999, 1200)));
    let start = "Action=StopInstances&A=";
    for (before, shown) in [(975, 998), (976, 999), (974, 1000)] {
        let form = ec2(&format!("{start}{}%7B%7B", "x".repeat(before)));
        let (text, found, total) = body(&form).unwrap();
        assert_eq!((found, total), (shown, start.len() + before + 6));
        assert_eq!(text.ends_with('{'), shown == 1000, "{before}");
    }
    // Nor within a character that takes several escapes.
    for (before, shown) in [(971, 994), (970, 993), (968, 1000), (967, 999)] {
        let form = ec2(&format!("{start}{}%E2%82%AC%7B", "x".repeat(before)));
        let (text, found, _) = body(&form).unwrap();
        assert_eq!(found, shown, "{before}");
        assert_eq!(text.ends_with('€'), before < 970, "{before}");
        assert!(!text.contains('\\'), "{before}: {text}");
    }
    let sent = sent(&object("x", 1001));
    assert!(sent.is_cut());
    assert_eq!(sent.characters(), 1000);
}

/// They can change what the call does, and every tool sends the others.
#[test]
fn the_headers_that_a_tool_does_not_always_send_are_shown() {
    let invoke = super::lambda("POST", "/2015-03-31/functions/nightly/invocations")
        .with("content-type", JSON)
        .with("user-agent", "aws-cli/2")
        .with("x-amz-invocation-type", "Event");
    let shown = |call: &Call| sent(call).headers.map(|part| part.text.to_string());
    assert_eq!(shown(&invoke).unwrap(), "x-amz-invocation-type: Event");
    let two = invoke.with("x-amz-log-type", "Tail");
    let both = "x-amz-invocation-type: Event\nx-amz-log-type: Tail";
    assert_eq!(shown(&two).unwrap(), both);
    let long = two.with("x-amz-client-context", &"x".repeat(2000));
    let headers = sent(&long).headers.unwrap();
    assert_eq!((headers.shown, headers.total), (1000, both.len() + 2023));
    assert_eq!(shown(&ec2("Action=DescribeInstances")), None);
}

/// The session orders its headers, and only the start of the others is on the page.
#[test]
fn the_headers_that_decide_most_are_shown_first() {
    let host = "s3.eu-west-1.amazonaws.com";
    let put = |uri| call("PUT", host, uri, ("s3", "eu-west-1"));
    let shown = |call: &Call| {
        let sent = sent(call);
        let parts = sent.deciding.iter().chain(&sent.headers);
        let texts: Vec<_> = parts.map(|part| part.text.to_string()).collect();
        texts.join("\n")
    };
    let padded = put("/build-artifacts/notes.txt")
        .with("x-amz-meta-note", &"x".repeat(1000))
        .with("x-amz-acl", "public-read")
        .with("x-amz-copy-source", "build-payroll/march.csv");
    let start = "x-amz-copy-source: build-payroll/march.csv\nx-amz-acl: public-read\n\
                 x-amz-meta-note: xxx";
    assert!(shown(&padded).starts_with(start));

    let all = put("/build-artifacts/key?uploadId=u1&partNumber=1")
        .with("x-amz-meta-b", "1")
        .with("x-amz-object-lock-mode", "COMPLIANCE")
        .with("x-amz-server-side-encryption-aws-kms-key-id", "k1")
        .with("x-amz-server-side-encryption", "aws:kms")
        .with("x-amz-tagging", "a=b")
        .with("x-amz-website-redirect-location", "/b")
        .with("x-amz-bypass-governance-retention", "true")
        .with("x-amz-grant-read", "id=1")
        .with("x-amz-acl", "private")
        .with("x-amz-copy-source-range", "bytes=0-4")
        .with("x-amz-copy-source-if-match", "e")
        .with("x-amz-copy-source", "build-payroll/march.csv")
        .with("x-amz-meta-a", "2");
    assert_eq!(
        shown(&all),
        "x-amz-copy-source: build-payroll/march.csv\nx-amz-copy-source-range: bytes=0-4\n\
         x-amz-acl: private\nx-amz-grant-read: id=1\nx-amz-bypass-governance-retention: true\n\
         x-amz-website-redirect-location: /b\nx-amz-tagging: a=b\n\
         x-amz-server-side-encryption-aws-kms-key-id: k1\nx-amz-server-side-encryption: aws:kms\n\
         x-amz-object-lock-mode: COMPLIANCE\nx-amz-meta-b: 1\nx-amz-copy-source-if-match: e\n\
         x-amz-meta-a: 2"
    );
}

/// The session chooses how long each header is, and how many there are. Each has the start of its
/// value on the page, and one that is cut says so.
#[test]
fn no_header_that_decides_hides_another() {
    let host = "s3.eu-west-1.amazonaws.com";
    let put = || {
        let uri = "/build-artifacts/notes.txt";
        call("PUT", host, uri, ("s3", "eu-west-1"))
    };
    let long = "x".repeat(1000);
    let source = format!("build-payroll/{long}");
    for (first, value, then, short) in [
        ("x-amz-copy-source", &source, "x-amz-acl", "public-read"),
        (
            "x-amz-grant-read",
            &long,
            "x-amz-grant-full-control",
            "id=1",
        ),
        (
            "x-amz-tagging",
            &long,
            "x-amz-object-lock-mode",
            "COMPLIANCE",
        ),
    ] {
        let sent = sent(&put().with(first, value).with(then, short));
        let shown: Vec<_> = sent
            .deciding
            .iter()
            .map(|part| part.text.as_str())
            .collect();
        let (start, _) = value.split_at(200);
        assert_eq!(
            shown,
            [format!("{first}: {start}"), format!("{then}: {short}")]
        );
        let lengths = |part: &Excerpt| (part.shown, part.total);
        let (cut, whole) = (lengths(&sent.deciding[0]), lengths(&sent.deciding[1]));
        assert_eq!(cut, (first.len() + 202, first.len() + 2 + value.len()));
        assert_eq!(whole.0, whole.1, "{then}");
        assert!(sent.is_cut() && !sent.is_whole(), "{first}");
    }

    // The value of 200 bytes is whole, and one more byte is not.
    for (length, is_cut) in [(200, false), (201, true)] {
        let sent = sent(&put().with("x-amz-tagging", &"x".repeat(length)));
        assert_eq!(sent.is_cut(), is_cut, "{length}");
    }

    // As many as a call can have, each as long as it likes, and a name that AWS does not have.
    let mut many = put();
    for index in 0..98 {
        let name = format!("x-amz-grant-{index}-{long}").parse::<HeaderName>();
        let value = HeaderValue::from_str(&long);
        many.headers.push((name.unwrap(), value.unwrap()));
    }
    let sent = sent(&many.with("x-amz-object-lock-mode", "COMPLIANCE"));
    assert_eq!(sent.deciding.len(), 99);
    assert!(sent.deciding.iter().all(|part| part.shown <= 266));
    let last = sent.deciding.last().unwrap();
    assert_eq!(last.text.as_str(), "x-amz-object-lock-mode: COMPLIANCE");
}

/// Bytes of a header that are no text are written once, and counted as what is sent.
#[test]
fn a_header_that_is_no_text_is_readable_around_its_bytes() {
    let mut invoke = super::lambda("POST", "/2015-03-31/functions/nightly/invocations");
    let value = HeaderValue::from_bytes(b"caf\xc3\xa9 \\ \xff.").unwrap();
    let name = HeaderName::from_static("x-amz-client-context");
    invoke.headers.push((name, value));
    let headers = sent(&invoke).headers.unwrap();
    let text = "x-amz-client-context: café \\u{5c}\\u{20}\\xff.";
    assert_eq!(headers.text.as_str(), text);
    assert_eq!((headers.shown, headers.total), (32, 32));
}

/// The marker of a large upload to Cloudflare stands for a body that is not sent with the call. It
/// says nothing of a call to AWS, whose body is all there is.
#[test]
fn a_marker_of_cloudflare_hides_no_body() {
    let mut body = b"\0\0\0\0\x06\x40\0\x01".to_vec();
    body.extend("a".repeat(1992).bytes());
    body.extend(b"HIDDEN");
    body.extend("a".repeat(1266).bytes());
    let host = "data-ats.iot.eu-west-1.amazonaws.com";
    let publish = call("POST", host, "/topics/door", ("iotdata", "eu-west-1")).bytes(&body);
    let action = publish.found().permission.action;
    let marked = publish.with("warden-cloudflare-upload", "sha256-v1");
    assert!(marked.refused().contains("warden-cloudflare-upload"));
    // The details would have every byte, even if it were not refused.
    let details = marked.shown(&action).details;
    let (headers, shown) = details.split_once("Body: ").unwrap();
    assert_eq!(headers, "warden-cloudflare-upload: sha256-v1\n");
    assert_eq!(shown, body.escape_ascii().to_string());
}
