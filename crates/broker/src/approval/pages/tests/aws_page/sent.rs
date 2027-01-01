//! What the pages of a call to AWS show of its headers and its body.

use super::{
    asked, call, create_stack, ec2, invoke, page, public_copy, put_policy, rules, start_build, stop,
};

#[test]
fn what_a_call_sends_is_escaped() {
    let hostile = r#"{"projectName":"<script>alert(1)</script>"}"#;
    let html = page(&start_build().body(hostile)).into_string();
    assert!(!html.contains("<script>alert"), "{html}");
    // In the page and in its details.
    assert_eq!(html.matches("&lt;script&gt;alert(1)").count(), 2, "{html}");
    let hidden = "Action=StopInstances&InstanceId.1=a%E2%80%AE%0Ab";
    let html = page(&stop().body(hidden)).into_string();
    assert!(!html.contains('\u{202e}'), "{html}");
    assert!(html.contains(r"InstanceId.1 = a\u{202e}\u{a}b"), "{html}");
}

/// The bar of a reason marks what the session wrote. A rule is decided on the same.
#[test]
fn the_body_is_readable_and_marked_as_the_words_of_the_agent() {
    let marked = |heading: &str, value: &str| {
        format!(
            r#"<div class="field reason"><span>{heading} (from the agent)</span><code class="request-bytes"><bdo class="said" dir="ltr">{value}</bdo></code></div>"#
        )
    };
    let json = r#"{"projectName":"nightly","buildspecOverride":"version: 0.2"}"#;
    let template = "Action = CreateStack\nStackName = nightly\nTemplateBody = {\"Resources\":{}}";
    let quoted = |text: &str| text.replace('"', "&quot;");
    for (call, part) in [
        (start_build(), marked("Body", &quoted(json))),
        (create_stack(), marked("Body", &quoted(template))),
        (
            invoke(),
            marked(
                "Headers",
                "content-encoding: gzip\nx-amz-invocation-type: Event",
            ),
        ),
        (
            invoke(),
            "<span>A body of 10 bytes that warden does not show as text.</span>".to_owned(),
        ),
    ] {
        let [review, ..] = rules(&call);
        for page in [page(&call), review] {
            let page = page.into_string();
            assert_eq!(page.matches(&part).count(), 1, "{part}: {page}");
            assert!(!page.contains("bytes are shown here"), "{page}");
        }
    }
}

#[test]
fn a_cut_body_says_how_much_is_shown_where_it_ends() {
    let call = put_policy(2000);
    let html = page(&call).into_string();
    let (before, after) = html
        .split_once("<strong>Only the first 1000 of ")
        .expect("where it is cut");
    let total = call.shown(&asked(&call).operation.unwrap().permission.action);
    let (_, body) = total.details.rsplit_once("Body: ").unwrap();
    let said = format!(
        "{} bytes are shown here. Technical details has all of it.</strong>",
        body.len()
    );
    assert!(after.starts_with(&said), "{html}");
    assert!(
        before.ends_with("</div><div class=\"field tight\">"),
        "{html}"
    );
    assert!(html.contains("characters of this call and not all of it. Scroll to read them."));
    // It is never said to be all.
    assert!(!html.contains("Scroll to read all"), "{html}");
    assert_eq!(html.matches(&"logs-".repeat(400)).count(), 1, "{html}");
}

/// Who may read an object is on the page whatever else is sent, and the words that say what is cut
/// are outside the bar that marks the words of the agent. A rule is decided on the same.
#[test]
fn no_header_hides_another_that_decides() {
    let part = |heading: &str, text: &str| {
        format!(
            r#"<div class="field reason">{heading}<code class="request-bytes"><bdo class="said" dir="ltr">{text}</bdo></code></div>"#
        )
    };
    let cut = |shown: usize, total: usize| {
        format!(
            r#"<div class="field tight"><strong>Only the first {shown} of {total} bytes of this header are shown here. Technical details has all of it.</strong></div>"#
        )
    };
    let heading = "<span>Headers (from the agent)</span>";
    let other = "<span>Other headers (from the agent)</span>";
    let source = format!("build-payroll/{}", "reports/2031/january/".repeat(48));
    let (source, _) = source.split_at(200);
    let copy = [
        part(heading, &format!("x-amz-copy-source: {source}")),
        cut(219, 1046),
        part("", "x-amz-acl: public-read"),
        part(other, "x-amz-meta-team: build"),
    ]
    .concat();

    let host = "s3.eu-west-1.amazonaws.com";
    let object = "/build-artifacts/notes.txt";
    let readers = "id=1,".repeat(300);
    let granted = call("PUT", host, object, ("s3", "eu-west-1"))
        .with("x-amz-grant-read", &readers)
        .with("x-amz-grant-full-control", "id=2");
    let (start, _) = readers.split_at(200);
    let grants = [
        part(heading, &format!("x-amz-grant-read: {start}")),
        cut(218, 1518),
        part("", "x-amz-grant-full-control: id=2"),
    ]
    .concat();

    for (index, (call, sent)) in [(public_copy(), copy), (granted, grants)]
        .into_iter()
        .enumerate()
    {
        let [review, ..] = rules(&call);
        for page in [page(&call), review] {
            assert_eq!(page.into_string().matches(&sent).count(), 1, "row {index}");
        }
    }
}

/// The line about the length is for a call that a phone does not show whole. The headers that every
/// tool sends are only in the details, so it does not say that the page has all of the call.
#[test]
fn only_a_long_call_says_how_long_it_is() {
    let build = |filler: usize| {
        let body = format!(r#"{{"projectName":"{}"}}"#, "x".repeat(filler));
        page(&start_build().body(&body)).into_string()
    };
    assert!(!build(142).contains("Scroll to read"));
    let long = build(143);
    let said = "This page shows 167 characters of this call and not all of it. Scroll to read \
                them.";
    assert!(long.contains(said), "{long}");
    // It is long by its path, and its body is not there to read.
    let binary = page(&invoke()).into_string();
    let said = "This page shows 97 characters of this call and not all of it.";
    assert!(binary.contains(said), "{binary}");
}

/// Each field has a line of its own, so a few characters can take a whole screen.
#[test]
fn a_call_with_many_short_fields_says_how_long_it_is() {
    let stop = |fields: usize| {
        let body = format!("Action=StopInstances{}", "&a=".repeat(fields));
        page(&ec2(&body)).into_string()
    };
    assert!(!stop(4).contains("Scroll to read"));
    let long = stop(5);
    let said = "This page shows 48 characters of this call and not all of it.";
    assert!(long.contains(said), "{long}");
}
