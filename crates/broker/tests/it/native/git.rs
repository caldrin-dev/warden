use super::{approve, github::Setup, intent, use_once};
use serde_json::json;
use warden_broker::testkit::upstream::Scripted;

pub(super) fn push(branch: &str) -> Vec<u8> {
    update(branch, &"0".repeat(40))
}

fn update(branch: &str, old: &str) -> Vec<u8> {
    let line = format!(
        "{} {} {branch}\0 report-status-v2 side-band-64k object-format=sha1 agent=git/2.54.0\n",
        old,
        "a".repeat(40)
    );
    format!(
        "rpc\n{:04x}{line}0000PACK{}",
        line.len() + 4,
        "0".repeat(28)
    )
    .into_bytes()
}

#[tokio::test]
async fn updating_a_branch_requires_the_current_tip_and_an_unprotected_branch() {
    let s = Setup::new(&[json!({"kind":"push","prefix":"topic/"})]).await;
    let old = "b".repeat(40);
    let data = update("refs/heads/topic/test", &old);
    for (n, protected, tip, name, expected) in [
        (1, true, old.as_str(), "topic/test", 403),
        (
            2,
            false,
            "cccccccccccccccccccccccccccccccccccccccc",
            "topic/test",
            403,
        ),
        (3, false, old.as_str(), "topic/other", 403),
        (4, false, old.as_str(), "topic/test", 200),
    ] {
        let grant = approve(
            &s.b,
            &s.key,
            &intent(&s.b, n, json!({"kind":"push"}), &data),
        )
        .await;
        s.answer(&[("contents", "write")]);
        s.upstream.script_route(
            "/repos/example/service",
            Scripted::with_body(200, r#"{"default_branch":"main"}"#),
        );
        s.upstream.script_route(
            "/repos/example/service/rules/branches/topic%2Ftest",
            Scripted::with_body(200, "[]"),
        );
        let branch = json!({"name":name,"protected":protected,"commit":{"sha":tip}});
        s.upstream.script_route(
            "/repos/example/service/branches/topic%2Ftest",
            Scripted::with_body(200, branch.to_string()),
        );
        if expected == 200 {
            s.upstream.script_route(
                "/example/service.git/git-receive-pack",
                Scripted::with_body(200, "0000")
                    .header("content-type", "application/x-git-receive-pack-result"),
            );
        }
        assert_eq!(use_once(&s.b, &s.key, &grant, &data).await.status, expected);
    }
    assert_eq!(s.upstream.received().len(), 17);
}

#[tokio::test]
async fn an_upstream_token_echo_never_becomes_a_git_packet() {
    use http_body_util::BodyExt as _;
    let s = Setup::new(&[json!({"kind":"fetch"})]).await;
    let e = approve(
        &s.b,
        &s.key,
        &intent(&s.b, 1, json!({"kind":"fetch"}), b"advertise"),
    )
    .await;
    s.answer(&[("contents", "read")]);
    s.upstream.script_route(
        "/example/service.git/info/refs?service=git-upload-pack",
        Scripted::with_body(200, "unexpected fixture-token-5127 echo").header(
            "content-type",
            "application/x-git-upload-pack-advertisement",
        ),
    );
    let mut body =
        s.b.api_stream(super::use_request(&s.key, &e, b"advertise"))
            .await
            .into_body();
    assert!(body.frame().await.is_some_and(|frame| frame.is_err()));
}

#[tokio::test]
async fn disconnected_git_client_releases_its_slot_and_records_the_interruption() {
    let s = Setup::new(&[json!({"kind":"fetch"})]).await;
    let mut streams = Vec::new();
    let wire = b"advertise";
    for n in 1..=3 {
        let entry = approve(
            &s.b,
            &s.key,
            &intent(&s.b, n, json!({"kind":"fetch"}), wire),
        )
        .await;
        s.answer(&[("contents", "read")]);
        let mut stalled = Scripted::status(200).header(
            "content-type",
            "application/x-git-upload-pack-advertisement",
        );
        stalled.stall_body = true;
        s.upstream.script_route(
            "/example/service.git/info/refs?service=git-upload-pack",
            stalled,
        );
        let response =
            s.b.api_stream(super::use_request(&s.key, &entry, wire))
                .await;
        assert_eq!(response.status(), 200);
        streams.push(response);
        if n == 2 {
            let count = s.b.audit_events("native_operation").await.len();
            drop(streams.pop());
            let entries = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                s.b.wait_for_audit_kind("native_operation", count + 1),
            )
            .await
            .unwrap();
            assert!(entries.iter().any(
                |v| v["nonce"] == entry["intent"]["nonce"] && v["outcome"] == "stream_stopped"
            ));
        }
    }
}

#[tokio::test]
async fn revocation_still_works_while_slow_readers_hold_both_git_slots() {
    use http_body_util::BodyExt as _;
    let a = json!({"kind":"fetch"});
    let s = Setup::new(std::slice::from_ref(&a)).await;
    let mut streams = Vec::new();
    let mut requests = Vec::new();
    let wire = b"advertise";
    for n in 1..=3 {
        requests.push(approve(&s.b, &s.key, &intent(&s.b, n, a.clone(), wire)).await);
    }
    for e in &requests[..2] {
        s.answer(&[("contents", "read")]);
        s.upstream.script_route(
            "/example/service.git/info/refs?service=git-upload-pack",
            Scripted::with_body(200, vec![b'a'; 2 * 1024 * 1024]).header(
                "content-type",
                "application/x-git-upload-pack-advertisement",
            ),
        );
        let response = s.b.api_stream(super::use_request(&s.key, e, wire)).await;
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let frame = body.frame().await.unwrap().unwrap();
        assert!(frame.data_ref().is_some_and(|data| !data.is_empty()));
        streams.push(body);
    }
    assert_eq!(use_once(&s.b, &s.key, &requests[2], wire).await.status, 429);
    for entry in &requests[..2] {
        assert_eq!(
            super::decision(&s.b, &s.key, entry, "revoke").await.status,
            200
        );
    }
    for mut stream in streams {
        assert!(stream.frame().await.is_some_and(|frame| frame.is_err()));
    }
}

#[tokio::test]
async fn a_successful_but_empty_branch_response_is_not_a_missing_branch() {
    let s = Setup::new(&[json!({"kind":"push","prefix":"topic/"})]).await;
    let data = push("refs/heads/topic/test");
    let grant = approve(
        &s.b,
        &s.key,
        &intent(&s.b, 1, json!({"kind":"push"}), &data),
    )
    .await;
    s.answer(&[("contents", "write")]);
    s.upstream.script_route(
        "/repos/example/service",
        Scripted::with_body(200, r#"{"default_branch":"main"}"#),
    );
    s.upstream.script_route(
        "/repos/example/service/rules/branches/topic%2Ftest",
        Scripted::with_body(200, "[]"),
    );
    s.upstream.script_route(
        "/repos/example/service/branches/topic%2Ftest",
        Scripted::with_body(200, "null"),
    );
    let result = use_once(&s.b, &s.key, &grant, &data).await;
    assert_eq!(s.upstream.received().len(), 4);
    assert_eq!(result.status, 403);
}

#[tokio::test]
async fn fetch_forwards_only_upload_pack_v2_and_streams_a_large_result() {
    let a = json!({"kind":"fetch"});
    let s = Setup::new(std::slice::from_ref(&a)).await;
    let invalid = push("refs/heads/topic/ok");
    let e = approve(&s.b, &s.key, &intent(&s.b, 1, a.clone(), &invalid)).await;
    assert!(
        use_once(&s.b, &s.key, &e, &invalid)
            .await
            .status
            .is_client_error()
    );
    assert!(s.upstream.received().is_empty());
    let large = "abcdefgh".repeat(40_000);
    for (n, path, wire, media, answer) in [
        (
            2,
            "info/refs?service=git-upload-pack",
            "advertise",
            "advertisement",
            "000eversion 2\n0000",
        ),
        (
            3,
            "git-upload-pack",
            "rpc\n0014command=ls-refs\n00010000",
            "result",
            large.as_str(),
        ),
    ] {
        let e = approve(&s.b, &s.key, &intent(&s.b, n, a.clone(), wire.as_bytes())).await;
        s.answer(&[("contents", "read")]);
        s.upstream.script_route(
            &format!("/example/service.git/{path}"),
            Scripted::with_body(200, answer).header(
                "content-type",
                &format!("application/x-git-upload-pack-{media}"),
            ),
        );
        if n == 3 {
            super::check_body_limit(&s.b, &s.key, &e, 16 * 1024 * 1024).await;
        }
        let resp = use_once(&s.b, &s.key, &e, wire.as_bytes()).await;
        assert_eq!(resp.status, 200, "{}", resp.body);
        super::assert_outcome(&s.b, &e, "stream_started").await;
        assert_eq!(resp.body, answer);
        let seen = s.upstream.received();
        let request = seen.last().unwrap();
        assert_eq!(request.headers["git-protocol"], "version=2");
        assert!(
            request.headers["authorization"]
                .as_bytes()
                .starts_with(b"Basic ")
        );
        assert_eq!(
            request.body,
            wire.strip_prefix("rpc\n").unwrap_or_default().as_bytes()
        );
    }
}

#[tokio::test]
async fn push_blocks_other_refs_before_mint_and_checks_remote_rules_before_the_only_update() {
    let s = Setup::new(&[json!({"kind":"push","prefix":"topic/"})]).await;
    let a = json!({"kind":"push"});
    for (n, name) in [
        (1, "refs/heads/main"),
        (2, "refs/heads/other/test"),
        (3, "refs/tags/v1"),
        (4, "refs/heads/topic/../main"),
    ] {
        let data = push(name);
        let e = approve(&s.b, &s.key, &intent(&s.b, n, a.clone(), &data)).await;
        assert_eq!(use_once(&s.b, &s.key, &e, &data).await.status, 403);
    }
    assert!(s.upstream.received().is_empty());
    let data = push("refs/heads/topic/test");
    // A repository can move its default under a previously approved prefix.
    // Never reach branch creation, even without a matching ruleset.
    for (n, default) in [(7, "Topic/Test"), (8, "invalid..ref")] {
        let e = approve(&s.b, &s.key, &intent(&s.b, n, a.clone(), &data)).await;
        s.answer(&[("contents", "write")]);
        s.upstream.script_route(
            "/repos/example/service",
            Scripted::with_body(200, json!({"default_branch":default}).to_string()),
        );
        assert_eq!(use_once(&s.b, &s.key, &e, &data).await.status, 403);
    }
    assert_eq!(s.upstream.received().len(), 4);
    for (n, rules, status) in [(5, r#"[{"type":"deletion"}]"#, 403), (6, "[]", 200)] {
        let e = approve(&s.b, &s.key, &intent(&s.b, n, a.clone(), &data)).await;
        s.answer(&[("contents", "write")]);
        s.upstream.script_route(
            "/repos/example/service",
            Scripted::with_body(200, r#"{"default_branch":"main"}"#),
        );
        s.upstream.script_route(
            "/repos/example/service/rules/branches/topic%2Ftest",
            Scripted::with_body(200, rules),
        );
        if status == 200 {
            s.upstream.script_route(
                "/repos/example/service/branches/topic%2Ftest",
                Scripted::with_body(404, "{}"),
            );
            s.upstream.script_route(
                "/example/service.git/git-receive-pack",
                Scripted::with_body(200, "0000")
                    .header("content-type", "application/x-git-receive-pack-result"),
            );
        }
        let resp = use_once(&s.b, &s.key, &e, &data).await;
        assert_eq!(resp.status, status, "{}", resp.body);
        assert_eq!(use_once(&s.b, &s.key, &e, &data).await.status, 409);
    }
    let sent = s.upstream.received();
    assert_eq!(sent.len(), 12);
    assert_eq!(sent[11].body, &data[4..]);
}
