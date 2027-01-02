//! `warden http` when this machine fails around a call: what it says about the
//! grant or the call, and its exit code, survive the local error.

use std::fs;
use std::process::{Output, Stdio};
use std::time::Duration;

use super::{SECRET, SECRET_NAME, request_and_approve, setup, text};
use crate::common::all_at_once;

/// The id of the grant an approved `warden request` printed.
fn granted_id(req: &Output) -> String {
    assert_eq!(req.status.code(), Some(0), "stderr: {}", text(&req.stderr));
    let granted = text(&req.stdout);
    let Some((grant, _)) = granted
        .strip_prefix("approved: grant ")
        .and_then(|r| r.split_once(" until "))
    else {
        panic!("unexpected stdout: {granted}");
    };
    grant.to_owned()
}

/// A dead grant's record that cannot be removed changes neither what `warden http`
/// says about the grant and the call nor its exit code.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_ended_grant_whose_record_stays_keeps_its_message_and_code() {
    all_at_once(
        [("revoked", 4), ("expired", 5)],
        |(ended, code)| async move {
            let s = setup().await;
            let grant = granted_id(&request_and_approve(&s).await);
            let records = s.cli.files_containing(&grant);
            let [record] = records.as_slice() else {
                panic!("expected one record: {records:?}");
            };
            let child = s
                .cli
                .command()
                .args(["http", SECRET_NAME, "GET", &s.upstream.url("/held")])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            while s.upstream.received().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // The CLI has read the record. A directory in its place cannot be removed
            // as a file.
            fs::remove_file(record).unwrap();
            fs::create_dir(record).unwrap();
            if ended == "revoked" {
                s.broker
                    .state()
                    .requests
                    .revoke_grant(&grant.parse().unwrap(), "owner")
                    .await
                    .unwrap();
            } else {
                s.broker.clock.advance(3600);
            }
            let ending = tokio::task::spawn_blocking(move || child.wait_with_output());
            let out = ending.await.unwrap().unwrap();

            let stderr = text(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{stderr}");
            assert!(
                stderr.contains(ended)
                    && stderr.contains("warden request api")
                    && stderr.contains("may have taken effect")
                    && stderr.contains("cannot remove"),
                "{stderr}"
            );
            assert!(!stderr.contains(SECRET), "{stderr}");
        },
    )
    .await;
}

/// An answer that cannot be written out still says that the call was made, and
/// `--fail` keeps its exit code.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_answer_that_cannot_be_written_says_the_call_was_made() {
    let s = setup().await;
    granted_id(&request_and_approve(&s).await);
    for (path, flags, code) in [("/hello", &[][..], 1), ("/status/404", &["--fail"][..], 22)] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = s
            .cli
            .command()
            .args(["http", SECRET_NAME, "GET", &s.upstream.url(path)])
            .args(flags)
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap();
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{stderr}");
        assert!(
            stderr.contains("the call was made")
                && stderr.contains("may have taken effect")
                && stderr.contains("Broken pipe"),
            "{stderr}"
        );
        assert!(!stderr.contains(SECRET), "{stderr}");
    }
}
