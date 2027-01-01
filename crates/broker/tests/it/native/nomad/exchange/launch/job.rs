//! warden-l2gl: a Nomad answer withheld by policy is not a lost dispatch.

use super::{Fixture, STANDARD, Scripted, StatusCode, Value, json, request};
use base64::Engine as _;

#[tokio::test]
async fn a_withheld_job_is_answered_and_cannot_be_replayed() {
    let f = Fixture::speaking(Some(3)).await;
    let path = "/v1/job/demo";
    let mut raw = request();
    raw["path_and_query"] = json!(path);
    for (kind, config) in [
        ("service", Value::Null),
        ("sysbatch", Value::Null),
        (
            "sysbatch",
            json!({"Enabled":true,"Spec":"private-schedule"}),
        ),
    ] {
        let (reference, url, _) = f.propose_request(&raw).await;
        f.approve(&url).await;
        f.upstream.script_route(
            "/v1/acl/login",
            Scripted::with_body(200, f.token().to_string()),
        );
        let job = json!({"ID":"demo","Type":kind,"Periodic":config});
        f.upstream
            .script_route(path, Scripted::with_body(200, job.to_string()));
        let call = json!({"operation_b64":reference["operation_b64"],"request":raw});
        let reply = f.post("use", &call).await;
        assert_eq!(f.upstream.received().last().unwrap().path_and_query, path);
        let status = f.status(&reference).await;
        if config.is_null() {
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
            let body = STANDARD
                .decode(reply.json()["body_b64"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"ID":"demo","Type":kind})
            );
        } else {
            assert_eq!(
                reply.status,
                StatusCode::BAD_GATEWAY,
                "{kind}: {status}, {}",
                reply.body
            );
            assert_eq!(reply.json()["code"], "nomad_job_withheld");
            assert!(!reply.body.contains("private-schedule"));
            assert!(reply.json().get("body_b64").is_none());
        }
        assert_eq!(status, "completed");
        assert_eq!(f.post("use", &call).await.status, StatusCode::FORBIDDEN);
    }
}
