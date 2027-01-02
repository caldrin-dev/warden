//! What the passkey of a review saves, when what the browser sends or what warden knows is not what
//! the owner reviewed. Then no rule is saved and the call still waits.

use warden_broker::testkit::TestResponse;

use super::*;

/// The review of a rule for a commit that waits behind `link`, whose passkey the owner is asked for.
struct Begun {
    link: String,
    input: Value,
    signed: Value,
}

impl Begun {
    async fn at(broker: &TestBroker, launch: &TestLaunch) -> Self {
        let link = waiting(broker, launch, &a_commit(launch).0).await;
        let path = format!("/approve/{link}/automatic?reach=session");
        let review = broker.get(&path).await.body;
        let input = input_in(&review);
        let to_sign = json!({"input": input, "digest": digest_in(&review)});
        let mut authenticator = broker.enroll_soft_passkey().await;
        let begun = broker.post_json("/automatic/begin", &to_sign).await;
        assert_eq!(begun.status, StatusCode::OK, "{}", begun.body);
        let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
        let signed = json!({"ceremony": ceremony, "credential": credential});
        Self {
            link,
            input,
            signed,
        }
    }

    /// Send the passkey's answer with `input`.
    async fn finish(&self, broker: &TestBroker, input: &Value) -> TestResponse {
        let mut finish = self.signed.clone();
        finish["input"] = input.clone();
        broker.post_json("/automatic/finish", &finish).await
    }
}

async fn signing(broker: &TestBroker) -> (TestLauncher<'_>, TestLaunch) {
    let app = TestLauncher::stored(broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let launch = app.register(&Id::random()).await;
    (app, launch)
}

/// That `answer` refuses with `status` because of `why`, and that nothing was saved or approved.
async fn refuses(broker: &TestBroker, answer: &TestResponse, status: StatusCode, why: &str) {
    assert_eq!(answer.status, status, "{}", answer.body);
    let said = answer.json()["error"].as_str().unwrap().to_owned();
    assert!(said.contains(why), "{said}");
    assert_eq!(rules(broker).await, 0);
    let approved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM requests WHERE status = 'approved' AND launcher_app IS NOT NULL",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(approved, 0);
}

/// The passkey signs one reach and one end. Another in its place is refused, also by an owner's
/// browser that a page took over.
#[tokio::test]
async fn a_signature_is_good_for_no_other_reach_or_end() {
    let broker = TestBroker::new().await;
    let (_app, launch) = signing(&broker).await;
    let now = broker.clock.now();
    for (field, value) in [
        ("reach", json!("all_sessions")),
        ("reach", json!("repository")),
        ("expires_at", json!(now + DAY)),
    ] {
        let begun = Begun::at(&broker, &launch).await;
        let mut swapped = begun.input.clone();
        swapped["rule"][field] = value;
        let answer = begun.finish(&broker, &swapped).await;
        let why = "changed";
        refuses(&broker, &answer, StatusCode::CONFLICT, why).await;
    }
}

#[tokio::test]
async fn a_signature_saves_no_rule_with_a_call_that_is_not_shown() {
    let broker = TestBroker::new().await;
    let (_app, launch) = signing(&broker).await;
    let begun = Begun::at(&broker, &launch).await;
    let hidden = hiding(&a_commit(&launch).0, "object");
    let hidden = waiting(&broker, &launch, &hidden).await;
    let answer = begun
        .finish(&broker, &saving(APP, &hidden, "session", None))
        .await;
    refuses(&broker, &answer, StatusCode::BAD_REQUEST, NOT_SHOWN).await;
}

/// The operator changes what the project may ask for while the passkey is asked for.
#[tokio::test]
async fn a_signature_saves_no_rule_once_the_enrolment_changed() {
    let broker = TestBroker::new().await;
    let (_app, launch) = signing(&broker).await;
    let begun = Begun::at(&broker, &launch).await;
    sqlx::query("DELETE FROM proxy_launcher_policy WHERE launcher_app IS NOT NULL")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    let answer = begun.finish(&broker, &begun.input).await;
    refuses(
        &broker,
        &answer,
        StatusCode::BAD_REQUEST,
        "what this project may ask for changed",
    )
    .await;
}

/// The owner gets a page with the way back. The routes of the passkey refuse such an end as well.
#[tokio::test]
async fn an_end_that_has_passed_is_asked_for_again() {
    let broker = TestBroker::new().await;
    let (_app, launch) = signing(&broker).await;
    let begun = Begun::at(&broker, &launch).await;
    let (link, now) = (&begun.link, broker.clock.now());
    for end in [now, now - DAY] {
        let path = format!("/approve/{link}/automatic?reach=project&expires_at={end}");
        let page = broker.get(&path).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{}", page.body);
        let back = format!("href=\"/approve/{link}/automatic?reach=project#chosen\"");
        for said in [
            "<!DOCTYPE html>",
            "Choose an end date in the future.",
            &back,
        ] {
            assert!(page.body.contains(said), "{said}: {}", page.body);
        }
        assert!(!page.body.contains("enable-rule"), "{}", page.body);

        let why = "choose an end date in the future";
        let input = saving(APP, link, "session", Some(end));
        let to_sign = json!({"input": input, "digest": "0".repeat(64)});
        let answer = broker.post_json("/automatic/begin", &to_sign).await;
        refuses(&broker, &answer, StatusCode::BAD_REQUEST, why).await;
        let answer = begun.finish(&broker, &input).await;
        refuses(&broker, &answer, StatusCode::BAD_REQUEST, why).await;
    }
}

/// The card of a stopped rule says to choose the same reach. Another one saves another rule.
#[tokio::test]
async fn a_stopped_rule_comes_back_by_its_own_reach_only() {
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let (_app, launch) = command_asker(&broker).await;
    for (reach, place) in [
        ("repository", " (from the launcher) on example/service</p>"),
        ("project", " (from the launcher)</p>"),
        ("all_sessions", "<p>Any session of any project</p>"),
    ] {
        always(&broker, &launch, &a_command(&launch).0, reach).await;
        let wide = the_rule(&broker).await;
        let label: String = sqlx::query_scalar("SELECT project_label FROM proxy_launches")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        let named = format!("<p>Any session of the project <bdi class=\"said\">{label}</bdi>");
        let page = broker.get("/automatic").await.body;
        assert!(page.contains(place), "{reach}: {page}");
        assert_eq!(page.contains(&named), reach != "all_sessions", "{page}");

        stop(&broker, &wide, "pause").await;
        assert!(broker.get("/automatic").await.body.contains(AGAIN));
        always(&broker, &launch, &a_command(&launch).0, "session").await;
        assert_eq!(state_of(&broker, &wide).await, "paused", "{reach}");
        assert!(broker.get("/automatic").await.body.contains(AGAIN));

        let narrow = "SELECT id FROM automatic_rules WHERE id != $1 AND state <> 'deleted'";
        let narrow: String = sqlx::query_scalar(narrow)
            .bind(wide.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        stop(&broker, &narrow.parse().unwrap(), "delete").await;
        always(&broker, &launch, &a_command(&launch).0, reach).await;
        assert_eq!(state_of(&broker, &wide).await, "enabled", "{reach}");
        assert!(!broker.get("/automatic").await.body.contains(AGAIN));
        // Removed, it is for no call of the next one.
        stop(&broker, &wide, "delete").await;
    }
}
