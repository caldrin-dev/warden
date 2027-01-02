//! The owner's way through the pages: untick, review what is left, approve that.

use crate::common::quiet;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use url::form_urlencoded::Serializer;
use warden_broker::requests::{ALL_REPOSITORIES, LEAVE_ONE, NOT_ASKED, Resolution};
use warden_broker::testkit::TestBroker;
use warden_broker_proto::Window;

use super::{ALL, Asked, LEGACY, REPO_A, REPO_B, allow, ask, choice};

/// The value of attribute `name` in `html`, the first time it is there.
fn attribute(html: &str, name: &str) -> Option<String> {
    let rest = html.split_once(&format!(" {name}=\""))?.1;
    let value = rest.split_once('"')?.0;
    Some(value.replace("&quot;", "\"").replace("&amp;", "&"))
}

/// Where a browser goes from the choose page `html` without a script, after the owner
/// unticks `untick`: every input with a name, a checkbox only when it is ticked.
fn submitted(html: &str, untick: &[&str]) -> String {
    let form = &html[html.find("<form ").unwrap()..];
    let action = attribute(form, "action").unwrap();
    let mut query = Serializer::new(String::new());
    for rest in form.split("<input").skip(1) {
        let input = rest.split('>').next().unwrap();
        let Some(name) = attribute(input, "name") else {
            continue;
        };
        let value = attribute(input, "value").unwrap();
        let checkbox = attribute(input, "type").unwrap() == "checkbox";
        if !checkbox || (input.contains(" checked") && !untick.contains(&value.as_str())) {
            query.append_pair(&name, &value);
        }
    }
    format!("{action}?{}", query.finish())
}

impl Asked {
    async fn page(&self, path: &str) -> String {
        let page = self.broker.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
        page.body
    }

    async fn whole_page(&self) -> String {
        self.page(&format!("/approve/{}", self.token)).await
    }

    async fn choose_page(&self) -> String {
        self.page(&format!("/approve/{}/choose", self.token)).await
    }
}

#[tokio::test]
async fn what_is_left_ticked_is_what_the_next_page_shows_and_approves() {
    let mut asked = quiet(Asked::new()).await;
    let whole = asked.whole_page().await;
    let link = format!(r#"href="/approve/{}/choose""#, asked.token);
    assert!(whole.contains(&link), "{whole}");

    let form = asked.choose_page().await;
    assert!(!form.contains("<script"), "{form}");
    let review = submitted(&form, &["2", "pull_requests:write", "checks:read"]);
    let page = asked.page(&review).await;
    let kept = choice(&[1], &["contents:write", "issues:write"]);
    let target = attribute(&page, "data-target").unwrap();
    assert_eq!(target, asked.target(Some(&kept)).await);
    let keep: Value = serde_json::from_str(&attribute(&page, "data-keep").unwrap()).unwrap();
    assert_eq!(keep, super::keep(&kept));
    assert!(page.contains("You are leaving out"), "{page}");
    assert!(page.contains("1 of the 2 repositories asked for"), "{page}");

    let begun = asked.begin_for(&target, keep).await;
    let done = asked.finish(&begun).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let grant = asked.status().await;
    let repositories = json!([{"name": REPO_A, "id": 1}]);
    assert_eq!(grant["access"]["repositories"], repositories);
    for path in ["/grants", "/history"] {
        let page = asked.page(path).await;
        assert!(page.contains("Approved in part"), "{path}: {page}");
        assert!(page.contains("Not granted: "), "{path}: {page}");
        assert!(page.contains("pull_requests: write"), "{path}: {page}");
        assert!(page.contains(&format!("<bdi>{REPO_B}</bdi>")), "{path}");
    }
}

#[tokio::test]
async fn leaving_everything_ticked_is_the_whole_request() {
    let mut asked = Asked::new().await;
    let review = submitted(&asked.choose_page().await, &[]);
    let page = asked.page(&review).await;
    let target = attribute(&page, "data-target").unwrap();
    assert_eq!(target, asked.target(None).await);
    assert_eq!(attribute(&page, "data-keep"), None, "{page}");
    let begun = asked.begin_for(&target, Value::Null).await;
    let done = asked.finish(&begun).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    for path in ["/grants", "/history"] {
        let page = asked.page(path).await;
        assert!(!page.contains("Approved in part"), "{path}: {page}");
        assert!(!page.contains("Not granted: "), "{path}: {page}");
    }
}

/// None of these is read as something else than it says, and least of all as everything.
#[tokio::test]
async fn an_address_that_holds_no_good_choice_is_a_page_that_says_so() {
    const UNREADABLE: &str = "does not hold a choice warden can read";
    let asked = Asked::new().await;
    for (query, says) in [
        ("trim=1", LEAVE_ONE),
        ("trim=1&r=1", LEAVE_ONE),
        ("trim=1&p=contents:write", LEAVE_ONE),
        ("trim=1&r=1&p=metadata:read", LEAVE_ONE),
        ("trim=1&r=3&p=contents:write", NOT_ASKED),
        ("trim=1&r=1&r=1&p=contents:write", NOT_ASKED),
        ("trim=1&r=1&p=contents:read", NOT_ASKED),
        ("trim=1&r=1&p=workflows:write", NOT_ASKED),
        ("trim=1&r=1&p=%3Cb%3E", NOT_ASKED),
        ("r=1&p=contents:write", UNREADABLE),
        ("trim=0&r=1&p=contents:write", UNREADABLE),
        ("trim=1&r=one&p=contents:write", UNREADABLE),
    ] {
        let page = asked
            .broker
            .get(&format!("/approve/{}?{query}", asked.token))
            .await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{query}");
        assert!(page.body.contains(says), "{query}: {}", page.body);
        assert!(page.body.contains("Choose again"), "{query}");
        assert!(!page.body.contains("data-target"), "{query}");
        // The page to choose on shows too few ticks, but nothing that was not asked for.
        let choose = asked
            .broker
            .get(&format!("/approve/{}/choose?{query}", asked.token))
            .await;
        let shown = if says == LEAVE_ONE {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(choose.status, shown, "{query}: {}", choose.body);
    }
    asked.assert_nothing_granted().await;
}

#[tokio::test]
async fn a_client_that_needs_every_repository_can_lose_permissions_only() {
    let asked = Asked::sent_to("/v1/requests").await;
    let form = asked.choose_page().await;
    assert!(form.contains("cannot use a grant with fewer repositories"));
    let review = submitted(&form, &["1", "2", "checks:read"]);
    let page = asked.page(&review).await;
    let kept = choice(&[1, 2], &ALL[..3]);
    let target = attribute(&page, "data-target").unwrap();
    assert_eq!(target, asked.target(Some(&kept)).await);

    let path = format!("/approve/{}?trim=1&r=1&p=contents:write", asked.token);
    let refused = asked.broker.get(&path).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert!(refused.body.contains(ALL_REPOSITORIES), "{}", refused.body);
}

/// The owner's allowlist changed since: the rest can be approved without that extra.
#[tokio::test]
async fn an_extra_that_holds_the_request_up_can_be_left_out() {
    let asked = Asked::new().await;
    allow(&asked.broker, LEGACY, "actions:read");
    let whole = asked.whole_page().await;
    assert!(!whole.contains(r#"id="approve""#), "{whole}");
    assert!(whole.contains("Choose what to allow"), "{whole}");
    let form = asked.choose_page().await;
    assert!(form.contains("untick it to approve the rest"), "{form}");
    let page = asked.page(&submitted(&form, &["checks:read"])).await;
    assert!(page.contains(r#"id="approve""#), "{page}");
}

#[tokio::test]
async fn what_is_not_about_the_choice_is_said_the_same_with_one_in_the_address() {
    let asked = Asked::new().await;
    asked.broker.backend.set_github_app(None);
    let path = format!("/approve/{}", asked.token);
    let without = asked.broker.get(&path).await;
    assert_eq!(without.status, StatusCode::SERVICE_UNAVAILABLE);
    for query in ["?trim=1&r=1&p=contents:write", "?trim=1", "/choose"] {
        let with = asked.broker.get(&format!("{path}{query}")).await;
        assert_eq!(with.status, without.status, "{query}: {}", with.body);
        assert_eq!(with.body, without.body, "{query}");
    }
}

#[tokio::test]
async fn a_choice_from_a_request_with_a_repository_out_of_reach_leads_back_to_it() {
    let asked = Asked::new().await;
    sqlx::query("UPDATE github_repositories SET resolution = $1")
        .bind(serde_json::to_string(&Resolution::NotAccessible).unwrap())
        .execute(&asked.broker.state().pool)
        .await
        .unwrap();
    let path = format!("/approve/{}?trim=1&r=1&p=contents:write", asked.token);
    let page = asked.broker.get(&path).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST, "{}", page.body);
    assert!(
        page.body.contains("nothing can be left out"),
        "{}",
        page.body
    );
    assert!(page.body.contains("Back to the request"), "{}", page.body);
    assert!(!page.body.contains("Choose again"), "{}", page.body);
}

#[tokio::test]
async fn another_person_gets_the_same_refusal_on_the_page_to_choose_on() {
    let asked = Asked::new().await;
    let get = async |path: String| {
        let request = Request::get(path)
            .header("Tailscale-User-Login", "mallory@example.com")
            .body(Body::empty())
            .unwrap();
        asked.broker.send(request).await
    };
    let approve = get(format!("/approve/{}", asked.token)).await;
    let choose = get(format!("/approve/{}/choose", asked.token)).await;
    assert_eq!(approve.status, StatusCode::FORBIDDEN);
    assert_eq!(choose.status, approve.status);
    assert_eq!(choose.body, approve.body);
}

#[tokio::test]
async fn there_is_no_page_to_choose_on_without_a_request_that_has_a_choice() {
    let broker = TestBroker::new().await;
    let unknown = broker.get("/approve/unknown/choose").await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.body);
    let key = broker.add_agent("bot").await;
    let request = TestBroker::pi_request("look at the logs", Window::H1);
    let (_, token) = ask(&broker, &key, "/v1/requests", &request).await;
    for path in ["/choose", "?trim=1&r=1&p=contents:write"] {
        let page = broker.get(&format!("/approve/{token}{path}")).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{}", page.body);
        assert!(page.body.contains("Back to the request"), "{}", page.body);
        assert!(!page.body.contains("Choose again"), "{}", page.body);
    }
}
