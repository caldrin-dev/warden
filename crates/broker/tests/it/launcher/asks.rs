//! What the approval screen of a launcher is told of the calls that wait for the owner.

use std::fmt::Write as _;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use warden_broker::build_routers;
use warden_broker::requests::Clock as _;
use warden_broker::serve::{ServeLimits, serve};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    AskEvent, CapturingNotifier, HttpsUpstream, TestAsks, TestBroker, TestLaunch, TestLauncher,
    read_asks_again_soon,
};
use warden_broker_proto::Id;
use warden_broker_proto::approver::asks::{EndedAsk, WaitingAsk};
use warden_broker_proto::launch::call::{CreateCall, Decided};
use warden_broker_proto::operation::Digest;

use super::github::approve;
use super::launches::refused;
use super::left::{Asked, abandon, again, reader, row};
use super::rules::{but, the_rule};
use super::services::{may_call, reading, serves};
use super::ssh::{a_command, command_asker};
use super::{AGENT, StatusCode, with_launcher};
use crate::approver_decisions::{Phone, begin_shown, decide, receipt};
use crate::approver_display::{is_signed, show, shown};
use crate::common::still::StillClock;
use crate::native::nomad::exchange::launch::Fixture;
use crate::native::nomad::exchange::launch::rules::{asked as launched, call, proposal};

mod ends;
mod woken;

const ASKS: &str = "/v1/approver/asks";
const WEEK: i64 = 7 * 86_400;

/// Have the broker ring for what waits, as it does once no screen has acknowledged it in time.
async fn ring_now(broker: &TestBroker) {
    let now = broker.clock.now();
    broker.clock.advance(10);
    let requests = &broker.state().requests;
    requests.ring_unacknowledged().await.unwrap();
    broker.clock.set(now);
}

/// [`super::left::waits`] while a stream may be open, which has the broker ring later.
async fn waits(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Asked {
    let before = broker.capture.rung().len();
    let answer = launch
        .post(broker, "/v1/launch/create", &json!(asked))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let Decided::Waiting {
        request, operation, ..
    } = serde_json::from_value(answer.json()).unwrap()
    else {
        panic!("it does not wait: {}", answer.body);
    };
    ring_now(broker).await;
    within_hang(
        "the phone of the owner",
        broker.capture.wait_for_rings(before + 1),
    )
    .await;
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    Asked {
        request,
        operation,
        link,
    }
}

/// Have every stream look at the asks again now, and not only at its next tick.
fn wake(broker: &TestBroker) {
    broker.state().requests.bus().publish(&Id::random());
}

/// The next event, which must be a `name` of `request`.
async fn expect(asks: &mut TestAsks, name: &str, request: &Id) -> Value {
    let event = asks.next().await.expect("the stream ended");
    assert!(event.is(name, request), "{} {}", event.name, event.data);
    // What a launcher built with the crate reads.
    if name == "ended" {
        serde_json::from_value::<EndedAsk>(event.data.clone()).unwrap();
    } else {
        assert!(serde_json::from_value::<WaitingAsk>(event.data.clone()).is_ok());
    }
    event.data
}

#[tokio::test]
async fn an_ask_brings_what_a_device_needs() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    let mut asks = app.asks().await;
    let (asked, _) = reading(&launch);
    let call = waits(&broker, &launch, &asked).await;

    let told = expect(&mut asks, "waiting", &call.request).await;
    assert_eq!(
        told["launch"],
        json!({"session": launch.session, "generation": launch.generation,
               "project": app.project, "provider": "claude"})
    );
    assert_eq!(told["left"], false);
    assert!(told["expires_at"].as_i64().unwrap() > broker.clock.now());
    // Exactly what the route for one request gives.
    let one = shown(&show(&broker, &app.app, &call.request).await);
    for part in ["display", "statement", "signature"] {
        assert_eq!(told[part], one[part], "{part}");
    }

    assert!(is_signed(&broker, &app.app, &told).await);

    // Nothing else is asked of the broker before the challenge.
    let choice = (&call.request, "none", "session");
    let begun = begin_shown(&broker, &app.app, &phone, &told, choice).await;
    let answer = decide(&broker, &app.app, &phone, &begun).await;
    receipt(&phone, &begun, &answer);
    let ended = expect(&mut asks, "ended", &call.request).await;
    let rule = the_rule(&broker).await;
    assert_eq!(
        ended,
        json!({"request": call.request, "status": "approved", "by": "owner", "rule": rule,
               "scope": "session"})
    );
    // The rule approves the next one, so nobody is asked and the screen is told nothing.
    let asked_by_rule = super::rules::ask(&broker, &launch, &again(&launch, &asked)).await;
    let request = json!(asked_by_rule)["request"].clone();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM launch_asks WHERE request_id = $1")
        .bind(request.as_str().unwrap())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn a_reconnect_brings_back_what_is_open() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let first = waits(&broker, &launch, &asked).await;
    let stays = waits(&broker, &launch, &again(&launch, &asked)).await;
    let mut asks = app.asks().await;
    // Those of one second have no order.
    asks.until(|event| event.is("waiting", &first.request))
        .await;
    drop(asks);
    approve(&broker, &first.link).await;
    let begins = waits(&broker, &launch, &again(&launch, &asked)).await;

    let mut asks = app.asks().await;
    let mut told = Vec::new();
    for _ in 0..3 {
        told.push(asks.next().await.unwrap());
    }
    for (name, request) in [
        ("ended", &first.request),
        ("waiting", &stays.request),
        ("waiting", &begins.request),
    ] {
        let times = told.iter().filter(|event| event.is(name, request)).count();
        assert_eq!(times, 1, "{name}");
    }
    let end = told.iter().find(|event| event.name == "ended").unwrap();
    assert_eq!(
        end.data,
        json!({"request": first.request, "status": "approved", "by": "owner", "scope": "once"})
    );
    drop(asks);

    let answer = app.app.ack(&broker, &first.request, "ended").await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    let key = app.app;
    let broker = broker.restart().await;
    let mut asks = key.asks(&broker).await;
    let mut told = Vec::new();
    for _ in 0..2 {
        told.push(asks.next().await.unwrap());
    }
    for request in [&stays.request, &begins.request] {
        let end = json!({"request": request, "status": "cancelled", "by": "broker restarted"});
        assert!(told.iter().any(|event| event.data == end), "{end}");
        for _ in 0..2 {
            let answer = key.ack(&broker, request, "ended").await;
            assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
        }
    }
    drop(asks);

    // Nothing is left, so the first event of a new stream is of what comes next.
    let mut asks = key.asks(&broker).await;
    serves(&broker, &upstream);
    let next = waits(&broker, &launch, &again(&launch, &asked)).await;
    expect(&mut asks, "waiting", &next.request).await;
}

#[tokio::test]
async fn an_end_that_nobody_acknowledged_is_dropped_after_a_week() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let old = waits(&broker, &launch, &asked).await;
    let recent = waits(&broker, &launch, &again(&launch, &asked)).await;
    for (call, age) in [(&old, WEEK), (&recent, WEEK - 60)] {
        assert_eq!(broker.deny(&call.link).await.status, StatusCode::OK);
        sqlx::query("UPDATE requests SET decided_at = $1 WHERE id = $2")
            .bind(broker.clock.now() - age)
            .bind(call.request.as_str())
            .execute(broker.operator())
            .await
            .unwrap();
    }
    let mut asks = app.asks().await;
    let end = expect(&mut asks, "ended", &recent.request).await;
    assert_eq!(
        end,
        json!({"request": recent.request, "status": "denied", "by": "owner"})
    );
    let next = waits(&broker, &launch, &again(&launch, &asked)).await;
    expect(&mut asks, "waiting", &next.request).await;
}

#[tokio::test]
async fn a_screen_sees_the_asks_of_its_own_launches_only() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let entries = may_call(&[("GET", "/v1/status")]);
    let other = TestLauncher::stored(&broker, "other-app", &entries).await;
    let elsewhere = other.register(&Id::random()).await;
    let mut asks = app.asks().await;

    let foreign = waits(&broker, &elsewhere, &reading(&elsewhere).0).await;
    let pi = TestBroker::pi_request("Check disks", warden_broker_proto::Window::M15);
    let (of_agent, _) = broker.create_request(AGENT, pi).await;
    let own = waits(&broker, &launch, &reading(&launch).0).await;
    expect(&mut asks, "waiting", &own.request).await;

    for request in [&foreign.request, &of_agent.id, &Id::random()] {
        for event in ["waiting", "ended"] {
            let answer = app.app.ack(&broker, request, event).await;
            refused(&answer, StatusCode::NOT_FOUND, "not_found");
        }
    }
    let acknowledged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM launch_asks
         WHERE acknowledged_at IS NOT NULL OR end_acknowledged_at IS NOT NULL",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(acknowledged, 0);
}

/// What a launch of `warden launch` asks for is of no app.
#[tokio::test]
async fn a_screen_sees_no_call_of_warden_launch() {
    let _soon = read_asks_again_soon();
    let f = Fixture::new().await;
    let entries = json!([{"project": Id::random(), "repository": "example/service",
                          "permission": {"kind": "commit"}}]);
    let app = TestLauncher::stored(&f.broker, "desk-app", &entries).await;
    let launch = app.register(&Id::random()).await;
    let mut asks = app.asks().await;
    let list = proposal(&f, &call("GET", "/v1/jobs", ""));
    assert_eq!(launched(&f, "create", &list).await, "pending");
    let own = app
        .ask_call(&launch, "GET", "/user", "metadata:read")
        .await
        .unwrap();
    // The testkit stores it without its bytes, so there is no text to show, but it has an end.
    let denied = f.broker.deny(&own.link).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    expect(&mut asks, "ended", &own.request).await;
    let rows: Vec<String> = sqlx::query_scalar("SELECT request_id FROM launch_asks")
        .fetch_all(&f.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(rows, [own.request.to_string()]);
}

#[tokio::test]
async fn a_stream_ends_with_its_role() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for whole_app in [false, true] {
        let broker = scenes.next().await;
        upstream.forget();
        let app = app.on(&broker);
        let mut asks = app.asks().await;
        let call = waits(&broker, &launch, &reading(&launch).0).await;
        expect(&mut asks, "waiting", &call.request).await;
        let id = app.id().await;
        let path = if whole_app {
            format!("/apps/{id}/remove")
        } else {
            format!("/apps/{id}/roles/approval_screen/remove")
        };
        let removed = broker.post_json(&path, &json!({})).await;
        assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
        wake(&broker);
        assert!(asks.next().await.is_none(), "{path}");
        let answer = app.app.call(&broker, "GET", ASKS, None).await;
        let status = if whole_app {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(answer.status, status, "{}", answer.body);
    }
}

#[tokio::test]
async fn only_an_approval_screen_has_a_stream_and_no_more_than_two() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let of_launch = broker.api_send(launch.call("GET", ASKS, &json!({}))).await;
    assert_eq!(of_launch.status, StatusCode::UNAUTHORIZED);
    let ack = format!("{ASKS}/{}/ack", Id::random());
    let of_launch = launch
        .post(&broker, &ack, &json!({"event": "waiting"}))
        .await;
    assert_eq!(of_launch.status, StatusCode::UNAUTHORIZED);

    let first = app.asks().await;
    let _second = app.asks().await;
    let third = app.app.call(&broker, "GET", ASKS, None).await;
    refused(&third, StatusCode::TOO_MANY_REQUESTS, "busy");
    // One that its reader left gives its place back.
    drop(first);
    let _third = app.asks().await;

    let (broker, launcher_only) = with_launcher().await;
    let answer = launcher_only.call(&broker, "GET", ASKS, None).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    let answer = launcher_only.ack(&broker, &Id::random(), "waiting").await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
}

/// When the ask and its end were acknowledged, after the broker's time.
async fn acks(broker: &TestBroker, request: &Id) -> (Option<i64>, Option<i64>) {
    sqlx::query_as(
        "SELECT acknowledged_at, end_acknowledged_at FROM launch_asks WHERE request_id = $1",
    )
    .bind(request.as_str())
    .fetch_one(&broker.state().pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn an_acknowledgement_decides_nothing() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let seen = waits(&broker, &launch, &asked).await;
    let unseen = waits(&broker, &launch, &again(&launch, &asked)).await;
    let expiry = async || -> i64 {
        sqlx::query_scalar("SELECT expires_at FROM requests WHERE id = $1")
            .bind(seen.request.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap()
    };
    let (before, now) = (expiry().await, broker.clock.now());
    for _ in 0..2 {
        let answer = app.app.ack(&broker, &seen.request, "waiting").await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
        broker.clock.advance(1);
    }
    assert_eq!(acks(&broker, &seen.request).await, (Some(now), None));
    let pending = ("pending".to_owned(), false);
    assert_eq!(row(&broker, &seen.request).await, pending);
    assert_eq!(expiry().await, before);
    // The end of what waits cannot have arrived, and must not be kept from the screen.
    let early = app.app.ack(&broker, &seen.request, "ended").await;
    refused(&early, StatusCode::CONFLICT, "waiting");
    assert_eq!(acks(&broker, &seen.request).await.1, None);

    broker.clock.advance(before - broker.clock.now());
    broker.state().requests.sweep_expired().await.unwrap();
    for (call, kept) in [(&seen, Some(now)), (&unseen, None)] {
        assert_eq!(row(&broker, &call.request).await.0, "expired");
        let late = app.app.ack(&broker, &call.request, "waiting").await;
        assert_eq!(late.status, StatusCode::NO_CONTENT, "{}", late.body);
        assert_eq!(acks(&broker, &call.request).await, (kept, None));
    }
    let malformed = app.app.ack(&broker, &seen.request, "changed").await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_slow_reader_misses_nothing() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let ends = waits(&broker, &launch, &asked).await;
    let mut asks = app.asks().await;
    expect(&mut asks, "waiting", &ends.request).await;

    // More than the bus keeps, while nobody reads the stream.
    assert_eq!(broker.deny(&ends.link).await.status, StatusCode::OK);
    let begins = waits(&broker, &launch, &again(&launch, &asked)).await;
    for _ in 0..300 {
        wake(&broker);
    }
    let read = [asks.next().await.unwrap(), asks.next().await.unwrap()];
    assert!(read.iter().any(|event| event.is("ended", &ends.request)));
    assert!(
        read.iter()
            .any(|event| event.is("waiting", &begins.request))
    );
}

#[tokio::test]
async fn a_caller_that_leaves_changes_the_ask() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let mut asks = app.asks().await;
    let call = waits(&broker, &launch, &reading(&launch).0).await;
    let before = expect(&mut asks, "waiting", &call.request).await;
    abandon(&broker, &launch, &call.operation).await;
    let after = expect(&mut asks, "changed", &call.request).await;
    assert_eq!(after["left"], true);
    assert_eq!(after["expires_at"], before["expires_at"]);
    assert_ne!(after["statement"], before["statement"]);
    let one = shown(&show(&broker, &app.app, &call.request).await);
    for part in ["display", "statement", "signature"] {
        assert_eq!(after[part], one[part], "{part}");
    }
    // A new stream has only the last word.
    let told = expect(&mut app.asks().await, "waiting", &call.request).await;
    assert_eq!(told, after);
}

/// Nobody can answer it any more, so the screen must not go on showing it.
#[tokio::test]
async fn an_ask_that_the_owner_could_not_be_told_of_ends_with_an_error() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let mut asks = app.asks().await;
    broker.capture.set_outage(true);
    let asked = json!(reading(&launch).0);
    let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
    let request: Id = answer.json()["request"].as_str().unwrap().parse().unwrap();
    ring_now(&broker).await;
    let read = asks.until(|event| event.is("ended", &request)).await;
    assert_eq!(
        read.last().unwrap().data,
        json!({"request": request, "status": "error", "by": "not notified"})
    );
}

/// What only the passkey can approve says why, and has nothing to sign.
#[tokio::test]
async fn an_ask_that_no_device_can_approve_says_why() {
    let _soon = read_asks_again_soon();
    let broker = TestBroker::new().await;
    let (app, launch) = command_asker(&broker).await;
    // Of the command's input the launcher gives only the hash.
    let hidden = json!({"bytes": 9, "sha256": Digest::of(b"nine byte")});
    let asked = but(&a_command(&launch).0, &json!({ "stdin": hidden }));
    let mut asks = app.asks().await;
    let call = waits(&broker, &launch, &asked).await;
    let told = expect(&mut asks, "waiting", &call.request).await;
    assert_eq!(told["needs_passkey"], "not_shown");
    for part in ["display", "statement", "signature"] {
        assert!(told.get(part).is_none(), "{part}");
    }
}

/// No message says that what a device can save with an approval is another thing now.
#[tokio::test]
async fn a_tick_finds_what_no_message_announced() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let call = waits(&broker, &launch, &reading(&launch).0).await;
    let mut asks = app.asks().await;
    let before = expect(&mut asks, "waiting", &call.request).await;
    sqlx::query("UPDATE requests SET expires_at = expires_at - 1 WHERE id = $1")
        .bind(call.request.as_str())
        .execute(broker.operator())
        .await
        .unwrap();
    let still = StillClock::new();
    tokio::time::advance(Duration::from_secs(15)).await;
    drop(still);
    let after = expect(&mut asks, "changed", &call.request).await;
    let earlier = before["expires_at"].as_i64().unwrap() - 1;
    assert_eq!(after["expires_at"], earlier);
}

/// A stream has no end of its own, so it must not hold up the stop of the broker.
#[tokio::test]
async fn a_stream_ends_when_the_broker_stops() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    waits(&broker, &launch, &reading(&launch).0).await;
    let (router, _) = build_routers(broker.state().clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(serve("test", listener, router, ServeLimits::API, async {
        stopped.await.unwrap();
    }));

    let signed = app.app.asks_request(&broker);
    let mut head = format!("GET {ASKS} HTTP/1.1\r\nHost: warden.example.ts.net\r\n");
    for (name, value) in signed.headers() {
        write!(head, "{name}: {}\r\n", value.to_str().unwrap()).unwrap();
    }
    let mut client = TcpStream::connect(address).await.unwrap();
    client
        .write_all(format!("{head}\r\n").as_bytes())
        .await
        .unwrap();
    let mut read = Vec::new();
    within_hang("the first event", async {
        while !String::from_utf8_lossy(&read).contains("event: waiting") {
            assert_ne!(client.read_buf(&mut read).await.unwrap(), 0);
        }
    })
    .await;
    stop.send(()).unwrap();
    within_hang("the server", server).await.unwrap();
    within_hang("the end of the stream", client.read_to_end(&mut read))
        .await
        .unwrap();
    // The last chunk of a body that ended as it should.
    assert!(read.ends_with(b"0\r\n\r\n"));
}

/// Its events have no order across asks, but one ask is never told of twice the same.
#[tokio::test]
async fn a_stream_says_nothing_twice() {
    let _soon = read_asks_again_soon();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let mut asks = app.asks().await;
    let first = waits(&broker, &launch, &asked).await;
    expect(&mut asks, "waiting", &first.request).await;
    wake(&broker);
    let second = waits(&broker, &launch, &again(&launch, &asked)).await;
    expect(&mut asks, "waiting", &second.request).await;
    assert_eq!(broker.deny(&second.link).await.status, StatusCode::OK);
    let read: Vec<AskEvent> = asks.until(|event| event.name == "ended").await;
    assert_eq!(read.len(), 1);
    assert!(read[0].is("ended", &second.request));
}
