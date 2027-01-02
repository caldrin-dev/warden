//! What checks can take of the broker, at once and over time.

use std::time::Duration;

use futures_util::future::join_all;
use tokio::time::{Instant, advance};
use warden_broker::load::{CHECKS_PER_APP, LOOKUP_WINDOW, RECENT_LOOKUPS};
use warden_broker::requests::Clock as _;
use warden_broker_proto::launch::call::{CheckedCall, RefusedCall};

use super::checking::{CHECK, checking, covered_by, told_of, uncovered};
use super::*;
use crate::common::logs::Logs;
use crate::common::still::StillClock;

const OTHER_SERVICE: &str = "other-api";

/// Wait until the backend was asked for `count` items by name.
async fn until_read(broker: &TestBroker, count: usize) {
    within_hang("reads of the backend", async {
        while broker.backend.policy_reads() < count {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// As [`reader`], for two services, with a rule for one call of each. Returns the calls.
async fn reader_of_two<'a>(
    broker: &'a TestBroker,
    upstream: &HttpsUpstream,
) -> (TestLauncher<'a>, TestLaunch, [CreateCall; 2]) {
    let (app, launch) = reader(broker, upstream).await;
    let other = upstream.policy(OTHER_SERVICE);
    broker.backend.set_api_secret(other, "canary-other");
    let mut entries = may_call(&[("GET", "/v1/status"), ("GET", "/v1/status")]);
    entries[1]["permission"]["service"] = json!(OTHER_SERVICE);
    app.enrol(&entries).await;
    let (first, _) = reading(&launch);
    let second = but(&first, &json!({"service": OTHER_SERVICE}));
    for asked in [&first, &second] {
        always(broker, &launch, asked, "session").await;
    }
    (app, launch, [first, second])
}

/// Leave `app` only `left` of the lookups that it can begin in a while.
async fn leave_lookups(broker: &TestBroker, app: &TestLauncher<'_>, left: usize) {
    let lookups = &broker.api_load().lookups;
    let id = app.id().await;
    // Those that it began until now count no more.
    broker.clock.advance(LOOKUP_WINDOW);
    for _ in left..RECENT_LOOKUPS {
        drop(lookups.begin(&id, broker.clock.now()).unwrap());
    }
}

/// Have `app` make as many checks with `body` at once as it may, each of which reads the backend, and
/// do `meanwhile` while all of them are under way.
async fn as_many_as_it_may(
    broker: &TestBroker,
    app: &TestLauncher<'_>,
    body: &Value,
    meanwhile: impl AsyncFnOnce(),
) {
    let reads = broker.backend.policy_reads();
    let held = broker.backend.hold_policy_reads();
    let all = join_all([(); CHECKS_PER_APP].map(|()| app.post(CHECK, body)));
    let then = async {
        until_read(broker, reads + CHECKS_PER_APP).await;
        meanwhile().await;
        drop(held);
    };
    let (answers, ()) = tokio::join!(all, then);
    for answer in answers {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
}

/// Also one that reads nothing of the backend takes connections to the database, which approvals need
/// as well.
#[tokio::test]
async fn one_app_checks_only_so_often_at_once() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let other =
        TestLauncher::stored(&broker, "other-app", &may_call(&[("GET", "/v1/status")])).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    let body = checking(&launch, &[asked.call.action()]);
    let not_covered = but(&asked, &json!({"path": "/v1/status/b"}));
    let not_covered = checking(&launch, &[not_covered.call.action()]);
    let none = [uncovered(Some(RefusedCall::NoRule))];
    as_many_as_it_may(&broker, &app, &body, async || {
        let answer = app.post(CHECK, &not_covered).await;
        refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
        // Another app has places of its own.
        let answer = other.post(CHECK, &not_covered).await;
        let told: Vec<CheckedCall> = serde_json::from_value(answer.json()).unwrap();
        assert_eq!(told, none);
    })
    .await;
    let entries = broker.audit_events("calls_refused").await;
    assert_eq!((entries.len(), &entries[0]["lookups"]), (1, &json!(1)));

    // An app that goes away gives its places back.
    for _ in 0..CHECKS_PER_APP {
        let reads = broker.backend.policy_reads();
        let _held = broker.backend.hold_policy_reads();
        tokio::select! {
            biased;
            answer = app.post(CHECK, &body) => panic!("answered: {}", answer.body),
            () = until_read(&broker, reads + 1) => {}
        }
    }
    as_many_as_it_may(&broker, &app, &body, async || {}).await;
}

/// The log names a rule that cannot be read each time that the rules are read.
#[tokio::test]
async fn a_check_reads_the_rules_of_its_app_once() {
    let logs = Logs::capture();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    always(&broker, &launch, &asked, "session").await;
    sqlx::query("UPDATE automatic_rule_versions SET scope = 'planted'")
        .execute(broker.operator())
        .await
        .unwrap();
    let body = checking(&launch, &vec![asked.call.action(); 20]);
    let told = told_of(&broker, &app, &body).await;
    assert_eq!(told, vec![uncovered(Some(RefusedCall::NoRule)); 20]);
    assert_eq!(logs.count("a rule of an app cannot be read"), 1);
    // The check itself is only in this log.
    let line = logs.line_with("calls of a trusted app checked").unwrap();
    for part in ["app=desk-app", "calls=20", "covered=0"] {
        assert!(line.contains(part), "{line}");
    }
    assert!(!line.contains("/v1/status"), "{line}");
}

#[tokio::test]
async fn a_check_looks_up_each_place_once() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let (asked, _) = reading(&launch);
    let other_path = but(&asked, &json!({"path": "/v1/status/b"}));
    for asked in [&asked, &other_path] {
        always(&broker, &launch, asked, "session").await;
    }
    let calls = [&asked, &other_path].map(|asked| vec![asked.call.action(); 10]);
    let body = checking(&launch, &calls.concat());
    leave_lookups(&broker, &app, 1).await;
    let reads = broker.backend.policy_reads();
    let told = told_of(&broker, &app, &body).await;
    assert!(told.iter().all(|it| it.covered), "{told:?}");
    assert_eq!(broker.backend.policy_reads(), reads + 1);
    // That was the last one.
    let answer = app.post(CHECK, &body).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
}

#[tokio::test]
async fn a_check_that_meets_a_limit_part_way_took_only_what_it_read() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch, asked) = reader_of_two(&broker, &upstream).await;
    let [first, second] = asked.map(|asked| asked.call.action());
    let calls = [vec![first.clone(); 10], vec![second; 10]].concat();
    leave_lookups(&broker, &app, 1).await;
    let reads = broker.backend.policy_reads();
    let answer = app.post(CHECK, &checking(&launch, &calls)).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    assert_eq!(broker.backend.policy_reads(), reads + 1);
    // As a call that is asked for is recorded then.
    let entries = broker.audit_events("calls_refused").await;
    assert_eq!((entries.len(), &entries[0]["lookups"]), (1, &json!(1)));

    leave_lookups(&broker, &app, 2).await;
    let told = told_of(&broker, &app, &checking(&launch, &calls)).await;
    assert!(told.iter().all(|it| it.covered), "{told:?}");
    let rule = told[0].rule.clone().unwrap();
    assert_eq!(told[..10], vec![covered_by(&rule); 10]);
    assert_ne!(told[10].rule, Some(rule));
}

/// The read of the enrolment, which comes before those of the backend, counts too.
#[tokio::test]
async fn a_check_is_given_up_if_the_enrolment_is_not_read_in_20_seconds() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch) = reader(&broker, &upstream).await;
    let body = checking(&launch, &[reading(&launch).0.call.action()]);
    let mut lock = broker.state().pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE proxy_launcher_policy IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let still = StillClock::new();
    let late = async {
        within_hang("the check waiting for the enrolment", async {
            let waiting = "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted
                           AND relation = 'proxy_launcher_policy'::regclass
                           AND database = (SELECT oid FROM pg_database
                               WHERE datname = current_database()))";
            while !sqlx::query_scalar::<_, bool>(waiting)
                .fetch_one(&mut *lock)
                .await
                .unwrap()
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
        // A timer rounds its end up.
        advance(Duration::from_secs(21)).await;
        drop(still);
    };
    let answered = within_hang("the answer to the check", app.post(CHECK, &body));
    let (answer, ()) = tokio::join!(answered, late);
    refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
}

/// Each read alone is within its 20 seconds.
#[tokio::test]
async fn a_check_that_takes_20_seconds_in_all_is_given_up() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let (app, launch, asked) = reader_of_two(&broker, &upstream).await;
    let body = checking(&launch, &asked.map(|asked| asked.call.action()));
    for _ in 0..CHECKS_PER_APP {
        let reads = broker.backend.policy_reads();
        let first = broker.backend.hold_policy_reads();
        let still = StillClock::new();
        let asked = Instant::now();
        let slowly = async {
            until_read(&broker, reads + 1).await;
            let second = broker.backend.hold_policy_reads();
            advance(Duration::from_secs(15)).await;
            drop(first);
            until_read(&broker, reads + 2).await;
            // A timer rounds its end up.
            advance(Duration::from_secs(6)).await;
            drop(still);
            second
        };
        let (answer, held) = tokio::join!(app.post(CHECK, &body), slowly);
        refused(&answer, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        // The second read alone would be given up 35 seconds after the check began.
        assert!(asked.elapsed() < Duration::from_secs(35));
        drop(held);
    }
    // All places are free again.
    as_many_as_it_may(&broker, &app, &body, async || {}).await;
}
