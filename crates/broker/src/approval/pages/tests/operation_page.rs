//! What the pages say of a call through `warden launch`.

use warden_broker_proto::Access;
use warden_broker_proto::launch::Log;
use warden_broker_proto::operation::{OperationAccess, Provider};

use super::super::{approve, history, pending as pending_page};
use super::automatic_fixtures::linked;
use super::operation_fixtures::{
    ANSWERED, Call, DEPLOY, EXEC, LOGS, LONG, PLAN, READ, SEARCH, STOP, UNKNOWN, access, active,
    long_names, long_query, operation_pages, past, purge_by, stored, view, waiting,
};
use super::{LinkHosts, NOW, goal, id};
use crate::api::launch::Texts;
use crate::requests::call_outcome::{CallOutcome, Sent};
use crate::requests::{ActiveOperation, ActiveOperations, OperationState};

fn approval(call: &Call, log: Option<Log>) -> String {
    let view = view(call, goal("the reason"), true, log);
    approve(&view, &LinkHosts::default(), NOW).into_string()
}

fn access_with(call: OperationAccess, state: OperationState) -> String {
    let calls = ActiveOperations {
        readable: vec![active(11, call, "why", state)],
        unreadable: Vec::new(),
        passes: Vec::new(),
    };
    access(&calls, 4, NOW).into_string()
}

/// Asserts that `page` has each of `parts`, in this order.
fn in_order(page: &str, parts: &[&str]) {
    let mut rest = page;
    for part in parts {
        let (_, after) = rest
            .split_once(part)
            .unwrap_or_else(|| panic!("{part} is missing or out of order: {page}"));
        rest = after;
    }
}

#[test]
fn a_call_shows_everything_once_and_in_order() {
    let page = approval(&READ, None);
    in_order(
        &page,
        &[
            "Read-only",
            "Namespace <bdi>build</bdi> · region <bdi>global</bdi>",
            READ.texts.line,
            "the reason",
            "List the jobs",
            "The agent gets back",
            READ.texts.disclosure,
            "Any process on this device",
            "One call",
            "Technical details",
            "accept: application/json",
            "https://cluster.example:4646",
        ],
    );
    for once in [
        READ.texts.line,
        "List the jobs",
        "Technical details",
        "<h1>",
    ] {
        assert_eq!(page.matches(once).count(), 1, "{once}: {page}");
    }
    let target = view(&READ, goal("the reason"), true, None).destination_digest();
    assert!(
        page.contains(&format!("data-target=\"{target}\"")),
        "{page}"
    );
    assert!(page.contains("set-up-rule"), "{page}");
    // It has no duration to choose.
    for hidden in ["15 minutes", "data-window"] {
        assert!(!page.contains(hidden), "{hidden}: {page}");
    }
}

#[test]
fn a_deployment_says_that_it_registers_and_for_how_long() {
    let log = Log {
        task: "app".into(),
        stream: "stderr".into(),
    };
    let page = approval(&DEPLOY, Some(log));
    in_order(
        &page,
        &[
            "Can run any code",
            "The log can contain secrets.",
            "Namespace <bdi>default</bdi> · region <bdi>global</bdi> · job <bdi>worker</bdi>",
            DEPLOY.texts.line,
            "PUT /v1/jobs",
            "the reason",
            "modify index 8",
            "<bdi>stderr</bdi> log of task <bdi>app</bdi>",
            "One deployment, up to 5 minutes from approval",
        ],
    );
    assert!(!approval(&DEPLOY, None).contains("The log can contain secrets."));
}

/// What a call targets and how long it is come before all that its agent wrote.
#[test]
fn a_call_that_can_be_out_of_sight_says_so_above_it() {
    // The agent, the target, the namespace and the region of the fixture have 29 characters.
    let line = |length: usize| -> &'static str {
        Box::leak(format!("DELETE /v1/job/{}", "a".repeat(length - 15)).into_boxed_str())
    };
    let call = |length| Call {
        texts: Texts {
            line: line(length),
            ..STOP.texts
        },
        ..STOP
    };
    assert!(!approval(&call(35), None).contains("Scroll to read"));
    for (call, said) in [
        (
            call(36),
            "This call has 36 characters. Scroll to read all of it.",
        ),
        (
            long_query(600),
            "This call has 648 characters. Scroll to read all of it.",
        ),
    ] {
        in_order(
            &approval(&call, None),
            &[
                "Stops this job",
                "Namespace <bdi>build</bdi>",
                said,
                "<code><bdi",
                "the reason",
            ],
        );
    }
    let deployment = Call {
        texts: Texts {
            line: line(100),
            ..DEPLOY.texts
        },
        ..DEPLOY
    };
    assert!(
        approval(&deployment, None)
            .contains("These calls have 112 characters. Scroll to read all of them.")
    );
}

/// The note that Nomad does not check the namespace takes room that the names and the call then
/// do not have.
#[test]
fn a_call_by_id_has_less_room_above_the_decision() {
    let page = |namespace: usize, line: &'static str| {
        let call = Call {
            method: "PUT",
            path: "/v1/allocation/a1/stop",
            texts: Texts {
                line,
                ..UNKNOWN.texts
            },
            ..UNKNOWN
        };
        let mut view = view(&call, goal("the reason"), false, None);
        let Access::Operation(access) = &mut view.request.access else {
            panic!("it asks for a call")
        };
        access.provider = Provider::Nomad {
            namespace: "n".repeat(namespace),
            region: "global".to_owned(),
        };
        approve(&view, &LinkHosts::default(), NOW).into_string()
    };
    // With the agent, the target and the region: 56 characters, then 57. After that, names of
    // 44 characters, then 45.
    let short = "PUT /v1/allocation/a1/stop";
    assert!(page(6, short).contains("does not check this namespace"));
    assert!(!page(6, short).contains("Scroll to read"));
    assert!(page(7, short).contains("Scroll to read"));
    assert!(!page(20, short).contains("unpinned"));
    assert!(page(21, short).contains("unpinned"));
}

/// Names that leave no room above a pinned panel unpin it.
#[test]
fn long_names_put_the_decision_after_everything_else() {
    let page = approve(&long_names(), &LinkHosts::default(), NOW).into_string();
    assert!(page.contains(r#"class="split unpinned""#), "{page}");
    in_order(
        &page,
        &[
            "Namespace <bdi>namespace-",
            " · region <bdi>region-",
            " · job <bdi>job-",
        ],
    );
    for call in [READ, EXEC, STOP, LONG, DEPLOY, long_query(600)] {
        assert!(!approval(&call, None).contains("unpinned"));
    }
}

/// So do the names of the agent and of its target, which the question holds.
#[test]
fn a_long_agent_or_target_name_unpins_the_decision_too() {
    let longest = "a".repeat(32);
    for (agent, target, unpinned) in [
        ("build-agent", "cluster", false),
        (&longest, "cluster", false),
        ("build-agent", &longest, true),
        (&longest, &longest, true),
        // An `m` and a `w` count as two: 52 characters with the namespace and the region, then 53.
        ("mmmmmmmmmm", "wwwwwwwwaaaaa", false),
        ("mmmmmmmmmm", "wwwwwwwwaaaaaa", true),
    ] {
        let page = approve(&purge_by(agent, target), &LinkHosts::default(), NOW).into_string();
        assert_eq!(page.contains("unpinned"), unpinned, "{agent} {target}");
    }
}

/// The pages that list calls, each with one that stores `kept`.
fn lists(kept: &OperationAccess) -> [String; 3] {
    let hosts = LinkHosts::default();
    [
        pending_page(&[waiting(2, kept.clone(), "why")], &hosts, NOW).into_string(),
        access_with(kept.clone(), OperationState::Ready),
        history(
            &[past(kept.clone(), "why", "approved", Some(ANSWERED))],
            &hosts,
        )
        .into_string(),
    ]
}

/// Two jobs with the same start of a long name must not look the same everywhere.
#[test]
fn a_list_says_that_a_path_is_shortened_and_has_all_of_it_in_the_details() {
    let mut kept = stored(&LONG);
    for page in lists(&kept) {
        in_order(
            &page,
            &[
                "DELETE /v1/job/nightly-build",
                "</bdi>…</code>",
                "This path is shortened.",
                "etails</summary>",
                "Whole path",
                &format!("{}</bdi>", LONG.path),
            ],
        );
        assert_eq!(page.matches(LONG.path).count(), 1, "{page}");
    }
    kept.path.truncate(120);
    for page in lists(&kept) {
        assert!(page.contains(&format!("{}</bdi></code>", kept.path)));
        assert!(!page.contains("hortened"), "{page}");
        assert!(!page.contains("Whole path"), "{page}");
    }
}

/// A list names the calls that approving allows as the approval page does.
#[test]
fn the_lists_show_both_calls_of_a_deployment() {
    for page in lists(&stored(&DEPLOY)) {
        in_order(
            &page,
            &[
                "PUT /v1/job/worker/plan</bdi></code>",
                "<code>PUT /v1/jobs</code>",
            ],
        );
        assert!(page.contains("<bdi>cluster</bdi>"), "{page}");
    }
    for page in lists(&stored(&EXEC)) {
        assert!(page.contains("WebSocket GET /v1/client/"), "{page}");
        assert!(!page.contains("PUT /v1/jobs"), "{page}");
    }
}

/// The worst a call can do is in red on every page that offers to allow or end it.
#[test]
fn a_dangerous_call_is_marked_and_a_read_is_not() {
    let marked = r#"<p class="danger-note">"#;
    for (call, danger) in [
        (DEPLOY, Some("Can run any code")),
        (EXEC, Some("Can run code in a task")),
        (LOGS, Some("can contain secrets")),
        (STOP, Some("deletes it for good")),
        (SEARCH, Some("Repeated searches can find out")),
        (PLAN, Some("repeated plans can confirm a guess")),
        (UNKNOWN, Some("Unknown to warden")),
        (READ, None),
    ] {
        let kept = stored(&call);
        let pages = [
            approval(&call, None),
            pending_page(
                &[waiting(2, kept.clone(), "why")],
                &LinkHosts::default(),
                NOW,
            )
            .into_string(),
            access_with(kept, OperationState::Ready),
        ];
        for page in pages {
            assert_eq!(page.contains(marked), danger.is_some(), "{page}");
            assert_eq!(page.contains("Read-only"), danger.is_none(), "{page}");
            if let Some(danger) = danger {
                in_order(&page, &[marked, danger]);
            }
        }
    }
}

/// Nomad does not check the namespace that a call by ID names, so no page shows it as if it
/// were where the call takes effect.
#[test]
fn a_call_by_id_says_that_its_namespace_is_not_checked() {
    for (call, by_id) in [
        (EXEC, true),
        (LOGS, true),
        (READ, false),
        (STOP, false),
        (DEPLOY, false),
    ] {
        let entry = past(stored(&call), "why", "approved", Some(ANSWERED));
        for page in [
            approval(&call, None),
            access_with(stored(&call), OperationState::Ready),
            history(&[entry], &LinkHosts::default()).into_string(),
        ] {
            assert_eq!(
                page.contains("does not check this namespace"),
                by_id,
                "{page}"
            );
        }
    }
}

#[test]
fn access_lists_an_approved_call_with_its_revoke() {
    for (state, said) in [
        (
            OperationState::Ready,
            r#"<p class="detail">Approved, not sent yet</p>"#,
        ),
        (OperationState::Running, r#"<p class="live">Under way</p>"#),
    ] {
        let page = access_with(stored(&DEPLOY), state);
        let request = id(11);
        for shown in [
            said,
            "One deployment",
            "(in 4 min)",
            "/v1/job/worker/plan",
            "What was already sent may still take effect.",
            &format!(r#"<div class="live-area" data-request="{request}""#),
            &format!(r#"<button class="revoke" type="button" data-request="{request}""#),
        ] {
            assert!(page.contains(shown), "{shown}: {page}");
        }
        assert!(!page.contains("No active grants."), "{page}");
    }
}

/// Access says of a call what it says of a grant: that a rule approved it, or that the owner
/// saved the rule with it, and which version.
#[test]
fn access_links_the_rule_behind_a_call() {
    let link = &format!(r#"<a href="/automatic/{}/versions/1">"#, id(21));
    let rule = linked(id(21));
    for (automatic_rule, auto_approved, chip) in [
        (None, false, None),
        (Some(rule.clone()), false, Some("Rule linked")),
        (Some(rule), true, Some("Auto-approved")),
    ] {
        let calls = ActiveOperations {
            readable: vec![ActiveOperation {
                auto_approved,
                automatic_rule,
                ..active(11, stored(&DEPLOY), "why", OperationState::Ready)
            }],
            unreadable: Vec::new(),
            passes: Vec::new(),
        };
        let page = access(&calls, 4, NOW).into_string();
        assert!(page.contains("One deployment"), "{page}");
        assert_eq!(page.contains(link), chip.is_some(), "{page}");
        for said in ["Rule linked", "Auto-approved"] {
            assert_eq!(page.contains(said), chip == Some(said), "{said}: {page}");
        }
    }
}

#[test]
fn history_says_what_became_of_a_call() {
    let unanswered = CallOutcome {
        sent: Sent::Unanswered,
        ..ANSWERED
    };
    let registered = |registration, reads| CallOutcome {
        registration,
        reads,
        ..ANSWERED
    };
    let restarted = |call| CallOutcome {
        restarted: true,
        ..call
    };
    let live = |call| CallOutcome {
        over: false,
        ..call
    };
    let unsent = CallOutcome {
        sent: Sent::No,
        ..ANSWERED
    };
    for (call, outcome, said) in [
        (READ, ANSWERED, "Completed"),
        (
            READ,
            unanswered.clone(),
            "Call outcome unknown: it may have been carried out",
        ),
        (
            READ,
            live(unanswered.clone()),
            "Call started, no answer yet",
        ),
        (READ, unsent.clone(), "Never sent"),
        (READ, live(unsent.clone()), "Not sent yet"),
        (
            DEPLOY,
            live(unanswered.clone()),
            "Plan started, no answer yet",
        ),
        (
            DEPLOY,
            unanswered.clone(),
            "Plan outcome unknown, job never registered",
        ),
        (DEPLOY, unsent.clone(), "Never sent"),
        (DEPLOY, ANSWERED, "Planned, job never registered"),
        (DEPLOY, live(ANSWERED), "Planned, not registered yet"),
        (
            DEPLOY,
            registered(Sent::Unanswered, 0),
            "Registration outcome unknown: it may have been carried out",
        ),
        (
            DEPLOY,
            registered(Sent::Answered(200), 1),
            "Registration completed, then 1 read<",
        ),
        (
            DEPLOY,
            registered(Sent::Answered(200), 7),
            "Registration completed, then 7 reads<",
        ),
        (
            DEPLOY,
            restarted(unanswered.clone()),
            "Plan outcome unknown, the broker restarted, job never registered",
        ),
    ] {
        let entry = past(stored(&call), "why", "approved", Some(outcome));
        let page = history(&[entry], &LinkHosts::default()).into_string();
        assert!(page.contains(said), "{said}: {page}");
        assert!(!page.contains("Revoked 20"), "{page}");
    }
    // It says who revoked a call and when, as it does for a grant.
    let mut entry = past(stored(&READ), "why", "revoked", Some(unsent));
    entry.details.revoked_at = Some(NOW);
    entry.details.revoked_by = Some("owner".to_owned());
    let page = history(&[entry], &LinkHosts::default()).into_string();
    in_order(
        &page,
        &[
            ">Approved<",
            "Never sent",
            "Revoked 2027-01-15 08:00:00 UTC · owner",
        ],
    );
}

#[test]
fn history_says_what_the_status_of_an_answer_means() {
    let answered = |status| CallOutcome {
        sent: Sent::Answered(status),
        ..ANSWERED
    };
    let registered = CallOutcome {
        registration: Sent::Answered(307),
        ..ANSWERED
    };
    for (call, outcome, said) in [
        (READ, answered(299), "Completed"),
        (
            READ,
            answered(300),
            "Nomad answered with a redirect (300), which warden does not follow",
        ),
        (
            READ,
            answered(399),
            "Nomad answered with a redirect (399), which warden does not follow",
        ),
        (
            DEPLOY,
            answered(307),
            "Plan: Nomad answered with a redirect (307), which warden does not follow, job never \
             registered",
        ),
        (
            DEPLOY,
            registered,
            "Registration: Nomad answered with a redirect (307), which warden does not follow",
        ),
        (READ, answered(400), "Nomad refused it (400)"),
        (READ, answered(499), "Nomad refused it (499)"),
        (
            READ,
            answered(500),
            "Nomad answered with an error (500): it may have been carried out",
        ),
    ] {
        let entry = past(stored(&call), "why", "approved", Some(outcome));
        let page = history(&[entry], &LinkHosts::default()).into_string();
        assert!(
            page.contains(&format!("<span>{said}</span>")),
            "{said}: {page}"
        );
    }
}

#[test]
fn the_lists_show_a_call_without_a_window() {
    for (name, page) in operation_pages() {
        let page = page.into_string();
        assert!(!page.contains("Asks for"), "{name}");
        assert!(!page.contains("Asked 15m"), "{name}");
    }
}

/// A path, a namespace and a job name are the agent's text. A repository name cannot hold
/// such text: its type refuses it.
#[test]
fn hostile_text_is_escaped() {
    const HOSTILE: &str = "/v1/job/<script>\u{202e}\nx";
    let mut access = stored(&DEPLOY);
    access.path = HOSTILE.to_owned();
    access.job = Some(HOSTILE.to_owned());
    access.provider = Provider::Nomad {
        namespace: HOSTILE.to_owned(),
        region: HOSTILE.to_owned(),
    };
    let call = Call {
        texts: Texts {
            line: HOSTILE,
            job: Some(HOSTILE),
            details: HOSTILE,
            effects: HOSTILE,
            disclosure: DEPLOY.texts.disclosure,
        },
        ..DEPLOY
    };
    let hosts = LinkHosts::default();
    let mut reviewed = view(&call, goal("why"), false, None);
    reviewed.request = waiting(2, access.clone(), "why").request;
    let safe = "&lt;script&gt;\u{202e}\nx";
    for (name, page, shown) in [
        ("approve", approve(&reviewed, &hosts, NOW).into_string(), 7),
        (
            "pending",
            pending_page(&[waiting(2, access.clone(), "why")], &hosts, NOW).into_string(),
            4,
        ),
        (
            "access",
            access_with(access.clone(), OperationState::Running),
            4,
        ),
        (
            "history",
            history(&[past(access, "why", "approved", Some(ANSWERED))], &hosts).into_string(),
            4,
        ),
    ] {
        assert!(!page.contains("<script>"), "{name}: {page}");
        let whole = page.matches(safe).count();
        let isolated = page.matches(&format!("{safe}</bdi>")).count();
        assert_eq!((whole, isolated), (shown, shown), "{name}: {page}");
    }
}
