//! The pages of a call whose command stopped waiting, and of the pass that its approval becomes.

use maud::Html;
use warden_broker_proto::launch::call::Shown;
use warden_broker_proto::{Access, Id};

use super::super::operation_fixtures;
use super::{
    LinkHosts, NOW, OLD, PendingView, commit, id, longest, page_of, push, service, ssh, view,
    waiting,
};
use crate::approval::pages::history;
use crate::requests::history::{ApprovedBy, Details};
use crate::requests::passes::{Carried, PassUse};
use crate::requests::{ActiveOperations, HistoryEntry, OpenPass};

/// `view`, once its command left.
fn left(view: PendingView) -> PendingView {
    PendingView {
        is_left: true,
        ..view
    }
}

fn restart() -> PendingView {
    view(ssh::ssh("systemctl restart app", Shown::of(b"")))
}

fn incident() -> PendingView {
    let [_, modifies, _] = service::calls();
    view(modifies)
}

fn signed() -> PendingView {
    let [signed, ..] = commit::calls();
    view(signed)
}

/// Access with the pass of `answered`, which covers something if it `stands`.
fn access(answered: PendingView, stands: bool) -> Html {
    let Access::Call(access) = answered.request.access else {
        unreachable!()
    };
    let calls = ActiveOperations {
        passes: vec![OpenPass {
            request: id(2),
            agent: answered.agent,
            fingerprint: answered.fingerprint,
            goal: answered.request.goal,
            access,
            ends_at: NOW + 420,
            stands,
        }],
        ..ActiveOperations::default()
    };
    operation_fixtures::access(&calls, 3, NOW)
}

/// An approved request in History, which `carried` an answer.
fn past(id: Id, carried: Carried) -> HistoryEntry {
    let asked = restart();
    HistoryEntry {
        id,
        agent: asked.agent,
        fingerprint: asked.fingerprint,
        request: asked.request,
        status: "approved".to_owned(),
        created_at: NOW - 600,
        granted_secs: None,
        details: Details {
            approved_by: Some(ApprovedBy::Passkey),
            carried,
            ..Details::default()
        },
    }
}

/// The call that used an answer, that answer, and others that nothing used.
fn links() -> Html {
    let answer = |pass| Carried {
        is_left: true,
        pass: Some(pass),
        answered: None,
    };
    let entries = [
        past(
            id(41),
            Carried {
                answered: Some(id(42)),
                ..Carried::default()
            },
        ),
        past(id(42), answer(PassUse::By(id(41)))),
        past(id(43), answer(PassUse::Open { until: NOW + 420 })),
        past(id(44), answer(PassUse::Unused)),
    ];
    history(&entries, &LinkHosts::default())
}

pub(in crate::approval::pages::tests) fn pages() -> Vec<(&'static str, Html)> {
    let unshown = || left(view(service::unshown()));
    vec![
        ("approve-app-call-left-ssh", page_of(&left(restart()))),
        // Two lines on the smallest phone.
        (
            "approve-app-call-left-ssh-input",
            page_of(&left(view(ssh::with_input()))),
        ),
        ("approve-app-call-left-commit", page_of(&left(signed()))),
        ("approve-app-call-left-service", page_of(&left(incident()))),
        (
            "approve-app-call-left-push",
            page_of(&left(view(push("topic/a", OLD)))),
        ),
        ("approve-app-call-left-unshown", page_of(&unshown())),
        ("approve-app-call-left-long", page_of(&left(longest()))),
        ("pending-app-call-left", waiting(left(restart()))),
        ("grants-app-call-pass", access(restart(), true)),
        ("grants-app-call-pass-long", access(longest(), true)),
        ("grants-app-call-pass-void", access(incident(), false)),
        ("history-app-call-left", links()),
    ]
}

/// Each kind of call has its own words for what an approval lets through, on every page alike.
#[test]
fn every_page_says_what_an_approval_of_a_left_call_lets_through() {
    for (call, does, done) in [
        (
            view(push("topic/a", OLD)),
            "the same call goes through",
            "the call is sent",
        ),
        (incident(), "the same call goes through", "the call is sent"),
        (restart(), "the same command runs", "the command runs"),
        (
            signed(),
            "the same commit is signed",
            "the commit is signed",
        ),
    ] {
        let answers = format!(
            "<span>Approve once: {does} one time if this session tries again within 10 \
             minutes.</span>"
        );
        let refused = "If you deny or ignore this, it asks you again if this session tries again.";
        let later = format!(
            "If the command that asked stops waiting before {done}, your approval counts for 10 \
             minutes: {does} one time if this session tries again."
        );
        let before = page_of(&call).into_string();
        assert!(before.contains(&later) && !before.contains(&answers));
        assert!(!before.contains(refused), "{before}");
        let call = left(call);
        let after = page_of(&call).into_string();
        assert!(after.contains(&answers) && !after.contains(&later));
        for page in [after, waiting(call.clone()).into_string()] {
            assert!(page.contains(&answers), "{page}");
            let (_, details) = page.split_once("<details").unwrap();
            assert_eq!(details.matches(refused).count(), 1, "{page}");
            assert_eq!(page.matches(refused).count(), 1, "{page}");
        }
        let on_access = format!("If this session tries again, {does} one time without asking you.");
        let access = access(call, true).into_string();
        assert!(access.contains(&on_access), "{access}");
    }
}

/// The passkey is bound to what the page said, so to whether the command still waited.
#[test]
fn a_left_call_has_another_digest() {
    let waits = restart();
    let gone = left(waits.clone());
    assert_ne!(waits.destination_digest(), gone.destination_digest());
    assert_eq!(waits.digest_before_leaving(), None);

    assert_eq!(
        gone.digest_before_leaving(),
        Some(waits.destination_digest())
    );
}
