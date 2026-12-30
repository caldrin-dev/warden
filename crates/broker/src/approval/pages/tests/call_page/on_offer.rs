//! What an approver device shows of the rules that the owner can save with the approval of a call.

use warden_broker_proto::approver::DecisionScope;
use warden_broker_proto::launch::call::{Call, Shown};
use warden_broker_proto::{Access, Fingerprint};

use super::rule::{calls, plan};
use super::{PendingView, ssh, view};
use crate::approver::display::{Display, display, display_offering};
use crate::requests::automatic::{OnOffer, offered};

/// The most that a device shows.
const MOST: usize = 16 * 1024;

/// What a device shows of a command with each scope on offer. The messages about it are vectors.
const FOUR_SCOPES: &str =
    include_str!("../../../../../../proto/src/approver/tests/four-scopes.txt");

/// Every rule that a device can save for the call of `view`.
fn every(view: &PendingView) -> OnOffer {
    let Access::Call(access) = &view.request.access else {
        panic!("not a call");
    };
    let plans = offered(access).iter().filter_map(|reach| {
        let scope = reach.on_a_device()?;
        Some((scope, plan(view, reach.as_str())))
    });
    OnOffer::of(plans.collect())
}

fn shown(view: &PendingView) -> Display {
    display_offering(view, &every(view)).unwrap_or_else(|why| panic!("{why}"))
}

/// The scopes, and the lines about them beside the others.
fn split(text: &str) -> (Vec<&str>, Vec<&str>) {
    text.lines()
        .partition(|line| line.starts_with("allow for "))
}

#[test]
fn a_device_says_what_each_scope_saves() {
    let mut view = view(ssh::ssh("systemctl restart app", Shown::of(b"")));
    // That of the statement and of the decisions in the vectors, as in the documents.
    view.fingerprint = Fingerprint::try_from("0123-4567-89ab".to_owned()).unwrap();
    assert_eq!(shown(&view).text, FOUR_SCOPES);
}

#[test]
fn there_is_a_line_for_each_scope_and_the_others_stay_as_they_are() {
    for (what, call) in calls() {
        let is_push = matches!(call, Call::Push { .. } | Call::PushRefs {});
        let view = view(call);
        let shown = shown(&view);
        let mut scopes = vec![
            DecisionScope::Once,
            DecisionScope::Session,
            DecisionScope::Repository,
        ];
        if !is_push {
            scopes.push(DecisionScope::Project);
        }
        assert_eq!(shown.scopes, scopes, "{what}");
        let (lines, others) = split(&shown.text);
        let labels: Vec<_> = lines
            .iter()
            .map(|line| line.split_once(": ").unwrap().0.to_owned())
            .collect();
        let expected: Vec<_> = scopes[1..]
            .iter()
            .map(|scope| format!("allow for this {scope}"))
            .collect();
        assert_eq!(labels, expected, "{what}");
        for line in lines {
            assert!(line.contains(": desk-app can "), "{what}: {line}");
            assert!(line.contains(". Until you remove it. "), "{what}: {line}");
        }
        let alone = display(&view).unwrap();
        assert_eq!(alone.scopes, [DecisionScope::Once], "{what}");
        assert_eq!(others, alone.text.lines().collect::<Vec<_>>(), "{what}");
        assert!(others.last().unwrap().starts_with("fingerprint: "));
    }
}

/// A command for which the text without the rules has `room` bytes left.
fn with_room(room: usize) -> PendingView {
    let text = |command: &str| {
        let view = view(ssh::ssh(command, Shown::of(b"")));
        let length = display(&view).unwrap().text.len();
        (view, length)
    };
    // A backslash takes six bytes there.
    let used = text("a").1 - 1;
    let left = MOST - used - room;
    let command = format!("{}{}", "\\".repeat(left / 6), "a".repeat(left % 6));
    let (view, length) = text(&command);
    assert_eq!(length, MOST - room);
    view
}

#[test]
fn a_text_without_room_for_every_line_offers_the_request_only() {
    let small = view(ssh::ssh("a", Shown::of(b"")));
    let lines = shown(&small).text.len() - display(&small).unwrap().text.len();

    let fits = with_room(lines);
    let all = shown(&fits);
    assert_eq!((all.text.len(), all.scopes.len()), (MOST, 4));

    for room in [lines - 1, 0] {
        let view = with_room(room);
        let shown = shown(&view);
        assert_eq!(shown.scopes, [DecisionScope::Once], "{room}");
        assert_eq!(shown.text, display(&view).unwrap().text, "{room}");
    }
}
