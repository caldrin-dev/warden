//! A command over SSH on the pages that list calls. None of them has the command.

use super::*;

fn command() -> CallAccess {
    CallAccess {
        action: CallAction::Ssh {
            target: "build-host".parse().unwrap(),
            user: "deploy".parse().unwrap(),
        },
        ..short()
    }
}

/// How each command went that History lists, and what it says of that.
fn outcomes() -> [(Sent, &'static str); 5] {
    [
        (Sent::Exited(0), "The command ended with exit code 0"),
        (Sent::Exited(3), "The command ended with exit code 3"),
        (
            Sent::Refused(None),
            "The command never started: warden could not log in to build-host. Nothing was \
             changed, and you can ask again.",
        ),
        (
            Sent::NotPrepared,
            "The command never started: one of warden's checks refused it, or warden could not \
             prepare it. Nothing was changed, and you can ask again.",
        ),
        (
            Sent::Unanswered,
            "Command outcome unknown: it may have run, and can still be running on the target",
        ),
    ]
}

fn past_commands() -> Html {
    let entries = outcomes().map(|(sent, _)| used_by(command(), sent));
    history(&entries, &LinkHosts::default())
}

fn waits() -> Html {
    let entry = waiting(command(), goal(WHY));
    pending(&[entry], &LinkHosts::default(), NOW)
}

pub(in crate::approval::pages::tests) fn pages() -> Vec<(&'static str, Html)> {
    vec![
        ("pending-app-call-ssh", waits()),
        ("grants-app-call-ssh", access(command(), goal(WHY))),
        ("history-app-call-ssh", past_commands()),
    ]
}

/// Where and as whom it runs is all that is kept, and that a command can change anything.
#[test]
fn a_command_is_named_on_every_page_that_lists_it() {
    for (name, page) in pages() {
        let html = page.into_string();
        for said in [
            "<code><bdi>ssh deploy@build-host</bdi></code>",
            "Can modify: files and services",
            "<div>Access <code><bdi>ssh deploy@build-host</bdi></code></div>",
        ] {
            assert!(html.contains(said), "{name}: {said}: {html}");
        }
        for never in [
            "GitHub",
            "One call",
            "Read-only",
            "<div>Permissions",
            // Its target and its user are under Access already.
            "<div>Call (from the launcher)",
        ] {
            assert!(!html.contains(never), "{name}: {never}: {html}");
        }
    }
}

#[test]
fn access_says_that_one_command_is_approved_and_what_revoking_leaves() {
    let html = access(command(), goal(WHY)).into_string();
    for said in [
        "<span class=\"chip\">One command</span>",
        "<p class=\"detail\">Approved, not started yet</p>",
        "Revoke stops the command if it has not started yet. Otherwise it only closes its \
         connection: the command can go on running on the target, and what it did stays done.",
    ] {
        assert!(html.contains(said), "{said}: {html}");
    }
    assert!(
        waits().into_string().contains("<span>One command</span>"),
        "Pending"
    );
}

/// The exit code tells whether a command that ran also worked.
#[test]
fn history_says_how_a_command_ended() {
    let html = past_commands().into_string();
    for (_, said) in outcomes() {
        assert!(
            html.contains(&format!("<span>{said}</span>")),
            "{said}: {html}"
        );
    }
    assert!(html.contains("Its command and its input are not kept."));
}

/// Of a command that has not ended, or whose approval was never used, History says no more than is
/// known either.
#[test]
fn history_says_how_far_a_command_went_that_gave_no_answer() {
    let known = CallOutcome {
        sent: Sent::Unanswered,
        ..operation_fixtures::ANSWERED
    };
    for (outcome, said) in [
        (
            CallOutcome {
                over: false,
                ..known.clone()
            },
            "Command under way, no answer yet",
        ),
        (
            CallOutcome {
                restarted: true,
                ..known.clone()
            },
            "Command outcome unknown, and the broker restarted: it may have run, and can still be \
             running on the target",
        ),
        (
            CallOutcome {
                sent: Sent::No,
                ..known.clone()
            },
            "Never started",
        ),
        (
            CallOutcome {
                sent: Sent::No,
                over: false,
                ..known
            },
            "Not started yet",
        ),
    ] {
        let mut entry = used_by(command(), Sent::Unanswered);
        entry.details.call = Some(outcome);
        let html = history(&[entry], &LinkHosts::default()).into_string();
        assert!(
            html.contains(&format!("<span>{said}</span>")),
            "{said}: {html}"
        );
    }
}
