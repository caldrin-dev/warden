//! The page of a command over SSH, and when an approver device cannot show one.

use maud::Html;
use warden_broker_proto::launch::call::{Call, Shown};

use super::{escaped, lines_of, page_of, view, waiting, without_quoted};
use crate::approver::display::{NeedsPasskey, NoDisplay, display};

/// Where the target of these commands is.
pub(super) const ADDRESS: &str = "build.example.com:22";

const COMMAND: &str = "systemctl restart app && printf '%s\\n' \"done\"";

pub(super) fn ssh(command: &str, stdin: Shown) -> Call {
    Call::Ssh {
        target: "build-host".parse().unwrap(),
        user: "deploy".parse().unwrap(),
        command: command.to_owned(),
        stdin,
    }
}

/// The commands that an approver device can show.
pub(super) fn calls() -> [Call; 3] {
    [
        ssh(COMMAND, Shown::of(b"")),
        ssh(COMMAND, Shown::of(b"y\nn\n")),
        ssh(
            &"systemctl restart app; ".repeat(300),
            Shown::of("a line <b>\n".repeat(500).as_bytes()),
        ),
    ]
}

fn restart(stdin: Shown) -> Call {
    ssh("systemctl restart app", stdin)
}

/// A command with two lines of input.
pub(super) fn with_input() -> Call {
    ssh(COMMAND, Shown::of(b"first line\nsecond line\n"))
}

/// A command of 32 KiB, for the longest names of a target and of a user.
pub(super) fn longest() -> Call {
    let mut command = "systemctl restart app && ".repeat(1_400);
    command.truncate(32 * 1024);
    Call::Ssh {
        target: "build-host-".repeat(3)[..32].parse().unwrap(),
        user: "deploy_".repeat(5)[..32].parse().unwrap(),
        command,
        stdin: Shown::of(b""),
    }
}

/// What a page says right under its badge, before anything that can be out of sight.
pub(super) const RUNS: &str =
    "<span>This runs a command on build-host as the user deploy.</span></div>";

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let unshown = || Shown::unshown(&[b'x'; 9_000]);
    let of = |call| page_of(&view(call));
    vec![
        ("approve-app-call-ssh", of(restart(Shown::of(b"")))),
        // Two lines on the smallest phone.
        ("approve-app-call-ssh-input", of(with_input())),
        ("approve-app-call-ssh-unshown", of(restart(unshown()))),
        ("approve-app-call-ssh-long", of(longest())),
        (
            "pending-app-call-ssh-held",
            waiting(view(restart(Shown::of(b"")))),
        ),
        (
            "pending-app-call-ssh-unshown",
            waiting(view(restart(unshown()))),
        ),
    ]
}

/// The target is a name in the title, like the app and the repository: the stylesheet keeps each
/// whole and marks it.
#[test]
fn the_title_of_a_command_marks_its_target_as_a_name() {
    let page = page_of(&view(restart(Shown::of(b"")))).into_string();
    let title = "to run one command on <em><bdi>build-host</bdi></em> for \
                 <em><bdi>example/service</bdi></em>";
    assert!(page.contains(title), "{page}");
}

#[test]
fn pending_says_where_the_rest_of_a_held_command_is() {
    let card = waiting(view(restart(Shown::of(b"canary-input")))).into_string();
    for said in [
        "Review opens its page, with all of the command and what the launcher gave of its input.",
        "Can modify: files and services",
        "ssh deploy@build-host",
        "<span>One command</span>",
    ] {
        assert!(card.contains(said), "{said}: {card}");
    }
    for left_out in ["systemctl", "canary-input"] {
        assert!(!card.contains(left_out), "{left_out}: {card}");
    }
}

/// The badge, where and as whom it runs, and then the command itself: all that has to be in view as
/// the page opens. Where Warden connects is its own word, after all that the launcher wrote.
#[test]
fn the_page_of_a_command_begins_with_what_runs_and_where() {
    for call in calls() {
        let page = page_of(&view(call)).into_string();
        let mut rest = page.as_str();
        for part in [
            "desk-app",
            " Can modify: files and services</strong>",
            "<span>This runs a command on build-host as the user deploy.</span>",
            "<span>Command (from the launcher)</span><code class=\"request-bytes\">",
            "systemctl restart app",
            "<span>Session (from the launcher)</span>",
            "<span>Project (from the launcher)</span>",
            "<strong>Access</strong><code><bdi>ssh deploy@build-host</bdi></code>\
             <strong>Address</strong><code><bdi>build.example.com:22</bdi></code>",
            "Approves<strong>One command</strong>",
        ] {
            let Some((_, after)) = rest.split_once(part) else {
                panic!("{part} is not next: {rest}");
            };
            rest = after;
        }
        for never in ["Read-only", "One call", "Address (from the launcher)"] {
            assert!(!page.contains(never), "{never}: {page}");
        }
    }
}

/// A device signs that it showed all of a command and of its input.
#[test]
fn a_command_that_a_device_cannot_show_whole_needs_the_passkey() {
    let needs = |why| Some(NoDisplay::NeedsPasskey(why));
    let hidden = Shown::unshown(&[b'x'; 9_000]);
    let long = "a".repeat(16 * 1024);
    for (what, call, refused) in [
        ("shown", ssh(COMMAND, Shown::of(b"y\n")), None),
        (
            "hidden",
            ssh("sh -s", hidden),
            needs(NeedsPasskey::NotShown),
        ),
        (
            "too long",
            ssh(&long, Shown::of(b"")),
            needs(NeedsPasskey::TooLong),
        ),
    ] {
        let view = view(call);
        assert_eq!(display(&view).err(), refused, "{what}");
        // The page has every line of it, whatever a device can show.
        let page = page_of(&view).into_string();
        let [said, _] = lines_of(&view);
        for (_, value) in &said {
            assert!(page.contains(&escaped(value)), "{value}: {page}");
        }
        without_quoted(&view, &page);
    }
    assert!(
        page_of(&view(ssh(&long, Shown::of(b""))))
            .into_string()
            .contains(&long)
    );
}
