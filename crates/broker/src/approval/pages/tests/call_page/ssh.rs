//! The page of a command over SSH, and when an approver device cannot show one.

use warden_broker_proto::launch::call::{Call, Shown};

use super::{escaped, lines_of, page_of, view, without_quoted};
use crate::approver::display::{NeedsPasskey, NoDisplay, display};

/// Where the target of these commands is.
pub(super) const ADDRESS: &str = "build.example.com:22";

const COMMAND: &str = "systemctl restart app && printf '%s\\n' \"done\"";

fn ssh(command: &str, stdin: Shown) -> Call {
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
