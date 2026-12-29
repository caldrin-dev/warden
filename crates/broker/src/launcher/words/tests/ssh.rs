//! Every line of a command over SSH, and what is said of one once it is over.

use super::super::{answered, extent, revoked, revoking, uncertain};
use super::*;

const ADDRESS: &str = "build.example.com:22";
const RUNS: &str = "This runs a command on build-host as the user deploy.";
const SENT: &str = "Warden connects once, only to this address, and only if the host has a key that \
                    Warden’s own configuration has for it. Warden logs in for this command alone. \
                    The launcher never gets the login.";
const CAN_DO: &str = "The command can do all that this user may do there. It can go on running on \
                      the target after its connection is closed, and what it starts can go on after \
                      it ends.";

fn ssh(command: &str, stdin: Shown) -> Call {
    Call::Ssh {
        target: "build-host".parse().unwrap(),
        user: "deploy".parse().unwrap(),
        command: command.to_owned(),
        stdin,
    }
}

#[track_caller]
fn assert_lines(call: &Call, said: &[(&str, &str)], quoted: &[(&str, &str)]) {
    let mut out = Lines::default();
    let goal = "fix the build".parse().unwrap();
    told(call, Some(ADDRESS), None, &stored(call), &goal).write(&mut out);
    let owned = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
        let owned = |(label, value): &(&str, &str)| ((*label).to_owned(), (*value).to_owned());
        lines.iter().map(owned).collect()
    };
    assert_eq!(out.parts(), [owned(said), owned(quoted)]);
}

/// The lines of the launcher, up to that of the input.
fn quoted(command: &str) -> Vec<(&str, &str)> {
    vec![
        ("command (from the launcher)", command),
        ("session (from the launcher)", "fix the build"),
        ("project (from the launcher)", "service"),
    ]
}

/// Warden does not know what a command does, so the shortest one modifies too.
#[test]
fn a_command_says_first_where_and_as_whom_it_runs() {
    assert_lines(
        &ssh("uptime", Shown::of(b"")),
        &[
            ("can", "Can modify: files and services"),
            ("detail", RUNS),
            ("access", "ssh deploy@build-host"),
            ("address", ADDRESS),
            ("detail", SENT),
            ("detail", CAN_DO),
            ("detail", "The command gets no input."),
        ],
        &quoted("uptime"),
    );
}

#[test]
fn a_command_of_several_lines_is_whole_and_on_one_line() {
    let mut lines = quoted(r"if true; then\u{a}\u{9}echo a\u{a}fi");
    lines.push(("input (from the launcher)", r"y\u{a}n"));
    assert_lines(
        &ssh("if true; then\n\techo a\nfi", Shown::of(b"y\nn")),
        &[
            ("can", "Can modify: files and services"),
            ("detail", RUNS),
            ("access", "ssh deploy@build-host"),
            ("address", ADDRESS),
            ("detail", SENT),
            ("detail", CAN_DO),
        ],
        &lines,
    );
    let long = "a".repeat(32 * 1024);
    let call = ssh(&long, Shown::of(b""));
    let goal = "fix the build".parse().unwrap();
    let shown = told(&call, Some(ADDRESS), None, &stored(&call), &goal).call;
    assert_eq!(shown.unwrap().value, long);
}

#[test]
fn an_input_that_was_not_given_is_a_claim() {
    let stdin = Shown::unshown(&[b'x'; 9_000]);
    let claimed = format!(
        "8.7 KiB (9000 bytes) that is not shown here, with the SHA-256 {}",
        stdin.sha256
    );
    let mut lines = quoted("sh -s");
    lines.push(("input (from the launcher)", &claimed));
    assert_lines(
        &ssh("sh -s", stdin),
        &[
            ("can", "Can modify: files and services"),
            ("detail", RUNS),
            (
                "warning",
                "The launcher did not give the input of the command, only its size and its hash. \
                 The input can decide what the command does. Before the command runs, Warden checks \
                 that the input has this size and hash, and nothing else of it.",
            ),
            ("access", "ssh deploy@build-host"),
            ("address", ADDRESS),
            ("detail", SENT),
            ("detail", CAN_DO),
        ],
        &lines,
    );
}

/// Neither a notification nor a list has the command or its input.
#[test]
fn what_leaves_warden_of_a_command_names_its_target_and_its_user() {
    let access = stored(&ssh("echo canary", Shown::of(b"canary")));
    let line = summary(&access);
    assert_eq!(
        line,
        "SSH command on build-host as deploy for example/service"
    );
    let text = "project (from the launcher): service\nsession (from the launcher): fix";
    assert_eq!(notice(&access, "fix"), text);
    let kept = kept(&access).into_string();
    for said in [
        "ssh deploy@build-host",
        "Its command and its input are not kept.",
    ] {
        assert!(kept.contains(said), "{said}: {kept}");
    }
    assert!(!kept.contains("canary"), "{kept}");
}

/// Its word for how much is approved is its own. Every other kind keeps that of a call.
#[test]
fn approving_a_command_allows_one_command() {
    let service = "status-api".parse().unwrap();
    let call = Call::Api {
        service,
        method: "GET".to_owned(),
        path: "/v1/status".to_owned(),
        query: String::new(),
        headers: Vec::new(),
        body: Shown::of(b""),
    };
    for (call, once) in [
        (ssh("uptime", Shown::of(b"")), "One command"),
        (call, "One call"),
        (Call::Fetch {}, "One call"),
        (Call::PushRefs {}, "One call"),
    ] {
        let access = stored(&call);
        assert_eq!(extent(&access), once, "{}", summary(&access));
    }
}

#[test]
fn what_is_said_of_a_command_that_is_over_promises_nothing() {
    let access = stored(&ssh("uptime", Shown::of(b"")));
    assert_eq!(answered(&access), "Completed");
    let what = "Revoke stops the command if it has not started yet. Otherwise it only closes its \
                connection: the command can go on running on the target, and what it did stays \
                done.";
    assert_eq!(revoking(&access), Some(what));
    let done = "Revoked. If the command had already started, it may have changed something, and it \
                can go on running on the target.";
    assert_eq!(revoked(&access), Some(done));
    let unknown = "warden does not know what became of this command, or it gave more than 4 MiB of \
                   output: it may have run, and can still be running on the target. Never send it \
                   again: look at the target first";
    assert_eq!(uncertain(&access.action), unknown);
}
