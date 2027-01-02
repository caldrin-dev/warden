//! How many commands run at once, what that leaves to other calls, and what happens to a command that
//! writes more than warden reads.

use std::fs::File;
use std::process::Command;

use futures_util::future::join_all;
use warden_broker::relay::RelayLimits;
use warden_broker::testkit::upstream::Gate;

use super::super::git::limits::every_place_of_each_is_free;
use super::super::git::may_fetch;
use super::super::github::{approved_at_once, approved_for_each, at_github};
use super::*;
use crate::relay::{approved_agent, hold_session, key_target};

/// The most that a command may write to its output and its errors together.
const MOST: usize = 4 * 1024 * 1024;

/// What an app is told whose command would be one too many.
const NO_PLACE: &str = "as many commands of this launcher, or of all, are running as there may be: \
                        this one did not start, and the approval can still be used while it lasts";

/// What it is told while its calls that are sent have all the room for bytes.
const NO_ROOM: &str = "as many calls of this launcher, or of all, are being read or sent as there \
                       may be: nothing was run, and the approval can still be used while it lasts. \
                       Try again in a moment";

/// The operation of `command`, which the owner approved, and its bytes.
async fn approved(
    broker: &TestBroker,
    launch: &TestLaunch,
    user: &str,
    command: &str,
) -> (Id, Vec<u8>) {
    let (asked, bytes) = running(launch, user, command, "");
    (approved_as(broker, launch, &asked).await, bytes)
}

/// As [`approved`], for the commands of several launches at once.
async fn all_approved(
    broker: &TestBroker,
    user: &str,
    commands: &[(&TestLaunch, &str)],
) -> Vec<(Id, Vec<u8>)> {
    let (calls, bytes): (Vec<_>, Vec<_>) = commands
        .iter()
        .map(|(launch, command)| {
            let (asked, bytes) = running(launch, user, command, "");
            ((*launch, asked), bytes)
        })
        .unzip();
    let operations = approved_at_once(broker, &calls).await;
    operations.into_iter().zip(bytes).collect()
}

/// That `launch` finds no place for the command `approved`, because of `why`, and can still use it.
/// The room for its bytes can be taken for a moment still, by a call that just ended.
async fn finds_no_place(
    broker: &TestBroker,
    launch: &TestLaunch,
    (operation, bytes): &(Id, Vec<u8>),
    why: &str,
) {
    let answer = within_hang("the room for its bytes", async {
        loop {
            let answer = hand_over(broker, launch, operation.as_str(), bytes.clone()).await;
            refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
            if answer.json()["error"] != NO_ROOM {
                return answer;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(answer.json()["error"], why);
    let said = told(broker, launch, operation).await;
    assert_eq!(said["status"], "approved", "{said}");
}

/// A command that says that it started, as often as it runs, and ends once all are told to. After
/// that it ends at once.
struct Gated {
    command: String,
    dir: tempfile::TempDir,
    gate: PathBuf,
    /// What reads the gate waits while this is open. So none outlives the test, however that ends.
    closed: Option<File>,
}

impl Gated {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let gate = dir.path().join("gate");
        let made = Command::new("mkfifo").arg(&gate).status().unwrap();
        assert!(made.success());
        // To open one for both does not wait for somebody else.
        let closed = File::options().read(true).write(true).open(&gate).unwrap();
        let started = dir.path().join("started.XXXXXX");
        let command = format!(
            "{{ mktemp {} && cat; }} < {}",
            quoted(&started),
            quoted(&gate)
        );
        Self {
            command,
            dir,
            gate,
            closed: Some(closed),
        }
    }

    /// Once `count` of them started.
    async fn started(&self, count: usize) {
        // The gate is there too.
        let files = || std::fs::read_dir(self.dir.path()).unwrap().count() - 1;
        until("the commands started", || files() >= count).await;
        assert_eq!(files(), count);
    }

    fn end(&mut self) {
        std::fs::remove_file(&self.gate).unwrap();
        std::fs::write(&self.gate, "").unwrap();
        self.closed = None;
    }
}

/// The sessions of agents take places too, so there can be none before an app has its two commands.
#[tokio::test]
async fn a_command_without_a_free_session_keeps_its_approval() {
    let broker = TestBroker::with_sessions(2, TestBroker::with_relay_sessions(1)).await;
    let host = Host::start();
    host.logs_in(&broker, host.here());
    let user = current_user();
    let (launcher, launch) = commander(&broker, &user).await;
    let other_launch = launcher.register(&Id::random()).await;
    let held = Held::named(&host, "held");
    let first = approved(&broker, &launch, &user, &held.command).await;
    let second = approved(&broker, &other_launch, &user, "exit 0").await;

    let meanwhile = async {
        held.started().await;
        let why = "as many SSH sessions are open as warden allows at once: the command did not \
                   start, and the approval can still be used while it lasts";
        finds_no_place(&broker, &other_launch, &second, why).await;
        assert_eq!(logins(&host.sshd.log()), 1);
        held.end();
    };
    let using = hand_over(&broker, &launch, first.0.as_str(), first.1);
    let (answer, ()) = tokio::join!(using, meanwhile);
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    let answer = hand_over(&broker, &other_launch, second.0.as_str(), second.1).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(logins(&host.sshd.log()), 2);
}

/// An app chooses the generation of its launch, so it can be the ID of an agent's relay grant. The
/// sessions of that grant leave the launch its places all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_launch_does_not_share_the_places_of_a_relay_grant() {
    let relay = key_target().await;
    let host = Host::start();
    host.logs_in(&relay.broker, host.here());
    let user = current_user();
    let entries = json!([may_run(&user)]);
    let launcher = TestLauncher::stored(&relay.broker, APP, &entries).await;
    let agent = approved_agent(&relay.broker, "bot").await;
    let mut registration = launcher.registration(&Id::random());
    registration["generation"] = json!(agent.grant_id);
    let launch = launcher.register_as(&registration).await;
    // All that one grant may hold.
    let places = 0..RelayLimits::default().max_sessions_per_grant;
    let _held = join_all(places.map(|_| hold_session(&relay, &agent.key))).await;
    let (operation, bytes) = approved(&relay.broker, &launch, &user, "exit 0").await;
    let answer = hand_over(&relay.broker, &launch, operation.as_str(), bytes).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// Two of one app and four of all apps run at once. None of them holds the room of a call that is
/// handed over, so every app sends as many other calls as ever.
#[tokio::test]
async fn running_commands_leave_every_app_the_room_for_its_other_calls() {
    let (broker, upstream) = TestBroker::with_sessions(3, at_github(100)).await;
    let host = Host::start();
    host.logs_in(&broker, host.here());
    let user = current_user();
    let (app, one) = commander_as("desk-app", &broker, &user, may_fetch()).await;
    let ((other_app, other), (third_app, third)) = tokio::join!(
        commander_as("other-app", &broker, &user, may_fetch()),
        commander_as("third-app", &broker, &user, may_fetch()),
    );
    let (of_app, of_other) = ((&app, &one), (&other_app, &other));
    let of_third_app = (&third_app, &third);
    let by = [of_app, of_app, of_other, of_other, of_app, of_third_app];
    let mut held = Gated::new();
    let (asked, bytes) = running(&one, &user, &held.command, "");
    let operations = approved_for_each(&broker, &by, &asked).await;
    let commands = operations.into_iter().map(|of| (of, bytes.clone()));
    let mut commands: Vec<_> = commands.collect();
    let of_third = commands.pop().unwrap();
    let of_one = commands.pop().unwrap();

    let meanwhile = async {
        held.started(4).await;
        every_place_of_each_is_free(&broker, &upstream, &[of_app, of_third_app]).await;
        tokio::join!(
            finds_no_place(&broker, &one, &of_one, NO_PLACE),
            finds_no_place(&broker, &third, &of_third, NO_PLACE),
        );
        held.end();
    };
    let using = by
        .into_iter()
        .zip(commands)
        .map(async |((_, launch), (operation, bytes))| {
            hand_over(&broker, launch, operation.as_str(), bytes).await
        });
    let (answers, ()) = tokio::join!(join_all(using), meanwhile);
    for answer in answers {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
    for (launch, (operation, bytes)) in [(&one, of_one), (&third, of_third)] {
        let answer = hand_over(&broker, launch, operation.as_str(), bytes).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
}

/// One that ends and one that the owner cuts each leave one place.
#[tokio::test]
async fn a_command_gives_its_place_back_once() {
    let _sooner = warden_broker::testkit::look_at_calls_every(50);
    let broker = TestBroker::with_sessions(2, TestBroker::new()).await;
    let host = Host::start();
    host.logs_in(&broker, host.here());
    let user = current_user();
    let (_launcher, launch) = commander(&broker, &user).await;
    let held = ["a", "b", "c", "d"].map(|name| Held::named(&host, name));
    let of_held = held.iter().map(|held| held.command.as_str());
    let asked: Vec<_> = of_held
        .chain(["exit 0"])
        .map(|command| (&launch, command))
        .collect();
    let mut commands = all_approved(&broker, &user, &asked).await;
    let one_more = commands.pop().unwrap();
    let is_full = || finds_no_place(&broker, &launch, &one_more, NO_PLACE);
    let answered = [(); 4].map(|()| Gate::new());
    let run = async |nth: usize| {
        let (operation, bytes) = &commands[nth];
        let answer = hand_over(&broker, &launch, operation.as_str(), bytes.clone()).await;
        answered[nth].open();
        answer
    };

    let meanwhile = async {
        tokio::join!(held[0].started(), held[1].started());
        is_full().await;
        held[0].end();
        within_hang("the first command to end", answered[0].opened()).await;
        let after_cut = async {
            held[2].started().await;
            is_full().await;
            owner_revokes(&broker, &launch, &commands[1].0).await;
            within_hang("the second command to be cut", answered[1].opened()).await;
            let last = async {
                held[3].started().await;
                is_full().await;
                held[2].end();
                held[3].end();
            };
            tokio::join!(run(3), last).0
        };
        tokio::join!(run(2), after_cut)
    };
    let (first, second, (third, fourth)) = tokio::join!(run(0), run(1), meanwhile);
    refused(&second, StatusCode::BAD_GATEWAY, "uncertain");
    for answer in [first, third, fourth] {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
}

/// The app is not given a part of the output as if it were all of it. The last command writes
/// without end, so it is over only because the broker closed its connection. They run at once, and
/// an app has two places.
#[tokio::test]
async fn a_command_that_says_too_much_is_uncertain() {
    let broker = TestBroker::with_sessions(3, TestBroker::new()).await;
    let (host, user) = (Host::start(), current_user());
    let (_, launch) = commander(&broker, &user).await;
    let (_, other) = commander_as("other-app", &broker, &user, may(&["issues:write"])).await;
    let between = Between::before(&host).await;
    host.logs_in(&broker, host.at(between.port()));
    let whole = format!("head -c {MOST} /dev/zero");
    let one_more = format!("head -c {MOST} /dev/zero; printf x >&2");
    let rows = [
        (&launch, whole.as_str(), true),
        (&launch, one_more.as_str(), false),
        (&other, "exec yes", false),
    ];
    let asked = rows.map(|(launch, command, _)| (launch, command));
    let commands = all_approved(&broker, &user, &asked).await;
    let using = rows
        .iter()
        .zip(&commands)
        .map(async |((launch, ..), (operation, bytes))| {
            hand_over(&broker, launch, operation.as_str(), bytes.clone()).await
        });
    let passes = async {
        let mut passing = Vec::new();
        for _ in rows {
            passing.push(between.pass(between.connected().await).await);
        }
        join_all(passing.into_iter().map(closed)).await;
    };
    let (answers, ()) = tokio::join!(join_all(using), passes);
    for (((_, command, whole), (operation, _)), answer) in rows.iter().zip(&commands).zip(answers) {
        if *whole {
            assert_eq!(answer.status, StatusCode::OK, "{command}");
            let said = answer.json()["stdout_b64"].as_str().unwrap().to_owned();
            assert_eq!(STANDARD.decode(said).unwrap().len(), MOST);
            continue;
        }
        assert!(answer.body.len() < 1024, "{command}: a part was passed on");
        refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
        let why = answer.json()["error"].as_str().unwrap().to_owned();
        assert!(
            why.contains("it gave more than 4 MiB of output"),
            "{command}: {why}"
        );
        let left = ("consumed".to_owned(), None);
        assert_eq!(kept_of(&broker, operation).await, left, "{command}");
    }
}
