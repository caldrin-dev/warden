//! What happens to a command when no more sessions may be open, and to one that writes more than
//! warden reads.

use std::process::Command;

use super::*;

/// The most that a command may write to its output and its errors together.
const MOST: usize = 4 * 1024 * 1024;

/// The owner need not be asked again because other commands are running.
#[tokio::test]
async fn a_command_without_a_free_session_keeps_its_approval() {
    let broker = TestBroker::with_relay_sessions(1).await;
    let host = Host::start();
    host.logs_in(&broker, host.here());
    let user = current_user();
    let (launcher, launch) = commander(&broker, &user).await;
    let other_launch = launcher.register(&Id::random()).await;

    // It says that it started, and ends once somebody opened the pipe and closed it.
    let end = host.dir.path().join("end");
    let made = Command::new("mkfifo").arg(&end).status().unwrap();
    assert!(made.success());
    let held = format!(
        "printf ready > {} && cat {}",
        quoted(&host.marker()),
        quoted(&end)
    );
    let (asked, held) = running(&launch, &user, &held, "");
    let first = approved_as(&broker, &launch, &asked).await;
    let (asked, bytes) = running(&other_launch, &user, "exit 0", "");
    let second = approved_as(&broker, &other_launch, &asked).await;
    let runs_second = || hand_over(&broker, &other_launch, second.as_str(), bytes.clone());

    let meanwhile = async {
        until("the first command started", || host.marker().is_file()).await;
        let answer = runs_second().await;
        refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
        let why = answer.json()["error"].as_str().unwrap().to_owned();
        assert!(why.contains("the approval can still be used"), "{why}");
        let said = told(&broker, &other_launch, &second).await;
        assert_eq!(said["status"], "approved", "{said}");
        assert_eq!(logins(&host.sshd.log()), 1);
        let ended = within_hang("the first command to end", tokio::fs::write(&end, ""));
        ended.await.unwrap();
    };
    let using = hand_over(&broker, &launch, first.as_str(), held);
    let (answer, ()) = tokio::join!(using, meanwhile);
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    let answer = runs_second().await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(logins(&host.sshd.log()), 2);
}

/// The app is not given a part of the output as if it were all of it. The last command writes
/// without end, so it is over only because the broker closed its connection.
#[tokio::test]
async fn a_command_that_says_too_much_is_uncertain() {
    for (command, whole) in [
        (format!("head -c {MOST} /dev/zero"), true),
        (format!("head -c {MOST} /dev/zero; printf x >&2"), false),
        ("exec yes".to_owned(), false),
    ] {
        let broker = TestBroker::new().await;
        let host = Host::start();
        let between = Between::before(&host).await;
        host.logs_in(&broker, host.at(between.port()));
        let user = current_user();
        let (_launcher, launch) = commander(&broker, &user).await;
        let (asked, bytes) = running(&launch, &user, &command, "");
        let operation = approved_as(&broker, &launch, &asked).await;
        let passes = async {
            closed(between.pass(between.connected().await).await).await;
        };
        let using = hand_over(&broker, &launch, operation.as_str(), bytes);
        let (answer, ()) = tokio::join!(using, passes);
        if whole {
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
        assert_eq!(kept(&broker).await, left, "{command}");
    }
}
