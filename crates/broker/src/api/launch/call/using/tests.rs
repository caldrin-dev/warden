//! What an app is told of an approved call that was not sent, run or signed.

use super::*;

const UNSPENT: [Unspent; 9] = [
    Unspent::NotThisLaunch,
    Unspent::LaunchOver,
    Unspent::NotApproved,
    Unspent::Used,
    Unspent::Ended,
    Unspent::Late,
    Unspent::NotEnrolled,
    Unspent::Changed,
    Unspent::Busy,
];

/// All that an app can be told of a call that is to do `action` while its approval is not spent.
fn told(action: &CallAction) -> String {
    let of_bytes = handed_over(action);
    let refused = UNSPENT.map(|why| not_spent(why, action)).into_iter();
    let refused = refused.chain([not_begun(&Error::Unavailable, action)]);
    let refused = refused.map(|refused| {
        let Refused::Coded(_, _, why) = refused else {
            panic!("a refusal without a code");
        };
        why
    });
    [of_bytes.invalid.to_owned(), of_bytes.busy.to_owned()]
        .into_iter()
        .chain(refused)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Nothing is ever sent of a signature, and a command runs. All else is said in the same words of
/// every kind.
#[test]
fn a_refusal_says_what_was_not_done() {
    let ssh = CallAction::Ssh {
        target: "build-host".parse().unwrap(),
        user: "deploy".parse().unwrap(),
    };
    let sent = told(&CallAction::Fetch {});
    assert_eq!(sent.matches("nothing was sent").count(), 7, "{sent}");
    for (action, done) in [(ssh, "run"), (CallAction::Commit {}, "signed")] {
        let nothing = format!("nothing was {done}");
        assert_eq!(told(&action), sent.replace("nothing was sent", &nothing));
    }
}
