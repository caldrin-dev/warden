//! A command that is ended while it runs. The broker closes its connection, and nobody is told that
//! the command did all that it was to do, or that it did nothing.

use warden_broker_proto::launch::LIVE_SECS;

use super::super::endings::{Cause, Kind, each_holds, happen, is_left_sent};
use super::super::github::approver::approved_call_on;
use super::super::launches::LEASE;
use super::*;

/// What ends the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Ended(Cause),
    /// The 5 minutes of the approval.
    TimeOver,
    AppGone,
}

const CUTS: [Cut; 11] = [
    Cut::Ended(Cause::LaunchLapsed),
    Cut::Ended(Cause::Revoked),
    Cut::Ended(Cause::AppRemoved),
    Cut::Ended(Cause::AppRemovedByCommand),
    Cut::Ended(Cause::RoleRemoved),
    Cut::Ended(Cause::Withdrawn),
    Cut::Ended(Cause::DeviceRemoved),
    Cut::Ended(Cause::DeviceRemovedByCommand),
    Cut::Ended(Cause::PasskeyRemoved),
    Cut::TimeOver,
    Cut::AppGone,
];

impl Cut {
    /// The cause that leaves of a call that is being sent what this leaves.
    const fn leaves_as(self) -> Cause {
        match self {
            Self::Ended(cause) => cause,
            // The approval is spent, and nothing that a use looks at before that is over.
            Self::TimeOver | Self::AppGone => Cause::PasskeyRemoved,
        }
    }
}

#[tokio::test]
async fn a_closed_launch_cuts_a_running_command() {
    is_cut(Cut::Ended(Cause::LaunchClosed)).await;
}

#[tokio::test]
async fn a_command_cut_in_the_middle_is_uncertain() {
    let cells = CUTS.map(|cut| (format!("{cut:?}"), Box::pin(is_cut(cut))));
    each_holds(cells.into()).await;
}

async fn is_cut(cut: Cut) {
    let broker = TestBroker::new().await;
    let host = Host::start();
    let between = Between::before(&host).await;
    host.logs_in(&broker, host.at(between.port()));
    let user = current_user();
    let (launcher, launch) = commander(&broker, &user).await;
    let kind = match cut {
        Cut::Ended(Cause::DeviceRemoved | Cause::DeviceRemovedByCommand) => "a device",
        _ => "a passkey",
    };
    if cut == Cut::Ended(Cause::LaunchLapsed) {
        // So that the approval outlives the lease.
        broker.clock.advance(LEASE - 1);
    }
    let (asked, bytes) = running(&launch, &user, &host.long_command(), "");
    let (operation, approver) = approved_call_on(kind, &broker, &launch, &asked).await;
    let named = (&launch, &operation);
    let started = async {
        let passing = between.pass(between.connected().await).await;
        until("the command started", || host.marker().is_file()).await;
        passing
    };
    let using = hand_over(&broker, &launch, operation.as_str(), bytes);
    let passing = if cut == Cut::AppGone {
        tokio::select! {
            answer = using => panic!("answered: {}", answer.body),
            passing = started => passing,
        }
    } else {
        let change = async {
            let passing = started.await;
            match cut {
                Cut::Ended(cause) => {
                    happen(cause, &launcher, &broker, named, Some(approver)).await;
                }
                Cut::TimeOver => broker.clock.advance(LIVE_SECS),
                Cut::AppGone => {}
            }
            passing
        };
        let (answer, passing) = tokio::join!(using, change);
        refused(&answer, StatusCode::BAD_GATEWAY, "uncertain");
        passing
    };
    // The host keeps the connection for as long as the command runs, so the broker closed it.
    closed(passing).await;

    is_left_sent(Kind::Ssh, &broker, named, cut.leaves_as()).await;
    assert_eq!(kept(&broker).await, ("consumed".to_owned(), None));
    assert_eq!(logins(&host.sshd.log()), 1);
    let entries = broker.audit_events("proxy_operation").await;
    let has = |what: &str| entries.iter().any(|entry| entry["outcome"] == what);
    assert!(has("consumed") && !has("completed"), "{entries:?}");
}
