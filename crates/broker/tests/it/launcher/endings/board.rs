//! Many calls on one broker, each of an app of its own, and something that ends each of them.

use futures_util::future::join_all;
use warden_broker::approval::passkeys;
use warden_broker::testkit::{CopiedApprover, CopiedCall, HeldCall, Places};

use super::super::github::approver::approved_by_phone;
use super::*;

/// Calls of one app that the broker holds at once.
const HELD: usize = 128;

/// Calls of all apps that the broker sends at once.
pub(in crate::launcher) const SENT_AT_ONCE: usize = 8;

/// What each ends with one sweep or one step of the clock, whatever the number of its calls.
const AT_ONCE: [Cause; 3] = [
    Cause::AppRemovedByCommand,
    Cause::LaunchLapsed,
    Cause::RoleOver,
];

/// A call and its app, which has no other.
pub(in crate::launcher) struct Cell<'a> {
    pub(in crate::launcher) launcher: TestLauncher<'a>,
    /// What approved it, if that is to be removed.
    pub(in crate::launcher) approver: Option<Approver>,
    pub(in crate::launcher) asked: Asked,
}

/// A call, which outlives its broker.
pub(in crate::launcher) struct Asked {
    /// The name of its app.
    pub(in crate::launcher) app: String,
    pub(in crate::launcher) app_id: Id,
    pub(in crate::launcher) launch: TestLaunch,
    pub(in crate::launcher) operation: Id,
    pub(in crate::launcher) request: Id,
}

impl Asked {
    pub(in crate::launcher) const fn named(&self) -> (&TestLaunch, &Id) {
        (&self.launch, &self.operation)
    }
}

/// A call for each of `wanted`, as `asked` by `launcher` for its `launch`: where it is, but for being
/// sent, and what is to end it, if that is a [`Cause`]. That one asks and is approved by the routes.
/// It stays as it is, and the others are copies of it. Those whose approver device is to be removed
/// are copies of one more, which a phone approved by the routes.
pub(in crate::launcher) async fn placed<'a>(
    broker: &'a TestBroker,
    (launcher, launch): (&TestLauncher<'a>, &TestLaunch),
    asked: &CreateCall,
    wanted: &[(State, Option<Cause>)],
) -> (Vec<Cell<'a>>, Id) {
    let _t = warden_broker::testkit::timed("PLACED");
    let by_phone = if wanted.iter().any(|(_, cause)| is_device(*cause)) {
        // The ledger takes each nonce once.
        let mut another = asked.clone();
        another.nonce = Id::random();
        let (_, held, phone) = approved_by_phone(broker, &launcher.app, launch, &another).await;
        Some((held, phone))
    } else {
        None
    };
    let phone = by_phone.as_ref().map(|(_, phone)| phone);
    let approvers = approvers(broker, phone, wanted).await;

    let (original, link) = wait_for_owner(broker, launch, asked).await;
    let held = waiting_call(broker, &original).await;

    let causes = wanted.iter().map(|(_, cause)| *cause);
    let (launchers, begun) = apps(broker, (launcher, launch), causes).await;

    let duplicate = async |held: &HeldCall, of: Vec<usize>| {
        let copied = |at: &usize| CopiedCall {
            launcher: &launchers[*at],
            launch: &begun[*at],
            approver: approvers[*at].as_ref().map(copied_as),
        };
        let copied: Vec<_> = of.iter().map(copied).collect();
        let calls = broker.copies_of_call(held, &copied).await;
        of.into_iter().zip(calls).collect::<Vec<_>>()
    };
    let (waiting, approved): (Vec<_>, Vec<_>) =
        (0..wanted.len()).partition(|at| wanted[*at].0 == State::Waiting);
    let (on_phone, approved): (Vec<_>, Vec<_>) = approved
        .into_iter()
        .partition(|at| is_device(wanted[*at].1));
    let mut made = duplicate(&held, waiting).await;
    approve(broker, &link).await;
    made.extend(duplicate(&held, approved).await);
    if let Some((held, _)) = &by_phone {
        made.extend(duplicate(held, on_phone).await);
    }
    made.sort_by_key(|(at, _)| *at);

    let mut cells = Vec::new();
    let all = launchers.into_iter().zip(begun).zip(approvers);
    for (((launcher, launch), approver), (_, call)) in all.zip(made) {
        cells.push(Cell {
            asked: Asked {
                app: launcher.name().to_string(),
                app_id: launcher.id().await,
                launch,
                operation: call.operation,
                request: call.request,
            },
            launcher,
            approver,
        });
    }
    (cells, original)
}

/// For each of `causes`, an app that may do what `launcher` may, and a launch of it as `launch` is.
pub(in crate::launcher) async fn apps<'a>(
    broker: &TestBroker,
    (launcher, launch): (&TestLauncher<'a>, &TestLaunch),
    causes: impl Iterator<Item = Option<Cause>>,
) -> (Vec<TestLauncher<'a>>, Vec<TestLaunch>) {
    let _t = warden_broker::testkit::timed("L_APPS");
    let causes: Vec<_> = causes.collect();
    let names: Vec<_> = (0..causes.len()).map(|at| format!("cell-{at}")).collect();
    let launchers = launcher.copies(&names).await;
    let soon = broker.clock.now() + 1;
    let leases = launchers.iter().zip(causes).map(|(app, cause)| {
        let is_lapsing = cause == Some(Cause::LaunchLapsed);
        // So that what is approved outlives the lease.
        (app, if is_lapsing { soon } else { launch.end_before })
    });
    let leases: Vec<_> = leases.collect();
    let begun = launcher.copies_of_launch(launch, &leases).await;
    (launchers, begun)
}

const fn copied_as(approver: &Approver) -> CopiedApprover<'_> {
    match approver {
        Approver::Device(id) => CopiedApprover::Device(id),
        Approver::Passkey(id) => CopiedApprover::Passkey(id.as_str()),
    }
}

/// Whether `cause` removes the device that approved the call.
const fn is_device(cause: Option<Cause>) -> bool {
    matches!(
        cause,
        Some(Cause::DeviceRemoved | Cause::DeviceRemovedByCommand)
    )
}

/// For each of `wanted` whose cause removes what approved the call, a device or a passkey of its own.
/// The devices are copies of `phone`.
async fn approvers(
    broker: &TestBroker,
    phone: Option<&Id>,
    wanted: &[(State, Option<Cause>)],
) -> Vec<Option<Approver>> {
    let _t = warden_broker::testkit::timed("L_APPROVERS");
    let count = |is: &dyn Fn(Option<Cause>) -> bool| wanted.iter().filter(|w| is(w.1)).count();
    let devices = match phone {
        Some(phone) => broker.copies_of_device(phone, count(&is_device)).await,
        None => Vec::new(),
    };
    let is_passkey = |cause: Option<Cause>| cause == Some(Cause::PasskeyRemoved);
    let enrolled = passkeys::list(&broker.state().pool).await.unwrap();
    let passkeys = broker
        .copies_of_passkey(&enrolled[0].id, count(&is_passkey))
        .await;
    let (mut devices, mut passkeys) = (devices.into_iter(), passkeys.into_iter());
    let of = wanted.iter().map(|(_, cause)| match cause {
        cause if is_device(*cause) => devices.next().map(Approver::Device),
        cause if is_passkey(*cause) => passkeys.next().map(Approver::Passkey),
        _ => None,
    });
    of.collect()
}

/// Have what is to end each of `cells` happen to it. Returns who can ask after that, in their order.
pub(in crate::launcher) async fn happen_to(
    broker: &TestBroker,
    cells: &[(Cause, &Cell<'_>)],
) -> Vec<Next> {
    let _t = warden_broker::testkit::timed("HAPPEN_TO");
    let alone = cells.iter().enumerate();
    let alone = alone.filter(|(_, (cause, _))| !AT_ONCE.contains(cause));
    let alone = alone.map(|(at, (cause, cell))| async move {
        let approver = cell.approver.as_ref();
        let named = cell.asked.named();
        let next = happen(*cause, &cell.launcher, broker, named, approver);
        let next = tried(&format!("{cause:?}"), next).await;
        next.map(|next| (at, next))
    });
    let mut nexts = all_or_why(join_all(alone).await);
    // The next sweep would also forget a call that one of these ended and left behind.
    let held = broker.apps_with_held_calls();
    for (cause, cell) in cells {
        let lets_go = !AT_ONCE.contains(cause) && *cause != Cause::Withdrawn;
        let is_held = held.contains(&cell.asked.app_id);
        assert!(!lets_go || !is_held, "still held after {cause:?}");
    }
    for cause in AT_ONCE {
        let of = cells.iter().enumerate();
        let of: Vec<_> = of.filter(|(_, (by, _))| *by == cause).collect();
        if !of.is_empty() {
            let launchers: Vec<_> = of.iter().map(|(_, (_, cell))| &cell.launcher).collect();
            let of = of.into_iter().map(|(at, _)| at);
            let happened = happen_at_once(cause, broker, &launchers);
            let happened = tried(&format!("{cause:?}"), happened).await;
            nexts.extend(of.zip(happened.unwrap_or_else(|why| panic!("{why}"))));
        }
    }
    nexts.sort_by_key(|(at, _)| *at);
    nexts.into_iter().map(|(_, next)| next).collect()
}

/// What each of `tried` gave, unless one failed: then all that failed say why.
#[track_caller]
fn all_or_why<T>(tried: Vec<Result<T, String>>) -> Vec<T> {
    let (mut given, mut failed) = (Vec::new(), Vec::new());
    for one in tried {
        match one {
            Ok(one) => given.push(one),
            Err(why) => failed.push(why),
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    given
}

/// Have `cause`, one of [`AT_ONCE`], happen to the apps of `launchers` and to no others. Each has one
/// launch. Returns who can ask after that, in their order.
pub(super) async fn happen_at_once(
    cause: Cause,
    broker: &TestBroker,
    launchers: &[&TestLauncher<'_>],
) -> Vec<Next> {
    let _t = warden_broker::testkit::timed("HAPPEN_AT_ONCE");
    let refused_as = match cause {
        Cause::AppRemovedByCommand => {
            for launcher in launchers {
                let (pool, now) = (&broker.state().pool, broker.clock.now());
                let removed = remove_app(pool, launcher.name(), None, now).await;
                assert!(removed.is_ok());
            }
            // The command ended the launches, so the sweep only forgets the calls.
            assert_eq!(sweep(broker).await, 0);
            StatusCode::UNAUTHORIZED
        }
        Cause::LaunchLapsed => {
            broker.clock.advance(1);
            broker.state().requests.sweep_expired().await.unwrap();
            assert_eq!(sweep(broker).await, launchers.len());
            let again = launchers.iter().map(|app| async {
                let session = Id::random();
                Next::Another(app.register(&session).await)
            });
            return join_all(again).await;
        }
        Cause::RoleOver => {
            let apps = join_all(launchers.iter().map(|app| app.id())).await;
            let apps: Vec<_> = apps.iter().map(Id::as_str).collect();
            sqlx::query(
                "UPDATE trusted_app_roles SET ends_at = $1
                 WHERE role = 'launcher' AND app_id = ANY($2)",
            )
            .bind(broker.clock.now() + 1)
            .bind(apps)
            .execute(broker.operator())
            .await
            .unwrap();
            broker.clock.advance(1);
            assert_eq!(sweep(broker).await, launchers.len());
            StatusCode::FORBIDDEN
        }
        _ => unreachable!("{cause:?} happens to one app"),
    };
    let nothing = launchers
        .iter()
        .map(|app| registers_nothing(app, refused_as));
    join_all(nothing).await
}

/// `cells` in groups of as many as `at_once`, and those that are last all in the last one: a step of the
/// clock ends calls wherever they are, and a call that its app left can have its place for a moment
/// still.
pub(in crate::launcher) fn in_waves<T>(
    mut cells: Vec<T>,
    at_once: usize,
    is_last: impl Fn(&T) -> bool,
) -> Vec<Vec<T>> {
    cells.sort_by_key(|cell| is_last(cell));
    let mut waves = Vec::new();
    while !cells.is_empty() {
        waves.push(cells.split_off(cells.len().saturating_sub(at_once)));
    }
    waves.reverse();
    let first = waves.split_last().map_or(&[][..], |(_, first)| first);
    assert!(!first.iter().flatten().any(is_last), "too many are last");
    waves
}

/// That the audit log has the use of each of `operations`, which has a name, and that none of them
/// was completed.
pub(in crate::launcher) async fn none_is_completed<'a>(
    broker: &TestBroker,
    operations: impl IntoIterator<Item = (String, &'a Id)>,
) {
    let _t = warden_broker::testkit::timed("AUDIT");
    let entries = broker.audit_events("proxy_operation").await;
    let looked_at = operations.into_iter().map(|(name, operation)| {
        let named = json!(operation);
        let of = entries.iter().filter(|entry| entry["operation"] == named);
        let of: Vec<_> = of.map(|entry| &entry["outcome"]).collect();
        let has = |what: &str| of.iter().any(|outcome| *outcome == what);
        let is_uncertain = has("consumed") && !has("completed");
        is_uncertain
            .then_some(())
            .ok_or_else(|| format!("{name}: {of:?}"))
    });
    all_or_why(looked_at.collect());
}

/// That what the broker holds of `asked` is what one call that waits takes, or nothing unless
/// `is_waiting`, and that as many calls as that leaves can wait for the owner by the launch that can
/// ask now: what ended took no place with it, and gave back no more than its own.
pub(in crate::launcher) async fn has_its_places(
    broker: &TestBroker,
    asked: &Asked,
    is_waiting: bool,
    next: &Next,
) {
    // One that still waits keeps its room, as the owner can be asked about it.
    let holds = broker.apps_with_held_calls().contains(&asked.app_id);
    assert_eq!(holds, is_waiting);
    let generation = match next {
        Next::TheSame => &asked.launch.generation,
        Next::Another(launch) => &launch.generation,
        Next::Nobody => return,
    };
    let taken = usize::from(is_waiting);
    let left = Places {
        waiting: WAITING - taken,
        held: HELD - taken,
    };
    assert_eq!(broker.places_left(&asked.app_id, generation).await, left);
}
