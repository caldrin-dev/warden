//! The calls of trusted apps that are held, in rooms apart from that of the agents' calls: neither
//! can use up the place of the other.

use std::fmt;
use std::sync::{Mutex, PoisonError};

use tokio::sync::OwnedSemaphorePermit;
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::{Call, CallAccess};
use warden_broker_proto::operation::{Operation, Principal};

use super::Room;
use crate::notify::Doorbell;

/// Calls of one app that can be held at once.
pub(crate) const APP_COUNT: usize = 128;

/// Bytes of them, as the owner is shown them.
pub(super) const APP_BYTES: usize = 8 * 1024 * 1024;

/// Room for one call, of its app's.
pub(crate) struct AppCapacity {
    _app: [OwnedSemaphorePermit; 2],
}

/// The room of one app.
pub(super) struct AppRoom(Room);

impl Default for AppRoom {
    fn default() -> Self {
        Self(Room::new(APP_COUNT, APP_BYTES))
    }
}

impl AppRoom {
    pub(super) fn take(&self, bytes: u32) -> Option<AppCapacity> {
        Some(AppCapacity {
            _app: self.0.take(bytes)?,
        })
    }
}

/// One call that a trusted app asks for, as the owner is to be shown it. The broker does not have
/// the bytes that make it: the app keeps them, and hands them over once the call is approved.
pub struct AppCall {
    /// The latest its request can wait for the owner.
    pub(crate) waits_until: i64,
    pub(crate) op: Operation,
    call: Call,
    /// The address of the service that it goes to. `op` is bound to the policy that it was read of.
    address: Option<String>,
    /// For whom warden signs commits, if it is a signature on one and warden knows that.
    signer: Option<String>,
    /// What rings the owner for it, if no approval screen shows it. `None` once the broker rang, which
    /// it can also have done when it stored the request.
    bell: Mutex<Option<Doorbell>>,
    _capacity: AppCapacity,
}

/// Shows nothing of the call: it can hold secrets.
impl fmt::Debug for AppCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppCall")
            .field("digest", &self.op.digest())
            .finish_non_exhaustive()
    }
}

impl AppCall {
    /// All that a person is shown of it.
    pub(crate) const fn call(&self) -> &Call {
        &self.call
    }

    /// Where warden sends it, if it goes to a service. The launcher does not say this.
    pub(crate) fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    /// The name and the email address for whom warden signs commits, if it is a signature on one.
    /// The launcher does not say this either.
    pub(crate) fn signer(&self) -> Option<&str> {
        self.signer.as_deref()
    }

    pub(crate) const fn new(
        op: Operation,
        call: Call,
        address: Option<String>,
        signer: Option<String>,
        waits_until: i64,
        capacity: AppCapacity,
    ) -> Self {
        Self {
            waits_until,
            op,
            call,
            address,
            signer,
            bell: Mutex::new(None),
            _capacity: capacity,
        }
    }

    /// Keep `bell` to ring later.
    pub(crate) fn ring_later(&self, bell: Doorbell) {
        *self.bell.lock().unwrap_or_else(PoisonError::into_inner) = Some(bell);
    }

    /// What [`AppCall::ring_later`] kept. Only the first who asks gets it, so that it rings once.
    pub(crate) fn take_bell(&self) -> Option<Doorbell> {
        let mut bell = self.bell.lock().unwrap_or_else(PoisonError::into_inner);
        bell.take()
    }

    /// Whether `access` is what the request of exactly this call stores, so that what the owner is
    /// shown is what the operation commits to.
    pub(crate) fn is_stored_as(&self, access: &CallAccess) -> bool {
        let scope = self.op.scope();
        access.digest == *self.op.request()
            && self.is_of(&Principal::Launcher(access.app.clone()), &access.generation)
            && access.commitment(&self.call).ok() == scope.call
    }

    /// Whether it belongs to `who`'s launch `generation`.
    pub(super) fn is_of(&self, who: &Principal, generation: &Id) -> bool {
        let scope = self.op.scope();
        scope.principal == *who && scope.generation == *generation
    }
}

#[cfg(test)]
mod tests {
    use warden_broker_proto::launch::call::Shown;
    use warden_broker_proto::operation::{Digest, Scope};
    use warden_broker_proto::signing::Audience;

    use super::super::{COUNT, Reviews};
    use super::*;

    const NOW: i64 = 1_800_000_000;

    /// A call of `app`, for its launch `generation`, and what its request stores.
    fn asked(reviews: &Reviews, app: &Id, generation: &Id) -> (AppCall, CallAccess) {
        let call = Call::Github {
            method: "GET".to_owned(),
            path: "/repos/example/service".to_owned(),
            query: String::new(),
            right: "metadata:read".to_owned(),
            body: Shown::of(b""),
        };
        let access = CallAccess {
            app: app.clone(),
            project: Id::random(),
            project_label: "service".parse().unwrap(),
            repository: "example/service".parse().unwrap(),
            repository_id: Some(1),
            session: Id::random(),
            generation: generation.clone(),
            action: call.action(),
            digest: Digest::of(Id::random().as_str().as_bytes()),
        };
        let scope = Scope {
            audience: Audience::random(),
            principal: Principal::Launcher(app.clone()),
            session: access.session.clone(),
            generation: generation.clone(),
            project: access.project.clone(),
            repository: access.repository.clone(),
            target: None,
            provider: None,
            call: Some(access.commitment(&call).unwrap()),
            destination: Digest::of(b"destination"),
            authority: Digest::of(b"authority"),
            deployment: None,
            output: Digest::of(b"output"),
            operation: Id::random(),
            nonce: Id::random(),
            issued: NOW,
            dispatch_before: NOW + 60,
            end_before: NOW + 60,
        };
        let op = Operation::bind_bytes(&scope, &access.digest, NOW).unwrap();
        let capacity = reviews.reserve_app(app, NOW, 1).unwrap();
        (
            AppCall::new(op, call, None, None, NOW + 30, capacity),
            access,
        )
    }

    /// Room for calls of `app` with `size` bytes, until there is none.
    fn fill(reviews: &Reviews, app: &Id, size: usize) -> Vec<AppCapacity> {
        std::iter::from_fn(|| reviews.reserve_app(app, NOW, size)).collect()
    }

    #[test]
    fn one_app_cannot_use_up_the_room_of_another() {
        for (size, fit) in [(1, APP_COUNT), (APP_BYTES / 4, 4)] {
            let reviews = Reviews::default();
            let (greedy, other) = (Id::random(), Id::random());
            let mut held = fill(&reviews, &greedy, size);
            assert_eq!(held.len(), fit, "{size}");
            assert!(reviews.reserve_app(&other, NOW, size).is_some(), "{size}");
            held.pop();
            assert!(reviews.reserve_app(&greedy, NOW, size).is_some(), "{size}");
        }
        assert!(
            Reviews::default()
                .reserve_app(&Id::random(), NOW, APP_BYTES + 1)
                .is_none()
        );
    }

    #[test]
    fn apps_and_agents_do_not_share_their_room() {
        let reviews = Reviews::default();
        let apps: Vec<_> = (0..3)
            .map(|_| fill(&reviews, &Id::random(), APP_BYTES / 4))
            .collect();
        let agents: Vec<_> = (0..COUNT)
            .map(|i| reviews.reserve(&format!("agent-{i}").parse().unwrap(), NOW, 1))
            .collect();
        assert!(agents.iter().all(Result::is_ok));
        assert!(
            reviews
                .reserve(&"late-agent".parse().unwrap(), NOW, 1)
                .is_err()
        );
        assert!(reviews.reserve_app(&Id::random(), NOW, 1).is_some());
        drop(apps);
    }

    #[test]
    fn a_held_call_gives_its_room_back_when_it_ends() {
        let reviews = Reviews::default();
        let (app, generation) = (Id::random(), Id::random());
        let request = Id::random();
        let (call, access) = asked(&reviews, &app, &generation);
        reviews.insert_app(&request, call).unwrap();
        let rest = fill(&reviews, &app, 1);
        assert_eq!(rest.len(), APP_COUNT - 1);
        // It is no call of an agent, so whatever approves those does not find it.
        assert!(reviews.get(&request).is_none());
        assert!(reviews.app_call(&request).unwrap().is_stored_as(&access));

        reviews.expire(NOW + 59);
        assert!(reviews.reserve_app(&app, NOW + 59, 1).is_none());
        assert!(reviews.reserve_app(&app, NOW + 60, 1).is_some());
        assert!(reviews.app_call(&request).is_none());
    }

    #[test]
    fn the_end_of_a_launch_forgets_its_calls_and_no_others() {
        let reviews = Reviews::default();
        let (app, other_app) = (Id::random(), Id::random());
        let (generation, other) = (Id::random(), Id::random());
        let requests: Vec<_> = [
            (&app, &generation),
            (&app, &other),
            // Another app can choose the same ID for a launch.
            (&other_app, &generation),
        ]
        .into_iter()
        .map(|(app, generation)| {
            let request = Id::random();
            let (call, _) = asked(&reviews, app, generation);
            reviews.insert_app(&request, call).unwrap();
            request
        })
        .collect();
        assert_eq!(reviews.app_launches().len(), 3);
        reviews.end_launch(&Principal::Launcher(app), &generation);
        let held = requests.iter().map(|id| reviews.app_call(id).is_some());
        assert_eq!(held.collect::<Vec<_>>(), [false, true, true]);
    }

    #[test]
    fn a_call_is_not_stored_as_another() {
        let reviews = Reviews::default();
        let (call, access) = asked(&reviews, &Id::random(), &Id::random());
        assert!(call.is_stored_as(&access));
        let changes: [fn(&mut CallAccess); 5] = [
            |access| access.app = Id::random(),
            |access| access.generation = Id::random(),
            |access| access.repository_id = Some(2),
            |access| access.project_label = "other".parse().unwrap(),
            |access| access.digest = Digest::of(b"other bytes"),
        ];
        for (i, change) in changes.into_iter().enumerate() {
            let mut differs = access.clone();
            change(&mut differs);
            assert!(!call.is_stored_as(&differs), "change {i}");
        }
    }
}
