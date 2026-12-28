//! How long a challenge lasts, how many there can be, and who can use it.

use warden_broker_proto::approver::{DecidedWindow, DecisionScope, DeviceKey};
use warden_broker_proto::{Fingerprint, Id, Window};

use super::super::device_key::CheckedDeviceKey;
use super::super::store::ApproverDevice;
use super::super::tests::SIGNER;
use super::{ApproverError, Begun, Challenges, Chosen, MAX_CHALLENGES, MAX_PER_DEVICE};
use crate::requests::LinkHash;

const START: i64 = 1_800_000_000;

fn random() -> [u8; 32] {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn chosen(device: &Id, app: &Id) -> Chosen {
    let wire: DeviceKey = SIGNER.parse().unwrap();
    Chosen {
        device: ApproverDevice {
            id: device.clone(),
            key: CheckedDeviceKey::try_from(wire).unwrap(),
            app_id: app.clone(),
            created_at: START,
        },
        app: app.clone(),
        request: Id::random(),
        fingerprint: Fingerprint::try_from("0123-4567-89ab".to_owned()).unwrap(),
        destination: random(),
        asked: Window::H1,
        request_expires_at: START + 600,
        window: DecidedWindow::For(Window::M15),
        scope: DecisionScope::Once,
        display_sha256: random(),
    }
}

fn begin(challenges: &Challenges, device: &Id, app: &Id, now: i64) -> Begun {
    challenges.begin(chosen(device, app), now).unwrap()
}

fn refusal<T>(result: Result<T, ApproverError>) -> Option<ApproverError> {
    result.err()
}

#[test]
fn a_challenge_is_usable_for_120_seconds() {
    let challenges = Challenges::default();
    let (device, app) = (Id::random(), Id::random());
    let first = begin(&challenges, &device, &app, START);
    let second = begin(&challenges, &device, &app, START);
    assert_eq!(first.expires_at, START + 120);
    assert!(challenges.take(&first.id, &app, START + 119).is_ok());
    let over = challenges.take(&second.id, &app, START + 120);
    assert_eq!(refusal(over), Some(ApproverError::NotFound));
}

#[test]
fn a_challenge_serves_once_and_gives_what_was_chosen() {
    let challenges = Challenges::default();
    let (device, app) = (Id::random(), Id::random());
    let asked = chosen(&device, &app);
    let (request, destination) = (asked.request.clone(), asked.destination);
    let display_sha256 = asked.display_sha256;
    let begun = challenges.begin(asked, START).unwrap();
    let taken = challenges.take(&begun.id, &app, START).unwrap();
    assert!(taken.value == begun.value, "the value that the app got");
    let chosen = taken.chosen;
    assert_eq!(chosen.device.id, device);
    assert_eq!(chosen.device.key.wire().to_string(), SIGNER);
    assert_eq!(chosen.scope, DecisionScope::Once);
    assert!(chosen.display_sha256 == display_sha256, "the text shown");
    let link = LinkHash::of_token("a link");
    let binding = chosen.binding(link.clone());
    assert_eq!(binding.request_id, request);
    assert_eq!(binding.link, link);
    assert_eq!(binding.window, Window::M15);
    assert_eq!(binding.fingerprint, chosen.fingerprint);
    assert_eq!(binding.destination_digest, hex::encode(destination));
    assert_eq!(binding.choice, None);
    assert_eq!(binding.request_expires_at, START + 600);

    let again = challenges.take(&begun.id, &app, START);
    assert_eq!(refusal(again), Some(ApproverError::NotFound));
}

#[test]
fn a_call_is_bound_to_the_window_that_it_asked_for() {
    let mut chosen = chosen(&Id::random(), &Id::random());
    chosen.window = DecidedWindow::None;
    let binding = chosen.binding(LinkHash::of_token("a link"));
    assert_eq!(binding.window, Window::H1);
}

#[test]
fn another_app_neither_takes_a_challenge_nor_spends_it() {
    let challenges = Challenges::default();
    let (device, app) = (Id::random(), Id::random());
    let begun = begin(&challenges, &device, &app, START);
    let stolen = challenges.take(&begun.id, &Id::random(), START);
    let unknown = challenges.take(&Id::random(), &app, START);
    assert_eq!(refusal(stolen), Some(ApproverError::NotFound));
    assert_eq!(refusal(unknown), Some(ApproverError::NotFound));
    assert!(challenges.take(&begun.id, &app, START).is_ok());
}

#[test]
fn a_fifth_challenge_drops_the_oldest_of_that_device_only() {
    let challenges = Challenges::default();
    let app = Id::random();
    let (device, other) = (Id::random(), Id::random());
    let kept_by_other = begin(&challenges, &other, &app, START);
    let own: Vec<Begun> = (0..=MAX_PER_DEVICE)
        .map(|_| begin(&challenges, &device, &app, START))
        .collect();
    let usable: Vec<bool> = own
        .iter()
        .map(|begun| challenges.take(&begun.id, &app, START).is_ok())
        .collect();
    assert_eq!(usable, [false, true, true, true, true]);
    assert!(challenges.take(&kept_by_other.id, &app, START).is_ok());
}

#[test]
fn a_device_without_a_place_waits_until_one_is_used_or_over() {
    let challenges = Challenges::default();
    let app = Id::random();
    let devices: Vec<Id> = (0..MAX_CHALLENGES / MAX_PER_DEVICE)
        .map(|_| Id::random())
        .collect();
    let begun: Vec<Begun> = devices
        .iter()
        .flat_map(|device| [device; MAX_PER_DEVICE])
        .map(|device| begin(&challenges, device, &app, START))
        .collect();
    let late = Id::random();
    let ask = |now| challenges.begin(chosen(&late, &app), now);
    assert_eq!(refusal(ask(START + 119)), Some(ApproverError::Busy));
    // One of its own places is always free for a device that has all four.
    begin(&challenges, &devices[0], &app, START + 1);
    assert_eq!(refusal(ask(START + 119)), Some(ApproverError::Busy));
    let last = begun.last().unwrap();
    challenges.take(&last.id, &app, START + 119).unwrap();
    let first = ask(START + 119).unwrap();
    let later = Id::random();
    let none = challenges.begin(chosen(&later, &app), START + 119);
    assert_eq!(refusal(none), Some(ApproverError::Busy));
    // With every place taken, one that has fewer than four gives up its own oldest.
    let second = ask(START + 119).unwrap();
    let dropped = challenges.take(&first.id, &app, START + 119);
    assert_eq!(refusal(dropped), Some(ApproverError::NotFound));
    assert!(challenges.take(&second.id, &app, START + 119).is_ok());
    assert!(ask(START + 120).is_ok());
}

/// Else a clock that is set back would make each last longer.
#[test]
fn a_clock_that_goes_back_ends_a_challenge() {
    let challenges = Challenges::default();
    let (device, app) = (Id::random(), Id::random());
    let begun = begin(&challenges, &device, &app, START);
    for now in [START - 1, START] {
        let gone = challenges.take(&begun.id, &app, now);
        assert_eq!(refusal(gone), Some(ApproverError::NotFound));
    }
    let begun = begin(&challenges, &device, &app, START);
    assert!(challenges.take(&begun.id, &app, START).is_ok());
}
