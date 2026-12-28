//! An enrolment from the moment that the owner confirmed it until it is stored, or was not.

use warden_broker_proto::approver::{CheckCode, DeviceKey, commitment};
use warden_broker_proto::{AppName, Id};

use super::super::tests::SIGNER;
use super::{
    CodeError, DeviceBinding, ENROLMENT_SECS, EnrolmentError, Enrolments, MAX_ENROLMENTS, Progress,
};

const START: i64 = 1_800_000_000;
const DEVICE_NONCE: [u8; 32] = [0x22; 32];
const RECEIPT: [u8; 32] = [0x11; 32];

/// The enrolments, with one that waits for its code.
struct Fixture {
    enrolments: Enrolments,
    app_id: Id,
    app: AppName,
    code: CheckCode,
    binding: DeviceBinding,
}

impl Fixture {
    fn new() -> Self {
        let enrolments = Enrolments::default();
        let (app_id, app) = (Id::random(), "desk-app".parse::<AppName>().unwrap());
        let key: DeviceKey = SIGNER.parse().unwrap();
        let committed = commitment(&key, &DEVICE_NONCE);
        let started = enrolments
            .start((&app_id, &app), "Test phone".to_owned(), committed, START)
            .unwrap();
        let code = CheckCode::compute(&key, &RECEIPT, &DEVICE_NONCE, &started.broker_nonce);
        enrolments
            .reveal((&started.id, &app_id), key, &DEVICE_NONCE, &RECEIPT, START)
            .unwrap();
        let binding = enrolments.with_code(&code, START).unwrap().binding;
        Self {
            enrolments,
            app_id,
            app,
            code,
            binding,
        }
    }

    fn progress(&self, now: i64) -> Result<Progress, EnrolmentError> {
        let id = &self.binding.enrolment;
        self.enrolments.progress((id, &self.app_id), now)
    }

    /// How many more enrolments can be started at `now`.
    fn places(&self, now: i64) -> usize {
        let start = || {
            let app = (&self.app_id, &self.app);
            self.enrolments
                .start(app, "Other phone".to_owned(), [0; 32], now)
        };
        std::iter::repeat_with(start)
            .take_while(Result::is_ok)
            .count()
    }
}

#[test]
fn what_is_being_stored_waits_for_its_app_and_for_nobody_else() {
    let of = Fixture::new();
    let storing = of.enrolments.consume(&of.binding, START);
    assert!(storing.is_some());
    assert_eq!(of.progress(START), Ok(Progress::Waiting));
    assert!(of.enrolments.consume(&of.binding, START).is_none());
    assert_eq!(of.enrolments.still_waiting(&of.binding, START), None);
    let typed = of.enrolments.with_code(&of.code, START);
    assert_eq!(typed, Err(CodeError::Unknown));
    // The refused second try took nothing from the first.
    assert_eq!(of.progress(START), Ok(Progress::Waiting));
}

#[test]
fn neither_its_time_nor_another_call_ends_what_is_being_stored() {
    let of = Fixture::new();
    let storing = of.enrolments.consume(&of.binding, START).unwrap();
    of.enrolments.end(&of.binding.enrolment, START);
    assert_eq!(of.progress(START), Ok(Progress::Waiting));
    let late = START + ENROLMENT_SECS;
    assert_eq!(of.progress(late), Ok(Progress::Waiting));
    storing.stored();
    assert_eq!(of.progress(late), Err(EnrolmentError::NotFound));
}

#[test]
fn what_was_not_stored_can_be_confirmed_again_until_its_time_is_over() {
    let of = Fixture::new();
    of.enrolments
        .consume(&of.binding, START)
        .unwrap()
        .not_stored();
    let last = START + ENROLMENT_SECS - 1;
    let found = of.enrolments.with_code(&of.code, last).unwrap();
    assert_eq!(found.binding, of.binding);
    of.enrolments
        .consume(&of.binding, last)
        .unwrap()
        .not_stored();
    assert_eq!(of.progress(last), Ok(Progress::Waiting));
    let over = last + 1;
    assert_eq!(of.progress(over), Err(EnrolmentError::NotFound));
    assert!(of.enrolments.consume(&of.binding, over).is_none());
}

#[test]
fn what_may_have_been_stored_is_over_and_keeps_its_place() {
    let of = Fixture::new();
    drop(of.enrolments.consume(&of.binding, START).unwrap());
    assert_eq!(of.progress(START), Err(EnrolmentError::NotFound));
    let typed = of.enrolments.with_code(&of.code, START);
    assert_eq!(typed, Err(CodeError::Unknown));
    assert!(of.enrolments.consume(&of.binding, START).is_none());
    assert_eq!(of.places(START), MAX_ENROLMENTS - 1);
}

#[test]
fn what_is_stored_gives_up_its_place() {
    let of = Fixture::new();
    of.enrolments.consume(&of.binding, START).unwrap().stored();
    assert_eq!(of.progress(START), Err(EnrolmentError::NotFound));
    assert_eq!(of.places(START), MAX_ENROLMENTS);
}
