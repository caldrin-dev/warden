//! A commitment has one spelling and a finite dispatch window, whether it is of a request to a
//! target or of a launcher's call. What a launcher says of a call reads as it is written, and
//! its text is that of its bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker_proto::launch::call::{Call, CallAccess, CreateCall, Shown};
use warden_broker_proto::operation::Operation;

fuzz_target!(|data: &[u8]| {
    let data = data.strip_suffix(b"\n").unwrap_or(data);
    shown(data);
    call(data);
    if let Ok(operation) = Operation::parse(data, 1_700_000_001) {
        let scope = operation.scope();
        assert_eq!(operation.encode(), data);
        assert!(scope.issued > 0);
        assert!(scope.dispatch_before <= scope.end_before);
        assert!(Operation::parse(data, scope.issued).is_ok());
        assert!(Operation::parse(data, scope.issued - 1).is_err());
        assert!(Operation::parse(data, scope.dispatch_before).is_err());
        assert_ne!(scope.on_target().is_some(), scope.call.is_some());
        bytes(&operation, data);
    }
});

/// Any bytes are shown exactly or not at all.
fn shown(data: &[u8]) {
    let shown = Shown::of(data);
    if let Some(text) = &shown.text {
        assert_eq!(text.as_bytes(), data);
        assert!(data.len() <= Shown::MAX);
    }
    let written = serde_json::to_vec(&shown).unwrap();
    assert!(serde_json::from_slice::<Shown>(&written).unwrap() == shown);
}

/// What was read is written so that it reads the same.
fn call(data: &[u8]) {
    if let Ok(asked) = serde_json::from_slice::<CreateCall>(data) {
        let Call::Github { body, .. } = &asked.call;
        if let Some(text) = &body.text {
            assert!(Shown::of(text.as_bytes()) == *body);
        }
        let written = serde_json::to_vec(&asked).unwrap();
        assert!(serde_json::from_slice::<CreateCall>(&written).unwrap() == asked);
    }
    if let Ok(access) = serde_json::from_slice::<CallAccess>(data) {
        let written = serde_json::to_vec(&access).unwrap();
        let read: CallAccess = serde_json::from_slice(&written).unwrap();
        assert_eq!(read, access);
    }
}

/// Only a call is bound to bytes, and only those bytes verify.
fn bytes(operation: &Operation, data: &[u8]) {
    let scope = operation.scope();
    let bound = Operation::bind_bytes(scope, &Shown::of(data).sha256, scope.issued);
    assert_eq!(bound.is_ok(), scope.call.is_some());
    if let Ok(bound) = bound {
        let verify = |bytes: &[u8], now| bound.verify_bytes(scope, bytes, now).is_ok();
        assert!(verify(data, scope.issued));
        assert!(!verify(data, scope.dispatch_before));
        assert!(!verify(&[data, b" "].concat(), scope.issued));
    }
}
