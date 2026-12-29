//! A commitment has one spelling and a finite dispatch window, whether it is of a request to a
//! target or of a launcher's call. What a launcher says of a call, and what it is told, reads as
//! it is written, and its text is that of its bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker_proto::launch::call::{
    Call, CallAccess, CallReference, CallStatus, CheckCalls, CheckedCall, CreateCall, Decided,
    Shown,
};
use warden_broker_proto::operation::{Operation, Principal};

/// The value of this type in the bytes, if they hold one. It is written so that it reads the same.
macro_rules! read {
    ($type:ty, $data:expr) => {{
        let read = serde_json::from_slice::<$type>($data).ok();
        if let Some(read) = &read {
            let written = serde_json::to_vec(read).unwrap();
            assert!(serde_json::from_slice::<$type>(&written).unwrap() == *read);
        }
        read
    }};
}

fuzz_target!(|data: &[u8]| {
    let data = data.strip_suffix(b"\n").unwrap_or(data);
    shown(data);
    call(data);
    read!(CallAccess, data);
    read!(Decided, data);
    read!(CallStatus, data);
    read!(CheckedCall, data);
    if let Some(check) = read!(CheckCalls, data) {
        assert!((1..=20).contains(&check.calls.len()));
    }
    if let Some(reference) = read!(CallReference, data) {
        assert!(reference.wait <= 30);
    }
    if let Ok(operation) = Operation::parse(data, 1_700_000_001) {
        let scope = operation.scope();
        assert_eq!(operation.encode(), data);
        assert!(scope.issued > 0);
        assert!(scope.dispatch_before <= scope.end_before);
        assert!(Operation::parse(data, scope.issued).is_ok());
        assert!(Operation::parse(data, scope.issued - 1).is_err());
        assert!(Operation::parse(data, scope.dispatch_before).is_err());
        assert_ne!(scope.on_target().is_some(), scope.call.is_some());
        if scope.call.is_some() {
            assert!(matches!(scope.principal, Principal::Launcher(_)));
            assert!(scope.deployment.is_none());
        }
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

/// A call that was read can be committed to, and sent only as the bytes that were stored.
fn call(data: &[u8]) {
    let Some(asked) = read!(CreateCall, data) else {
        return;
    };
    asked.call.check().unwrap();
    if let Call::Github { body, .. } = &asked.call
        && let Some(text) = &body.text
    {
        assert!(Shown::of(text.as_bytes()) == *body);
    }
    let stored = CallAccess {
        action: asked.call.action(),
        digest: Shown::of(data).sha256,
        ..serde_json::from_str(include_str!("../seeds/proxy_operation/call_access")).unwrap()
    };
    let commitment = stored.commitment(&asked.call).unwrap();
    assert_eq!(
        stored.live_commitment(&asked.call, data).unwrap(),
        commitment
    );
    let other = [data, b" "].concat();
    assert!(stored.live_commitment(&asked.call, &other).is_err());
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
