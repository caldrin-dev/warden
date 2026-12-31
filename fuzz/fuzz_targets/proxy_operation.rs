//! A commitment has one spelling and a finite dispatch window, whether it is of a request to a
//! target or of a launcher's call. What a launcher says of a call, and what it is told, reads as
//! it is written, and its text is that of its bytes. A request that names its host is bound to it.
#![no_main]
use http::{Method, uri::PathAndQuery};
use libfuzzer_sys::fuzz_target;
use warden_broker_proto::launch::{
    self,
    call::{
        Call, CallAccess, CallReference, CallStatus, CheckCalls, CheckedCall, CreateCall, Decided,
        Shown,
    },
};
use warden_broker_proto::operation::{Operation, Principal, Request, Transport, is_host};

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

fn r2_metadata(data: &[u8]) {
    use warden_broker_proto::cloudflare::r2;
    let Ok(value) = std::str::from_utf8(data) else {
        return;
    };
    if r2::valid("HEAD", 200, value, 0) {
        assert!(value.bytes().all(|b| b.is_ascii_digit()));
        assert!(value.parse::<u64>().is_ok());
    }
    if r2::valid("GET", 206, value, 1) {
        assert!(value.is_ascii());
        assert!(!r2::valid("GET", 206, value, 0));
        assert!(!r2::valid("GET", 416, value, 1));
    }
}

fuzz_target!(|data: &[u8]| {
    let data = data.strip_suffix(b"\n").unwrap_or(data);
    r2_metadata(data);
    shown(data);
    host(data);
    call(data);
    read!(launch::Request, data);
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

/// A request names a host in one form or not at all, and one with a host has a digest that no
/// other host and no request without one has.
fn host(data: &[u8]) {
    let Ok(host) = std::str::from_utf8(data) else {
        return;
    };
    let to = |host| {
        let request = Request {
            transport: Transport::Http,
            method: &Method::GET,
            host,
            path_and_query: &PathAndQuery::from_static("/"),
            headers: &[],
            body: b"",
        };
        request.digest()
    };
    let bound = to(Some(host));
    assert_eq!(bound.is_ok(), is_host(host));
    if let Ok(bound) = bound {
        assert_eq!(host, host.to_ascii_lowercase());
        assert!((1..=253).contains(&host.len()));
        assert!(!host.contains([':', '/', '@', '*', '_', ' ']));
        assert_ne!(bound, to(None).unwrap());
        // It can be too long with one more letter.
        if let Ok(other) = to(Some(&format!("{host}a"))) {
            assert_ne!(bound, other);
        }
    }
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
