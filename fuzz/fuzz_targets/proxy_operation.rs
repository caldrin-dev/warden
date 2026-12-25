//! A commitment has one spelling and a finite dispatch window.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker_proto::operation::Operation;

fuzz_target!(|data: &[u8]| {
    let data = data.strip_suffix(b"\n").unwrap_or(data);
    if let Ok(operation) = Operation::parse(data, 1_700_000_001) {
        let scope = operation.scope();
        assert_eq!(operation.encode(), data);
        assert!(scope.issued > 0);
        assert!(scope.dispatch_before <= scope.end_before);
        assert!(Operation::parse(data, scope.issued).is_ok());
        assert!(Operation::parse(data, scope.issued - 1).is_err());
        assert!(Operation::parse(data, scope.dispatch_before).is_err());
    }
});
