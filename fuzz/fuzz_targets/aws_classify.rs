//! What warden says of a call to AWS is the same each time, and the session policy that it gives
//! a call always denies everything else.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker::signed::fuzzing::aws_classify;

fuzz_target!(|data: &[u8]| {
    if let Some(found) = aws_classify(data) {
        if let Some(policy) = &found.1 {
            assert!(policy.contains(r#""Effect":"Deny","NotAction":["#));
        }
        assert_eq!(aws_classify(data), Some(found));
    }
});
