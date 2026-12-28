//! What warden says of a call to Tailscale is the same each time, and a call that it knows needs
//! at least one scope.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker::signed::fuzzing::tailscale_classify;

fuzz_target!(|data: &[u8]| {
    if let Some(found) = tailscale_classify(data) {
        assert_ne!(found.1, Some(0));
        assert_eq!(tailscale_classify(data), Some(found));
    }
});
