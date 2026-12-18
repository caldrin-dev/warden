//! Controller payloads contain no secrets or general agent claim fields.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker::delegate::valid_envelope;

fuzz_target!(|data: &[u8]| {
    if valid_envelope(data, 1_700_000_001) {
        let v: serde_json::Value = serde_json::from_slice(data).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(v.as_object().unwrap().len(), 11);
        assert_ne!(v["session"], v["generation"]);
        assert_ne!(v["session"], v["nonce"]);
        assert_ne!(v["generation"], v["nonce"]);
        assert!(data.len() <= 16384);
        assert!(!valid_envelope(data, v["expires"].as_i64().unwrap()));
        assert!(!valid_envelope(data, v["issued"].as_i64().unwrap() - 1));
        assert!(valid_envelope(data, v["issued"].as_i64().unwrap()));
    }
});
