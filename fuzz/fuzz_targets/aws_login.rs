//! Of an answer to its login, warden takes only a temporary credential that ends when it asked.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker::signed::fuzzing::aws_login;

/// When the seed was answered.
const NOW: i64 = 1_800_000_000;

fuzz_target!(|data: &[u8]| {
    if let Some([key, secret, token]) = aws_login(data, NOW) {
        assert!(key.starts_with("ASIA"));
        assert!(!secret.is_empty() && !token.is_empty());
        // It ends soon, so half a day later the same answer gives nothing.
        assert_eq!(aws_login(data, NOW + 43_200), None);
    }
});
