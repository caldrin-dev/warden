//! RSA keys for tests that need several, each with a key of its own.

use std::sync::atomic::{AtomicUsize, Ordering};

/// Different ones that protect nothing, each of 2048 bits: as many as one test needs at most.
const COMMITTED: [&str; 5] = [
    include_str!("github_app/throwaway-test-only-rsa2048-pkcs8.pem"),
    include_str!("../../tests/fixtures/throwaway-test-only-rsa-pkcs8.key"),
    include_str!("../../tests/fixtures/throwaway-test-only-rsa-pkcs8-1.key"),
    include_str!("../../tests/fixtures/throwaway-test-only-rsa-pkcs8-2.key"),
    include_str!("../../tests/fixtures/throwaway-test-only-rsa-pkcs8-3.key"),
];

/// A key of 2048 bits, as PKCS#8 PEM, that this process did not get from here before. The first
/// ones are committed, because the search for the primes of a new one takes from a few
/// hundredths of a second to several tenths.
///
/// # Panics
/// If no key can be made.
#[must_use]
pub fn another_rsa_key() -> String {
    static USED: AtomicUsize = AtomicUsize::new(0);
    COMMITTED
        .get(USED.fetch_add(1, Ordering::Relaxed))
        .map_or_else(
            || {
                rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
                    .expect("make an RSA key")
                    .serialize_pem()
            },
            |key| (*key).to_owned(),
        )
}
