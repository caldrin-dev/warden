//! Test helpers: a settable clock, notifiers that capture or fail, a fake
//! policy backend and an in-process broker driven with soft passkeys.
//!
//! Compiled only with the `testkit` feature; never part of a release build.

mod approver;
mod audit;
pub mod aws;
mod backend;
mod broker;
mod clock;
mod closed_port;
mod database;
pub mod git;
pub mod github_app;
pub mod github_release;
mod hung;
mod identity;
mod keyed_server;
mod launcher;
mod notify;
mod passes;
mod relay_key;
mod rsa;
mod soft_device;
pub mod sshd;
pub mod tailscale;
mod tls;
pub mod upstream;

/// Waiting on a condition, bounded by one hang guard.
pub use crate::test_wait as wait;
pub use approver::{TrustedAppKey, proof_by};
pub use audit::{
    Lowered, allow_fewer_token_calls, audit_entries, audit_events, audit_text, break_audit_log,
    give_up_on_the_lock_soon, give_up_on_the_notices_soon, hold_write_lock, let_fewer_entries_wait,
    look_at_calls_every, looking_again, repair_audit_log, wait_for_audit, wait_for_audit_kind,
};
pub use backend::{CaState, FakeBackend, ItemFault};
pub use broker::{BaseUrls, LiveHold, TestBroker, TestResponse, TestScenes, request_signature};
pub use clock::ManualClock;
pub use closed_port::ClosedPort;
pub use database::{
    create_database, create_migrated_database, grant, grant_documented, hold_all, log_in_as,
    new_database, ready_database, role_without_grants, service_role, with_database,
};
pub use hung::HungCommits;
pub use identity::OwnerWithoutDevices;
pub use keyed_server::{AUDIENCE, Keyed, KeyedServer};
pub use launcher::{
    AskEvent, Copied, CopiedApprover, CopiedCall, HandedOver, HeldCall, KeptLauncher, Places,
    TestAsks, TestCall, TestLaunch, TestLauncher, github_payload, read_asks_again_soon,
};

/// What tells a server built with this feature to call [`settle_sooner`].
const SETTLE_SOONER: &str = "TESTKIT_SETTLE_SOONER";

/// What tells such a server to wait a tenth of a second for the write lock, and no longer. For
/// a test that holds the lock.
pub const SHORT_LOCK_WAIT: &str = "TESTKIT_SHORT_LOCK_WAIT";

/// Connection settings for children that run against the isolated test cluster, and the
/// certificates that the run trusts. A server among them does not wait for an earlier broker to
/// end.
pub fn postgres_env() -> impl Iterator<Item = (&'static str, std::ffi::OsString)> {
    ["PGHOST", "PGPORT", "PGUSER", "PGDATABASE", "SSL_CERT_FILE"]
        .into_iter()
        .filter_map(|name| std::env::var_os(name).map(|value| (name, value)))
        .chain([(SETTLE_SOONER, "1".into())])
        .chain(
            crate::store::fixture::short_run_wait()
                .map(|_| (crate::store::fixture::SHORT_RUN_WAIT, "1".into())),
        )
}

/// In a server that a test started with [`postgres_env`]: do not wait for an earlier broker to
/// end, find out soon that the lease is lost, try again soon what a start or a standby waits for,
/// and look often for what a command waits for, until the result is dropped. No release has this.
#[must_use = "the server waits as before once this is dropped"]
pub fn settle_sooner() -> Option<Vec<Lowered>> {
    use crate::lease::{PING_MS, SETTLE_MS, STANDBY_RETRY_MS, STANDBY_ROLE_MS};

    std::env::var_os(SETTLE_SOONER).map(|_| {
        let [look, run] = crate::store::fixture::look_often();
        let mut lowered = vec![
            SETTLE_MS.lower(0),
            PING_MS.lower(50),
            STANDBY_RETRY_MS.lower(20),
            STANDBY_ROLE_MS.lower(5),
            crate::standalone::start::RETRY_MS.lower(50),
            look,
            run,
        ];
        if std::env::var_os(SHORT_LOCK_WAIT).is_some() {
            lowered.push(crate::requests::LOCK_TIMEOUT_MS.lower(100));
        }
        lowered
    })
}
pub use github_app::github_app_key;
pub use notify::{CapturingNotifier, FailingNotifier, LongErrorNotifier};
pub use relay_key::{receipt_file, relay_key_file};
pub use rsa::another_rsa_key;
pub use soft_device::{SoftDevice, bytes_in};
pub use upstream::{HttpsUpstream, Received};

use webauthn_authenticator_rs::softpasskey::SoftPasskey;

/// Owner login the test broker accepts.
pub const TEST_OWNER: &str = "owner@example.com";

/// Public URL (and `WebAuthn` origin) of the test broker.
pub const TEST_ORIGIN: &str = "https://warden.test";

/// Time the test broker's clock starts at, Unix seconds.
pub const TEST_START: i64 = 1_800_000_000;

/// Host of the default `pi` target.
pub const PI_HOST: &str = "192.0.2.10";

/// Host of [`FakeBackend::relay_target`].
pub const NAS_HOST: &str = "192.0.2.20";

/// Host of the relay's public address in a [`TestBroker`] (unless built
/// without a relay).
pub const RELAY_PUBLIC_HOST: &str = "relay.warden.test";

/// Port of the relay's public address in a [`TestBroker`].
pub const RELAY_PUBLIC_PORT: u16 = 2222;

/// A software passkey that claims user verification, as Face ID would.
pub type SoftAuthenticator = SoftPasskey;

/// PROBE
pub struct Timed(std::time::Instant, String);
/// PROBE
pub fn timed(what: impl Into<String>) -> Timed {
    Timed(std::time::Instant::now(), what.into())
}
impl Drop for Timed {
    fn drop(&mut self) {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let start = START.get_or_init(|| self.0);
        let at = self.0.saturating_duration_since(*start).as_micros();
        eprintln!("@@T {at} {} {}", self.0.elapsed().as_micros(), self.1);
    }
}
