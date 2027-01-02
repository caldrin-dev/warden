//! All the CLI's integration tests, linked into one binary. Run one area with
//! `cargo nextest run -p warden-broker-cli --all-features -E 'test(/^e2e_ssh::/)'`.
//!
//! The tests rely on nextest running each one in its own process.

#[cfg(test)]
mod common;
#[cfg(test)]
mod e2e_check;
#[cfg(test)]
mod e2e_commit_signing;
#[cfg(test)]
mod e2e_demo;
#[cfg(test)]
mod e2e_exit_codes;
#[cfg(test)]
mod e2e_github_token;
#[cfg(test)]
mod e2e_hook;
#[cfg(test)]
mod e2e_http;
// On two lines, as clippy takes its helpers for test code only after this exact attribute.
#[cfg(test)]
#[cfg(target_os = "macos")]
mod e2e_launch;
#[cfg(test)]
mod e2e_leftover_grants;
#[cfg(test)]
mod e2e_offers;
#[cfg(test)]
mod e2e_relay;
#[cfg(test)]
mod e2e_release_ahead;
#[cfg(test)]
mod e2e_request_app;
#[cfg(test)]
mod e2e_request_set;
#[cfg(test)]
mod e2e_sessions;
#[cfg(test)]
mod e2e_signed;
#[cfg(test)]
mod e2e_ssh;
