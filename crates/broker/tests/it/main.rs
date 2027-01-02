//! All the broker's integration tests, linked into one binary. Run one area with
//! `cargo nextest run -p warden-broker --all-features -E 'test(/^approval::/)'`.
//!
//! The tests rely on nextest running each one in its own process: several install a
//! process-wide log subscriber or change the umask.

#[cfg(test)]
mod agent_add;
#[cfg(test)]
mod agent_pending_list;
#[cfg(test)]
mod agents;
#[cfg(test)]
mod api_load;
#[cfg(test)]
mod approval;
#[cfg(test)]
mod approval_refusals;
#[cfg(test)]
mod approver_decisions;
#[cfg(test)]
mod approver_display;
#[cfg(test)]
mod approver_enrolment;
#[cfg(test)]
mod approver_proof;
#[cfg(test)]
mod audit;
#[cfg(test)]
mod audit_cutover;
#[cfg(test)]
mod audit_gaps;
#[cfg(test)]
mod audit_offline;
#[cfg(test)]
mod audit_refused;
#[cfg(test)]
mod audit_stall;
#[cfg(test)]
mod audit_unwritable;
#[cfg(test)]
mod aws;
#[cfg(test)]
mod catalog_extend;
#[cfg(test)]
mod catalog_remove;
#[cfg(test)]
mod cloudflare;
#[cfg(test)]
mod commit_signing;
#[cfg(test)]
mod commit_signing_logs;
#[cfg(test)]
mod common;
#[cfg(test)]
mod database_unavailable;
#[cfg(test)]
mod delegate_auth;
#[cfg(test)]
mod delegate_cli;
#[cfg(test)]
mod deployment_setting;
#[cfg(test)]
mod doc_client;
#[cfg(test)]
mod doctor;
#[cfg(test)]
mod e2e_server;
#[cfg(test)]
mod ended_anyway;
#[cfg(test)]
mod failed_server_logs;
#[cfg(test)]
mod github_release_logs;
#[cfg(test)]
mod github_token;
#[cfg(test)]
mod github_token_logs;
#[cfg(test)]
mod healthcheck;
#[cfg(test)]
mod identity;
#[cfg(test)]
mod image;
#[cfg(test)]
mod issuer_files;
#[cfg(test)]
mod lab17;
#[cfg(test)]
mod launch;
#[cfg(test)]
mod launcher;
#[cfg(test)]
mod listing_logs;
#[cfg(test)]
mod local_backend;
#[cfg(test)]
mod local_backend_errors;
#[cfg(test)]
mod local_backend_support;
#[cfg(test)]
mod missing_migrations;
#[cfg(test)]
mod native;
#[cfg(test)]
mod nested_certificates;
#[cfg(test)]
mod notify;
#[cfg(test)]
mod operation;
#[cfg(test)]
mod passkey_compat;
#[cfg(test)]
mod pending_ceremonies;
#[cfg(test)]
mod pending_screen;
#[cfg(test)]
mod permission_set_page;
#[cfg(test)]
mod permission_sets;
#[cfg(test)]
mod policy;
#[cfg(test)]
mod policy_refusals;
#[cfg(test)]
mod proxy;
#[cfg(test)]
mod proxy_ended_calls;
#[cfg(test)]
#[expect(
    clippy::async_yields_async,
    reason = "a change is prepared, then refused something, and only then made"
)]
mod recorded_together;
#[cfg(test)]
mod relay;
#[cfg(test)]
mod relay_key;
#[cfg(test)]
mod release;
#[cfg(test)]
mod request_limits;
#[cfg(test)]
mod requests;
#[cfg(test)]
mod server_commands;
#[cfg(test)]
mod service_role;
#[cfg(test)]
mod session_label;
#[cfg(test)]
mod shutdown;
#[cfg(test)]
mod signed;
#[cfg(test)]
mod signed_refusals;
#[cfg(test)]
mod standalone;
#[cfg(test)]
mod tailscale;
#[cfg(test)]
mod trusted_apps;
#[cfg(test)]
mod unconfirmed;
#[cfg(test)]
mod unreadable_request_logs;
#[cfg(test)]
mod unusable_clock;
#[cfg(test)]
mod waiting_entries;
