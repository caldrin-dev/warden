//! A commit signing request and its grant, and the pages that show them.

use maud::Html;
use warden_broker_proto::{Access, CommitSigningGrant, CreateRequest, GrantAccess, Window};

use super::super::{approve, grants, history};
use super::{NOW, active, agent, fingerprint, goal, id, idle, pending};
use crate::policy::CommitSigningPolicy;
use crate::requests::history::Details;
use crate::requests::{ActiveGrant, Destination, HistoryEntry, LinkHosts};

pub(super) fn signing_request() -> CreateRequest {
    CreateRequest {
        goal: goal("Sign my commits on the warden repository"),
        access: Access::CommitSigning {},
        window: Window::D30,
        session: None,
        link: None,
    }
}

pub(super) fn signing_destination() -> Destination {
    Destination::CommitSigning(CommitSigningPolicy {
        public_key: "ssh-ed25519 AAAA".to_owned(),
        key_fingerprint: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".to_owned(),
    })
}

fn signing_grants() -> Vec<ActiveGrant> {
    let mut grant = active(
        9,
        signing_request(),
        GrantAccess::CommitSigning(CommitSigningGrant {
            key_fingerprint: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".to_owned(),
            digest: "0".repeat(64),
        }),
    );
    grant.not_after = NOW + 26 * 86_400;
    vec![grant]
}

pub(super) fn commit_signing_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let view = pending(
        agent("build-agent"),
        signing_request(),
        signing_destination(),
    );
    let live = signing_grants();
    let past = HistoryEntry {
        id: id(9),
        agent: agent("build-agent"),
        fingerprint: fingerprint(9),
        request: signing_request(),
        status: "approved".to_owned(),
        created_at: NOW - 600,
        granted_secs: Some(2_592_000),
        details: Details::default(),
    };
    vec![
        ("approve-commit-signing", approve(&view, &hosts, NOW)),
        (
            "grants-commit-signing",
            grants(&live, &idle(&live), &hosts, NOW, 0),
        ),
        ("history-commit-signing", history(&[past], &hosts)),
    ]
}
