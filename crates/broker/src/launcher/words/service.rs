//! What the owner is told of a call to a service, before it is sent: all of it but the credential, or
//! the size and the hash of a body that the launcher did not give.

use warden_broker_proto::Goal;
use warden_broker_proto::launch::call::{Call, CallAccess, Shown};

use super::{
    ADDRESS, BODY, BODY_CLAIMED, CALL, Line, NO_BODY, READ_ONLY, SESSION, Told, Warning, body_of,
    hides_body, modifies, permissions, project, whole_line,
};

/// What a service gets with a call that no launcher gives.
pub(super) const CREDENTIAL: &str = "credential";

/// What one header of the call is called.
const HEADER: &str = "header";

/// What warden does once the call is approved.
pub(super) const SENT: &str = "Warden sends the call once, only to this address, which its own configuration \
                    has for the service, with its credential for the service. The launcher never \
                    gets the credential.";

/// As [`SENT`], of the calls that a rule covers.
pub(super) const SENT_EACH: &str = "Warden sends a call only to this address, which its own \
                                    configuration has for the service, with its credential for the \
                                    service. The launcher never gets the credential.";

/// Of a call that is a read by its method. A service can do anything with it.
const READS: &str = "The method says that the call only reads. Warden does not know what the \
                     service does with it.";

/// Of a call whose body only the launcher knows.
const BODY_CHECKED: &str = "Before the call is sent, Warden checks that the body has this size and \
                            hash, and nothing else of it.";

/// What is told of the `held` call, whose query, headers and body are given apart. It goes to
/// `address`.
pub(super) fn told(
    held: &Call,
    address: Option<&str>,
    access: &CallAccess,
    goal: &Goal,
    (query, headers, body): (&str, &[(String, String)], &Shown),
) -> Told {
    let modified = modifies(access, Some(held));
    let mut details = vec![SENT];
    if modified.is_none() {
        details.push(READS);
    }
    if body.bytes == 0 {
        details.push(NO_BODY);
    }
    let mark = if query.is_empty() { "" } else { "?" };
    let call = format!("{}{mark}{query}", whole_line(access));
    let header =
        |(name, value): &(String, String)| Line::from_launcher(HEADER, &format!("{name}: {value}"));
    Told {
        commit: None,
        can: modified.unwrap_or_else(|| READ_ONLY.to_owned()),
        warning: hides_body(held).then_some(Warning::of_body(BODY_CLAIMED, BODY_CHECKED)),
        unseen: None,
        permissions: permissions(access, Some(held)),
        address: address.map(|address| Line::said(ADDRESS, address)),
        details,
        project: project(access),
        session: Line::from_launcher(SESSION, goal.as_str()),
        call: Some(Line::from_launcher(CALL, &call)),
        commits: Vec::new(),
        headers: headers.iter().map(header).collect(),
        // As the launcher wrote it: nothing says that it is JSON.
        body: body_of(BODY, body, Line::from_launcher),
    }
}
