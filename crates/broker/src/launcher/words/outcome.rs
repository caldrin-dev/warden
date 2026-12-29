//! What the owner and the app are told of a call that has no answer: that it was never sent, or that
//! nobody knows what became of it.

use warden_broker_proto::launch;
use warden_broker_proto::launch::call::CallAction;

use super::{commit, ssh};

/// What Access and History say of a call that has no answer, by how far it went.
pub(crate) struct Unanswered {
    /// On Access: it is approved, and its approval can still be used.
    pub(crate) ready: &'static str,
    /// To whoever asked for it: its approval was not used in time.
    pub(crate) lapsed: &'static str,
    /// What went out. The words about its outcome begin with it.
    pub(crate) what: &'static str,
    /// Its approval was used, and it can still be answered.
    pub(crate) under_way: &'static str,
    /// What may have become of it, once it cannot be answered any more.
    pub(crate) doubt: &'static str,
    /// Its approval was not used, and cannot be any more.
    pub(crate) never: &'static str,
    /// Its approval was not used yet.
    pub(crate) not_yet: &'static str,
}

/// Of a call over HTTP, of an agent's launch too.
pub(crate) const UNANSWERED_CALL: Unanswered = Unanswered {
    ready: "Approved, not sent yet",
    // Without the five minutes, as the end of a rule or of a launch can come sooner.
    lapsed: "it was approved, and not sent in time",
    what: "Call",
    under_way: "started, no answer yet",
    doubt: "it may have been carried out",
    never: "Never sent",
    not_yet: "Not sent yet",
};

/// Of a call that was never sent, though warden's own login did not fail.
pub(crate) const CALL_NOT_PREPARED: &str = "Not sent: one of warden's checks refused the call, or \
                                            warden could not prepare it. Nothing was changed, and \
                                            you can ask again.";

/// Whether what answers `action` gives an HTTP status or an exit status. The ledger has a status for
/// every answer, and that of a signature says nothing.
pub(crate) const fn has_status(action: &CallAction) -> bool {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. }
        | CallAction::Ssh { .. } => true,
        CallAction::Commit {} => false,
    }
}

/// What Access and History say of a call that is to do `action` and has no answer.
pub(crate) const fn unanswered(action: &CallAction) -> &'static Unanswered {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => &UNANSWERED_CALL,
        CallAction::Ssh { .. } => &ssh::UNANSWERED,
        CallAction::Commit {} => &commit::UNANSWERED,
    }
}

/// What History and the app say of a call that was never sent, as warden's own login failed: with
/// the HTTP `status` of the refusal, if there was one.
pub(crate) fn not_sent(action: &CallAction, status: Option<u16>) -> String {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => launch::not_sent(action.provider_name(), status),
        // Warden sends its credential with the call, so before that it can only fail to connect.
        CallAction::Api { service, .. } => format!(
            "Not sent: warden could not connect to {service}. Nothing was changed, and you can ask \
             again."
        ),
        CallAction::Ssh { target, .. } => ssh::no_login(target),
        CallAction::Commit {} => commit::NOT_SIGNED.to_owned(),
    }
}

/// What they say of one that was never sent, though warden's own login did not fail.
pub(crate) const fn not_prepared(action: &CallAction) -> &'static str {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => CALL_NOT_PREPARED,
        CallAction::Ssh { .. } => ssh::NOT_PREPARED,
        CallAction::Commit {} => commit::NOT_SIGNED,
    }
}

/// What an app is told that got no answer, if nobody knows what became of its call.
pub(crate) const fn uncertain(action: &CallAction) -> &'static str {
    match action {
        CallAction::Github { .. } => {
            "warden does not know what became of this call: it may have been carried out. Never \
             send it again: look at GitHub first"
        }
        CallAction::Fetch {} => {
            "git gave no answer that warden passes on, or the call was ended before that. A fetch \
             changes nothing: to ask again, use a new nonce"
        }
        CallAction::PushRefs {} => {
            "git gave no answer that warden passes on, or the call was ended before that. The list \
             of branches changes nothing: to ask again, use a new nonce"
        }
        CallAction::Push { .. } => {
            "warden does not know what became of this push: the branch may have been updated. Never \
             send it again: look at GitHub first"
        }
        CallAction::Api { .. } => {
            "warden does not know what became of this call: it may have been carried out. Never \
             send it again: look at the service first"
        }
        CallAction::Ssh { .. } => ssh::UNCERTAIN,
        CallAction::Commit {} => commit::UNCERTAIN,
    }
}
