//! The stream of the calls that the launches of an app ask a person for, as its approval screen reads
//! it: `docs/approver-devices.md`. Nothing here conveys an approval.

use serde::{Deserialize, Serialize};

use crate::Id;
use crate::launch::ToolName;

/// The name of an event for the first word of a waiting ask on a stream, whose data is a
/// [`WaitingAsk`].
pub const WAITING: &str = "waiting";

/// The name of an event for an ask of which the stream said something else before. Its data is a
/// [`WaitingAsk`], which takes the place of the earlier one.
pub const CHANGED: &str = "changed";

/// The name of an event for an ask that does not wait any more, whose data is an [`EndedAsk`].
pub const ENDED: &str = "ended";

/// The launch that asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskingLaunch {
    pub session: Id,
    pub generation: Id,
    pub project: Id,
    /// The tool that runs the session.
    pub provider: ToolName,
}

/// A call that waits for a person. It has `display`, `statement` and `signature`, or in their place
/// `needs_passkey`. The display can hold what the call sends, so this is not for a log.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitingAsk {
    pub request: Id,
    pub launch: AskingLaunch,
    /// When it stops waiting by itself, in Unix seconds.
    pub expires_at: i64,
    /// Whether the command behind the call stopped waiting.
    pub left: bool,
    /// What an approver device shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    /// The broker's word for what may be chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    /// The signature of the statement by the receipt key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Why no approver device can approve it, in one word. The approval page can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_passkey: Option<String>,
}

/// How an ask ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskEnd {
    Approved,
    Denied,
    Expired,
    Cancelled,
    /// It was approved, and that was taken back since.
    Revoked,
    /// The broker could not notify the owner, so nobody can answer it.
    Error,
}

/// What an approval of an ask covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskScope {
    /// This call only.
    Once,
    /// Such calls of the session too, by the rule that was saved.
    Session,
    /// Such calls of the project on the repository too.
    Repository,
    /// Such calls of the project too.
    Project,
    /// Such calls of every session of the app too, which only the approval page offers.
    AllSessions,
}

/// An ask that does not wait any more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndedAsk {
    pub request: Id,
    pub status: AskEnd,
    /// What ended it, such as `owner`, `no answer` or `not notified`.
    pub by: String,
    /// The rule that was saved with the approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<Id>,
    /// What was approved. Left out if the owner approved nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<AskScope>,
}

/// What an approval screen says that it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckedEvent {
    /// The ask, as it waits.
    Waiting,
    /// Its end, which no stream repeats then.
    Ended,
}

/// The body of an acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckAsk {
    pub event: AckedEvent,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{AckAsk, AckedEvent, AskEnd, AskScope, EndedAsk};
    use crate::Id;

    #[test]
    fn every_end_has_its_word_on_the_wire() {
        for (status, word) in [
            (AskEnd::Approved, "approved"),
            (AskEnd::Denied, "denied"),
            (AskEnd::Expired, "expired"),
            (AskEnd::Cancelled, "cancelled"),
            (AskEnd::Revoked, "revoked"),
            (AskEnd::Error, "error"),
        ] {
            assert_eq!(json!(status), json!(word));
        }
        assert_eq!(json!(AskScope::AllSessions), json!("all_sessions"));
    }

    #[test]
    fn a_field_that_is_not_known_is_refused() {
        let request = Id::random();
        let ended = json!({"request": request, "status": "error", "by": "not notified"});
        let read: EndedAsk = serde_json::from_value(ended.clone()).unwrap();
        assert_eq!((read.status, read.rule.as_ref()), (AskEnd::Error, None));
        assert_eq!(json!(read), ended);
        let more = json!({"request": request, "status": "denied", "by": "owner", "other": 1});
        assert!(serde_json::from_value::<EndedAsk>(more).is_err());

        let ack: AckAsk = serde_json::from_value(json!({"event": "ended"})).unwrap();
        assert_eq!(ack.event, AckedEvent::Ended);
        for refused in [
            json!({"event": "changed"}),
            json!({"event": "ended", "x": 1}),
        ] {
            assert!(serde_json::from_value::<AckAsk>(refused).is_err());
        }
    }
}
