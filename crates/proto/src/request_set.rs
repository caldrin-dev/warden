//! Asking for several permissions at once. Each one that is missing becomes an ordinary request
//! of its own. The owner is notified once and decides them on one page.

use serde::{Deserialize, Serialize};

use crate::permissions::Needs;
use crate::{CreateRequest, Fingerprint, Goal, Id, ParseError, SessionLabel, SessionLink};

/// Body of `POST /v1/permissions/request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetRequest {
    /// Why they are needed: the goal of each request.
    pub goal: Goal,
    /// What is needed.
    pub needs: Needs,
    /// As in [`CreateRequest::session`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionLabel>,
    /// As in [`CreateRequest::link`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<SessionLink>,
}

impl SetRequest {
    /// The request for each need, in the same order, checked with the rules for new ones.
    ///
    /// # Errors
    /// The first field that fails, without quoting it.
    pub fn requests(&self) -> Result<Vec<CreateRequest>, ParseError> {
        self.needs
            .as_slice()
            .iter()
            .map(|need| {
                let request = CreateRequest {
                    goal: self.goal.clone(),
                    access: need.access.clone(),
                    window: need.window()?,
                    session: self.session.clone(),
                    link: self.link.clone(),
                };
                request.check_new()?;
                Ok(request)
            })
            .collect()
    }
}

/// Response to a [`SetRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetResponse {
    /// The set of the requests that were made. `None` if there was nothing to ask the owner.
    /// It withdraws all of them, where one of their ids withdraws that one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<Id>,
    /// One for each need, in the same order.
    pub results: Vec<Requested>,
}

/// What became of one need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Requested {
    /// It is allowed already for all of the asked time, so it was not requested.
    Allowed {
        /// When it ends, Unix seconds. `None` if it has no end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<i64>,
    },
    /// Its request waits for the owner.
    Waiting {
        /// That request.
        id: Id,
        /// What the owner sees of it.
        fingerprint: Fingerprint,
        /// Whether this call made the request. If not, it waited already.
        created: bool,
        /// As in [`CreatedResponse::expires_at`](crate::CreatedResponse::expires_at).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<i64>,
        /// Why the owner's rule for releases of this repository did not approve the request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_note: Option<String>,
    },
    /// An automatic approval rule approved its request, whose status has the grant.
    Approved {
        /// That request.
        id: Id,
    },
    /// Warden cannot give it, whoever approves. The others were requested all the same.
    Impossible {
        /// Why, for the agent.
        reason: String,
    },
}
