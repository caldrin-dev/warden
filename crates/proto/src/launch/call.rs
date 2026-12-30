//! The wire form of a call: one action that a trusted app asks the broker to make for a launch,
//! once a person approved it on a screen that shows what is sent. None of these types conveys
//! an approval.
//!
//! The app describes the call first and hands over its bytes when it is approved. So nothing
//! here is proof of what the bytes do: before the broker sends them, it derives [`Call`] from
//! them, commits to that with [`CallAccess::live_commitment`], and holds both to what was
//! approved with [`Operation::verify_bytes`](crate::operation::Operation::verify_bytes). See
//! `docs/proxy-operation.md`.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::Status;
use crate::{
    Ended, Fingerprint, Id, ParseError, SecretName, SessionLabel, TargetName, UnixUser,
    operation::{Digest, frame},
    release::RepoName,
};

mod checks;
mod shown;

pub use checks::{
    MAX_COMMIT_BYTES, is_branch, is_command, is_commit, is_headers, is_method, is_path,
    is_pushed_branch, is_query, is_rights, is_service_query,
};
pub use shown::Shown;

use checks::{
    branch, check_branch, check_command, check_commit, check_headers, check_method, check_object,
    check_pack, check_path, check_query, check_right, check_service_query, checked, command,
    commit, headers, method, object, pack, path, query, right, service_query, wait,
};

#[cfg(test)]
mod tests;

const fn invalid(reason: &'static str) -> ParseError {
    ParseError::new("call", reason)
}

/// All that a person is shown of what a call does.
///
/// Reading one checks the form of each part, as [`Self::check`] does. Whether the call is one
/// that warden knows, and needs this right, the broker tells from its bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Call {
    /// One call of GitHub's API.
    Github {
        #[serde(deserialize_with = "method")]
        method: String,
        /// Without the query.
        #[serde(deserialize_with = "path")]
        path: String,
        /// Without the question mark. Empty if there is none.
        #[serde(deserialize_with = "query")]
        query: String,
        /// The permissions that it needs, such as `contents:read,issues:write`.
        #[serde(deserialize_with = "right")]
        right: String,
        body: Shown,
    },
    /// One request of a git fetch. What it asks git for is not shown, only that it can change
    /// nothing. The approval is still of its exact bytes, by [`CreateCall::digest`].
    Fetch {},
    /// The list of branches and tags that git gives to whoever is about to push. Its bytes are also
    /// those that ask for the list of a fetch, so only this says which of the two was approved.
    PushRefs {},
    /// One update of one branch by a git push. What the commits hold is not shown.
    Push {
        /// Without `refs/heads/`.
        #[serde(deserialize_with = "branch")]
        branch: String,
        /// The commit that the branch is at. It is 40 zeros for a branch that the push creates.
        #[serde(deserialize_with = "commit")]
        old: String,
        #[serde(deserialize_with = "commit")]
        new: String,
        /// The commits and files as git packs them. It never has a text.
        #[serde(deserialize_with = "pack")]
        pack: Shown,
    },
    /// One call of a service, with the credential that the broker has for it.
    Api {
        service: SecretName,
        #[serde(deserialize_with = "method")]
        method: String,
        /// Without the query.
        #[serde(deserialize_with = "path")]
        path: String,
        /// Without the question mark. Empty if there is none.
        #[serde(deserialize_with = "service_query")]
        query: String,
        /// Each a name and a value, in the order in which they are sent.
        #[serde(deserialize_with = "headers")]
        headers: Vec<(String, String)>,
        body: Shown,
    },
    /// One command on an SSH target, by the login that the broker has for it.
    Ssh {
        target: TargetName,
        user: UnixUser,
        /// All of it, as it is what runs.
        #[serde(deserialize_with = "command")]
        command: String,
        /// What the command gets as its standard input.
        stdin: Shown,
    },
    /// One signature on one commit, by the key that the broker has for it. Only the signature leaves
    /// the broker.
    Commit {
        /// The commit object as git writes it, without a signature. These are the bytes that are
        /// signed, so the digest of the call is that of the object.
        #[serde(deserialize_with = "object")]
        object: Shown,
    },
}

impl Call {
    /// Checks one that was made in code as reading does, so that what is approved can be stored
    /// and read again.
    ///
    /// # Errors
    /// If a part does not have its form, the body has a text that is not that of its bytes, or a pack
    /// has one.
    pub fn check(&self) -> Result<(), ParseError> {
        match self {
            Self::Github {
                method,
                path,
                query,
                right,
                body,
            } => {
                check_method(method)?;
                check_path(path)?;
                check_query(query)?;
                check_right(right)?;
                body.check()
            }
            Self::Fetch {} | Self::PushRefs {} => Ok(()),
            Self::Push {
                branch,
                old,
                new,
                pack,
            } => {
                check_branch(branch)?;
                check_commit(old)?;
                check_commit(new)?;
                check_pack(pack)
            }
            Self::Api {
                service: _,
                method,
                path,
                query,
                headers,
                body,
            } => {
                check_method(method)?;
                check_path(path)?;
                check_service_query(query)?;
                check_headers(headers)?;
                body.check()
            }
            Self::Ssh { command, stdin, .. } => {
                check_command(command)?;
                stdin.check()
            }
            Self::Commit { object } => check_object(object),
        }
    }

    /// What is stored of it.
    #[must_use]
    pub fn action(&self) -> CallAction {
        match self {
            Self::Github {
                method,
                path,
                right,
                ..
            } => CallAction::Github {
                method: method.clone(),
                path: path.clone(),
                right: right.clone(),
            },
            Self::Fetch {} => CallAction::Fetch {},
            Self::PushRefs {} => CallAction::PushRefs {},
            Self::Push { branch, .. } => CallAction::Push {
                branch: branch.clone(),
            },
            Self::Api {
                service,
                method,
                path,
                ..
            } => CallAction::Api {
                service: service.clone(),
                method: method.clone(),
                path: path.clone(),
            },
            Self::Ssh { target, user, .. } => CallAction::Ssh {
                target: target.clone(),
                user: user.clone(),
            },
            Self::Commit { .. } => CallAction::Commit {},
        }
    }
}

/// What a [`Call`] does, without what it sends: a query and a body can hold secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CallAction {
    Github {
        #[serde(deserialize_with = "method")]
        method: String,
        /// Without the query.
        #[serde(deserialize_with = "path")]
        path: String,
        #[serde(deserialize_with = "right")]
        right: String,
    },
    Fetch {},
    PushRefs {},
    Push {
        /// Without `refs/heads/`.
        #[serde(deserialize_with = "branch")]
        branch: String,
    },
    Api {
        service: SecretName,
        #[serde(deserialize_with = "method")]
        method: String,
        /// Without the query.
        #[serde(deserialize_with = "path")]
        path: String,
    },
    Ssh {
        target: TargetName,
        user: UnixUser,
    },
    Commit {},
}

impl CallAction {
    /// Who gets the call, as a person knows it. A signature is warden's own.
    #[must_use]
    pub fn provider_name(&self) -> &str {
        match self {
            Self::Github { .. } | Self::Fetch {} | Self::PushRefs {} | Self::Push { .. } => {
                "GitHub"
            }
            Self::Api { service, .. } => service.as_str(),
            Self::Ssh { target, .. } => target.as_str(),
            Self::Commit {} => "Warden",
        }
    }

    /// The GitHub permissions that it needs, such as `contents:read,issues:write`. `None` if it
    /// does not go to GitHub.
    #[must_use]
    pub fn rights(&self) -> Option<&str> {
        match self {
            Self::Github { right, .. } => Some(right),
            Self::Fetch {} => Some("contents:read"),
            // GitHub gives the list of a push only to whoever may write.
            Self::PushRefs {} | Self::Push { .. } => Some("contents:write"),
            Self::Api { .. } | Self::Ssh { .. } | Self::Commit {} => None,
        }
    }
}

/// Asks for one call. All of it is what the app says. A [`Shown`] without a text can have a false
/// size or leave out a text that could be shown, so the broker compares the body with the real one
/// before it sends anything.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCall {
    pub generation: Id,
    /// Names the call: asking again with the same one asks nobody twice.
    pub nonce: Id,
    pub repository: RepoName,
    pub call: Call,
    /// SHA-256 of the exact bytes that the app hands over once the call is approved.
    pub digest: Digest,
    /// Left out if it is [`WithoutRule::Ask`], as by an app that does not know the field.
    #[serde(default, skip_serializing_if = "WithoutRule::is_ask")]
    pub without_rule: WithoutRule,
}

/// What becomes of a call that no rule of the owner approves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WithoutRule {
    /// The owner is asked.
    #[default]
    Ask,
    /// It is refused at once, for an app that nobody waits at.
    Refuse,
}

impl WithoutRule {
    #[must_use]
    pub fn is_ask(&self) -> bool {
        *self == Self::Ask
    }
}

/// Asks what would become of calls if they were asked for now. Nobody is asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckCalls {
    pub project: Id,
    /// The session that would ask. Without one, no rule for one session covers a call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<Id>,
    pub repository: RepoName,
    /// 1 to 20 of them, each looked at by itself.
    #[serde(deserialize_with = "checked")]
    pub calls: Vec<CallAction>,
}

/// What would become of one call of [`CheckCalls`]. It promises nothing: a rule can be stopped or
/// used up before the call is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckedCall {
    /// Whether a rule would approve it.
    pub covered: bool,
    /// That rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<Id>,
    /// Why none would. Neither this nor a rule is there for a call that is not taken at all, whoever
    /// approves it. With [`RefusedCall::NoRule`] the broker did not look whether it is configured for
    /// the call, so asking the owner for it can still give an error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<RefusedCall>,
}

/// What became of a call that was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Decided {
    /// It may be sent, before `use_before` in Unix seconds.
    Approved {
        operation: Id,
        request: Id,
        /// The rule that approved it, if a person did not.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule: Option<Id>,
        use_before: i64,
    },
    /// A person is asked, until `expires_at` in Unix seconds.
    Waiting {
        operation: Id,
        request: Id,
        fingerprint: Fingerprint,
        expires_at: i64,
    },
    /// Nobody is asked.
    Refused { reason: RefusedCall },
}

/// Why nobody is asked about a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusedCall {
    /// The project may not ask for it.
    NotEnrolled,
    /// No rule approves it, and its app said [`WithoutRule::Refuse`].
    NoRule,
}

/// Names a call that was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallReference {
    pub generation: Id,
    pub operation: Id,
    /// How long the answer may be held back until something changes: 0 to 30 seconds.
    #[serde(default, deserialize_with = "wait")]
    pub wait: u8,
}

/// Where a call stands.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallStatus {
    pub status: Status,
    pub request: Id,
    /// The rule that approved it, if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<Id>,
    /// What ended it before it was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
    /// The end of the time in which an approved call may be sent, in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_before: Option<i64>,
    /// What the approval covers since the command behind the call stopped waiting. Left out if that is
    /// over and no later call used it. It covers nothing while what the app may ask for, or where the
    /// call goes, is not as it was, which this does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<CallPass>,
}

/// An approval that covers the next same call of the session, once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallPass {
    /// When it ends if nothing uses it, in Unix seconds.
    pub ends_at: i64,
    /// The request of the later call that used it. It covers nothing more then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_by: Option<Id>,
}

/// One call that a trusted app asks for, as its request stores it. It holds no query, header, body,
/// command, commit or credential.
///
/// Its digest is still a plain SHA-256 of the call's bytes, without a salt, and it is stored and
/// printed with `Debug`. Whoever sees it can confirm a guess of the bytes, so a body that is easy
/// to guess is not hidden by it.
///
/// Reading one takes a label by the rules for stored text, which let some blank characters
/// through. Whoever makes one from what an app sent applies the rules for new text to the label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallAccess {
    pub app: Id,
    pub project: Id,
    /// What the app calls the project. Warden knows it by its ID.
    pub project_label: SessionLabel,
    pub repository: RepoName,
    /// GitHub's, for a call of GitHub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<u64>,
    pub session: Id,
    /// The launch it belongs to.
    pub generation: Id,
    pub action: CallAction,
    /// That of [`CreateCall`]. It is not the digest of the [`Operation`], which commits to this
    /// through [`Self::commitment`].
    ///
    /// [`Operation`]: crate::operation::Operation
    pub digest: Digest,
}

impl CallAccess {
    /// Commits to this and to all of `shown`, the call as the person who decides sees it: also
    /// to the query and the body, which are not stored. It goes into
    /// [`Scope::call`](crate::operation::Scope::call), so that an approval is of what was shown.
    ///
    /// This is for the scope that a person is asked about. When the call is sent, that of the live
    /// scope comes from [`Self::live_commitment`] alone.
    ///
    /// # Errors
    /// If `shown` could not be read, or does something else than what this stores.
    pub fn commitment(&self, shown: &Call) -> Result<Digest, ParseError> {
        shown.check()?;
        if shown.action() != self.action {
            return Err(invalid("what is shown is not what is stored"));
        }
        let unwritable = |_| invalid("it has no JSON form");
        let mut hash = Sha256::new();
        hash.update(b"warden-launcher-call-v1\0");
        frame(&mut hash, &serde_json::to_vec(self).map_err(unwritable)?)?;
        frame(&mut hash, &serde_json::to_vec(shown).map_err(unwritable)?)?;
        hex::encode(hash.finalize()).parse()
    }

    /// [`Self::commitment`] when the call is about to be sent: the only way to obtain
    /// [`Scope::call`] of the `live` scope that [`Operation::verify_bytes`] takes. The scope that
    /// was approved is never passed as the live one, as it would agree with itself.
    ///
    /// `derived` is what the broker reads in `bytes`, with [`Shown::of`] the real body. It is
    /// never what the app described: the app could describe a harmless call and give the digest
    /// of the bytes of another. This cannot check that `derived` was read from `bytes`: that is
    /// the caller's duty.
    ///
    /// The result is that of the approved scope only if the person was shown `derived`.
    /// [`Operation::verify_bytes`] compares the two.
    ///
    /// [`Scope::call`]: crate::operation::Scope::call
    /// [`Operation::verify_bytes`]: crate::operation::Operation::verify_bytes
    ///
    /// # Errors
    /// If `bytes` are not those that this was stored for, or `derived` could not be read or does
    /// something else than what this stores.
    pub fn live_commitment(&self, derived: &Call, bytes: &[u8]) -> Result<Digest, ParseError> {
        if self.digest != Digest::of(bytes) {
            return Err(invalid("the bytes are not those that were asked for"));
        }
        self.commitment(derived)
    }
}
