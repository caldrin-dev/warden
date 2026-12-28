//! What an approver device shows of a waiting request (`docs/approver-devices.md`): lines
//! `label: value` of plain text, made from what the approval page is made from. It is for the
//! whole request.
//!
//! No value can end its line, as [`Lines`] writes every hidden character as `\u{…}`. What the
//! agent wrote, and is more than a name that warden checked, stands only under a label that ends
//! in `(from the agent)`. What the request is for says it all or is refused: nothing is shortened.

use std::fmt::Write as _;

use sha2::{Digest as _, Sha256};
use warden_broker_proto::approver::{DecidedWindow, DecisionScope};
use warden_broker_proto::{Access, UnixUser, Window, is_hidden_char};

use crate::approval::pages::window_words;
use crate::approval::{api_scope, words};
use crate::policy::{ApiSecretPolicy, SshMode, SshTarget, methods_label};
use crate::requests::{Destination, PendingView};

mod github;
mod launch;

/// The most that a text can have, in bytes.
const TEXT_MAX: usize = 16 * 1024;

/// What access that cannot change anything is called.
const READ_ONLY: &str = "Read-only";

/// What stands in warden's words for a name that the agent gave, which has its own line.
const NAMED_BELOW: &str = "(named below)";

/// What an approver device shows of a request, and what it offers to choose.
pub(crate) struct Display {
    /// At most [`TEXT_MAX`] bytes. It can hold what a call sends, so it is not for a log.
    pub(crate) text: String,
    /// From the shortest to the longest, or [`DecidedWindow::None`] alone for a call.
    pub(crate) windows: Vec<DecidedWindow>,
    pub(crate) scopes: Vec<DecisionScope>,
}

impl Display {
    /// What a statement and a decision hold of the text.
    pub(crate) fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.text.as_bytes()).into()
    }
}

/// Why only the passkey can approve a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NeedsPasskey {
    #[error("a release is approved only with the passkey")]
    Release,
    #[error("an app is trusted only with the passkey")]
    TrustedApp,
    #[error("a sensitive GitHub permission is approved only with the passkey")]
    SensitiveGithub,
    #[error("this request is too long to show whole on an approver device")]
    TooLong,
    /// Its policy does not say what the request would give.
    #[error("this request cannot be described for an approver device")]
    Unclear,
}

/// The lines of a text: those with warden's words, and after them those with the agent's.
#[derive(Default)]
struct Lines {
    warden: String,
    agent: String,
}

/// `text` on one line, with every character that does not show as itself written out.
fn push_visible(line: &mut String, text: &str) {
    for c in text.chars() {
        if is_hidden_char(c) {
            line.extend(c.escape_unicode());
        } else {
            line.push(c);
        }
    }
}

fn push_line(lines: &mut String, label: &str, value: &str) {
    lines.push_str(label);
    lines.push_str(": ");
    push_visible(lines, value);
    lines.push('\n');
}

impl Lines {
    /// A line of warden's.
    fn say(&mut self, label: &'static str, value: impl AsRef<str>) {
        push_line(&mut self.warden, label, value.as_ref());
    }

    /// A line of what the agent wrote.
    fn quote(&mut self, what: &'static str, value: impl AsRef<str>) {
        let label = format!("{what} (from the agent)");
        push_line(&mut self.agent, &label, value.as_ref());
    }

    /// What the access can do, which `danger` says the worst of, if it does not only read.
    fn can(&mut self, does: &str, danger: Option<&str>) {
        match danger {
            Some(danger) => {
                self.say("can", does);
                self.say("warning", danger);
            }
            None => self.say("can", format!("{READ_ONLY}: {does}")),
        }
    }
}

/// What a device shows, or why only the passkey can decide. The same view gives the same bytes.
///
/// # Errors
/// Why it needs the passkey. A `view` that no approval would take can also give a text: whoever
/// asks for one checks that apart.
pub(crate) fn display(view: &PendingView) -> Result<Display, NeedsPasskey> {
    let request = &view.request;
    let mut lines = Lines::default();
    let asks = words::asks(&request.access, false);
    lines.say("title", format!("{} asks{asks}", view.agent));
    match (&request.access, &view.destination) {
        (Access::Ssh { target, user, .. }, Destination::Ssh(policy)) => {
            ssh(&mut lines, user, target.as_str(), policy);
        }
        (Access::Api { .. }, Destination::Api(policy)) => api(&mut lines, view, policy)?,
        (Access::CommitSigning {}, Destination::CommitSigning(policy)) => {
            let access = "Sign this agent's commits with key";
            lines.say("access", format!("{access} {}", policy.key_fingerprint));
            lines.say("can", words::SIGNS_WITHOUT_ASKING);
            let meaning = [words::SIGNS_ANYTHING, words::SIGNATURE_MEANING].concat();
            lines.say("detail", meaning);
        }
        (Access::GithubToken(access), Destination::GithubToken(policy)) => {
            github::token(&mut lines, view, access, policy)?;
        }
        (Access::Operation(call), Destination::Operation(_)) => {
            let review = view.operation.as_ref().ok_or(NeedsPasskey::Unclear)?;
            launch::call(&mut lines, call, review);
        }
        (Access::Permission(wanted), Destination::Permission(terms)) => {
            launch::ahead(&mut lines, &view.agent, wanted, terms);
        }
        (Access::Release { .. }, _) => return Err(NeedsPasskey::Release),
        (Access::TrustedApp(_), _) => return Err(NeedsPasskey::TrustedApp),
        // A destination is chosen from the request's own access, so these do not happen.
        (
            Access::Ssh { .. }
            | Access::Api { .. }
            | Access::CommitSigning {}
            | Access::GithubToken(_)
            | Access::Operation(_)
            | Access::Permission(_),
            _,
        ) => return Err(NeedsPasskey::Unclear),
    }
    lines.say("for", asked_for(view));
    lines.quote("reason", request.goal.as_str());
    if let Some(session) = &request.session {
        lines.quote("session", session.to_string());
    }
    if let Some(link) = &request.link {
        lines.quote("link", link.to_string());
    }
    let mut text = format!("warden-display-v1\n{}{}", lines.warden, lines.agent);
    let fingerprint = &view.fingerprint;
    let forms = format!("{} ({fingerprint})", fingerprint.words());
    push_line(&mut text, "fingerprint", &forms);
    if text.len() > TEXT_MAX {
        return Err(NeedsPasskey::TooLong);
    }
    Ok(Display {
        text,
        windows: windows(view),
        scopes: vec![DecisionScope::Once],
    })
}

/// The longest window that the approval can have.
fn longest(view: &PendingView) -> Window {
    view.provider_window().unwrap_or(view.request.window)
}

/// The windows to choose from: the longest, and the usual ones that are shorter.
fn windows(view: &PendingView) -> Vec<DecidedWindow> {
    if matches!(view.request.access, Access::Operation(_)) {
        return vec![DecidedWindow::None];
    }
    let longest = longest(view);
    [Window::M15, Window::H1, Window::H4, Window::D1]
        .into_iter()
        .filter(|window| *window < longest)
        .chain([longest])
        .map(DecidedWindow::For)
        .collect()
}

/// How long, or how often, the agent asks to have the access.
fn asked_for(view: &PendingView) -> String {
    if let Access::Operation(call) = &view.request.access {
        return words::extent(call).to_owned();
    }
    let (asked, longest) = (view.request.window, longest(view));
    let mut said = window_words(asked);
    if longest < asked {
        let _ = write!(said, ", of which at most {}", window_words(longest));
    }
    said
}

fn ssh(lines: &mut Lines, user: &UnixUser, target: &str, policy: &SshTarget) {
    let mut access = words::ssh_line(user, target, &policy.host, policy.port);
    if policy.mode == SshMode::Relay {
        access.push_str(words::VIA_RELAY);
    }
    lines.say("access", access);
    lines.say("can", modify(words::SSH_MODIFIES));
    if policy.mode == SshMode::Cert {
        lines.say("warning", words::CERTIFICATES_LAST);
    }
}

fn modify(what: &str) -> String {
    format!("Can modify: {what}")
}

fn api(
    lines: &mut Lines,
    view: &PendingView,
    policy: &ApiSecretPolicy,
) -> Result<(), NeedsPasskey> {
    let scope = api_scope(&view.request, policy).map_err(|_| NeedsPasskey::Unclear)?;
    let grant = policy.grant_for(&scope);
    let access = format!(
        "use secret {} for {} on {}{} (header {})",
        grant.secret,
        methods_label(&grant.methods),
        grant.origin,
        grant.path_prefix,
        grant.header
    );
    lines.say("access", access);
    let can = scope.modify_warning();
    lines.say(
        "can",
        can.map_or(READ_ONLY.to_owned(), |what| modify(&what)),
    );
    let (prefix, suffix) = (policy.format.prefix(), policy.format.suffix());
    let pinned = if policy.ca_pem.is_some() { "yes" } else { "no" };
    let sent = format!("value {prefix}…{suffix}, pinned CA: {pinned}");
    lines.say("detail", sent);
    Ok(())
}

#[cfg(test)]
mod tests;
