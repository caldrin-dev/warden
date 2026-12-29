//! What an approver device shows of a waiting request (`docs/approver-devices.md`): lines
//! `label: value` of plain text, made from what the approval page is made from. It is for the
//! whole request.
//!
//! No value can end its line, or leave a gap that looks like the end of one, as [`Lines`] writes
//! every hidden character and every space beyond a single one as `\u{…}`. What the agent wrote,
//! and is more than a name that warden checked, stands only under a label that ends in
//! `(from the agent)`. What the request is for says it all or is refused: nothing is shortened.

use std::fmt::Write as _;

use sha2::{Digest as _, Sha256};
use warden_broker_proto::approver::{DecidedWindow, DecisionScope};
use warden_broker_proto::{
    Access, GrantAccess, UnixUser, Window, is_hidden_char, is_presentation_selector,
};

use crate::approval::pages::window_words;
use crate::approval::{api_scope, words};
use crate::launcher;
use crate::policy::{ApiSecretPolicy, SshMode, SshTarget, methods_label};
use crate::requests::{Destination, PendingView};

mod github;
mod launch;

pub(crate) use self::launch::rule_in_words;

/// The most that a text can have, in bytes.
const TEXT_MAX: usize = 16 * 1024;

/// What access that cannot change anything is called.
pub(crate) const READ_ONLY: &str = "Read-only";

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
    /// The owner paused the rule for the same calls, or warden stopped it for a review.
    #[error("a rule that was stopped is enabled again only with the passkey")]
    StoppedRule,
    /// The launcher gave only the size and the hash of what the call sends.
    #[error("this call has bytes that an approver device cannot show")]
    NotShown,
    #[error("this request is too long to show whole on an approver device")]
    TooLong,
}

/// Whether only the passkey can give `access`, whatever an approver device was shown. What stores
/// a grant asks this by itself.
pub(crate) fn keeps_passkey(access: &GrantAccess) -> bool {
    match access {
        GrantAccess::Release(_) => true,
        // A permission that this broker cannot read may be a sensitive one.
        GrantAccess::GithubToken(token) => match token.permissions.known() {
            Ok(permissions) => github::is_sensitive(&permissions),
            Err(_) => true,
        },
        GrantAccess::Ssh(_)
        | GrantAccess::Relay(_)
        | GrantAccess::Api(_)
        | GrantAccess::CommitSigning(_) => false,
    }
}

/// Why a request has no text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NoDisplay {
    #[error(transparent)]
    NeedsPasskey(#[from] NeedsPasskey),
    /// `check_policy` refuses such a view, or it is not made at all.
    #[error("the view of a request does not hold what the request is about")]
    Inconsistent,
}

/// Who asks, whose words stand only under a label that says so.
#[derive(Clone, Copy, Default)]
enum Asker {
    #[default]
    Agent,
    Launcher,
}

impl Asker {
    /// Whoever asks for `access`.
    const fn of(access: &Access) -> Self {
        match access {
            Access::Call(_) => Self::Launcher,
            Access::Ssh { .. }
            | Access::Api { .. }
            | Access::CommitSigning {}
            | Access::GithubToken(_)
            | Access::Release { .. }
            | Access::Operation(_)
            | Access::Permission(_)
            | Access::TrustedApp(_) => Self::Agent,
        }
    }

    /// What names the goal of its request.
    const fn goal(self) -> &'static str {
        match self {
            Self::Agent => "reason",
            Self::Launcher => launcher::words::GOAL,
        }
    }

    /// What the label of a line of its words ends in.
    const fn mark(self) -> &'static str {
        match self {
            Self::Agent => "(from the agent)",
            Self::Launcher => "(from the launcher)",
        }
    }
}

/// The lines of a text: those with warden's words, and after them those with the words of whoever
/// asks.
#[derive(Default)]
pub(crate) struct Lines {
    asker: Asker,
    warden: String,
    agent: String,
}

/// What a value is before its line is written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Plain,
    /// Bytes that `escape_ascii` wrote out, or JSON: a backslash there is already unambiguous, as
    /// neither has a `\u{…}`.
    Escaped,
}

/// Whether `c` draws nothing or only a gap where it stands, between `before` and `after`. A gap of
/// one plain space inside a value is what words have between them.
fn is_blank(c: char, before: Option<char>, after: Option<char>) -> bool {
    match c {
        ' ' => matches!(before, None | Some(' ')) || after.is_none(),
        // They choose how the character before them is drawn, if there is one.
        _ if is_presentation_selector(c) => {
            before.is_none_or(|before| before == ' ' || is_presentation_selector(before))
        }
        _ => c.is_whitespace() || is_hidden_char(c),
    }
}

/// `text` on one line, with every character that does not show as itself written out, and every
/// gap that is wider than one space.
fn push_visible(line: &mut String, text: &str, form: Form) {
    let mut before = None;
    let mut rest = text.chars().peekable();
    while let Some(c) = rest.next() {
        if is_blank(c, before, rest.peek().copied()) || (c == '\\' && form == Form::Plain) {
            line.extend(c.escape_unicode());
        } else {
            line.push(c);
        }
        before = Some(c);
    }
}

fn push_line(lines: &mut String, label: &str, value: &str, form: Form) {
    lines.push_str(label);
    lines.push_str(": ");
    push_visible(lines, value, form);
    lines.push('\n');
}

/// Each line of `text` as its label and its value: a label ends at the first `: `.
fn parts(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|line| line.split_once(": "))
}

impl Lines {
    /// For a request of a trusted app that is a launcher.
    pub(crate) fn of_launcher() -> Self {
        Self {
            asker: Asker::Launcher,
            ..Self::default()
        }
    }

    /// The label and the value of each line of warden's.
    pub(crate) fn said(&self) -> impl Iterator<Item = (&str, &str)> {
        parts(&self.warden)
    }

    /// The label and the value of each line of what the asker wrote.
    pub(crate) fn quoted(&self) -> impl Iterator<Item = (&str, &str)> {
        parts(&self.agent)
    }

    /// A line of warden's.
    pub(crate) fn say(&mut self, label: &'static str, value: impl AsRef<str>) {
        push_line(&mut self.warden, label, value.as_ref(), Form::Plain);
    }

    /// A line of what the asker wrote.
    pub(crate) fn quote(&mut self, what: &'static str, value: impl AsRef<str>) {
        self.quote_as(Form::Plain, what, value.as_ref());
    }

    /// A line of what the asker wrote, `escaped` by `escape_ascii`, which leaves the plain spaces,
    /// or as JSON.
    pub(crate) fn quote_escaped(&mut self, what: &'static str, escaped: &str) {
        self.quote_as(Form::Escaped, what, escaped);
    }

    fn quote_as(&mut self, form: Form, what: &'static str, value: &str) {
        let label = format!("{what} {}", self.asker.mark());
        push_line(&mut self.agent, &label, value, form);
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

/// What a device shows of a `view` that `check_policy` takes. The same view gives the same bytes.
///
/// # Errors
/// Why only the passkey can decide. A `view` that no approval would take can also give a text:
/// whoever asks for one checks that first.
pub(crate) fn display(view: &PendingView) -> Result<Display, NoDisplay> {
    let request = &view.request;
    let asker = Asker::of(&request.access);
    let mut lines = Lines {
        asker,
        ..Lines::default()
    };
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
            let review = view.operation.as_ref().ok_or(NoDisplay::Inconsistent)?;
            launch::call(&mut lines, call, review);
        }
        (Access::Permission(wanted), Destination::Permission(terms)) => {
            launch::ahead(&mut lines, &view.agent, wanted, terms)?;
        }
        (Access::Call(access), Destination::Call(held)) => {
            if launcher::words::hides_body(held.call()) {
                return Err(NeedsPasskey::NotShown.into());
            }
            launcher::words::lines(held.call(), access, &mut lines);
        }
        (Access::Release { .. }, _) => return Err(NeedsPasskey::Release.into()),
        (Access::TrustedApp(_), _) => return Err(NeedsPasskey::TrustedApp.into()),
        // A destination is chosen from the request's own access, so these do not happen.
        (
            Access::Ssh { .. }
            | Access::Api { .. }
            | Access::CommitSigning {}
            | Access::GithubToken(_)
            | Access::Operation(_)
            | Access::Call(_)
            | Access::Permission(_),
            _,
        ) => return Err(NoDisplay::Inconsistent),
    }
    lines.say("for", asked_for(view));
    lines.quote(asker.goal(), request.goal.as_str());
    if let Some(session) = &request.session {
        lines.quote("session", session.to_string());
    }
    if let Some(link) = &request.link {
        lines.quote("link", link.to_string());
    }
    let mut text = format!("warden-display-v1\n{}{}", lines.warden, lines.agent);
    let fingerprint = &view.fingerprint;
    let forms = format!("{} ({fingerprint})", fingerprint.words());
    push_line(&mut text, "fingerprint", &forms, Form::Plain);
    if text.len() > TEXT_MAX {
        return Err(NeedsPasskey::TooLong.into());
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
    if matches!(view.request.access, Access::Operation(_) | Access::Call(_)) {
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
    match &view.request.access {
        Access::Operation(call) => return words::extent(call).to_owned(),
        Access::Call(_) => return words::ONE_CALL.to_owned(),
        _ => {}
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

pub(crate) fn modify(what: &str) -> String {
    format!("Can modify: {what}")
}

fn api(lines: &mut Lines, view: &PendingView, policy: &ApiSecretPolicy) -> Result<(), NoDisplay> {
    let scope = api_scope(&view.request, policy).map_err(|_| NoDisplay::Inconsistent)?;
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
