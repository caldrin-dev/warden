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
use crate::requests::automatic::{OnOffer, RulePlan, RuleTarget};
use crate::requests::{Destination, PendingView};

mod github;
mod launch;

pub(crate) use self::launch::{new_rule_in_words, replaces_yours, rule_in_words};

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
    #[error("releases are approved ahead only with the passkey")]
    ReleaseRule,
    #[error("an app is trusted only with the passkey")]
    TrustedApp,
    #[error("a sensitive GitHub permission is approved only with the passkey")]
    SensitiveGithub,
    /// The owner, or the app whose calls it is for, paused the rule for the same calls, or warden
    /// stopped it for a review.
    #[error("a rule that was stopped is enabled again only with the passkey")]
    StoppedRule,
    /// The launcher gave only the size and the hash of the body of a call of GitHub's API, and what
    /// the body does is its claim. Not so of a git push, whose pack is never shown: a device shows its
    /// branch, its commits and the size and hash of its pack, all of which warden checks before it
    /// sends the push, and says that the content is not shown. The approval page has no more.
    #[error("this call has bytes that an approver device cannot show")]
    NotShown,
    #[error("this request is too long to show whole on an approver device")]
    TooLong,
}

impl NeedsPasskey {
    /// Its name for a program.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::ReleaseRule => "release_rule",
            Self::TrustedApp => "trusted_app",
            Self::SensitiveGithub => "sensitive_github",
            Self::StoppedRule => "stopped_rule",
            Self::NotShown => "not_shown",
            Self::TooLong => "too_long",
        }
    }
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
            | Access::ReleasePermission { .. }
            | Access::TrustedApp(_) => Self::Agent,
        }
    }

    /// The label of a line with `what` it wrote.
    fn label(self, what: &str) -> String {
        match self {
            Self::Agent => format!("{what} (from the agent)"),
            Self::Launcher => format!("{what} (from the launcher)"),
        }
    }
}

/// One line of a text, for a page that sets its label and its value apart. The value has every
/// character that does not show as itself written out.
pub(crate) struct Line {
    pub(crate) label: String,
    pub(crate) value: String,
}

impl Line {
    fn new(label: String, value: &str, form: Form) -> Self {
        let value = visible(value, form);
        Self { label, value }
    }

    /// A line of warden's.
    pub(crate) fn said(label: &str, value: &str) -> Self {
        Self::new(label.to_owned(), value, Form::Plain)
    }

    /// As [`Self::said`], for a sentence in which [`plain`] wrote out what a launcher gave: its escapes
    /// stay as they are.
    pub(crate) fn said_as_shown(label: String, value: &str) -> Self {
        Self::new(label, value, Form::Escaped)
    }

    /// A line of `what` a launcher wrote, under a label that says so.
    pub(crate) fn from_launcher(what: &str, value: &str) -> Self {
        Self::new(Asker::Launcher.label(what), value, Form::Plain)
    }

    /// As [`Self::from_launcher`], for `json` that warden wrote: its escapes stay as they are.
    pub(crate) fn json_from_launcher(what: &str, json: &str) -> Self {
        Self::new(Asker::Launcher.label(what), json, Form::Escaped)
    }

    /// As [`Self::from_launcher`], for a line of a `text` in which every character is known to show
    /// as itself: a backslash stays one, as nothing there has to be written out.
    pub(crate) fn text_from_launcher(what: &str, text: &str) -> Self {
        Self::new(Asker::Launcher.label(what), text, Form::Escaped)
    }

    /// The label as a page has it, with a capital letter.
    pub(crate) fn heading(&self) -> String {
        heading(&self.label)
    }
}

fn heading(label: &str) -> String {
    let mut rest = label.chars();
    let first = rest.next().map(|first| first.to_ascii_uppercase());
    first.into_iter().chain(rest).collect()
}

/// The label of `what` a launcher wrote, as a page has it.
pub(crate) fn launchers_heading(what: &str) -> String {
    heading(&Asker::Launcher.label(what))
}

/// `text` on one line, with every character that does not show as itself written out.
pub(crate) fn plain(text: &str) -> String {
    visible(text, Form::Plain)
}

/// As [`plain`], for a part of a valid `json`: its own escapes stay as they are.
pub(crate) fn plain_json(json: &str) -> String {
    visible(json, Form::Escaped)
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
    /// neither has a `\u{…}`. Or a text without a character that would be written out.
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
fn visible(text: &str, form: Form) -> String {
    let mut line = String::with_capacity(text.len());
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
    line
}

fn push_line(lines: &mut String, line: &Line) {
    lines.push_str(&line.label);
    lines.push_str(": ");
    lines.push_str(&line.value);
    lines.push('\n');
}

impl Lines {
    /// The label and the value of each line, those of warden's and those of the asker's.
    #[cfg(test)]
    pub(crate) fn parts(&self) -> [Vec<(String, String)>; 2] {
        [&self.warden, &self.agent].map(|text| {
            let lines = text.lines().map(|line| line.split_once(": ").unwrap());
            lines
                .map(|(label, value)| (label.to_owned(), value.to_owned()))
                .collect()
        })
    }

    /// A line of warden's.
    pub(crate) fn say(&mut self, label: &'static str, value: impl AsRef<str>) {
        self.push_said(&Line::said(label, value.as_ref()));
    }

    /// As [`Self::say`], for a line that a page has too.
    pub(crate) fn push_said(&mut self, line: &Line) {
        push_line(&mut self.warden, line);
    }

    /// A line of what a launcher wrote, which a page has too.
    pub(crate) fn push_quoted(&mut self, line: &Line) {
        push_line(&mut self.agent, line);
    }

    /// A line of warden's that has its place among the launcher's, as a page has it.
    pub(crate) fn say_among_quoted(&mut self, label: &'static str, value: &str) {
        push_line(&mut self.agent, &Line::said(label, value));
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
        self.push_quoted(&Line::new(self.asker.label(what), value, form));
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

/// What a device shows of a `view` that `check_policy` takes, with nothing on offer but the request
/// itself. The same view gives the same bytes.
///
/// # Errors
/// Why only the passkey can decide. A `view` that no approval would take can also give a text:
/// whoever asks for one checks that first.
pub(crate) fn display(view: &PendingView) -> Result<Display, NoDisplay> {
    display_offering(view, &OnOffer::default())
}

/// As [`display`], with a line for each of the `rules` that the owner can save with the approval. If
/// the text has no room for all of these lines, it has none and nothing is on offer but the request:
/// a device never offers what it does not say.
///
/// # Errors
/// As [`display`]. Both have the same ones for the same view.
pub(crate) fn display_offering(view: &PendingView, rules: &OnOffer) -> Result<Display, NoDisplay> {
    let mut lines = lines_of(view)?;
    let mut text = text_of(view, &lines)?;
    let mut scopes = vec![DecisionScope::Once];
    for (scope, plan) in rules.plans() {
        lines.push_said(&line_of(plan)?);
        scopes.push(scope);
    }
    match text_of(view, &lines) {
        Ok(with_rules) => text = with_rules,
        Err(NeedsPasskey::TooLong) => scopes.truncate(1),
        Err(why) => return Err(why.into()),
    }
    Ok(Display {
        text,
        windows: windows(view),
        scopes,
    })
}

/// What a device says of the rule that `plan` saves for the calls of a trusted app.
fn line_of(plan: &RulePlan) -> Result<Line, NoDisplay> {
    let [rule] = plan.scopes.as_slice() else {
        return Err(NoDisplay::Inconsistent);
    };
    match &rule.target {
        RuleTarget::Call(covers) => Ok(launcher::words::rule_on_offer(
            &rule.agent,
            covers,
            plan.replaced(),
        )),
        RuleTarget::Installation { .. }
        | RuleTarget::Github(_)
        | RuleTarget::Exact(_)
        | RuleTarget::Releases(_)
        | RuleTarget::Operation(_) => Err(NoDisplay::Inconsistent),
    }
}

/// The whole text that has `lines`.
fn text_of(view: &PendingView, lines: &Lines) -> Result<String, NeedsPasskey> {
    let mut text = format!("warden-display-v1\n{}{}", lines.warden, lines.agent);
    let fingerprint = &view.fingerprint;
    let forms = format!("{} ({fingerprint})", fingerprint.words());
    push_line(&mut text, &Line::said("fingerprint", &forms));
    if text.len() > TEXT_MAX {
        return Err(NeedsPasskey::TooLong);
    }
    Ok(text)
}

/// The lines about the request of `view`.
fn lines_of(view: &PendingView) -> Result<Lines, NoDisplay> {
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
            launcher::words::told(
                held.call(),
                held.address(),
                held.signer(),
                access,
                &request.goal,
            )
            .write(&mut lines);
            if view.is_left {
                let answers = launcher::words::left_answer(access, held.call());
                lines.say("caller", format!("{} {answers}", launcher::words::STOPPED));
            }
        }
        (Access::Release { .. }, _) => return Err(NeedsPasskey::Release.into()),
        (Access::ReleasePermission { .. }, _) => return Err(NeedsPasskey::ReleaseRule.into()),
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
    match asker {
        Asker::Agent => lines.quote("reason", request.goal.as_str()),
        // The lines of its call have it, beside the project.
        Asker::Launcher => {}
    }
    if let Some(session) = &request.session {
        lines.quote("session", session.to_string());
    }
    if let Some(link) = &request.link {
        lines.quote("link", link.to_string());
    }
    Ok(lines)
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
        Access::Call(call) => return launcher::words::extent(call).to_owned(),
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
