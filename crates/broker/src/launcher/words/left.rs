//! What the owner is told of a call whose command stopped waiting, and of what an answer to it is
//! still good for. Every page and an approver device take it from here.

use warden_broker_proto::launch::call::{Call, CallAccess, CallAction};

use super::{NODE_UNCHECKED, NODE_UNCHECKED_EACH, Told, commit, git, hides_body, service, ssh};

/// What happened, before what each answer does.
pub(crate) const STOPPED: &str = "The command that asked stopped waiting.";

/// What the owner is told of an answer to what was shown before the command left. Nothing came of
/// it, as it would have approved something else.
pub(crate) const LEFT_SINCE: &str = "the command behind this call stopped waiting, so this request \
                                     reads differently now and nothing was approved: load it again";

/// What the review of a rule says in place of [`ALSO_APPROVES`](super::ALSO_APPROVES).
pub(crate) const LEFT_NOT_SENT: &str = "The command that asked stopped waiting, so this call is not \
                                        sent. If it is tried again, the rule covers it.";

/// What the review of a rule calls the call that it was made of, which is not sent.
pub(crate) const LEFT_ASKED: &str = "What was asked for";

/// What the owner is told once a rule is saved with a call that is not sent.
pub(crate) const RULE_SAVED: &str = "The rule is saved.";

/// What Access says of a pass that nothing can use as things are.
pub(crate) const PASS_COVERS_NOTHING: &str = "This covers nothing any more: what the app may ask \
                                              for, or where the call goes, changed since you \
                                              answered.";

/// What the dialog that ends a pass says, and what the owner is told once it ended.
pub(crate) const END_PASS: &str = "End this approval?";
pub(crate) const ENDING_PASS: &str =
    "If this session tries again, it asks you, unless a saved rule or another approval covers it.";
pub(crate) const PASS_ENDED: &str = "Ended. If this session tries again, it asks you, unless a saved rule or another approval covers it.";

/// What History says after [`STOPPED`] of a pass that a call used, and of one that none can use any
/// more.
pub(crate) const PASS_USED: &str = "A later call used your approval";
pub(crate) const PASS_UNUSED: &str = "No later call used your approval.";

/// What History says after [`STOPPED`] of a pass that is open, before when it ends.
pub(crate) fn pass_covers_until(access: &CallAccess) -> &'static str {
    match access.action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => "Your approval covers the same call once, until ",
        CallAction::Ssh { .. } => "Your approval covers the same command once, until ",
        CallAction::Commit {} => "Your approval covers the same commit once, until ",
    }
}

/// What Access says of the pass for `access`.
pub(crate) fn pass_lets(access: &CallAccess) -> String {
    let goes = goes(&access.action);
    format!("If this session tries again, {goes} one time without asking you.")
}

/// What the one use of an earlier answer does.
const fn goes(action: &CallAction) -> &'static str {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => "the same call goes through",
        CallAction::Ssh { .. } => "the same command runs",
        CallAction::Commit {} => "the same commit is signed",
    }
}

/// What comes after the wait for the owner.
const fn done(action: &CallAction) -> &'static str {
    match action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => "the call is sent",
        CallAction::Ssh { .. } => "the command runs",
        CallAction::Commit {} => "the commit is signed",
    }
}

/// What an approval of the call `held`, which its request stores as `access`, does once its command
/// left: nothing can be held to an approval of what the owner was not shown. It names no button, as a
/// card on Pending has none that approves.
pub(crate) fn left_answer(access: &CallAccess, held: &Call) -> String {
    if hides_body(held) {
        return "There is nothing to approve once now: a part of this is not shown.".to_owned();
    }
    let through = match access.action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. }
        | CallAction::Api { .. } => "the same call through",
        CallAction::Ssh { .. } => "the same command run",
        CallAction::Commit {} => "the same commit be signed",
    };
    format!("Approving once lets {through} one time if this session tries again within 10 minutes.")
}

/// What warden does with a call once it is approved, and what its signature then says.
const ONCE_APPROVED: [&str; 4] = [service::SENT, ssh::SENT, commit::MEANING, commit::ONCE];

/// Each sentence that speaks of the one call, and what it says of the calls that a rule covers.
const UNDER_A_RULE: [(&str, &str); 12] = [
    (service::SENT, service::SENT_EACH),
    (ssh::SENT, ssh::SENT_EACH),
    (git::PUSH_MOVES, git::PUSH_MOVES_EACH),
    (git::PUSH_CREATES, git::PUSH_CREATES_EACH),
    (git::PUSH_CHECKED, git::PUSH_CHECKED_EACH),
    (git::PUSH_REFS_TOKEN, git::PUSH_REFS_TOKEN_EACH),
    (git::FETCH_UNSEEN, git::FETCH_UNSEEN_EACH),
    (git::FETCH_ASKS, git::FETCH_ASKS_EACH),
    (commit::ONCE, commit::EACH),
    (commit::MEANING, commit::MEANING_EACH),
    (commit::SIGNS, commit::UNSIGNED),
    (NODE_UNCHECKED, NODE_UNCHECKED_EACH),
];

/// What `said` says of the calls that a rule covers, if it speaks of one call.
fn under_a_rule(said: &str) -> Option<&'static str> {
    let mut all = UNDER_A_RULE.iter();
    all.find_map(|(once, later)| (*once == said).then_some(*later))
}

impl Told {
    /// What is told of a left call in the review of a rule. No answer there has this call sent: what
    /// warden does is said of the calls that the rule covers, and nothing says that this one runs.
    pub(crate) fn of_later_calls(mut self) -> Self {
        for said in &mut self.details {
            if let Some(later) = under_a_rule(said) {
                *said = later;
            }
        }
        if let Some(unseen) = &mut self.unseen {
            if let Some(later) = under_a_rule(unseen) {
                later.clone_into(unseen);
            } else if let Some(target) = unseen.strip_prefix(ssh::RUNS_ON) {
                *unseen = format!("{}{target}", ssh::ASKED_ON);
            }
        }
        self
    }

    /// What is told of the call `held` once its command left, if a part of it is not shown: no answer
    /// has it sent, so nothing says what warden does then.
    pub(crate) fn never_sent(mut self, held: &Call) -> Self {
        if let Some(warning) = &mut self.warning {
            warning.checked = None;
        }
        self.details.retain(|said| !ONCE_APPROVED.contains(said));
        if matches!(held, Call::Commit { .. }) {
            self.unseen = Some(commit::UNSIGNED.to_owned());
        }
        self
    }
}

/// What the details of a left call say of every answer that lets nothing through. The session may have
/// asked for the same more than once, and each answer is for one of these requests.
pub(crate) fn left_asks_again(held: &Call) -> &'static str {
    if hides_body(held) {
        "Whatever you answer, the next try asks you again, unless a saved rule covers it."
    } else {
        "If you deny or ignore this, the next try asks you again, unless an approval on Access or a saved rule covers it."
    }
}

/// What an approval of `held` becomes if its command leaves later. `None` if it becomes nothing.
pub(crate) fn carries_over(access: &CallAccess, held: &Call) -> Option<String> {
    let (goes, done) = (goes(&access.action), done(&access.action));
    (!hides_body(held)).then(|| {
        format!(
            "If the command that asked stops waiting before {done}, your approval counts for 10 \
             minutes: {goes} one time if this session tries again."
        )
    })
}

/// What the owner is told once the approval of `held` is stored, whose command had left.
pub(crate) fn approved_left(access: &CallAccess, held: &Call) -> String {
    if hides_body(held) {
        return "Approved, but nothing comes of it: the command that asked stopped waiting."
            .to_owned();
    }
    let goes = goes(&access.action);
    format!("Approved: {goes} one time if this session tries again within 10 minutes.")
}
