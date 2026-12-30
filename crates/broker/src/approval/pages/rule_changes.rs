//! What a new version of an automatic approval rule changes, for the owner's review.
//!
//! A stored rule keeps a digest of its destination and only some of the settings behind it.
//! For a change that shows in the digest alone, the page says which settings it can be
//! about and shows what they are now, as the old values are gone.

use maud::{Html, html};

use super::{end_date, window_words};
use crate::policy::{ManifestSpec, methods_label};
use crate::requests::automatic::{
    CurrentSettings, ExactDetails, ExactScope, GithubScope, InstallationPermissions, ReleasesScope,
    RuleScope, RuleTarget,
};

/// The values that differ, and what else changed without an old value to show.
#[derive(Default)]
struct Changes {
    /// What it is, the old value and the new one.
    values: Vec<(String, String, String)>,
    notes: Vec<String>,
    /// The digest differs, so the owner has to compare the current settings.
    hidden: bool,
}

impl Changes {
    fn compare(&mut self, what: impl Into<String>, old: impl Into<String>, new: impl Into<String>) {
        let (old, new) = (old.into(), new.into());
        if old != new {
            self.values.push((what.into(), old, new));
        }
    }

    /// Note that `hidden` changed, or may have when a value listed since `before` can
    /// explain the new digest on its own.
    fn note_hidden(&mut self, before: usize, hidden: &str) {
        let verb = if self.values.len() == before {
            "changed"
        } else {
            "may have changed too"
        };
        self.notes.push(format!("{hidden} {verb}."));
    }
}

/// The section of the review that compares `old`, the saved rule, with `new`, which leads
/// to `current` now. `left` is how many releases a saved rule for releases can still approve.
pub(super) fn section(
    old: &RuleScope,
    new: &RuleScope,
    current: Option<&CurrentSettings>,
    left: Option<u8>,
) -> Html {
    let changes = between(old, new, left);
    let unread = matches!(current, Some(CurrentSettings::NotRead));
    html! {
        section.card.rule-review {
            h2 { "Changed since you saved this rule" }
            @if changes.values.is_empty() && changes.notes.is_empty() && !unread {
                p { "Nothing changed." }
            }
            @for (what, old, new) in &changes.values {
                p.detail { bdi { (what) } }
                p { "From " code { bdi { (old) } } " to " code { bdi { (new) } } }
            }
            @for note in &changes.notes { p { (note) } }
            @if unread { p { (not_read(new)) } }
            @if changes.hidden {
                @let settings = current.map_or_default(settings);
                @if settings.is_empty() {
                    p { "This page cannot show the old or the current values. Check them where they are set before you enable the rule." }
                } @else {
                    p { "The old values were not kept. Compare what is set now with what you expect:" }
                }
                @for (what, values) in &settings {
                    p.detail { (what) " now" }
                    @for value in values { p { code { bdi { (value) } } } }
                }
            }
        }
    }
}

/// What the owner is told of a rule that keeps its saved access without a new look at it.
fn not_read(scope: &RuleScope) -> &'static str {
    if matches!(scope.target, RuleTarget::Installation { .. }) {
        "The GitHub App was not read again. If it was replaced since you saved this rule, the \
         rule approves nothing: remove it and add the installation again."
    } else {
        "What GitHub says about this release was not read again. If it changed since you saved \
         this rule, the next request stops the rule and waits for you."
    }
}

/// Each current setting that a stored rule keeps only in its digest, with its values.
fn settings(current: &CurrentSettings) -> Vec<(&'static str, Vec<String>)> {
    match current {
        CurrentSettings::Ssh { host_keys } => vec![("Host keys", host_keys.clone())],
        CurrentSettings::Api {
            header,
            methods,
            path_prefix,
            pinned_ca,
        } => vec![
            ("Header format", vec![header.clone()]),
            ("Methods the secret allows", vec![methods.clone()]),
            ("Path the secret allows", vec![path_prefix.clone()]),
            (
                "Pinned CA (SHA-256)",
                if pinned_ca.is_empty() {
                    vec!["none pinned".to_owned()]
                } else {
                    pinned_ca.clone()
                },
            ),
        ],
        CurrentSettings::Release {
            signing_key,
            settings,
        } => {
            let manifest = |value: fn(&ManifestSpec) -> &str| {
                vec![settings.manifest.as_ref().map_or("none", value).to_owned()]
            };
            vec![
                ("Signing key", vec![signing_key.clone()]),
                ("Tagger name", vec![settings.tagger_name.clone()]),
                ("Tagger email", vec![settings.tagger_email.clone()]),
                ("Manifest file pattern", manifest(ManifestSpec::pattern)),
                ("Manifest namespace", manifest(ManifestSpec::namespace)),
                ("Release App ID", vec![settings.app_id.clone()]),
            ]
        }
        CurrentSettings::GithubApp {
            app_id,
            installation_id,
        } => vec![
            ("GitHub App ID", vec![app_id.clone()]),
            ("Installation ID", vec![installation_id.to_string()]),
        ],
        CurrentSettings::NotRead => Vec::new(),
    }
}

fn between(old_scope: &RuleScope, new_scope: &RuleScope, left: Option<u8>) -> Changes {
    let mut changes = Changes::default();
    changes.compare(
        "Identity",
        &old_scope.key_fingerprint,
        &new_scope.key_fingerprint,
    );
    match (&old_scope.target, &new_scope.target) {
        (RuleTarget::Exact(old), RuleTarget::Exact(new)) => exact(&mut changes, old, new),
        (RuleTarget::Github(old), RuleTarget::Github(new)) => github(&mut changes, old, new),
        (RuleTarget::Releases(old), RuleTarget::Releases(new)) => {
            releases(&mut changes, old, new, left);
        }
        (RuleTarget::Call(old), RuleTarget::Call(new)) => {
            if old.destination != new.destination {
                let elsewhere = "Where these calls go, or by which credential, changed.";
                changes.notes.push(elsewhere.to_owned());
            }
            if old.enrolled_to != new.enrolled_to {
                let enrolment = "What the launcher is enrolled for changed. Check that you or your \
                                 operator did that.";
                changes.notes.push(enrolment.to_owned());
            }
        }
        (RuleTarget::Operation(old), RuleTarget::Operation(new)) => {
            let before = changes.values.len();
            changes.compare("Address", &old.origin, &new.origin);
            if old.destination != new.destination {
                changes.note_hidden(before, "The target's login or TLS settings");
                let unshown = "Warden cannot show those settings. Check the target's item before \
                               you enable the rule.";
                changes.notes.push(unshown.to_owned());
            }
            if old.policy_revision != new.policy_revision {
                let policy = "The launcher policy that allows these calls was replaced. Check that \
                              you or your operator did that.";
                changes.notes.push(policy.to_owned());
            }
        }
        (
            RuleTarget::Installation {
                app_digest: old_app,
                installation_id: old_id,
                permissions: old,
                ..
            },
            RuleTarget::Installation {
                app_digest: new_app,
                installation_id: new_id,
                permissions: new,
                ..
            },
        ) => {
            let before = changes.values.len();
            changes.compare(
                "GitHub installation",
                old_id.to_string(),
                new_id.to_string(),
            );
            if old_app != new_app {
                changes.note_hidden(before, "The GitHub App");
            }
            changes.compare("Permissions", permissions(old), permissions(new));
            changes.compare("Reach", reach(&old_scope.target), reach(&new_scope.target));
        }
        // A new version keeps the slot of the old one, which names its kind.
        _ => changes.notes.push("The kind of access changed.".to_owned()),
    }
    changes.compare(
        "Longest approval each time",
        window_words(old_scope.cap),
        window_words(new_scope.cap),
    );
    // By the moment itself: what is shown of it has no seconds.
    if old_scope.expires_at != new_scope.expires_at {
        let (old, new) = (end(old_scope), end(new_scope));
        changes.values.push(("End".to_owned(), old, new));
    }
    changes
}

fn exact(changes: &mut Changes, old: &ExactScope, new: &ExactScope) {
    let before = changes.values.len();
    let (was_provider, is_provider) = (old.provider_limit.is_some(), new.provider_limit.is_some());
    // What the destination's digest covers beyond the values compared here.
    let hidden = match (&old.details, &new.details) {
        (
            ExactDetails::Ssh { relay, host, port },
            ExactDetails::Ssh {
                relay: new_relay,
                host: new_host,
                port: new_port,
            },
        ) => {
            changes.compare(
                "Server",
                format!("{host}:{port}"),
                format!("{new_host}:{new_port}"),
            );
            changes.compare("Connection", connection(*relay), connection(*new_relay));
            Some("The server's host keys")
        }
        (ExactDetails::Api(old), ExactDetails::Api(new)) => {
            changes.compare("Address", &old.origin, &new.origin);
            changes.compare(
                "Methods",
                methods_label(&old.methods),
                methods_label(&new.methods),
            );
            changes.compare("Path", &old.path_prefix, &new.path_prefix);
            changes.compare("Header", &old.header, &new.header);
            // Only a provider has a limit, and its digest covers other settings.
            match (was_provider, is_provider) {
                (false, false) => {
                    Some("The API's allowed methods or paths, its header format or its pinned CA")
                }
                (true, true) => Some(
                    "The provider's login, item, policy, job, keys, certificates or answer \
                     setting",
                ),
                // Certain, so no other value makes it a maybe.
                _ => {
                    changes.notes.push("The kind of secret changed.".to_owned());
                    changes.hidden = true;
                    None
                }
            }
        }
        (ExactDetails::CommitSigning(old), ExactDetails::CommitSigning(new)) => {
            changes.compare("Signing key", &old.key_fingerprint, &new.key_fingerprint);
            None
        }
        (
            ExactDetails::Release {
                facts_digest,
                manifest,
                publish,
                tag_in_place,
                off_default_branch,
            },
            ExactDetails::Release {
                facts_digest: new_facts,
                manifest: new_manifest,
                publish: new_publish,
                tag_in_place: new_tag,
                off_default_branch: new_off,
            },
        ) => {
            changes.compare(
                "Merged into the default branch",
                yes_no(!*off_default_branch),
                yes_no(!*new_off),
            );
            changes.compare("Tag exists", yes_no(*tag_in_place), yes_no(*new_tag));
            if facts_digest != new_facts {
                changes.note_hidden(before, "What GitHub says about this release");
            }
            changes.compare(
                "Signed file",
                or_none(manifest.as_ref()),
                or_none(new_manifest.as_ref()),
            );
            changes.compare("Publishes", yes_no(*publish), yes_no(*new_publish));
            Some(
                "The signing key, the tagger name or email, the manifest file pattern or \
                 namespace, or the release App",
            )
        }
        _ => Some("The kind of access"),
    };
    if let Some(hidden) = hidden
        && old.destination_digest != new.destination_digest
    {
        changes.note_hidden(before, hidden);
        changes.hidden = true;
    }
    changes.compare("Limit on this secret", limit(old), limit(new));
}

fn releases(changes: &mut Changes, old: &ReleasesScope, new: &ReleasesScope, left: Option<u8>) {
    // The new number counts from now on, so the old one is what is left and not what was approved.
    let left = left.map_or_else(|| "not known".to_owned(), |left| left.to_string());
    changes.compare("Releases left", left, new.count.to_string());
    // What follows is in the digest, and the number is not.
    let before = changes.values.len();
    changes.compare("Signing key", &old.key_fingerprint, &new.key_fingerprint);
    changes.compare(
        "Manifest file pattern",
        or_none(old.manifest.as_ref()),
        or_none(new.manifest.as_ref()),
    );
    changes.compare(
        "Publishes the draft",
        yes_no(old.publish),
        yes_no(new.publish),
    );
    if old.destination_digest != new.destination_digest {
        if changes.values.len() == before {
            let other = "Something else in the release key's item or the release App changed.";
            changes.notes.push(other.to_owned());
        }
        changes.hidden = true;
    }
}

fn github(changes: &mut Changes, old: &GithubScope, new: &GithubScope) {
    for repo in &new.repositories {
        let saved = old
            .repositories
            .iter()
            .find(|saved| saved.name.matches(&repo.name));
        changes.compare(
            format!("Repository ID of {}", repo.name),
            saved.map_or_else(|| "none".to_owned(), |saved| saved.id.to_string()),
            repo.id.to_string(),
        );
    }
    changes.compare(
        "Permissions",
        old.permissions.to_string(),
        new.permissions.to_string(),
    );
    if old.app_digest != new.app_digest {
        changes
            .notes
            .push("The GitHub App or its installation changed.".to_owned());
        changes.hidden = true;
    }
}

fn permissions(permissions: &InstallationPermissions) -> String {
    match permissions {
        InstallationPermissions::All => "all, now and later".to_owned(),
        InstallationPermissions::Selected(set) => set.to_string(),
    }
}

/// How much of its permissions an installation rule gives, in short: the warning at the top
/// of the review says it in full.
fn reach(target: &RuleTarget) -> &'static str {
    if target.has_earlier_reach() {
        "the default and the listed extras"
    } else {
        "all of its permissions"
    }
}

/// The longest approval that the operator allows for the secret.
fn limit(scope: &ExactScope) -> String {
    scope
        .provider_limit
        .map_or_else(|| "none".to_owned(), window_words)
}

const fn connection(relay: bool) -> &'static str {
    if relay {
        "warden relay"
    } else {
        "SSH certificate"
    }
}

fn or_none(name: Option<&String>) -> &str {
    name.map_or("none", String::as_str)
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn end(scope: &RuleScope) -> String {
    scope
        .expires_at
        .map_or_else(|| "until paused or removed".to_owned(), end_date)
}
