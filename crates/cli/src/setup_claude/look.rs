//! What `claude` says about the plugin now: where its marketplace comes from, and
//! whether the user turned it off.
//!
//! The lists hold other marketplaces and plugins too, whose fields may be
//! anything, so only the field that names an entry has a fixed type. A list or a
//! `warden` entry that does not have the expected shape is an error, never a guess.

use std::io::Read as _;
use std::process::{Command, Stdio};

use serde::Deserialize;
use serde_json::Value;

use super::{MARKETPLACE, PLUGIN, REPOSITORY};

/// The arguments that have `claude` print its marketplaces.
pub(super) const MARKETPLACES: [&str; 4] = ["plugin", "marketplace", "list", "--json"];

/// The arguments that have `claude` print its installed plugins.
pub(super) const PLUGINS: [&str; 3] = ["plugin", "list", "--json"];

/// The most that one of these lists may take.
pub(super) const MAX_LIST_BYTES: u64 = 1 << 20;

/// Where the marketplace named [`MARKETPLACE`] comes from.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Source {
    /// There is no such marketplace.
    Absent,
    /// This repository on GitHub, at the wanted tag.
    Wanted,
    /// Another git repository, tag or branch.
    OtherGit,
    /// The local folder or file at this path.
    Local(String),
    /// Something this version does not know.
    Unknown,
}

#[derive(Deserialize)]
struct Marketplace {
    name: String,
    source: Option<Value>,
    repo: Option<Value>,
    #[serde(rename = "ref")]
    reference: Option<Value>,
    path: Option<Value>,
}

#[derive(Deserialize)]
struct Plugin {
    id: String,
    scope: Option<Value>,
    enabled: Option<Value>,
}

/// The text in `field`, if it holds one.
fn text(field: Option<&Value>) -> Option<&str> {
    field.and_then(Value::as_str)
}

/// Where `listed`, the output of [`MARKETPLACES`], says the marketplace comes
/// from, when `tag` is the wanted one.
pub(super) fn source(listed: &[u8], tag: &str) -> Result<Source, String> {
    let marketplaces: Vec<Marketplace> = serde_json::from_slice(listed)
        .map_err(|_| "its output is not a list of marketplaces".to_owned())?;
    let mut named = marketplaces.iter().filter(|m| m.name == MARKETPLACE);
    let Some(found) = named.next() else {
        return Ok(Source::Absent);
    };
    if named.next().is_some() {
        return Err(format!("it names {MARKETPLACE} more than once"));
    }
    Ok(match text(found.source.as_ref()) {
        Some("github")
            if text(found.repo.as_ref()) == Some(REPOSITORY)
                && text(found.reference.as_ref()) == Some(tag) =>
        {
            Source::Wanted
        }
        Some("git" | "github") => Source::OtherGit,
        Some("directory" | "file") => {
            text(found.path.as_ref()).map_or(Source::Unknown, |path| Source::Local(path.to_owned()))
        }
        _ => Source::Unknown,
    })
}

/// Whether `listed`, the output of [`PLUGINS`], shows the plugin installed at user
/// scope and turned off. A plugin that is not installed there is not turned off.
pub(super) fn disabled(listed: &[u8]) -> Result<bool, String> {
    let plugins: Vec<Plugin> = serde_json::from_slice(listed)
        .map_err(|_| "its output is not a list of plugins".to_owned())?;
    let mut disabled = false;
    for plugin in plugins.iter().filter(|p| p.id == PLUGIN) {
        let scope =
            text(plugin.scope.as_ref()).ok_or_else(|| format!("it gives {PLUGIN} no scope"))?;
        if scope == "user" {
            let enabled = plugin.enabled.as_ref().and_then(Value::as_bool);
            disabled |=
                !enabled.ok_or_else(|| format!("it does not say whether {PLUGIN} is enabled"))?;
        }
    }
    Ok(disabled)
}

/// What `command` prints, of `limit` bytes at most, or why it cannot be had. It
/// gets no input, and its errors go where this program's do.
pub(super) fn capture(command: &mut Command, limit: u64) -> Result<Vec<u8>, String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("it could not be run: {error}"))?;
    let mut output = Vec::new();
    let read = child
        .stdout
        .take()
        .map(|stdout| stdout.take(limit + 1).read_to_end(&mut output));
    let complete = matches!(read, Some(Ok(_))) && output.len() as u64 <= limit;
    if !complete {
        // It may be blocked on a full pipe, or have already ended.
        let _ = child.kill();
    }
    let status = child
        .wait()
        .map_err(|error| format!("it could not be waited for: {error}"))?;
    if !complete {
        return Err("its output is too long or cannot be read".to_owned());
    }
    if !status.success() {
        return Err(format!("it failed: {status}"));
    }
    Ok(output)
}

#[cfg(test)]
mod tests;
