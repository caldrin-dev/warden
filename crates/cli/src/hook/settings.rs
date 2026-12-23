//! The `[hook]` table of the CLI's `config.toml`.
//!
//! The table is validated by `warden_agent_hook::settings`: an invalid key or
//! value gives the defaults and a note, never a weaker setting.

use std::path::Path;

use warden_agent_hook::settings::Settings;
use warden_broker_proto::doctor::Check;

use super::files::read_small;
use crate::config::{Config, config_path, parse};

/// The name of the doctor check for the `[hook]` table.
const CHECK: &str = "hook.settings";

/// A failed check carrying the note when the `[hook]` table of `config` is
/// invalid, and nothing when it is valid or absent.
pub(crate) fn doctor_check(config: &Config) -> Option<Check> {
    let (_, note) = from_value(config.hook.as_ref());
    note.map(|note| {
        Check::fail(
            CHECK,
            format!("hook settings: {note}"),
            "Fix the [hook] table in the CLI's config.toml (docs/configuration.md); until then the \
             defaults apply.",
        )
    })
}

/// The settings of the `hook` value of the configuration, and the note when
/// it is not a table or the table is invalid.
fn from_value(value: Option<&toml::Value>) -> (Settings, Option<String>) {
    match value {
        None => Settings::from_table(None),
        Some(toml::Value::Table(table)) => Settings::from_table(Some(table)),
        Some(_) => (
            Settings::default(),
            Some("invalid [hook] setting: it must be a table; using the defaults".to_owned()),
        ),
    }
}

/// The settings from the CLI's configuration file, and the note about an
/// invalid `[hook]` table. A missing or unreadable configuration, or one
/// that does not parse, gives the defaults and no note: `warden doctor`
/// reports those.
pub(crate) fn load() -> (Settings, Option<String>) {
    match config_path() {
        Ok(path) => load_from(&path),
        Err(_) => Settings::from_table(None),
    }
}

/// [`load`] for the configuration at `path`.
fn load_from(path: &Path) -> (Settings, Option<String>) {
    // The hook has a 2 s budget: a pipe, a device or a huge file at the path
    // must not hold it up, so only a small regular file is read.
    let config = read_small(path).and_then(|raw| parse(&raw).ok());
    from_value(config.as_ref().and_then(|c| c.hook.as_ref()))
}

#[cfg(test)]
mod tests;
