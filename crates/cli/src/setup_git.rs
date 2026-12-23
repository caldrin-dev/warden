//! `warden setup git`: make git sign commits through the broker.
//!
//! Sets four values in git's global configuration, or the repository's with
//! `--local`, and records there what it wrote and replaced, which [`undo()`] goes by (see
//! [`record`]). It writes nothing else: no hook, no alias, no key.

mod included;
mod record;
mod state;
mod undo;

use std::process::Command;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use warden_broker_proto::commit_signing::NO_ACTIVE_GRANT;
use warden_broker_proto::output::println;

use self::record::Finished;
pub(crate) use self::record::{finished_key, wrote_key};
use self::state::{Setting, State};
pub(crate) use self::undo::undo;
use crate::client::Client;
use crate::doctor::github::{Entry, places, signing_entries};
use crate::doctor::signing::{later_action, not_in_force, own_choices};
pub(crate) use crate::git_settings::Scope;
use crate::git_settings::{ensure_exists, replace_values};

/// The setting for the kind of signature git makes.
pub(crate) const FORMAT: &str = "gpg.format";
/// The setting for the program git signs with.
pub(crate) const PROGRAM: &str = "gpg.ssh.program";
/// The setting for the key git signs with.
pub(crate) const KEY: &str = "user.signingkey";
/// The setting that has git sign every commit.
pub(crate) const SIGN_COMMITS: &str = "commit.gpgsign";

/// The command that sets up `scope`, to print.
const fn command(scope: Scope) -> &'static str {
    match scope {
        Scope::Global => "warden setup git",
        Scope::Local => "warden setup git --local",
    }
}

/// The values to set, as [`state::NAMES`]: what makes git call this program with the
/// broker's public key, for every commit.
fn settings(program: &str, public_key: &str) -> [(&'static str, String); 4] {
    [
        (FORMAT, "ssh".to_owned()),
        (SIGN_COMMITS, "true".to_owned()),
        (KEY, format!("key::{public_key}")),
        (PROGRAM, program.to_owned()),
    ]
}

/// Configure git for `client`'s broker, in `scope`.
///
/// # Errors
/// If the agent has no active grant or the broker no key, or git cannot read the settings,
/// nothing is changed. If git refuses a value, the message names it; what was set before
/// it stays set. If git goes by another value than one written here, all four are written
/// and the message names the other.
pub(crate) async fn run(client: &Client, scope: Scope) -> Result<()> {
    ensure_exists(scope)?;
    let key = match client.commit_signing_key().await {
        Ok(key) => key,
        Err(e) if e.to_string().contains(NO_ACTIVE_GRANT) => bail!(
            "this agent has no active commit signing grant, which this needs to read the \
             broker's key, so git was left as it was. Ask the owner for one first with: warden \
             request signing --goal \"<why this agent commits>\""
        ),
        Err(e) => {
            return Err(e)
                .context("cannot read the broker's commit signing key, so git was left as it was");
        }
    };
    let exe = crate::exe_path::stable_exe()?;
    let program = exe
        .path
        .to_str()
        .ok_or_else(|| anyhow!("the path of this program is not valid UTF-8"))?;
    let wanted = settings(program, &key.public_key);
    let [_, _, (_, key_value), _] = &wanted;
    let mut state = State::open(scope, Some(program))?;
    state.resume(scope)?;
    state.adopt(scope, Some(key_value))?;
    state.record(scope, &wanted)?;
    for (setting, (name, value)) in state.settings.iter().zip(&wanted) {
        write(scope, setting, value)?;
        println!("{name} = {value}");
    }
    if let Some(notice) = exe.notice() {
        println!("{notice}");
    }
    println!("To undo this: {} --undo", command(scope));
    let found = signing_entries(&[])
        .map_err(|reason| anyhow!("the settings were written, but not checked: {reason}"))?;
    let left = not_in_force(&found, scope, &wanted);
    ensure!(
        left.is_empty(),
        "the settings above were written, but git goes by others, so it does not sign every \
         commit through this warden. {}",
        later_action(&left)
    );
    println!("{}", signed_now(&found, scope, &wanted, &key.fingerprint));
    println!(
        "A signature means warden signed the commit for this agent, not that anyone reviewed \
         the change."
    );
    if signs_tags()? {
        println!(
            "tag.gpgsign is on, but warden signs commits only, so creating a tag will fail until \
             it is off."
        );
    }
    Ok(())
}

/// Which commits the broker signs from now on, with the key `fingerprint`, now that git
/// goes by `wanted` in `scope` and `found` is all it reads here.
fn signed_now(
    found: &[Entry],
    scope: Scope,
    wanted: &[(&str, String)],
    fingerprint: &str,
) -> String {
    let register = "Register it as a signing key on the account that commits, or they show as \
                    unverified.";
    if scope == Scope::Local {
        return format!(
            "commits are now signed by the broker with key {fingerprint}, in this repository. \
             {register}"
        );
    }
    let other = "a repository whose own configuration sets any of these goes by that";
    let own = own_choices(found, wanted);
    if own.is_empty() {
        format!(
            "commits are now signed by the broker with key {fingerprint}, but {other}. {register}"
        )
    } else {
        format!(
            "This repository does not sign through warden: git goes by its own {} here. Elsewhere, \
             the broker now signs commits with key {fingerprint}, but {other}. {register}",
            places(&own)
        )
    }
}

/// Whether git signs every tag.
fn signs_tags() -> Result<bool> {
    let out = Command::new("git")
        .args(["config", "--get", "tag.gpgsign"])
        .output()
        .context("cannot run git")?;
    Ok(out.status.success() && out.stdout.trim_ascii() == b"true")
}

/// Write `value` to `setting`, now that what it replaces is recorded.
fn write(scope: Scope, setting: &Setting, value: &str) -> Result<()> {
    let name = setting.name;
    let wanted = [value.to_owned()];
    if setting.values != wanted {
        replace_values(scope, name, &setting.values, &wanted)?;
    }
    setting.record.written(scope, name, value)?;
    if name == PROGRAM {
        let record = &setting.record;
        record.set_finished(scope, name, Finished::Setup)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{settings, state::NAMES};

    #[test]
    fn git_is_told_to_sign_every_commit_with_the_brokers_key() {
        let values = settings("/opt/bin/warden", "ssh-ed25519 AAAA");
        let got: Vec<(&str, &str)> = values.iter().map(|(n, v)| (*n, v.as_str())).collect();
        assert_eq!(
            got,
            [
                ("gpg.format", "ssh"),
                ("commit.gpgsign", "true"),
                ("user.signingkey", "key::ssh-ed25519 AAAA"),
                ("gpg.ssh.program", "/opt/bin/warden"),
            ]
        );
        assert_eq!(values.map(|(name, _)| name), NAMES);
    }
}
