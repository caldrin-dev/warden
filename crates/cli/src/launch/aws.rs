//! What a launch to AWS has of its own: the target that the session's profile names, and what the
//! stock AWS CLI needs in its environment, its configuration and its sandbox.

use std::{
    ffi::OsString,
    io::Write as _,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};
use nix::unistd::{Uid, User};
use tempfile::NamedTempFile;
use warden_broker_proto::TargetName;

use super::{node::param, provider};
use crate::{EXIT_USAGE, Exit, config::config_path};

/// The name of the tool whose arguments and environment choose a target.
pub(super) const TOOL: &str = "aws";

/// The argument of the tool that names a target.
const FLAG: &str = "--profile";

/// The key that the tool is given, because it does not sign without one. It opens nothing: the
/// launcher takes the signature out of each call, and the broker signs with a credential of its own.
const PLACEHOLDER: &str = "warden-placeholder";

/// The classic client keeps every transfer in the process that the launcher supervises. A bucket in
/// the host name would be another host for each bucket, which the broker does not call. The
/// threshold is one byte over the 5 GiB that S3 takes in one call, so that up to there nothing goes
/// in parts: an upload that is too large for warden is refused before it starts, where one in parts
/// would be left unfinished in the bucket. A part is as large as S3 takes, 5 GiB, so that a copy of
/// a larger object is few calls to approve.
const CONFIG: &str = "[default]\n\
                      s3 =\n  preferred_transfer_client = classic\n  addressing_style = path\n  \
                      multipart_threshold = 5368709121\n  multipart_chunksize = 5368709120\n";

/// How the isolated child is told where the configuration is, and the default region.
pub(super) const CONFIG_VAR: &str = "WARDEN_LAUNCH_AWS_CONFIG";
pub(super) const REGION_VAR: &str = "WARDEN_LAUNCH_AWS_REGION";

/// What a launch to AWS knows of its target.
pub(super) struct Session {
    /// The region of a call that names none, if the broker shows where the target goes.
    pub(super) region: Option<String>,
}

/// The configuration file of the tool. It lasts as long as this.
pub(super) fn config() -> Result<NamedTempFile> {
    let mut file = NamedTempFile::new()?;
    file.write_all(CONFIG.as_bytes())?;
    Ok(file)
}

/// The environment of the tool, and all of it. `port` is where the launcher listens and `trust` the
/// certificate to trust there.
pub(super) fn environment(
    port: u16,
    trust: &Path,
    config: &Path,
    region: Option<&str>,
) -> Vec<(&'static str, OsString)> {
    let mut environment = provider::shared(port, trust);
    environment.extend([
        ("AWS_CA_BUNDLE", trust.into()),
        ("AWS_ACCESS_KEY_ID", PLACEHOLDER.into()),
        ("AWS_SECRET_ACCESS_KEY", PLACEHOLDER.into()),
        ("AWS_EC2_METADATA_DISABLED", "true".into()),
        ("AWS_PAGER", "".into()),
        // A call whose outcome is unknown may have taken effect: only the agent repeats one.
        ("AWS_MAX_ATTEMPTS", "1".into()),
        ("AWS_REQUEST_CHECKSUM_CALCULATION", "when_required".into()),
        ("AWS_CONFIG_FILE", config.into()),
        ("AWS_SHARED_CREDENTIALS_FILE", "/dev/null".into()),
        ("HOME", "/dev/null".into()),
    ]);
    environment.extend(region.map(|region| ("AWS_DEFAULT_REGION", region.into())));
    environment
}

/// Let the tool at `entry` read its own folder, look up the folders above it, which it does before
/// it starts, and read `config`.
pub(super) fn sandbox(
    entry: &Path,
    config: &Path,
    command: &mut Command,
    profile: &mut String,
) -> Result<()> {
    let folder = entry.parent().context("missing tool folder")?;
    ensure!(folder.parent().is_some(), "invalid tool folder");
    param(command, "TOOL", folder);
    param(command, "CONFIG", config);
    profile.push_str(
        "\n(allow file-read* file-map-executable (subpath (param \"TOOL\")))\
         \n(allow file-read* (literal (param \"CONFIG\")))\n",
    );
    for (index, above) in folder.ancestors().skip(1).enumerate() {
        let key = format!("ABOVE{index}");
        param(command, &key, above);
        for part in [
            "(allow file-read-metadata (literal (param \"",
            &key,
            "\")))\n",
        ] {
            profile.push_str(part);
        }
    }
    Ok(())
}

/// The folders of this user that no tool reads, with `checkout`. The session chooses the variables
/// that say where its home and its configuration are, so the home that the system has is there too.
///
/// # Errors
/// If one of them is not known.
pub(super) fn private_folders(checkout: &Path) -> Result<Vec<PathBuf>> {
    let user = User::from_uid(Uid::current())?.context("this user has no home folder")?;
    let home = dirs::home_dir().context("cannot determine the home directory")?;
    let config = config_path()?;
    let config = config.parent().context("missing configuration folder")?;
    Ok(vec![checkout.into(), user.dir, home, config.into()])
}

/// Refuse a tool whose folder, which it may read, has one of `private` in it.
pub(super) fn check_folder(client: &Path, private: &[PathBuf]) -> Result<()> {
    let client = client.canonicalize()?;
    let folder = client.parent().context("missing tool folder")?;
    let is_private = private.iter().any(|private| {
        // One that is not there has nothing to read yet, and is where its name says.
        let real = private.canonicalize();
        real.as_ref().unwrap_or(private).starts_with(folder)
    });
    ensure!(
        !is_private,
        "the folder of this tool holds more than the tool: install the AWS CLI in a folder of its \
         own"
    );
    Ok(())
}

/// Refuse `args` that upload the standard input to S3: the tool has an empty one, and would make an
/// empty object of it.
///
/// # Errors
/// With [`EXIT_USAGE`] and what to do instead.
pub(super) fn check_source(args: &[String]) -> Result<()> {
    let mut rest = args.iter();
    let is_copy = rest.any(|arg| arg == "s3") && rest.any(|arg| arg == "cp");
    // The source comes first. After a bucket, `-` is the standard output.
    let source = rest.find(|arg| *arg == "-" || arg.starts_with("s3://"));
    if is_copy && source.is_some_and(|source| source == "-") {
        return Err(Exit::new(
            EXIT_USAGE,
            "the standard input of this command is empty, so this would upload an empty object: \
             name the file with --input before the command, and by its absolute path in it",
        )
        .into());
    }
    Ok(())
}

/// The profile that `args` name, and the others. The tool has no profile of that name.
fn without_profile(args: &[String]) -> Result<(Option<&str>, Vec<String>)> {
    let (mut named, mut rest) = (None, Vec::new());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let value = if arg == FLAG {
            let missing = || Exit::new(EXIT_USAGE, "--profile needs the name of a target");
            args.next().ok_or_else(missing)?.as_str()
        } else if let Some(value) = arg.strip_prefix(FLAG).and_then(|v| v.strip_prefix('=')) {
            value
        } else {
            rest.push(arg.clone());
            continue;
        };
        if named.replace(value).is_some_and(|other| other != value) {
            return Err(Exit::new(EXIT_USAGE, "the command names two profiles").into());
        }
    }
    Ok((named, rest))
}

/// What the AWS CLI of a session is told about where it goes.
pub(super) struct Choice<'a> {
    /// `--target` of the launch.
    pub(super) target: Option<&'a TargetName>,
    /// `AWS_PROFILE` of the session.
    pub(super) profile: Option<&'a str>,
    /// Those that the checkout is enrolled for.
    pub(super) enrolled: &'a [&'a TargetName],
    /// Those of AWS that this agent may launch at, whether or not the broker lists them.
    pub(super) at_aws: &'a [TargetName],
}

/// Whether a profile of `args`, or that of the session, could name a target.
pub(super) fn names_profile(args: &[String], session: Option<&str>) -> bool {
    session.is_some_and(|name| !name.is_empty())
        || args.iter().any(|arg| {
            arg.strip_prefix(FLAG)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
        })
}

impl Choice<'_> {
    /// The name of a target that a command says with its `flag`, or else the session.
    fn profile<'a>(&'a self, flag: Option<&'a str>) -> Option<&'a str> {
        flag.or(self.profile.filter(|name| !name.is_empty()))
    }

    /// Whether a command with `args` has the same target whichever of them are of AWS.
    ///
    /// # Errors
    /// If the command names a profile wrongly.
    pub(super) fn is_certain(&self, args: &[String]) -> Result<bool> {
        let (flag, _) = without_profile(args)?;
        Ok(match (self.target, self.profile(flag)) {
            (Some(target), Some(profile)) => profile == target.as_str(),
            (Some(_), None) => true,
            (None, Some(profile)) => self.enrolled.iter().any(|one| one.as_str() == profile),
            (None, None) => self.enrolled.len() == 1,
        })
    }

    /// The target of a command with `args`, or `None` for that of a launch which names none, and
    /// the arguments that the tool gets. A profile is the name of a target, and never reaches the
    /// tool. Without a target of AWS the command is left as it is: the same tool calls R2.
    ///
    /// # Errors
    /// If the command does not name exactly one, with the names of those that it can.
    pub(super) fn of(&self, args: &[String]) -> Result<(Option<TargetName>, Vec<String>)> {
        let known: Vec<&TargetName> = self
            .enrolled
            .iter()
            .copied()
            .filter(|name| self.at_aws.contains(name))
            .collect();
        let names: Vec<&str> = known.iter().map(|name| name.as_str()).collect();
        let names = names.join(", ");
        let usage = |message: String| Err(Exit::new(EXIT_USAGE, message).into());
        let (flag, rest) = without_profile(args)?;
        let profile = self.profile(flag);
        // One left over from the shell of the user has nothing to do with warden.
        let or_unset = if flag.is_none() {
            ", or unset AWS_PROFILE"
        } else {
            ""
        };
        let has = |name: &str| self.enrolled.iter().find(|one| one.as_str() == name);
        match (self.target, profile) {
            (Some(target), Some(profile)) if profile != target.as_str() => {
                if known.contains(&target) {
                    return usage(format!(
                        "the profile {profile:?} is not the target {target} that the launch \
                         names: name one of them{or_unset}"
                    ));
                }
                Ok((Some(target.clone()), args.to_vec()))
            }
            (Some(target), _) => Ok((Some(target.clone()), rest)),
            (None, Some(profile)) => match has(profile) {
                Some(target) => Ok((Some((*target).clone()), rest)),
                None if known.is_empty() => Ok((None, args.to_vec())),
                None => usage(format!(
                    "no AWS target of this checkout has the name of the profile {profile:?}. It \
                     has: {names}. Name one of them{or_unset}"
                )),
            },
            (None, None) => match known.as_slice() {
                [] => Ok((None, rest)),
                [only] => Ok((Some((*only).clone()), rest)),
                _ => usage(format!(
                    "this checkout has several AWS targets: name one with --profile or \
                     AWS_PROFILE. They are: {names}"
                )),
            },
        }
    }
}

/// An enrolled tool: its path, or that with arguments that come before those of the session.
#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
pub(super) enum Tool {
    Path(PathBuf),
    Fixed(Fixed),
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fixed {
    path: PathBuf,
    #[serde(default)]
    args: Vec<String>,
}

impl Tool {
    pub(super) fn path(&self) -> &Path {
        match self {
            Self::Path(path) | Self::Fixed(Fixed { path, .. }) => path,
        }
    }

    pub(super) fn args(&self) -> &[String] {
        match self {
            Self::Path(_) => &[],
            Self::Fixed(Fixed { args, .. }) => args,
        }
    }
}

#[cfg(test)]
mod tests;
