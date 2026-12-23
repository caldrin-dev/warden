//! What the hook knows about the machine: the destinations warden covers, the
//! owner's SSH aliases and which paths belong to warden itself.

mod git_config;
mod ssh_config;

use std::path::{Component, Path, PathBuf};

use url::Url;
use warden_broker_proto::offers::Offers;

pub use self::git_config::{GitConfig, helper_program};
pub use self::ssh_config::{IncludeReader, SshAliases};

use self::ssh_config::warden_hosts;

/// Reads a small file as text: `None` when the file is missing,
/// unreadable, not text or larger than 64 KiB (the caller enforces the cap).
pub type FileReader = dyn Fn(&Path) -> Option<String>;

/// Whether a path, as the command or an SSH config writes it, is a socket the
/// CLI knows.
pub type SocketCheck = dyn Fn(&str) -> bool;

/// What the broker offers this agent, reduced to what the hook matches on.
/// `Coverage::default()` covers nothing; an unknown cache is `None` in
/// [`Context::coverage`], not an empty `Coverage`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    /// The SSH targets warden offers.
    pub ssh: Vec<SshCover>,
    /// The API secrets warden offers.
    pub api: Vec<ApiCover>,
    /// Whether the broker hands out GitHub tokens.
    pub github: bool,
}

/// One SSH target warden offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshCover {
    /// The target's name.
    pub name: String,
    /// Its host, when the listing shows it (`None` for a name-only listing).
    pub host: Option<String>,
    /// The users an agent may ask for.
    pub users: Vec<String>,
}

/// One API secret warden offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiCover {
    /// The secret's name.
    pub name: String,
    /// Its upstream origin, when the listing shows it.
    pub origin: Option<String>,
}

impl From<&Offers> for Coverage {
    fn from(offers: &Offers) -> Self {
        Self {
            ssh: offers
                .ssh_targets
                .iter()
                .map(|t| SshCover {
                    name: t.name.as_str().to_owned(),
                    host: t.destination.as_ref().map(|d| d.host.clone()),
                    users: t.users.iter().map(|u| u.as_str().to_owned()).collect(),
                })
                .collect(),
            api: offers
                .api_secrets
                .iter()
                .map(|s| ApiCover {
                    name: s.name.as_str().to_owned(),
                    origin: s.origin.clone(),
                })
                .collect(),
            github: offers.github.configured,
        }
    }
}

/// The lowercased host of a URL; a URL without a scheme is read as `http://`.
fn host_key(url: &str) -> Option<String> {
    let parsed = Url::parse(url)
        .ok()
        .filter(|u| u.host_str().is_some())
        .or_else(|| Url::parse(&format!("http://{url}")).ok())?;
    Some(parsed.host_str()?.to_ascii_lowercase())
}

impl Coverage {
    /// The target a command reaching `host_or_alias` goes through, if any.
    /// It matches the target's listed host, its name used as an alias, or an
    /// `~/.ssh/config` alias whose `HostName` is the listed host. Hosts
    /// compare case-insensitively.
    #[must_use]
    pub fn ssh_target_for(&self, host_or_alias: &str, aliases: &SshAliases) -> Option<&SshCover> {
        let asked = host_or_alias.to_ascii_lowercase();
        let resolved = aliases.host_for(&asked);
        self.ssh.iter().find(|cover| {
            cover.name.eq_ignore_ascii_case(&asked)
                || cover.host.as_deref().is_some_and(|host| {
                    host.eq_ignore_ascii_case(&asked)
                        || resolved.is_some_and(|r| host.eq_ignore_ascii_case(r))
                })
        })
    }

    /// The API secret whose origin has the host of `url`. Only the host
    /// matches (ASCII case-insensitive): the scheme and port are ignored,
    /// since a command may reach the same host over either. A URL without a
    /// scheme is read as `http://`. An unparsable URL or origin matches
    /// nothing.
    #[must_use]
    pub fn api_for(&self, url: &str) -> Option<&ApiCover> {
        let wanted = host_key(url)?;
        self.api.iter().find(|cover| {
            cover
                .origin
                .as_deref()
                .and_then(host_key)
                .is_some_and(|host| host == wanted)
        })
    }
}

/// Everything the hook looks at besides the command itself.
pub struct Context {
    /// What warden covers; `None` when the offers cache is missing or stale.
    pub coverage: Option<Coverage>,
    /// The owner's SSH aliases.
    pub aliases: SshAliases,
    /// The directory warden's agent sockets live in.
    pub warden_socket_dir: PathBuf,
    /// The same directory with symbolic links resolved (on macOS `$TMPDIR`
    /// is `/var/folders/...` and its real path `/private/var/folders/...`),
    /// when the CLI could tell. Sockets under it count as warden's too.
    pub warden_socket_dir_real: Option<PathBuf>,
    /// Whether this text is exactly the path of a socket that a live grant on
    /// this machine records, wherever it is: a grant keeps its socket when the
    /// directory changes, as with an upgrade. Asked only about a path outside
    /// both directories; bounding the work is the CLI's job.
    pub is_recorded_socket: Box<SocketCheck>,
    /// Reads a small file as text; the 64 KiB cap is the reader's job.
    pub read_small_file: Box<FileReader>,
    /// Git's configuration for the checkout the command runs in: the global
    /// files, then the checkout's. `None` outside a checkout, or when a file
    /// could not be read or parsed.
    pub git: Option<GitConfig>,
    /// Whether the `gh` the command would run is the wrapper `warden setup
    /// github` writes, which gives `gh` a token from warden.
    pub gh_wrapped: bool,
}

impl Context {
    /// Whether `path` is under the warden socket directory, or is the recorded
    /// socket of a live grant. The match with the directory is on
    /// the literal text after collapsing repeated `/`: `~` and variables are
    /// not expanded, except the leading variable the CLI made the socket
    /// directory from, which stands for its parent: `$TMPDIR` for
    /// `$TMPDIR/warden-<uid>` and `$XDG_RUNTIME_DIR` for
    /// `$XDG_RUNTIME_DIR/warden`, with or without braces. A directory of
    /// another name (`sockets` in the state directory) comes from neither.
    /// A path with a `..` component is refused, and
    /// an empty, `/` or relative socket directory exempts nothing.
    #[must_use]
    pub fn is_warden_socket(&self, path: &str) -> bool {
        under_dir(&self.warden_socket_dir, path)
            || self
                .warden_socket_dir_real
                .as_deref()
                .is_some_and(|dir| under_dir(dir, path))
            || (self.is_recorded_socket)(path)
    }

    /// Whether `file` is an SSH config of the shape `warden ssh-config`
    /// writes, for `host`: it reads; every literal `Host` block has its own
    /// `IdentityAgent`, a warden socket, and no `IdentityFile` but `none`;
    /// it has no pattern `Host`, `Include`, `Match`, `ProxyCommand`,
    /// `ProxyJump`, `PKCS11Provider`, `SecurityKeyProvider`,
    /// `CertificateFile` or option before the first `Host`; and `host`
    /// (case-insensitive) is one of its `Host` names. One block that goes
    /// around warden refuses the whole file.
    #[must_use]
    pub fn is_warden_ssh_config(&self, file: &str, host: &str) -> bool {
        let Some(text) = (self.read_small_file)(Path::new(file)) else {
            return false;
        };
        let host = host.to_ascii_lowercase();
        warden_hosts(&text, &|agent| self.is_warden_socket(agent))
            .is_some_and(|hosts| hosts.contains(&host))
    }
}

/// Whether `path` is under `dir`, by the rules of
/// [`Context::is_warden_socket`].
fn under_dir(dir: &Path, path: &str) -> bool {
    let Some(dir) = dir.to_str() else {
        return false;
    };
    let dir = collapse_slashes(dir);
    let dir = dir.trim_end_matches('/');
    if !dir.starts_with('/') || has_parent_dir(dir) {
        return false;
    }
    let (parent, name) = dir.rsplit_once('/').unwrap_or(("", dir));
    let expanded = match variable_rest(name, path) {
        Some(rest) => format!("{parent}/{rest}"),
        None => path.to_owned(),
    };
    let expanded = collapse_slashes(&expanded);
    let Some(rest) = expanded
        .strip_prefix(dir)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    !rest.is_empty() && !has_parent_dir(&expanded) && !has_parent_dir(path)
}

/// `text` with every run of `/` made one.
fn collapse_slashes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c != '/' || !out.ends_with('/') {
            out.push(c);
        }
    }
    out
}

/// The part of `path` after a leading `$NAME/` or `${NAME}/`, where `NAME` is
/// the variable that gives the parent of a socket directory called `dir_name`.
fn variable_rest<'a>(dir_name: &str, path: &'a str) -> Option<&'a str> {
    let (plain, braced) = if dir_name == "warden" {
        ("$XDG_RUNTIME_DIR/", "${XDG_RUNTIME_DIR}/")
    } else if dir_name.starts_with("warden-") {
        ("$TMPDIR/", "${TMPDIR}/")
    } else {
        return None;
    };
    path.strip_prefix(plain)
        .or_else(|| path.strip_prefix(braced))
}

fn has_parent_dir(path: &str) -> bool {
    Path::new(path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test that reads past the end must fail"
)]
mod tests;
