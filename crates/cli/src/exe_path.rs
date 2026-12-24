//! Where this program is installed, as a path that survives an upgrade.
//!
//! `warden setup git` and `warden setup github` write the program's path into git's
//! configuration and into the `gh` wrapper. Resolving every symlink there would record
//! a package manager's versioned directory (Homebrew's `Cellar/warden/<version>`), which
//! an upgrade removes. The path the program was started from (`argv[0]`, which is the
//! only place Linux keeps it, as `/proc/self/exe` is already resolved) is kept instead,
//! or, when that is versioned too, a `warden` on `PATH`, when, at the time of setup:
//!
//! - it names the same file as the running binary,
//! - nothing on the way to it, each symlink followed, is writable by everyone, and
//! - nobody but the current user and root can repoint it, or only those who can replace
//!   the running binary itself: the owners of the binary and of the directories it is
//!   in, and the groups that can write there, if every directory above lets them reach it.
//!
//! The permission bits of a directory below a private one do not matter: only a private
//! directory's owner, the current user or root, can go through it, so nobody else gets to
//! what is below, whatever that lets them do. This holds only as far as the way stays
//! below it. A symlink or a `..` that leaves it, or a volume mounted below it, which may be
//! mounted elsewhere too, leads to entries judged on their own again, as the private
//! directory itself and those above it are. So is a file, which may have a hard link
//! elsewhere. Someone else's entry, or a list that lets anyone change one, is refused
//! below a private directory too.
//!
//! So recording a link never lets in anyone whom recording the resolved path, the only
//! other choice, would keep out. Homebrew needs the last part: its `bin` and its `Cellar`
//! are both writable by the group that manages packages. A group may also write a sticky
//! directory on the way, such as a Nix store, where only the owner of an entry can replace
//! it. Otherwise the resolved path is recorded.
//!
//! Permission bits and owners are read, and access control lists (see [`acl`]): macOS's,
//! and Linux's POSIX ones. A path is refused when a list on the way lets anyone change
//! something, whoever that is, and when it goes through a macOS volume mounted without
//! ownership, where the owners read mean nothing. `NFSv4` lists on Linux are not read (a
//! directory that has one is not taken for private), nor is what a file server enforces on
//! its own, nor whether root or the user shows a directory in a second place (a bind mount, a
//! container's volume, an export), nor whether a process has had a directory open since
//! before the one above it was made private. All of this says nothing about later either:
//! warden does not watch those directories.
//!
//! [`problem`] is what `warden doctor` says of a path recorded earlier.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};

mod acl;

use acl::Acl;

/// The most symlinks followed on the way to a file, as Linux limits them.
const MAX_LINKS: usize = 40;

/// Every permission bit that is not the owner's.
const GROUP_AND_OTHERS: u32 = 0o077;

/// The ownership and permissions of one file system entry, symlinks not followed.
#[derive(Clone, Debug)]
struct Entry {
    uid: u32,
    gid: u32,
    mode: u32,
    /// What a symlink points to, as written; `None` for anything else.
    target: Option<PathBuf>,
    /// What its access control list adds to `mode`.
    acl: Acl,
    /// Which mount it is on, `None` when the system does not say.
    mount: Option<u64>,
}

/// Looks an entry up, without following a symlink.
type Lookup<'a> = &'a dyn Fn(&Path) -> Option<Entry>;

/// Resolves a path to its real file, or `None` when it cannot.
type Canonical<'a> = &'a dyn Fn(&Path) -> Option<PathBuf>;

/// Why a path that names this binary was not recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    /// Someone who cannot replace the binary itself could repoint the path.
    OthersCanWrite,
    /// An entry on the way could not be read, or its volume ignores who owns it, so it
    /// could not be checked.
    Unverified,
}

/// A path that is this binary but was not recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fallback {
    pub refused: PathBuf,
    pub reason: Reason,
}

/// The path to record, and why it is not a better one, if one was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StableExe {
    pub path: PathBuf,
    /// Set only when the path recorded differs from a path that names this binary.
    pub fallback: Option<Fallback>,
}

impl StableExe {
    /// One line telling the user that the path recorded does not survive an upgrade, and
    /// why it was recorded all the same.
    pub(crate) fn notice(&self) -> Option<String> {
        let why = match &self.fallback {
            Some(fallback) => format!(
                "not {}, which {}",
                fallback.refused.display(),
                match fallback.reason {
                    Reason::OthersCanWrite => "sits in a directory that others can write",
                    Reason::Unverified => "could not be verified",
                }
            ),
            None if is_versioned(&self.path) => {
                "a versioned path, as nothing on PATH leads to this program".to_owned()
            }
            None => return None,
        };
        Some(format!(
            "recorded {}, {why}. That path stops working when warden is upgraded, so run this \
             command again after upgrading.",
            self.path.display(),
        ))
    }
}

/// This program's stable absolute path, verified to be this binary and not repointable
/// by anyone who cannot replace the binary itself.
///
/// # Errors
/// If the operating system cannot say where this program is.
pub(crate) fn stable_exe() -> Result<StableExe> {
    let current = std::env::current_exe().context("cannot tell where this program is")?;
    let real = std::fs::canonicalize(&current).context("cannot tell where this program is")?;
    let cwd = std::env::current_dir().ok();
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let mut started: Vec<PathBuf> = std::env::args_os()
        .next()
        .map(PathBuf::from)
        .into_iter()
        .collect();
    started.push(current);
    let uid = rustix::process::getuid().as_raw();
    // Most entries are looked up more than once, and an access control list can be slow
    // to read.
    let seen = RefCell::new(BTreeMap::new());
    Ok(choose(
        &started,
        &real,
        cwd.as_deref(),
        &path_var,
        uid,
        &|p| std::fs::canonicalize(p).ok(),
        &|p| {
            seen.borrow_mut()
                .entry(p.to_path_buf())
                .or_insert_with(|| read_entry(p))
                .clone()
        },
    ))
}

/// Whether the volume `path` is on, itself no symlink, enforces who owns its files. One
/// mounted without ownership, as macOS mounts external disks and disk images by default,
/// shows every file as owned by whoever looks, and lets them all change it.
#[cfg(target_os = "macos")]
fn enforces_owners(path: &Path) -> bool {
    /// `MNT_IGNORE_OWNERSHIP` of `<sys/mount.h>`.
    const IGNORE_OWNERSHIP: u32 = 0x0020_0000;
    rustix::fs::statfs(path).is_ok_and(|volume| volume.f_flags & IGNORE_OWNERSHIP == 0)
}

/// The mount that the entry at `path` is on. Its device does not tell, as a bind mount shows
/// a directory of the same device. `None` before Linux 5.8.
#[cfg(target_os = "linux")]
fn mount_of(path: &Path) -> Option<u64> {
    use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
    let stat = statx(CWD, path, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MNT_ID).ok()?;
    (stat.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(stat.stx_mnt_id)
}

/// The entry at `path`, `None` when any of it cannot be read, or its owner means nothing.
fn read_entry(path: &Path) -> Option<Entry> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    #[cfg(target_os = "macos")]
    {
        // A symlink is on the volume of its directory, whatever it points to.
        let on = if meta.is_symlink() {
            path.parent()?
        } else {
            path
        };
        if !enforces_owners(on) {
            return None;
        }
    }
    let target = if meta.is_symlink() {
        Some(std::fs::read_link(path).ok()?)
    } else {
        None
    };
    Some(Entry {
        uid: meta.uid(),
        gid: meta.gid(),
        mode: meta.mode(),
        target,
        acl: acl::read(path)?,
        #[cfg(target_os = "linux")]
        mount: mount_of(path),
        // macOS has no bind mounts, so the device tells. Only its system and data volumes
        // share one, and they are one tree.
        #[cfg(target_os = "macos")]
        mount: Some(meta.dev()),
    })
}

/// The path to record: the first of `started`, then, if `real` is versioned, of the
/// programs of the same name on `path_var`, that is the same file as `real`, is not
/// versioned and passes [`trusted`]. Otherwise `real`, with the reason when such a path
/// was refused.
fn choose(
    started: &[PathBuf],
    real: &Path,
    cwd: Option<&Path>,
    path_var: &OsStr,
    uid: u32,
    canonical: Canonical<'_>,
    lookup: Lookup<'_>,
) -> StableExe {
    let mut candidates: Vec<PathBuf> = started
        .iter()
        .filter_map(|s| absolute_candidate(s, cwd, path_var, real, canonical))
        .collect();
    let versioned = is_versioned(real);
    if versioned && let Some(name) = real.file_name() {
        candidates.extend(
            std::env::split_paths(path_var)
                .filter(|dir| dir.is_absolute())
                .filter_map(|dir| without_dots(&dir.join(name))),
        );
    }
    let mut fallback = None;
    for candidate in candidates
        .into_iter()
        .filter(|c| canonical(c).as_deref() == Some(real))
    {
        if candidate == real && !versioned {
            break;
        }
        if is_versioned(&candidate) {
            continue;
        }
        match trusted(&candidate, real, uid, lookup) {
            Ok(()) => {
                return StableExe {
                    path: candidate,
                    fallback: None,
                };
            }
            Err(reason) => {
                fallback.get_or_insert(Fallback {
                    refused: candidate,
                    reason,
                });
            }
        }
    }
    StableExe {
        path: real.to_path_buf(),
        fallback,
    }
}

impl Entry {
    fn is_directory(&self) -> bool {
        self.mode & 0o170_000 == 0o040_000
    }

    /// Whether this is a directory where only an entry's owner, the directory's or root
    /// can replace the entry, whoever else can write there.
    fn is_sticky_directory(&self) -> bool {
        self.is_directory() && self.mode & 0o1000 != 0
    }

    /// Whether this is a directory that surely nobody but `uid` and root can go through.
    fn is_private_directory(&self, uid: u32) -> bool {
        self.is_directory()
            && (self.uid == uid || self.uid == 0)
            && self.mode & GROUP_AND_OTHERS == 0
            && !self.acl.admits
            && !self.acl.grants_change
    }

    /// Whether every member of the group `gid` can go through this directory. One who is
    /// in the directory's own group too is held to that group's bits.
    fn lets_group_through(&self, gid: u32) -> bool {
        self.mode & 0o010 != 0 && (self.gid == gid || self.mode & 0o001 != 0)
    }

    /// Whether the user `uid` can go through this directory, whatever groups they are in.
    /// Its owner can always let themselves through.
    fn lets_user_through(&self, uid: u32) -> bool {
        self.uid == uid || self.mode & 0o011 == 0o011
    }
}

/// Those sure to be able to replace the file `real`, whatever path names it: by owning it
/// or a directory above it, or by a group that can write one. A group's write access to a
/// sticky directory does not count, as it does not reach the entries of others. Nor does
/// anything below a directory that may keep them out.
#[derive(Default)]
struct Replacers {
    uids: BTreeSet<u32>,
    gids: BTreeSet<u32>,
}

impl Replacers {
    fn of(real: &Path, lookup: Lookup<'_>) -> Option<Self> {
        let mut found = Self::default();
        let mut above: Vec<Entry> = Vec::new();
        let mut paths: Vec<&Path> = real.ancestors().collect();
        paths.reverse();
        for path in paths {
            let entry = lookup(path)?;
            // Whom the list keeps out is not worked out, so nobody is sure to get in.
            if entry.acl.restricts {
                return Some(Self::default());
            }
            if above.iter().all(|dir| dir.lets_user_through(entry.uid)) {
                found.uids.insert(entry.uid);
            }
            if entry.mode & 0o030 == 0o030
                && !entry.is_sticky_directory()
                && above.iter().all(|dir| dir.lets_group_through(entry.gid))
            {
                found.gids.insert(entry.gid);
            }
            above.push(entry);
        }
        Some(found)
    }
}

/// Whether everything on the way from `path` to `real`, each symlink followed, can be
/// changed only by `uid`, by root or by those who can replace `real` anyway. What
/// everyone can write is refused, a sticky bit or not, unless it is a directory that a
/// private one shelters, and what an access control list lets anyone change is refused in
/// any case. A group may write a sticky directory, as the entry used there is on the way
/// too, so its owner is checked. A symlink's own permission bits mean nothing to the
/// system, so only its owner and its list are read.
fn trusted(path: &Path, real: &Path, uid: u32, lookup: Lookup<'_>) -> Result<(), Reason> {
    let replacers = Replacers::of(real, lookup).ok_or(Reason::Unverified)?;
    for Visit { entry, sheltered } in visited(path, uid, lookup).ok_or(Reason::Unverified)? {
        let owner = entry.uid == uid || entry.uid == 0 || replacers.uids.contains(&entry.uid);
        let group = entry.mode & 0o020 == 0
            || entry.is_sticky_directory()
            || replacers.gids.contains(&entry.gid);
        let bits = entry.target.is_some()
            || (sheltered && entry.is_directory())
            || (entry.mode & 0o002 == 0 && group);
        let writers = !entry.acl.grants_change && bits;
        if !(owner && writers) {
            return Err(Reason::OthersCanWrite);
        }
    }
    Ok(())
}

/// An entry on the way to a file.
struct Visit {
    entry: Entry,
    /// Whether a directory private to the user or root is above it, on the same mount, so
    /// that nobody else can get to it.
    sheltered: bool,
}

/// Every entry the system reads to get from `/` to the file `path` names: directories,
/// symlinks, and the directories and symlinks those lead through. `None` when one cannot
/// be read or there are more than [`MAX_LINKS`] symlinks.
fn visited(path: &Path, uid: u32, lookup: Lookup<'_>) -> Option<Vec<Visit>> {
    let mut entries = Vec::new();
    let mut links = 0;
    let mut at = PathBuf::new();
    // For each directory of `at`, the mount on which what is below it is sheltered.
    let mut shelters: Vec<Option<u64>> = Vec::new();
    // The parts still to walk, the next one last.
    let mut rest = reversed(path);
    while let Some(part) = rest.pop() {
        if part == Path::new("..") {
            // `/..` is `/`.
            if at.pop() {
                shelters.pop();
            }
            continue;
        }
        // The root part of an absolute symlink target starts over from `/`.
        if part.is_absolute() {
            shelters.clear();
        }
        let next = at.join(&part);
        let entry = lookup(&next)?;
        let shelter = shelters
            .last()
            .copied()
            .flatten()
            .filter(|mount| entry.mount == Some(*mount));
        if let Some(target) = &entry.target {
            links += 1;
            if links > MAX_LINKS {
                return None;
            }
            rest.extend(reversed(target));
        } else {
            at = next;
            shelters.push(if entry.is_private_directory(uid) {
                entry.mount
            } else {
                shelter
            });
        }
        entries.push(Visit {
            entry,
            sheltered: shelter.is_some(),
        });
    }
    Some(entries)
}

/// The parts of `path`, last first, without `.`.
fn reversed(path: &Path) -> Vec<PathBuf> {
    path.components()
        .rev()
        .filter(|part| !matches!(part, Component::CurDir))
        .map(|part| PathBuf::from(part.as_os_str()))
        .collect()
}

/// `started` as an absolute path without `.` or `..` parts, or `None` when there is no
/// safe way to make it one. A bare name is looked up in `path_var`, taking the first
/// entry that is `real`.
fn absolute_candidate(
    started: &Path,
    cwd: Option<&Path>,
    path_var: &OsStr,
    real: &Path,
    canonical: Canonical<'_>,
) -> Option<PathBuf> {
    let joined = if started.is_absolute() {
        started.to_path_buf()
    } else if started.components().count() == 1 {
        std::env::split_paths(path_var)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(started))
            .find(|p| canonical(p).as_deref() == Some(real))?
    } else {
        cwd?.join(started)
    };
    without_dots(&joined)
}

/// `path` without its `.` parts, or `None` when it has a `..` part.
fn without_dots(path: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => return None,
            other => clean.push(other),
        }
    }
    Some(clean)
}

/// Whether `path` goes through a package manager's directory for one version, which an
/// upgrade removes: anything in a Homebrew `Cellar` or a Nix store, or a part named after
/// a version, such as `0.27.0`, `v0.27.0` or `warden-0.27.0`.
fn is_versioned(path: &Path) -> bool {
    path.starts_with("/nix/store")
        || path.components().any(|part| {
            let Some(name) = part.as_os_str().to_str() else {
                return false;
            };
            let version = name.rsplit_once("warden-").map_or(name, |(_, after)| after);
            let version = version.strip_prefix('v').unwrap_or(version);
            name == "Cellar"
                || version.split_once('.').is_some_and(|(major, rest)| {
                    !major.is_empty()
                        && major.chars().all(|c| c.is_ascii_digit())
                        && rest.starts_with(|c: char| c.is_ascii_digit())
                })
        })
}

/// What is wrong with a path that an earlier setup recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Problem {
    /// The path, and what is wrong with it.
    pub detail: String,
    /// Whether running setup again now records a better path.
    pub fixable: bool,
}

/// What is wrong with `recorded`, a program an earlier setup recorded, if anything: that
/// it is gone, or that it is versioned. Only an absolute path is judged.
pub(crate) fn problem(recorded: &str) -> Option<Problem> {
    let stable = stable_exe().ok().map(|exe| exe.path);
    problem_with(Path::new(recorded), stable.as_deref())
}

/// [`problem`], with `stable` the path setup would record now.
fn problem_with(recorded: &Path, stable: Option<&Path>) -> Option<Problem> {
    if !recorded.is_absolute() {
        return None;
    }
    if is_gone(recorded) {
        return Some(Problem {
            detail: format!("{}, which no longer exists", recorded.display()),
            fixable: true,
        });
    }
    is_versioned(recorded).then(|| Problem {
        detail: format!(
            "{}, a versioned path that stops working when warden is upgraded",
            recorded.display()
        ),
        fixable: stable.is_some_and(|stable| !is_versioned(stable)),
    })
}

/// Whether nothing is at `path`, symlinks followed. A path that cannot be read is not
/// said to be gone.
pub(crate) fn is_gone(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_err_and(|e| matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory))
}

#[cfg(test)]
mod tests;
