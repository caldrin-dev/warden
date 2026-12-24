//! What an access control list adds to an entry's permission bits, read without
//! following a symlink.
//!
//! On macOS the bits say nothing of a list, and only `ls` or C code can read one, so the
//! system's own `/bin/ls` is run, by that path and with an empty environment. On Linux a
//! POSIX list is an extended attribute, and the group bits then hold its mask. An `NFSv4`
//! list, which Linux has only on some network and ZFS file systems, is not read, only
//! noticed, as one may let in someone whom the bits keep out.

use std::path::Path;

/// What the access control list of an entry changes, if it has one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Acl {
    /// It lets someone it names change the entry.
    pub grants_change: bool,
    /// It may let someone do something, whatever that is, whom the permission bits do not.
    pub admits: bool,
    /// It may keep out someone whom the permission bits let in.
    pub restricts: bool,
}

/// The access control list of the entry at `path`, `None` when it cannot be read.
#[cfg(target_os = "macos")]
pub(super) fn read(path: &Path) -> Option<Acl> {
    use std::process::{Command, Stdio};
    let out = Command::new("/bin/ls")
        .args(["-lndeq", "--"])
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    from_ls(&String::from_utf8_lossy(&out.stdout))
}

/// What `ls -lnde` says of one entry: a line for the entry, then one for each rule of its
/// list, such as ` 0: <uuid> inherited allow add_file,search`. `None` for anything else.
#[cfg(target_os = "macos")]
fn from_ls(output: &str) -> Option<Acl> {
    /// The rights, and the marks of inheritance, that change nothing.
    const HARMLESS: [&str; 11] = [
        "list",
        "search",
        "read",
        "execute",
        "readattr",
        "readextattr",
        "readsecurity",
        "file_inherit",
        "directory_inherit",
        "limit_inherit",
        "only_inherit",
    ];
    let mut lines = output.lines();
    lines.next()?;
    let mut acl = Acl::default();
    for line in lines {
        let mut words = line.split_whitespace().rev();
        let rights = words.next()?;
        match words.next()? {
            "allow" => {
                acl.admits = true;
                acl.grants_change |= rights.split(',').any(|right| !HARMLESS.contains(&right));
            }
            "deny" => acl.restricts = true,
            _ => return None,
        }
    }
    Some(acl)
}

/// Where Linux keeps the POSIX access control list of an entry.
#[cfg(target_os = "linux")]
const ATTRIBUTE: &str = "system.posix_acl_access";

/// Where NFS, ZFS and SMB file systems on Linux show lists that are not read here.
#[cfg(target_os = "linux")]
const UNREAD: [&str; 3] = ["system.nfs4_acl", "system.nfs4_acl_xdr", "system.cifs_acl"];

/// The access control list of the entry at `path`, `None` when it cannot be read.
#[cfg(target_os = "linux")]
pub(super) fn read(path: &Path) -> Option<Acl> {
    use rustix::io::Errno;
    // The most Linux stores in one attribute.
    let mut value = vec![0_u8; 64 * 1024];
    let mut acl = match rustix::fs::lgetxattr(path, ATTRIBUTE, &mut value[..]) {
        Ok(length) => from_attribute(value.get(..length)?)?,
        // No list, or a file system or a symlink that cannot have one.
        Err(Errno::NODATA | Errno::NOTSUP) => Acl::default(),
        Err(_) => return None,
    };
    acl.admits |= UNREAD.iter().any(|name| {
        !matches!(
            rustix::fs::lgetxattr(path, *name, &mut value[..]),
            Err(Errno::NODATA | Errno::NOTSUP)
        )
    });
    Some(acl)
}

/// What a POSIX list says (acl(5)), as Linux stores it: a version, then for each rule a
/// tag, its rights and an ID, little-endian. `None` for anything else.
#[cfg(any(target_os = "linux", test))]
fn from_attribute(value: &[u8]) -> Option<Acl> {
    const VERSION: [u8; 4] = [2, 0, 0, 0];
    const NAMED_USER: u16 = 0x02;
    const NAMED_GROUP: u16 = 0x08;
    const MASK: u16 = 0x10;
    const WRITE: u16 = 0o2;
    let (rules, []) = value.strip_prefix(&VERSION)?.as_chunks::<8>() else {
        return None;
    };
    let rules: Vec<(u16, u16)> = rules
        .iter()
        .map(|&[t0, t1, r0, r1, ..]| (u16::from_le_bytes([t0, t1]), u16::from_le_bytes([r0, r1])))
        .collect();
    let mask = rules
        .iter()
        .find(|(tag, _)| *tag == MASK)
        .map_or(u16::MAX, |(_, rights)| *rights);
    let named = rules
        .iter()
        .filter(|(tag, _)| matches!(*tag, NAMED_USER | NAMED_GROUP))
        .fold(0, |all, (_, rights)| all | (rights & mask));
    Some(Acl {
        grants_change: named & WRITE != 0,
        admits: named != 0,
        // The group bits are the mask, so what the group itself may do is not in them.
        restricts: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    const GRANTS: Acl = Acl {
        grants_change: true,
        admits: true,
        restricts: false,
    };
    const RESTRICTS: Acl = Acl {
        grants_change: false,
        admits: false,
        restricts: true,
    };

    #[cfg(target_os = "macos")]
    #[test]
    fn the_list_ls_prints_is_understood() {
        let read =
            |rules: &str| from_ls(&format!("drwxr-xr-x+ 2 501 20 64 Dec 1 10:00 /a\n{rules}"));
        assert_eq!(read(""), Some(Acl::default()));
        assert_eq!(read(" 0: AB-CD deny delete\n"), Some(RESTRICTS));
        for harmless in ["search", "list,search,directory_inherit"] {
            assert_eq!(
                read(&format!(" 0: AB-CD allow {harmless}\n")),
                Some(Acl {
                    admits: true,
                    ..Acl::default()
                }),
                "{harmless}"
            );
        }
        for right in [
            "add_file",
            "delete_child",
            "delete",
            "write",
            "chown",
            "new",
        ] {
            let rules = format!(" 0: AB-CD allow list\n 1: AB-CD inherited allow search,{right}\n");
            assert_eq!(read(&rules), Some(GRANTS), "{right}");
        }
        for odd in ["odd\n", " 0: AB-CD allow \n", " 0: AB-CD audit write\n"] {
            assert_eq!(read(odd), None, "{odd}");
        }
        assert_eq!(from_ls(""), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_list_on_a_directory_or_a_symlink_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a\nb");
        std::fs::create_dir(&path).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let chmod = |args: &[&str], path: &Path| {
            let mut chmod = std::process::Command::new("/bin/chmod");
            assert!(chmod.args(args).arg(path).status().unwrap().success());
        };
        assert_eq!(read(&path), Some(Acl::default()));
        chmod(&["+a", "group:everyone deny delete"], &path);
        assert_eq!(read(&path), Some(RESTRICTS));
        assert_eq!(read(&link), Some(Acl::default()));
        chmod(&["-h", "+a", "group:everyone allow delete"], &link);
        assert_eq!(read(&link), Some(GRANTS));
        chmod(&["+a", "group:everyone allow add_file"], &path);
        assert!(read(&path).unwrap().grants_change);
        // So that the directory can be deleted.
        chmod(&["-N"], &path);
        assert_eq!(read(&dir.path().join("absent")), None);
    }

    /// A list that lets one more user or group, by `tag`, do `rights`, within `mask`.
    fn naming(tag: u16, rights: u16, mask: u16) -> Vec<u8> {
        const NOBODY: u32 = u32::MAX;
        let mut rules = vec![
            (0x01, 7, NOBODY),
            (0x04, 5, NOBODY),
            (0x10, mask, NOBODY),
            (0x20, 5, NOBODY),
            (tag, rights, 1234),
        ];
        rules.sort_unstable();
        let mut value = vec![2, 0, 0, 0];
        for (tag, rights, id) in rules {
            value.extend(tag.to_le_bytes());
            value.extend(rights.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        value
    }

    #[test]
    fn a_posix_list_that_lets_a_named_user_or_group_write_is_understood() {
        for tag in [0x02, 0x08] {
            assert!(from_attribute(&naming(tag, 7, 7)).unwrap().grants_change);
            let enters = Acl {
                admits: true,
                ..RESTRICTS
            };
            assert_eq!(from_attribute(&naming(tag, 5, 7)), Some(enters));
            // The mask takes the right away.
            assert_eq!(from_attribute(&naming(tag, 7, 5)), Some(enters));
            assert_eq!(from_attribute(&naming(tag, 7, 0)), Some(RESTRICTS));
        }
        let whole = naming(0x02, 7, 7);
        for odd in [&whole[..whole.len() - 1], &[][..], &[3, 0, 0, 0][..]] {
            assert_eq!(from_attribute(odd), None, "{odd:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_list_on_a_directory_is_read() {
        use rustix::fs::{XattrFlags, setxattr};
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read(dir.path()), Some(Acl::default()));
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        assert_eq!(read(&link), Some(Acl::default()));
        for (rights, expected) in [(5, false), (7, true)] {
            let list = naming(0x02, rights, 7);
            setxattr(dir.path(), ATTRIBUTE, &list, XattrFlags::empty()).unwrap();
            assert_eq!(read(dir.path()).unwrap().grants_change, expected);
        }
        assert_eq!(read(&dir.path().join("absent")), None);
    }
}
