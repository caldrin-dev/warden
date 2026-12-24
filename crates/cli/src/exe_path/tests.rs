use super::*;

mod sheltered;

const ME: u32 = 501;
const STAFF: u32 = 20;
const ADMIN: u32 = 80;
const LINK: &str = "/opt/homebrew/bin/warden";
const REAL: &str = "/opt/homebrew/Cellar/warden/1.0.0/bin/warden";

fn real() -> PathBuf {
    PathBuf::from(REAL)
}

/// Resolves the links of a fake file system.
fn fake(path: &Path) -> Option<PathBuf> {
    match path.to_str()? {
        LINK | REAL => Some(real()),
        "/tmp/evil/warden" => Some(PathBuf::from("/tmp/evil/warden")),
        _ => None,
    }
}

fn entry(uid: u32, mode: u32) -> Entry {
    Entry {
        uid,
        gid: STAFF,
        mode,
        target: None,
        acl: Acl::default(),
        mount: Some(1),
    }
}

fn link(uid: u32, target: &str) -> Entry {
    Entry {
        target: Some(PathBuf::from(target)),
        ..entry(uid, 0o120_777)
    }
}

/// A file system where everything is owned by `ME` and private to it. Only absolute paths
/// are ever looked up.
fn private(path: &Path) -> Option<Entry> {
    path.is_absolute().then(|| {
        if path == Path::new(LINK) {
            link(ME, "../Cellar/warden/1.0.0/bin/warden")
        } else {
            entry(ME, 0o040_755)
        }
    })
}

/// [`private`], except for the entries listed.
fn but(changed: Vec<(&'static str, Option<Entry>)>) -> impl Fn(&Path) -> Option<Entry> {
    move |path| {
        changed
            .iter()
            .find(|(p, _)| path == Path::new(p))
            .map_or_else(|| private(path), |(_, entry)| entry.clone())
    }
}

fn pick_full(
    started: &[&str],
    cwd: Option<&Path>,
    path_var: &str,
    lookup: Lookup<'_>,
) -> StableExe {
    let started: Vec<PathBuf> = started.iter().map(PathBuf::from).collect();
    choose(
        &started,
        &real(),
        cwd,
        OsStr::new(path_var),
        ME,
        &fake,
        lookup,
    )
}

/// What is recorded when warden is started through the link.
fn through_link(lookup: Lookup<'_>) -> StableExe {
    pick_full(&[LINK], None, "", lookup)
}

fn pick_one(started: &str) -> PathBuf {
    pick_full(&[started], None, "", &private).path
}

#[test]
fn keeps_a_symlink_that_is_this_binary() {
    assert_eq!(pick_one(LINK), Path::new(LINK));
}

#[test]
fn falls_back_when_the_path_is_another_file() {
    assert_eq!(pick_one("/tmp/evil/warden"), real());
}

#[test]
fn falls_back_when_the_path_does_not_resolve() {
    assert_eq!(pick_one("/nowhere/warden"), real());
}

#[test]
fn falls_back_without_a_candidate() {
    assert_eq!(pick_full(&[], None, "", &private).path, real());
}

#[test]
fn the_next_candidate_is_tried_when_the_first_is_not_this_binary() {
    let got = pick_full(&["/tmp/evil/warden", LINK], None, "", &private);
    assert_eq!(got.path, Path::new(LINK));
}

#[test]
fn a_bare_name_takes_the_first_path_entry_that_is_this_binary() {
    let path = "/tmp/evil:relative/bin:/opt/homebrew/bin";
    let got = pick_full(&["warden"], None, path, &private);
    assert_eq!(got.path, Path::new(LINK));
}

#[test]
fn a_bare_name_found_nowhere_falls_back() {
    let got = pick_full(&["warden"], None, "/tmp/evil", &private);
    assert_eq!(got.path, real());
}

#[test]
fn a_relative_path_is_joined_to_the_working_directory() {
    let cwd = Some(Path::new("/opt/homebrew"));
    let got = pick_full(&["./bin/warden"], cwd, "", &private);
    assert_eq!(got.path, Path::new(LINK));
}

#[test]
fn a_relative_path_without_a_working_directory_falls_back() {
    assert_eq!(pick_one("bin/warden"), real());
}

#[test]
fn parent_components_fall_back() {
    let got = choose(
        &[PathBuf::from("/opt/homebrew/../homebrew/bin/warden")],
        &real(),
        None,
        OsStr::new(""),
        ME,
        &|p| (p.file_name()? == "warden").then(real),
        &private,
    );
    assert_eq!(got.path, real());
}

#[test]
fn started_by_the_versioned_path_the_link_on_path_is_found() {
    let path = "/tmp/evil:/opt/homebrew/bin";
    let got = pick_full(&[REAL], None, path, &private);
    assert_eq!(got.path, Path::new(LINK));
    assert_eq!(got.notice(), None);
    // The same rule decides whether it is recorded.
    let writable = but(vec![("/opt/homebrew/bin", Some(entry(ME, 0o040_777)))]);
    let got = pick_full(&[REAL], None, path, &writable);
    assert_eq!(got.path, real());
    assert_eq!(got.fallback.map(|f| f.reason), Some(Reason::OthersCanWrite));
}

#[test]
fn a_directory_others_can_write_on_the_way_falls_back() {
    // Only the link is in this one, so whoever can write it gains by the link.
    for mode in [0o040_775, 0o040_757, 0o041_777] {
        let lookup = but(vec![("/opt/homebrew/bin", Some(entry(ME, mode)))]);
        assert_eq!(through_link(&lookup).path, real(), "{mode:o}");
    }
    // The binary is below this one too, but everyone is never accepted.
    for mode in [0o040_757, 0o041_777] {
        let lookup = but(vec![("/opt", Some(entry(ME, mode)))]);
        assert_eq!(through_link(&lookup).path, real(), "{mode:o}");
    }
}

fn shared(gid: u32, mode: u32) -> Entry {
    Entry {
        gid,
        ..entry(ME, mode)
    }
}

#[test]
fn a_group_that_can_replace_the_binary_itself_does_not_matter() {
    let with = |cellar: Entry| {
        but(vec![
            ("/opt/homebrew/bin", Some(shared(ADMIN, 0o040_775))),
            ("/opt/homebrew/Cellar", Some(cellar)),
        ])
    };
    // Homebrew's own permissions: the group manages both.
    let lookup = with(shared(ADMIN, 0o040_775));
    assert_eq!(through_link(&lookup).path, Path::new(LINK));
    // Another group, one that cannot enter the directory, or one a sticky bit stops from
    // touching the entries of others cannot replace the binary.
    for other in [
        shared(STAFF, 0o040_775),
        shared(ADMIN, 0o040_765),
        shared(ADMIN, 0o041_775),
        shared(ADMIN, 0o040_755),
    ] {
        let lookup = with(other.clone());
        assert_eq!(through_link(&lookup).path, real(), "{other:?}");
    }
}

/// The link's directory writable by `ADMIN`, and the `Cellar` too, below a directory
/// that is `above`.
fn below(above: Entry) -> impl Fn(&Path) -> Option<Entry> {
    but(vec![
        ("/opt", Some(above)),
        ("/opt/homebrew/bin", Some(shared(ADMIN, 0o040_775))),
        ("/opt/homebrew/Cellar", Some(shared(ADMIN, 0o040_775))),
    ])
}

#[test]
fn a_group_kept_from_the_binary_by_a_directory_above_cannot_replace_it() {
    // One that keeps everyone out is a case of its own: see the `sheltered` module.
    for closed in [
        shared(STAFF, 0o040_750),
        shared(STAFF, 0o040_710),
        // The bits of the directory's own group count for its members, not the others'.
        shared(ADMIN, 0o040_701),
        shared(STAFF, 0o040_701),
    ] {
        let lookup = below(closed.clone());
        assert_eq!(through_link(&lookup).path, real(), "{closed:?}");
    }
    for open in [
        shared(STAFF, 0o040_711),
        shared(ADMIN, 0o040_710),
        shared(ADMIN, 0o040_750),
    ] {
        let lookup = below(open.clone());
        assert_eq!(through_link(&lookup).path, Path::new(LINK), "{open:?}");
    }
}

#[test]
fn a_user_kept_from_the_binary_by_a_directory_above_cannot_replace_it() {
    let theirs = || Some(entry(ME + 1, 0o040_755));
    let with = |above: Entry| {
        but(vec![
            ("/opt", Some(above)),
            ("/opt/homebrew/bin", theirs()),
            ("/opt/homebrew/Cellar", theirs()),
        ])
    };
    // Which groups they are in is not known.
    for mode in [0o040_700, 0o040_750, 0o040_701] {
        let lookup = with(entry(ME, mode));
        assert_eq!(through_link(&lookup).path, real(), "{mode:o}");
    }
    // One they own does not stop them.
    for open in [entry(ME, 0o040_711), entry(ME + 1, 0o040_700)] {
        let lookup = with(open.clone());
        assert_eq!(through_link(&lookup).path, Path::new(LINK), "{open:?}");
    }
}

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

#[test]
fn an_access_control_list_that_lets_others_write_falls_back() {
    let bin = "/opt/homebrew/bin";
    let directory = |acl| Entry {
        acl,
        ..entry(ME, 0o040_755)
    };
    let lookup = but(vec![(bin, Some(directory(GRANTS)))]);
    let got = through_link(&lookup);
    assert_eq!(got.path, real());
    assert_eq!(got.fallback.map(|f| f.reason), Some(Reason::OthersCanWrite));
    let lookup = but(vec![(bin, Some(directory(RESTRICTS)))]);
    assert_eq!(through_link(&lookup).path, Path::new(LINK));
    // On the link itself, a right to delete it is enough.
    let theirs = Entry {
        acl: GRANTS,
        ..link(ME, "../Cellar/warden/1.0.0/bin/warden")
    };
    let lookup = but(vec![(LINK, Some(theirs))]);
    assert_eq!(through_link(&lookup).path, real());
}

#[test]
fn an_access_control_list_that_may_keep_the_group_out_falls_back() {
    let lookup = below(Entry {
        acl: RESTRICTS,
        ..shared(ADMIN, 0o040_755)
    });
    assert_eq!(through_link(&lookup).path, real());
}

#[test]
fn a_sticky_directory_a_group_can_write_is_safe_for_the_entries_of_trusted_users() {
    // As a Nix store shared by several users.
    let store = Entry {
        uid: 0,
        ..shared(ADMIN, 0o041_775)
    };
    let with = |owner| {
        but(vec![
            (LINK, Some(link(ME, "/srv/shared/warden"))),
            ("/srv/shared", Some(store.clone())),
            ("/srv/shared/warden", Some(link(owner, REAL))),
        ])
    };
    for owner in [0, ME] {
        let lookup = with(owner);
        assert_eq!(through_link(&lookup).path, Path::new(LINK), "{owner}");
    }
    assert_eq!(through_link(&with(ME + 1)).path, real());
    // The bit means nothing on a file.
    let lookup = but(vec![(REAL, Some(shared(ADMIN, 0o101_765)))]);
    assert_eq!(through_link(&lookup).path, real());
}

#[test]
fn a_directory_owned_by_someone_else_falls_back() {
    let theirs = Some(entry(ME + 1, 0o040_755));
    let lookup = but(vec![("/opt/homebrew/bin", theirs.clone())]);
    assert_eq!(through_link(&lookup).path, real());
    // Unless they own a directory the binary is in as well.
    let lookup = but(vec![("/opt/homebrew", theirs)]);
    assert_eq!(through_link(&lookup).path, Path::new(LINK));
}

#[test]
fn a_root_owned_directory_is_trusted() {
    let lookup = but(vec![("/opt/homebrew/bin", Some(entry(0, 0o040_755)))]);
    assert_eq!(through_link(&lookup).path, Path::new(LINK));
}

#[test]
fn a_symlink_owned_by_someone_else_falls_back() {
    let theirs = link(ME + 1, "../Cellar/warden/1.0.0/bin/warden");
    let lookup = but(vec![(LINK, Some(theirs))]);
    assert_eq!(through_link(&lookup).path, real());
}

#[test]
fn a_symlink_whose_target_others_can_write_falls_back() {
    let lookup = but(vec![(REAL, Some(entry(ME, 0o100_777)))]);
    assert_eq!(through_link(&lookup).path, real());
}

#[test]
fn a_link_on_the_way_is_followed_and_its_directories_checked() {
    let by_way_of = |directory: Option<Entry>| {
        but(vec![
            (LINK, Some(link(ME, "/srv/shared/warden"))),
            ("/srv/shared", directory),
            ("/srv/shared/warden", Some(link(ME, REAL))),
        ])
    };
    let sound = by_way_of(Some(entry(ME, 0o040_755)));
    assert_eq!(through_link(&sound).path, Path::new(LINK));
    let writable = by_way_of(Some(entry(ME, 0o040_775)));
    assert_eq!(through_link(&writable).path, real());
}

#[test]
fn links_that_never_end_fall_back() {
    let lookup = but(vec![(LINK, Some(link(ME, LINK)))]);
    let got = through_link(&lookup);
    assert_eq!(got.path, real());
    assert_eq!(got.fallback.map(|f| f.reason), Some(Reason::Unverified));
}

#[test]
fn a_refused_link_says_why() {
    let writable = but(vec![("/opt/homebrew/bin", Some(entry(ME, 0o040_775)))]);
    assert_eq!(
        through_link(&writable).fallback,
        Some(Fallback {
            refused: PathBuf::from(LINK),
            reason: Reason::OthersCanWrite,
        })
    );
    for unreadable in ["/opt", "/opt/homebrew/bin", "/opt/homebrew/Cellar"] {
        let got = through_link(&but(vec![(unreadable, None)]));
        assert_eq!(got.path, real(), "{unreadable}");
        assert_eq!(got.fallback.map(|f| f.reason), Some(Reason::Unverified));
    }
}

#[test]
fn nothing_is_said_when_the_recorded_path_is_stable() {
    assert_eq!(through_link(&private).notice(), None);
    let installed = Path::new("/usr/local/bin/warden");
    let got = choose(
        &[installed.to_path_buf()],
        installed,
        None,
        OsStr::new(""),
        ME,
        &|p| Some(p.to_path_buf()),
        &|_| None,
    );
    assert_eq!(got.path, installed);
    assert_eq!(got.fallback, None);
    assert_eq!(got.notice(), None);
}

#[test]
fn a_versioned_path_recorded_for_want_of_a_link_is_said() {
    for started in [REAL, "/tmp/evil/warden"] {
        let got = pick_full(&[started], None, "", &private);
        assert_eq!(got.path, real());
        assert_eq!(got.fallback, None);
        let notice = got.notice().expect("a notice");
        assert!(notice.contains(REAL), "{notice}");
        assert!(notice.contains("versioned"), "{notice}");
        assert!(notice.contains("again after upgrading"), "{notice}");
    }
}

#[test]
fn the_notice_names_both_paths_the_reason_and_the_rerun() {
    let writable = but(vec![("/opt/homebrew/bin", Some(entry(ME, 0o040_775)))]);
    let notice = through_link(&writable).notice().expect("a notice");
    assert!(notice.contains(REAL), "{notice}");
    assert!(notice.contains(LINK), "{notice}");
    assert!(notice.contains("others can write"), "{notice}");
    assert!(notice.contains("again after upgrading"), "{notice}");
    let unreadable = but(vec![("/opt", None)]);
    let notice = through_link(&unreadable).notice().expect("a notice");
    assert!(notice.contains("could not be verified"), "{notice}");
}

#[test]
fn versioned_paths_are_told_from_stable_ones() {
    for versioned in [
        REAL,
        "/opt/homebrew/Cellar/warden/HEAD-1a2b3c4/bin/warden",
        "/nix/store/abc-warden/bin/warden",
        "/home/a/.local/share/mise/installs/warden/0.27.0/warden",
        "/opt/warden-v0.27.0/warden",
        "/usr/local/lib/warden-1.0.0",
    ] {
        assert!(is_versioned(Path::new(versioned)), "{versioned}");
    }
    for stable in [
        LINK,
        "/opt/homebrew/opt/warden/bin/warden",
        "/usr/local/bin/warden",
        "/home/a/.cargo/bin/warden",
        "/home/v.b/3d.models/warden",
        "/home/a/warden-tools/bin/warden",
    ] {
        assert!(!is_versioned(Path::new(stable)), "{stable}");
    }
}

#[test]
fn a_recorded_path_that_is_gone_or_versioned_is_a_problem() {
    let dir = tempfile::tempdir().unwrap();
    let stable = dir.path().join("warden");
    let versioned = dir.path().join("warden-1.0.0");
    for file in [&stable, &versioned] {
        std::fs::write(file, b"").unwrap();
    }
    assert_eq!(problem_with(&stable, Some(&stable)), None);
    assert_eq!(problem_with(Path::new("warden"), Some(&stable)), None);

    let gone = problem_with(&dir.path().join("old/warden"), Some(&stable)).unwrap();
    assert!(gone.fixable);
    assert!(gone.detail.contains("no longer exists"), "{}", gone.detail);

    let old = problem_with(&versioned, Some(&stable)).unwrap();
    assert!(old.fixable);
    assert!(old.detail.contains("versioned"), "{}", old.detail);
    // Setup would only record a versioned path again.
    for none_better in [Some(versioned.as_path()), None] {
        assert!(!problem_with(&versioned, none_better).unwrap().fixable);
    }
}
