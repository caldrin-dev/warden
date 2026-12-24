//! What a private directory changes for the entries below it, and what it does not.

use super::*;

const BIN: &str = "/opt/homebrew/bin";
const CELLAR: &str = "/opt/homebrew/Cellar";
/// Directory modes that let a group, or everyone, change what is in it.
const WRITABLE: [u32; 4] = [0o040_775, 0o040_777, 0o041_777, 0o040_757];

fn closed() -> Entry {
    entry(ME, 0o040_700)
}

fn is_recorded(lookup: Lookup<'_>) -> bool {
    let got = through_link(lookup);
    if got.fallback.is_none() {
        assert_eq!(got.path, Path::new(LINK));
        return true;
    }
    assert_eq!(got.path, real());
    false
}

/// Whether the link is recorded when its directory, which only the link is in, is
/// writable by others, below an `/opt` that is `above`.
fn below_is_recorded(above: &Entry) -> bool {
    let recorded = WRITABLE.map(|mode| {
        is_recorded(&but(vec![
            ("/opt", Some(above.clone())),
            (BIN, Some(entry(ME, mode))),
        ]))
    });
    assert!(recorded.iter().all(|r| *r == recorded[0]), "{above:?}");
    recorded[0]
}

#[test]
fn the_bits_below_a_private_directory_do_not_matter() {
    for private in [
        closed(),
        entry(0, 0o040_700),
        shared(ADMIN, 0o040_700),
        shared(ADMIN, 0o043_700),
        // A list that only keeps people out, as macOS puts on a home.
        Entry {
            acl: RESTRICTS,
            ..closed()
        },
    ] {
        assert!(below_is_recorded(&private), "{private:?}");
        // Homebrew's own permissions, in a private prefix.
        assert!(is_recorded(&below(private.clone())), "{private:?}");
    }
}

#[test]
fn a_directory_that_may_let_others_in_shelters_nothing() {
    let search_only = Acl {
        admits: true,
        ..Acl::default()
    };
    let with = |acl| Entry { acl, ..closed() };
    for open in [
        entry(ME, 0o040_710),
        entry(ME, 0o040_701),
        entry(ME, 0o040_740),
        entry(ME, 0o040_704),
        entry(ME, 0o040_720),
        entry(ME, 0o040_755),
        entry(ME + 1, 0o040_700),
        with(search_only),
        with(Acl {
            admits: true,
            ..RESTRICTS
        }),
        with(GRANTS),
        Entry {
            mount: None,
            ..closed()
        },
    ] {
        assert!(!below_is_recorded(&open), "{open:?}");
    }
}

#[test]
fn a_private_directory_that_others_can_swap_is_refused() {
    // Everyone can write the directory that the private one is in.
    for mode in [0o040_777, 0o041_777] {
        let lookup = but(vec![
            ("/opt", Some(entry(ME, mode))),
            ("/opt/homebrew", Some(closed())),
        ]);
        assert!(!is_recorded(&lookup), "{mode:o}");
    }
    // A group can, in a tree that the binary is not in.
    let with = |above| {
        but(vec![
            (LINK, Some(link(ME, "/srv/mine/warden"))),
            ("/srv", Some(above)),
            ("/srv/mine", Some(closed())),
            ("/srv/mine/warden", Some(link(ME, REAL))),
        ])
    };
    assert!(!is_recorded(&with(entry(ME, 0o040_775))));
    assert!(!is_recorded(&with(entry(ME + 1, 0o040_755))));
    assert!(is_recorded(&with(entry(ME, 0o040_755))));
}

#[test]
fn a_link_that_leaves_the_private_directory_leaves_its_shelter() {
    for target in ["/srv/shared/warden", "../../../srv/shared/warden"] {
        let with = |srv: Entry| {
            but(vec![
                ("/opt", Some(closed())),
                (LINK, Some(link(ME, target))),
                ("/srv", Some(srv)),
                ("/srv/shared", Some(entry(ME, 0o040_775))),
                ("/srv/shared/warden", Some(link(ME, REAL))),
            ])
        };
        assert!(!is_recorded(&with(entry(ME, 0o040_755))), "{target}");
        // That tree can have a private directory of its own.
        assert!(is_recorded(&with(closed())), "{target}");
    }
}

#[test]
fn a_parent_part_goes_back_to_what_shelters_the_parent() {
    let with = |target, shared: &'static str, warden: &'static str| {
        but(vec![
            ("/opt/homebrew", Some(closed())),
            (LINK, Some(link(ME, target))),
            (shared, Some(entry(ME, 0o040_777))),
            (warden, Some(link(ME, REAL))),
        ])
    };
    // Out of the private directory, straight or by way of a directory in it.
    for target in ["../../shared/warden", "../lib/../../shared/warden"] {
        let lookup = with(target, "/opt/shared", "/opt/shared/warden");
        assert!(!is_recorded(&lookup), "{target}");
    }
    // Still in it.
    let lookup = with(
        "../shared/warden",
        "/opt/homebrew/shared",
        "/opt/homebrew/shared/warden",
    );
    assert!(is_recorded(&lookup));
    // `/..` is `/`, and coming back in counts.
    let around = "../../../../../opt/homebrew/shared/warden";
    let lookup = with(
        around,
        "/opt/homebrew/shared",
        "/opt/homebrew/shared/warden",
    );
    assert!(is_recorded(&lookup));
}

#[test]
fn a_link_to_a_private_directory_does_not_shelter_the_link() {
    let lookup = but(vec![
        (BIN, Some(entry(ME, 0o040_775))),
        (CELLAR, Some(closed())),
    ]);
    assert!(!is_recorded(&lookup));
}

#[test]
fn what_someone_else_owns_below_a_private_directory_is_refused() {
    for (path, theirs) in [
        (BIN, entry(ME + 1, 0o040_755)),
        (LINK, link(ME + 1, "../Cellar/warden/1.0.0/bin/warden")),
    ] {
        let lookup = but(vec![("/opt", Some(closed())), (path, Some(theirs))]);
        assert!(!is_recorded(&lookup), "{path}");
    }
}

#[test]
fn a_list_that_lets_others_write_below_a_private_directory_is_refused() {
    let lookup = but(vec![
        ("/opt", Some(closed())),
        (
            BIN,
            Some(Entry {
                acl: GRANTS,
                ..entry(ME, 0o040_755)
            }),
        ),
    ]);
    assert!(!is_recorded(&lookup));
}

#[test]
fn a_file_others_can_write_is_refused_below_a_private_directory() {
    // It may have a hard link where they can reach it.
    for mode in [0o100_775, 0o100_757] {
        let lookup = but(vec![
            ("/opt", Some(closed())),
            (REAL, Some(entry(ME, mode))),
        ]);
        assert!(!is_recorded(&lookup), "{mode:o}");
    }
}

#[test]
fn a_volume_mounted_below_a_private_directory_is_not_sheltered() {
    let on = |mount, entry| Entry { mount, ..entry };
    // It may be mounted where others can reach it too.
    for mount in [Some(2), None] {
        let lookup = but(vec![
            ("/opt", Some(closed())),
            (BIN, Some(on(mount, entry(ME, 0o040_775)))),
        ]);
        assert!(!is_recorded(&lookup), "{mount:?}");
        // Nor is anything further down on it.
        let lookup = but(vec![
            ("/opt", Some(closed())),
            (LINK, Some(link(ME, "/opt/volume/shared/warden"))),
            ("/opt/volume", Some(on(mount, entry(ME, 0o040_755)))),
            ("/opt/volume/shared", Some(on(mount, entry(ME, 0o040_775)))),
            ("/opt/volume/shared/warden", Some(link(ME, REAL))),
        ]);
        assert!(!is_recorded(&lookup), "{mount:?}");
    }
    // A private directory on the volume itself shelters what is on it.
    let lookup = but(vec![
        ("/opt/homebrew", Some(on(Some(2), closed()))),
        (BIN, Some(on(Some(2), entry(ME, 0o040_775)))),
    ]);
    assert!(is_recorded(&lookup));
}

#[test]
fn what_cannot_be_read_below_a_private_directory_is_refused() {
    // As on a macOS volume that ignores who owns its files.
    let got = through_link(&but(vec![("/opt", Some(closed())), (BIN, None)]));
    assert_eq!(got.path, real());
    assert_eq!(got.fallback.map(|f| f.reason), Some(Reason::Unverified));
}

#[test]
fn a_mount_is_told_from_the_directory_it_is_in() {
    let mount = |path: &Path| read_entry(path).unwrap().mount;
    let dir = tempfile::tempdir().unwrap();
    let inside = dir.path().join("inside");
    std::fs::create_dir(&inside).unwrap();
    assert!(mount(dir.path()).is_some());
    assert_eq!(mount(dir.path()), mount(&inside));
    assert_ne!(mount(Path::new("/")), mount(Path::new("/dev")));
}
