use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use warden_broker_proto::Id;

use super::{choose_socket_dir, own_socket_dirs, socket_dir, socket_path};
use crate::agent::private_dir;
use crate::agent::tests::roots;

/// The state directory outlives a logout, which removes the runtime directory.
/// That one is only for a state directory whose path is too long.
#[test]
fn sockets_go_in_the_state_dir_unless_its_path_is_too_long() {
    let root = roots();
    let (state, temp) = (root.path().join("state"), root.path().join("temp"));
    let runtime = root.path().join("run");
    std::fs::create_dir(&runtime).unwrap();
    let chmod = |mode| {
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    chmod(0o700);

    // A private temporary directory comes first.
    let uid = rustix::process::getuid().as_raw();
    for runtime in [None, Some(runtime.as_path())] {
        assert_eq!(
            choose_socket_dir(Some(&temp), &state, runtime),
            temp.join(format!("warden-{uid}"))
        );
        assert_eq!(
            choose_socket_dir(None, &state, runtime),
            state.join("sockets")
        );
    }

    // The longest state directory whose sockets fit, and one byte more.
    let fits = Path::new("/").join("x".repeat(103 - "//sockets/0123456789ab.sock".len()));
    let id = Id::random();
    let longest = socket_path(&fits.join("sockets"), &id).unwrap();
    assert_eq!(longest.as_os_str().len(), 103);
    assert_eq!(
        choose_socket_dir(None, &fits, Some(&runtime)),
        fits.join("sockets")
    );
    let state = PathBuf::from(format!("{}x", fits.display()));
    assert!(socket_path(&state.join("sockets"), &id).is_err());
    assert_eq!(
        choose_socket_dir(None, &state, Some(&runtime)),
        runtime.join("warden")
    );
    assert_eq!(choose_socket_dir(None, &state, None), state.join("sockets"));

    // Shared, missing, relative, a file or another user's: not used.
    let file = root.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let missing = root.path().join("missing");
    let theirs = Path::new("/");
    let mut unusable = vec![missing.as_path(), Path::new("run"), &file];
    if !rustix::process::getuid().is_root() {
        unusable.push(theirs);
    }
    for dir in unusable {
        assert_eq!(
            choose_socket_dir(None, &state, Some(dir)),
            state.join("sockets"),
            "{}",
            dir.display()
        );
    }
    for mode in [0o770, 0o707, 0o1777] {
        chmod(mode);
        assert_eq!(
            choose_socket_dir(None, &state, Some(&runtime)),
            state.join("sockets"),
            "{mode:o}"
        );
    }
}

#[test]
fn socket_path_fits_sun_path_in_the_default_directory() {
    let id = Id::random();
    let path = socket_path(&socket_dir().unwrap(), &id).unwrap();
    assert!(path.as_os_str().len() <= 103, "{}", path.display());
    assert!(socket_path(&Path::new("/").join("x".repeat(100)), &id).is_err());
}

/// Whichever version of the CLI made a grant, and whatever `socket_dir` chose then,
/// its socket is looked for there. A directory others can write to is left out.
#[test]
fn every_directory_a_socket_can_be_in_is_known() {
    let root = roots();
    let [temp, state, runtime] = ["t", "s", "r"].map(|name| root.path().join(name));
    let too_long = root.path().join("x".repeat(100));
    private_dir(&runtime).unwrap();
    let uid = rustix::process::getuid().as_raw();
    for (state, chosen) in [
        (&state, choose_socket_dir(Some(&temp), &state, None)),
        (&state, choose_socket_dir(None, &state, Some(&runtime))),
        (
            &too_long,
            choose_socket_dir(None, &too_long, Some(&runtime)),
        ),
        // Where older versions put every socket.
        (&state, temp.join(format!("warden-{uid}"))),
    ] {
        private_dir(&chosen).unwrap();
        let known = own_socket_dirs(&temp, state, Some(&runtime));
        assert!(known.contains(&chosen), "{}", chosen.display());
        std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o777)).unwrap();
        let known = own_socket_dirs(&temp, state, Some(&runtime));
        assert!(!known.contains(&chosen), "{}", chosen.display());
    }
}
