//! `warden setup git` and its undo, on a [`FakeGit`](crate::fake_git) that changes real files.
//! [`contract`](crate::fake_git) holds that one to what git does.

use super::{settings, state::NAMES};

mod damaged;
mod interrupted;
mod machine;
mod other_signers;
mod repeated;
mod restored;
mod undo;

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
