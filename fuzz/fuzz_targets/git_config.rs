//! Git's configuration files as the hook reads them: `.git/config` is a file the
//! agent can write. The input is up to two files, split at the first NUL.
//!
//! Besides not panicking, parsing must give the same answers each time, and two
//! files must be refused exactly when one of them alone is.

#![no_main]

use libfuzzer_sys::fuzz_target;
use warden_agent_hook::context::{GitConfig, helper_program};

fuzz_target!(|data: &str| {
    let (global, repository) = data.split_once('\0').unwrap_or((data, ""));
    let files = [global, repository];
    let config = GitConfig::parse(&files);
    assert_eq!(config, GitConfig::parse(&files));
    assert_eq!(
        config.is_some(),
        GitConfig::parse(&[global]).is_some() && GitConfig::parse(&[repository]).is_some()
    );
    // Any text may also be a helper's value.
    let _ = helper_program(repository);
    let Some(config) = config else {
        return;
    };
    for remote in [None, Some("origin"), Some(global)] {
        for url in config.push_urls(remote) {
            let _ = config.warden_helper_for(&url, &[]);
        }
    }
    // The URL the signal is mostly asked about, with a `-c` setting from the input.
    let _ = config.warden_helper_for(
        "https://github.com/example-owner/example-repo.git",
        &[repository],
    );
});
