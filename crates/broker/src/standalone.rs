//! The standalone mode: `warden-server` with no owner, no secret store and no notifier yet.

pub mod administrator;

/// Refuses where this build does not offer the mode yet: in every release, until it is
/// complete.
///
/// # Errors
/// This build does not have the mode.
pub fn check_offered() -> Result<(), NotOffered> {
    offered(cfg!(feature = "testkit"))
}

fn offered(is_for_tests: bool) -> Result<(), NotOffered> {
    if is_for_tests {
        Ok(())
    } else {
        Err(NotOffered)
    }
}

/// This build does not have the standalone mode.
#[derive(Debug, thiserror::Error)]
#[error("this version does not have the standalone mode yet")]
pub struct NotOffered;

#[cfg(test)]
mod tests {
    use super::offered;

    #[test]
    fn a_release_does_not_have_the_mode_yet() {
        assert!(offered(false).is_err());
        assert!(offered(true).is_ok());
    }
}
