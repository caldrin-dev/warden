//! What the owner is told of a call whose command stopped waiting.

/// What an approver device says of it before the owner answers.
pub(crate) const LEFT: &str = "The command behind this call stopped waiting for your answer. If you \
                               approve it once, the same call can be made once more in this session \
                               within 10 minutes.";
