//! The agent hook behind `warden hook check` and `warden hook session-start`:
//! the `[hook]` settings, the offers cache, the small-file reader and the
//! command's checks, Claude Code adapter and session-start output.

pub(crate) mod cache;
pub(crate) mod check;
pub(crate) mod claude;
pub(crate) mod files;
pub(crate) mod git;
pub(crate) mod include;
pub(crate) mod session_start;
pub(crate) mod settings;
pub(crate) mod sockets;

#[cfg(test)]
mod tests;
