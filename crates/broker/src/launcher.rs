//! Launchers: trusted apps that say which session and project a call comes from. What each may
//! ask for is enrolled by the operator of the host, never over the network.

pub(crate) mod call;
pub mod cli;
pub(crate) mod enrolment;
pub(crate) mod lookups;
pub(crate) mod words;

pub use self::enrolment::{Entry, configure, show};
pub use crate::delegate::{LeftOut, from_delegate};
