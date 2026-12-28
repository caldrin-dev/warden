//! How warden gets a Tailscale token that can do one approved call and nothing else, without a
//! stored Tailscale secret.
//!
//! It signs a pass for a standing *parent* identity, and with the parent's token makes a
//! *child* identity that has only the scopes and tags of the call. The child's token carries
//! the call. Deleting the child ends that token. What the parent holds is the *ceiling*: the
//! most that a call can ever be given, which Tailscale enforces.

mod api;
mod ceiling;
mod children;

pub use api::{Api, Child, Listed, Listing, Refusal, Token};
pub use ceiling::{Ceiling, Ceilings};
pub(crate) use children::{Asked, Children, Held, LEFT_SECS, STAYS_SECS};
