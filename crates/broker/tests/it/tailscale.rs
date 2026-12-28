//! warden's own calls to Tailscale, against a fake that behaves as the real one was tested to.

mod api;
pub(crate) mod calls;
mod catalog;
mod ceiling;
mod endings;
mod fake;
mod launch;
mod rules;
mod sweep;
