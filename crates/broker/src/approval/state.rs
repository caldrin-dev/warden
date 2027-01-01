//! The state of the approval pages: what both modes share, and what only these pages use.

use std::ops::Deref;
use std::sync::Arc;

use axum::extract::FromRef;

use super::passkeys::Passkeys;
use crate::AppState;
use crate::config::Config;

/// What only the approval pages use. Hosted alone has it.
#[derive(Clone)]
pub struct ApprovalState {
    /// What the agent API has too.
    pub app: AppState,
    /// Server configuration.
    pub config: Arc<Config>,
    /// Passkey enrollment and approval ceremonies.
    pub passkeys: Arc<Passkeys>,
}

impl FromRef<ApprovalState> for AppState {
    fn from_ref(state: &ApprovalState) -> Self {
        state.app.clone()
    }
}

/// So that what reads `state.pool` stays as it is.
impl Deref for ApprovalState {
    type Target = AppState;

    fn deref(&self) -> &AppState {
        &self.app
    }
}
