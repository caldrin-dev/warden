//! What this warden still needs before an agent can use it. Nothing stores the state: it follows
//! from facts, each one question to the database.

use serde::Serialize;
use sqlx::PgPool;

use crate::audit::Checkout;

/// What the database says of the setup.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a fact of its own, and the fields are the JSON of the status"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Facts {
    /// A phone was linked once, be it removed since. Nothing makes this false again but to start
    /// over.
    pub had_owner: bool,
    /// A phone is linked, and it learned the present receipt key.
    pub owner: bool,
    /// A secret store is linked.
    pub secret_store: bool,
    /// An agent is enrolled and not revoked.
    pub agent: bool,
    /// A request was approved once.
    pub granted: bool,
}

/// The first thing that is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupState {
    /// No phone was ever linked. Only here can a first one be.
    NoOwner,
    /// No phone is linked any more.
    OwnerLost,
    /// The secret store is missing.
    OwnerLinked,
    /// An agent is missing.
    SecretStoreLinked,
    /// No request was approved yet.
    FirstAgent,
    /// Nothing.
    Ready,
}

/// What leads on from a [`SetupState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Next {
    /// What to do.
    pub step: &'static str,
    /// Who or what that takes.
    pub needs: &'static str,
}

impl SetupState {
    /// The next step, or `None` if there is nothing left to do.
    #[must_use]
    pub const fn next(self) -> Option<Next> {
        let (step, needs) = match self {
            Self::NoOwner => ("link_phone", "administrator"),
            Self::OwnerLost => ("recover_or_start_over", "recovery_key_or_administrator"),
            Self::OwnerLinked => ("link_secret_store", "phone"),
            Self::SecretStoreLinked => ("add_agent", "phone"),
            Self::FirstAgent => ("first_request", "phone"),
            Self::Ready => return None,
        };
        Some(Next { step, needs })
    }
}

impl Facts {
    /// The state that these facts give.
    #[must_use]
    pub const fn state(self) -> SetupState {
        if !self.had_owner {
            SetupState::NoOwner
        } else if !self.owner {
            SetupState::OwnerLost
        } else if !self.secret_store {
            SetupState::OwnerLinked
        } else if !self.agent {
            SetupState::SecretStoreLinked
        } else if !self.granted {
            SetupState::FirstAgent
        } else {
            SetupState::Ready
        }
    }

    /// The facts in the database of `pool`, for a service whose receipt key has the fingerprint
    /// `receipt`. No table says whether there is a secret store, so the caller does.
    ///
    /// # Errors
    /// The database cannot be read. Then nothing is known of the setup.
    pub async fn read(pool: &PgPool, receipt: &str, has_store: bool) -> Result<Self, sqlx::Error> {
        // Closed if the caller gives up, as a table can be locked for long.
        let mut conn = Checkout::new(pool).await?;
        let (had_owner, owner, agent, granted) = sqlx::query_as(
            "SELECT EXISTS (SELECT FROM approver_devices), \
                 EXISTS (SELECT FROM approver_devices \
                     WHERE removed_at IS NULL AND receipt_key = $1), \
                 EXISTS (SELECT FROM agent_identities WHERE revoked_at IS NULL), \
                 EXISTS (SELECT FROM grants)",
        )
        .bind(receipt)
        .fetch_one(&mut *conn)
        .await?;
        conn.give_back();
        Ok(Self {
            had_owner,
            owner,
            secret_store: has_store,
            agent,
            granted,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Facts, SetupState};

    /// The table of the design. `None` is a fact that the state does not depend on.
    #[test]
    fn the_state_is_the_first_thing_missing() {
        let (yes, no) = (Some(true), Some(false));
        let table = [
            ([no, None, None, None, None], "no_owner", "link_phone"),
            (
                [yes, no, None, None, None],
                "owner_lost",
                "recover_or_start_over",
            ),
            (
                [yes, yes, no, None, None],
                "owner_linked",
                "link_secret_store",
            ),
            (
                [yes, yes, yes, no, None],
                "secret_store_linked",
                "add_agent",
            ),
            ([yes, yes, yes, yes, no], "first_agent", "first_request"),
            ([yes, yes, yes, yes, yes], "ready", ""),
        ];
        for bits in 0..32_u8 {
            let given: [bool; 5] = std::array::from_fn(|at| bits & (1 << at) != 0);
            let [had_owner, owner, secret_store, agent, granted] = given;
            if owner && !had_owner {
                continue;
            }
            let facts = Facts {
                had_owner,
                owner,
                secret_store,
                agent,
                granted,
            };
            let fits = |row: &[Option<bool>; 5]| {
                row.iter()
                    .zip(given)
                    .all(|(wanted, is)| wanted.is_none_or(|wanted| wanted == is))
            };
            let rows: Vec<_> = table.iter().filter(|(row, ..)| fits(row)).collect();
            let [(_, state, step)] = rows[..] else {
                panic!("{facts:?} has {} rows", rows.len());
            };
            assert_eq!(
                serde_json::to_value(facts.state()).unwrap(),
                *state,
                "{facts:?}"
            );
            let next = facts.state().next().map_or("", |next| next.step);
            assert_eq!(next, *step, "{facts:?}");
        }
    }

    #[test]
    fn who_each_step_needs() {
        let needs = [
            SetupState::NoOwner,
            SetupState::OwnerLost,
            SetupState::OwnerLinked,
            SetupState::SecretStoreLinked,
            SetupState::FirstAgent,
            SetupState::Ready,
        ]
        .map(|state| state.next().map(|next| next.needs));
        let phone = Some("phone");
        assert_eq!(
            needs,
            [
                Some("administrator"),
                Some("recovery_key_or_administrator"),
                phone,
                phone,
                phone,
                None
            ]
        );
    }
}
