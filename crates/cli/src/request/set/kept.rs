//! What stays of a set when Ctrl-C ends the wait for it: what the owner had approved by then.

use warden_broker_proto::{Id, SessionLabel};

use crate::revoke;

/// A permission of the set that was approved.
pub(super) struct Kept<'a> {
    /// The permission in a few words.
    pub what: String,
    /// The grant that is set up here. Calls of `warden launch` have none.
    pub grant: Option<&'a Id>,
}

impl Kept<'_> {
    /// That it stays, and who can end it. An agent cannot end a rule.
    pub(super) fn say(&self, session: Option<&SessionLabel>) -> String {
        let what = &self.what;
        self.grant.map_or_else(
            || {
                format!(
                    "{what} was approved before, and these calls stay allowed until the approval \
                     ends. Only the owner can end it sooner, on the Access page: tell them if it \
                     is not needed"
                )
            },
            |grant| {
                format!(
                    "{what} was approved before and is set up; if it is not wanted: `{}`",
                    revoke::command(grant, session)
                )
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_approved_is_named_with_who_can_end_it() {
        let grant: Id = "1".repeat(32).parse().unwrap();
        let signing = Kept {
            what: "commit signing".to_owned(),
            grant: Some(&grant),
        };
        let said = signing.say(None);
        assert!(said.starts_with("commit signing was approved"), "{said}");
        assert!(said.contains(&revoke::command(&grant, None)), "{said}");

        let calls = Kept {
            what: "nomad deploy_job web on cluster".to_owned(),
            grant: None,
        };
        let said = calls.say(None);
        assert!(said.starts_with("nomad deploy_job web on"), "{said}");
        assert!(said.contains("Only the owner can end it"), "{said}");
        assert!(!said.contains("warden revoke"), "{said}");
    }
}
