//! What a refusal of `prepare-database`, of `start-over` or of the service's start for the rights
//! of its role says about the next run.
//!
//! Another role can change the stored administrator with a right that was given by hand, and a run
//! that fails early does not see that. So no refusal advises a run that goes on with whoever is
//! stored by then: the next one names the administrator, and is refused if another is stored. The
//! texts of the single checks say only what is wrong and what to take away. What to run then is
//! added here, once, as it depends on what the run knew when it failed.

use std::fmt;

use anyhow::{Error, anyhow};
use warden_broker_proto::Id;

use super::{AdministratorChanged, RoleName};
use crate::standalone::administrator::{Administrator, NotAllowed};

/// A refusal that says itself what to run, or that nothing is to be run.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct SaysAll(pub(super) &'static str);

/// A refusal for what another role can do, or left there. It may have changed the stored
/// administrator before the run read it, so what the run read is not one to name.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct InDoubt(pub(super) String);

/// The end of every advice to name the one that the owner chose.
const CHOSEN: &str = "`--administrator` and the administrator that you chose: it is refused if \
    another one is stored";

fn says_all(error: &Error) -> bool {
    error.is::<SaysAll>() || error.is::<AdministratorChanged>() || error.is::<NotAllowed>()
}

/// Why the next run cannot name the administrator that this one read, if it cannot.
fn unknown(error: &Error, seen: Option<&Administrator>) -> Option<&'static str> {
    if seen.is_none() {
        Some("This ended before it read who the administrator is")
    } else if error.is::<InDoubt>() {
        Some(
            "Another role could do more than warden lets it, so it may have changed who the \
             administrator is before this read it",
        )
    } else {
        None
    }
}

/// `error` of `prepare-database`, which read `seen` as the stored administrator, if it got to
/// that. `kept_out` is the service's role, if an update took its rights and did not end.
pub(super) fn of_prepare(
    error: &Error,
    seen: Option<&Administrator>,
    kept_out: Option<&RoleName>,
) -> Error {
    if says_all(error) {
        return match kept_out {
            Some(role) => anyhow!(
                "{error:#}. The database was not updated, and the role {role} is kept out of it"
            ),
            None => anyhow!("{error:#}"),
        };
    }
    let again = match (unknown(error, seen), seen) {
        (None, Some(seen)) => format!(
            "To go on, run this again with `--administrator {seen}`: it is refused if another one \
             is stored by then"
        ),
        (why, _) => format!(
            "{}. To go on, run this again with {CHOSEN}",
            why.unwrap_or_default()
        ),
    };
    match kept_out {
        Some(role) => anyhow!(
            "{error:#}. Until an update succeeds the role {role} is kept out of the database, \
             which is otherwise as it was. {again}. To go back instead, run the earlier version \
             of warden with the same option"
        ),
        None => anyhow!("{error:#}. {again}"),
    }
}

/// `error` of `start-over` where it changed nothing. It read `seen` as the stored administrator,
/// if it got to that. The command has no option to name one. But a word counts only by the key
/// that it was signed with, and to give none only where `root` is stored.
pub(super) fn of_start_over(error: &Error, seen: Option<&Administrator>) -> Error {
    if says_all(error) {
        return anyhow!("{error:#}");
    }
    match (seen, unknown(error, seen)) {
        // The word was good by this key, so it is the one that the owner chose.
        (Some(Administrator::Helper(_)), _) => anyhow!(
            "{error:#}. To go on, run this again with a word of the administrator, and with a new \
             one once this one is more than 2 minutes old"
        ),
        (Some(Administrator::Root), None) => anyhow!(
            "{error:#}. To go on, run this again without a word of a helper, as the database \
             stores `--administrator root`: it is refused if another one is stored by then"
        ),
        (_, why) => anyhow!(
            "{error:#}. {}. So before you run this again, run `warden-server standalone \
             prepare-database` with {CHOSEN}",
            why.unwrap_or_default()
        ),
    }
}

/// `error` of a start of the service, for what its role can do. The service read no administrator,
/// and the role may have been able to change who is stored.
pub(super) fn of_service(error: &Error) -> Error {
    anyhow!(
        "{error:#}. Then run `warden-server standalone prepare-database` with {CHOSEN}, before \
         you start warden again"
    )
}

/// The same for `faults`, which the service found in the rights of its role. Each says only what
/// is wrong.
pub(crate) fn of_faults(faults: &[String]) -> Error {
    of_service(&anyhow!(
        "{}. Take back, as who gave it, each right and membership that the role must not have. A \
         superuser or an owner cannot be the service's role",
        faults.join("; ")
    ))
}

/// `error` of a start of the service, for a file or directory of its keys that is not as it must
/// be. Nothing is known to be lost.
pub(crate) fn of_keys_to_correct(error: &impl fmt::Display) -> String {
    format!(
        "{error}. Correct that, then start warden again. For this it does not need to be started \
         over"
    )
}

/// The same for a key, or the directory with the keys, that another user could read. To correct the
/// mode does not take back a copy, and only the owner can judge whether there is one.
pub(crate) fn of_keys_that_may_be_copied(error: &impl fmt::Display) -> String {
    format!(
        "{error}. Correct that, then start warden again. But another user may have read a key \
         meanwhile, and the same keys stay in use. If one may have, treat the key as copied: only \
         to start warden over makes new keys, and that forgets every phone and agent. Whether to \
         do it is the owner's choice. To do it, {}",
        to_start_over(None)
    )
}

/// The same for a state directory that does not exist. Whether keys were in it is not known here,
/// so this says nothing of starting over: if they were, the next start says that they are lost.
pub(crate) fn of_missing_state_directory(error: &impl fmt::Display) -> String {
    format!("{error}. Then start warden again")
}

/// `error` of the service, whose database lacks something that it saw there. A restore from an older
/// copy is not the only cause: a log that was accepted twice without a start in between is another.
pub(crate) fn of_restored(error: &impl fmt::Display) -> String {
    format!(
        "{error}. What was ended since may work again in it, so warden does not use it. Bring back \
         the right database and start warden again. If there is none, bring back the state \
         directory and the database from the same backup. What was ended after that backup works \
         again then, so go through the phones, agents and rules at once. Only if there is neither, \
         start warden over, which forgets every phone and agent: {}",
        to_start_over(None)
    )
}

/// `error` of a start of the service, which lost the keys of its deployment.
pub(crate) fn of_lost_keys(error: &impl fmt::Display) -> String {
    format!(
        "{error}. Put the keys of this deployment back from a backup, and start warden again. Only \
         if there is none, start warden over, which forgets every phone and agent: {}",
        to_start_over(None)
    )
}

/// `error` of a start of the service, which has the keys of the deployment `id` and a database that
/// does not know it.
pub(crate) fn of_unknown_keys(error: &impl fmt::Display, id: &Id) -> String {
    format!(
        "{error}: it is another database, or one from before warden was started over, or another \
         warden keeps its keys here. Bring back the right database, or give each warden a state \
         directory of its own with its own keys in it. Only if the database of that deployment is \
         lost for good, and no other warden uses it, {}",
        to_start_over(Some(id))
    )
}

/// How to start over, for a service that cannot run and read no administrator. `start-over`
/// without `--confirm` changes nothing, and says what comes next.
fn to_start_over(also_forget: Option<&Id>) -> String {
    format!(
        "first run `warden-server standalone prepare-database` with {CHOSEN}. Then `warden-server \
         standalone start-over{}`, with `--service-role`, says what it would forget and how to go \
         on",
        also(also_forget)
    )
}

/// The option of `start-over` that forgets `also_forget` too, if there is one: each command that is
/// named repeats it, or the next start would be refused for the same keys.
pub(super) fn also(also_forget: Option<&Id>) -> String {
    also_forget.map_or_else(String::new, |id| format!(" --also-forget {id}"))
}

/// What lets `role` in again after a `start-over` of `confirmed` that took its rights and did not
/// end, with `error` if that is known. Each command is refused if another than `seen` is stored
/// by then.
pub(super) fn ways_back(
    error: Option<&Error>,
    confirmed: &Id,
    also_forget: Option<&Id>,
    role: &RoleName,
    seen: &Administrator,
) -> String {
    let start_over = format!(
        "`warden-server standalone start-over --service-role {role} --confirm {confirmed}{}",
        also(also_forget)
    );
    let prepare = format!("`warden-server standalone prepare-database --service-role {role}");
    match seen {
        Administrator::Helper(_) => format!(
            "Two commands let the role in again: {start_over} --signed-at <time> --signature \
             <signature>` starts over, and needs a new word of the administrator once this one is \
             more than 2 minutes old, and {prepare} --administrator {seen}` keeps the deployment \
             as it was"
        ),
        Administrator::Root => match error.and_then(|error| unknown(error, Some(seen))) {
            Some(why) => format!(
                "{why}. So first run {prepare}` with {CHOSEN}, and else it lets the role in again and \
                 keeps the deployment as it was. Only after that, {start_over}` starts over"
            ),
            None => format!(
                "Two commands let the role in again: {start_over}` starts over, and {prepare} \
                 --administrator {seen}` keeps the deployment as it was"
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Error, anyhow};
    use warden_broker_proto::Id;

    use super::{
        InDoubt, SaysAll, of_faults, of_keys_that_may_be_copied, of_lost_keys, of_prepare,
        of_restored, of_service, of_start_over, of_unknown_keys, ways_back,
    };
    use crate::standalone::administrator::Administrator;

    const KEY: &str =
        "BLSVACID4KoqQef/UVI7m66RH4+2SxBg284fndTI/BsQJgg2d+hrmSTBLLVQkqk2/9dTz9BL9hVuvXgtcpJBsqA=";
    const CHOSEN: &str = "`--administrator` and the administrator that you chose";

    fn plain() -> Error {
        anyhow!("there is a session")
    }

    /// As the commands give it, with what it changed in front.
    fn in_doubt() -> Error {
        Err::<(), _>(InDoubt("another role granted it".to_owned()))
            .context("nothing was changed")
            .context("outside")
            .unwrap_err()
    }

    #[test]
    fn the_next_run_names_who_was_read_unless_another_role_may_have_changed_that() {
        let helper: Administrator = KEY.parse().unwrap();
        let role = "warden_service".parse().unwrap();
        for seen in [&helper, &Administrator::Root] {
            let named = format!("`--administrator {seen}`");
            for kept_out in [None, Some(&role)] {
                let said = of_prepare(&plain(), Some(seen), kept_out).to_string();
                assert!(said.contains(&named), "{said}");
                let said = of_prepare(&in_doubt(), Some(seen), kept_out).to_string();
                assert!(said.contains(CHOSEN), "{said}");
                assert!(!said.contains(&named), "{said}");
                let said = of_prepare(&plain(), None, kept_out).to_string();
                assert!(said.contains("before it read"), "{said}");
                assert!(said.contains(CHOSEN), "{said}");
            }
        }
    }

    #[test]
    fn a_start_over_without_a_word_names_who_was_chosen_where_that_is_in_doubt() {
        let helper: Administrator = KEY.parse().unwrap();
        let (role, id) = ("warden_service".parse().unwrap(), Id::random());
        let root = Administrator::Root;
        for said in [
            of_start_over(&plain(), None).to_string(),
            of_start_over(&in_doubt(), Some(&root)).to_string(),
            ways_back(Some(&in_doubt()), &id, None, &role, &root),
            of_unknown_keys(&"these keys are not known", &id),
            of_lost_keys(&"a key is missing"),
            of_keys_that_may_be_copied(&"a key is open to others"),
            of_restored(&"the database lacks an entry"),
            of_service(&in_doubt()).to_string(),
            of_faults(&["it has DELETE".to_owned()]).to_string(),
        ] {
            assert!(said.contains(CHOSEN), "{said}");
            assert!(!said.contains("`--administrator root`"), "{said}");
        }
        let said = of_start_over(&plain(), Some(&root)).to_string();
        assert!(said.contains("`--administrator root`"), "{said}");
        let said = of_start_over(&in_doubt(), Some(&helper)).to_string();
        assert!(said.contains("with a word of the administrator"), "{said}");
    }

    #[test]
    fn each_start_over_repeats_the_other_deployment() {
        let helper: Administrator = KEY.parse().unwrap();
        let (role, id, lost) = (
            "warden_service".parse().unwrap(),
            Id::random(),
            Id::random(),
        );
        let confirm = format!("--confirm {id}");
        for seen in [&helper, &Administrator::Root] {
            for error in [None, Some(&plain()), Some(&in_doubt())] {
                let said = ways_back(error, &id, Some(&lost), &role, seen);
                assert!(
                    said.contains(&format!("{confirm} --also-forget {lost}")),
                    "{said}"
                );
                let said = ways_back(error, &id, None, &role, seen);
                assert!(said.contains(&confirm), "{said}");
                assert!(!said.contains("--also-forget"), "{said}");
            }
        }
    }

    #[test]
    fn what_a_start_found_comes_before_what_to_run() {
        let faults = ["it has DELETE", "it lacks INSERT"].map(str::to_owned);
        assert_eq!(
            of_faults(&faults).to_string(),
            "it has DELETE; it lacks INSERT. Take back, as who gave it, each right and membership \
             that the role must not have. A superuser or an owner cannot be the service's role. \
             Then run `warden-server standalone prepare-database` with `--administrator` and the \
             administrator that you chose: it is refused if another one is stored, before you \
             start warden again"
        );
    }

    #[test]
    fn a_refusal_that_says_all_gets_no_advice() {
        let error = || Error::new(SaysAll("make a new database")).context("nothing was changed");
        for said in [
            of_prepare(&error(), None, None),
            of_start_over(&error(), None),
        ] {
            assert_eq!(said.to_string(), "nothing was changed: make a new database");
        }
    }
}
