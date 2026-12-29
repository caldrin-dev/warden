//! A command that the owner approved: it is answered once it ends, with all of its output.

use serde_json::Value;

use super::using::{
    Approved, HANDED_OVER, USE_LIMIT, current_destination, not_answered, not_the_call, spend,
    still_live,
};
use super::{AppBodies, AppCommands, AppLookups, AppState, Refused, Request, StatusCode};
use crate::launcher::call::verify::{Verified, verify_command};
use crate::operation::{Guard, principal};
use crate::relay::{RelayLimits, SlotHolder};
use crate::upstream::send_command;

/// The answer to an app whose command would be one too many of its own or of all apps.
const NO_PLACE: &str = "as many commands of this launcher, or of all, are running as there may be: \
                        this one did not start, and the approval can still be used while it lasts";

/// The answer if the agents and the apps together have no session of the relay left.
const NO_SESSION: &str = "as many SSH sessions are open as warden allows at once: the command did \
                          not start, and the approval can still be used while it lasts";

fn busy(why: &str) -> Refused {
    Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why.to_owned())
}

/// Run the command that the body of `request` makes, once, if it is the `approved` one. Until it
/// ends it has a place of `commands`, and one among the sessions of the relay. It can run for as long
/// as its approval lasts, so it gives its room in `bodies` back before it starts.
pub(super) async fn use_command(
    state: &AppState,
    approved: &Approved,
    (bodies, commands): (&AppBodies, &AppCommands),
    lookups: &AppLookups,
    request: Request,
) -> Result<Value, Refused> {
    let read = HANDED_OVER.body(bodies, &approved.launch, request, USE_LIMIT);
    let (bytes, room) = read.await?;
    let access = approved.access.clone();
    let verified = verify_command(&access, approved.op.scope().call.as_ref(), &bytes);
    let Verified {
        call: command,
        shown,
        commitment,
    } = match verified {
        Ok(verified) => verified,
        Err(e) => return Err(not_the_call(state, approved, &e).await),
    };
    let destination = current_destination(state, lookups, approved).await?;
    let _place = commands
        .try_acquire(&approved.launch.app().id)
        .ok_or_else(|| busy(NO_PLACE))?;
    let slots = state.requests.relay_slots(
        state.config.relay.max_sessions,
        RelayLimits::default().max_sessions_per_grant,
    );
    let holder = SlotHolder::Launch {
        principal: principal(&approved.op.scope().principal),
        generation: approved.launch.generation().clone(),
    };
    let _session = slots.try_acquire(holder).map_err(|_| busy(NO_SESSION))?;
    let live = approved.live(state, shown.action(), commitment);
    let dispatch = spend(state, &live, destination, &bytes).await?;
    // Of what was handed over only `command` is left, and `commands` bounds how many there are.
    drop((bytes, room));
    let send = async |guard: Guard<'_>| send_command(guard, access, command).await;
    match dispatch.run(|| still_live(state, &live), send).await {
        Ok(outcome) => Ok(outcome.answer),
        Err(e) => Err(not_answered(&e, &approved.access.action)),
    }
}
