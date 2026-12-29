//! A command that the owner approved: it is answered once it ends, with all of its output.

use serde_json::Value;

use super::using::{
    Approved, HANDED_OVER, USE_LIMIT, current_destination, not_answered, not_the_call, spend,
    still_live,
};
use super::{AppBodies, AppLookups, AppState, Refused, Request, StatusCode};
use crate::launcher::call::verify::{Verified, verify_command};
use crate::operation::Guard;
use crate::relay::RelayLimits;
use crate::upstream::send_command;

/// The answer to an app whose launch has no place for one more command, or if nobody has.
fn no_place() -> Refused {
    let why = "as many SSH sessions of this launch, or of all, are open as there may be: nothing \
               ran, and the approval can still be used while it lasts";
    Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why.to_owned())
}

/// Run the command that the body of `request` makes, once, if it is the `approved` one. It takes a
/// place among the sessions of the relay, of which its launch has as many as a grant.
pub(super) async fn use_command(
    state: &AppState,
    approved: &Approved,
    bodies: &AppBodies,
    lookups: &AppLookups,
    request: Request,
) -> Result<Value, Refused> {
    let read = HANDED_OVER.body(bodies, &approved.launch, request, USE_LIMIT);
    let (bytes, _room) = read.await?;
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
    let slots = state.requests.relay_slots(
        state.config.relay.max_sessions,
        RelayLimits::default().max_sessions_per_grant,
    );
    let _place = slots
        .try_acquire(approved.launch.generation())
        .map_err(|_| no_place())?;
    let live = approved.live(state, shown.action(), commitment);
    let dispatch = spend(state, &live, destination, &bytes).await?;
    let send = async |guard: Guard<'_>| send_command(guard, access, command).await;
    match dispatch.run(|| still_live(state, &live), send).await {
        Ok(outcome) => Ok(outcome.answer),
        Err(e) => Err(not_answered(&e, &approved.access.action)),
    }
}
