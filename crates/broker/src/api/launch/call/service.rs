//! A call to a service that the owner approved: like a call of GitHub it is answered at once, with
//! all of the answer.

use serde_json::Value;

use super::using::{
    Approved, HANDED_OVER, USE_LIMIT, current_destination, not_answered, not_the_call, spend,
    still_live,
};
use super::{AppBodies, AppLookups, AppState, Refused, Request, StatusCode};
use crate::launcher::call::verify::{Verified, verify_service};
use crate::operation::{Guard, principal};
use crate::upstream::send_service;

/// The answer to an app that has no place for one more call to a service, or if nobody has.
fn no_place() -> Refused {
    let why = "as many calls to services of this launcher, or of all, are under way as there may \
               be: nothing was sent, and the approval can still be used while it lasts";
    Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why.to_owned())
}

/// Send the call to a service that the body of `request` makes, once, if it is the `approved` one.
/// It takes a place among the calls that the proxy sends for everybody.
pub(super) async fn use_service(
    state: &AppState,
    approved: &Approved,
    bodies: &AppBodies,
    lookups: &AppLookups,
    request: Request,
) -> Result<Value, Refused> {
    let read = HANDED_OVER.body(bodies, &approved.launch, request, USE_LIMIT);
    let (bytes, _room) = read.await?;
    let access = approved.access.clone();
    let scope = approved.op.scope();
    let verified = verify_service(&access, scope.call.as_ref(), &bytes);
    let Verified {
        call,
        shown,
        commitment,
    } = match verified {
        Ok(verified) => verified,
        Err(e) => return Err(not_the_call(state, approved, &e).await),
    };
    let destination = current_destination(state, lookups, approved).await?;
    let slots = state.requests.proxy_calls();
    let _place = slots
        .try_controller(&principal(&scope.principal))
        .map_err(|_| no_place())?;
    let live = approved.live(state, shown.action(), commitment);
    let dispatch = spend(state, &live, destination, &bytes).await?;
    let send = async |guard: Guard<'_>| send_service(guard, access, call).await;
    match dispatch.run(|| still_live(state, &live), send).await {
        Ok(outcome) => Ok(outcome.answer),
        Err(e) => Err(not_answered(&e, &approved.access.action)),
    }
}
