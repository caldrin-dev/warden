//! A commit that the owner approved: it is answered with its signature, once that is on record.

use axum::body::Bytes;
use serde_json::Value;
use warden_broker_proto::launch::call::MAX_COMMIT_BYTES;

use super::using::{
    Approved, HANDED_OVER, USE_LIMIT, current_destination, not_answered, not_the_call, spend,
    still_live,
};
use super::{AppBodies, AppLookups, AppState, Refused, Request, read_body};
use crate::launcher::call::verify::verify_commit;
use crate::operation::Guard;
use crate::upstream::sign_commit;

/// Sign the commit that the body of `request` is, once, if it is the `approved` one. However short
/// it is, it takes the room of any call: that limits how often the key is read at once.
pub(super) async fn use_commit(
    state: &AppState,
    approved: &Approved,
    bodies: &AppBodies,
    lookups: &AppLookups,
    request: Request,
) -> Result<Value, Refused> {
    let _room = HANDED_OVER.reserve(bodies, &approved.launch, USE_LIMIT)?;
    let read = read_body(request, MAX_COMMIT_BYTES).await;
    let bytes: Bytes = read.map_err(|failure| HANDED_OVER.refused(&failure))?;
    let access = approved.access.clone();
    let verified = verify_commit(&access, approved.op.scope().call.as_ref(), &bytes);
    let commitment = match verified {
        Ok(commitment) => commitment,
        Err(e) => return Err(not_the_call(state, approved, &e).await),
    };
    let destination = current_destination(state, lookups, approved).await?;
    let live = approved.live(state, access.action.clone(), commitment);
    let dispatch = spend(state, &live, destination, &bytes).await?;
    let sign = async |guard: Guard<'_>| sign_commit(guard, access, bytes).await;
    match dispatch.run(|| still_live(state, &live), sign).await {
        Ok(signed) => Ok(signed.answer),
        Err(e) => Err(not_answered(&e, &approved.access.action)),
    }
}
