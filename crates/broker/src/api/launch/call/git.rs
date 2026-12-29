//! A request of git that the owner approved, while it is sent: of a fetch, for the list before a push,
//! or a push. What git answers is passed on to the app as it comes, so the call is under way for as
//! long as the app reads.
//!
//! A task of its own sends the call. An app that leaves ends the call, but what became of it is
//! stored all the same. The body of the answer has an end only once the ledger has the call as
//! completed, and that is only once the last byte was handed to the connection of the app. Whether
//! the app read it, nobody here knows.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::{Version, header};
use tokio::sync::{mpsc, oneshot};
use warden_broker_proto::launch::call::CallAction;

use super::using::{
    Approved, HANDED_OVER, MAY_BE_DONE, USE_LIMIT, current_destination, not_answered, not_the_call,
    spend, still_live,
};
use super::{
    AppBodies, AppBody, AppLaunch, AppLookups, AppState, Bytes, Digest, Refused, Request, Response,
    StatusCode, reserve,
};
use crate::launcher::call::verify::verify_git;
use crate::operation::{Error, Guard};
use crate::upstream::git::{self, Frame, MAX_REQUEST};
use crate::upstream::send_git;

/// The room for requests of git, until git answered.
#[derive(Clone)]
pub(in crate::api) struct GitBodies(AppBodies);

/// Two of the longest at once, each of another app. Most are short, and each takes the room of the
/// size that it says it has.
pub(in crate::api) fn git_bodies() -> GitBodies {
    GitBodies(AppBodies::new(2 * MAX_REQUEST, MAX_REQUEST))
}

impl GitBodies {
    /// The body of `request` by `launch`. One that says that it is too long is not read.
    async fn read(
        &self,
        launch: &AppLaunch,
        request: Request,
    ) -> Result<(Bytes, AppBody), Refused> {
        let declared = request.headers().get(header::CONTENT_LENGTH);
        let declared = declared.and_then(|length| length.to_str().ok()?.parse::<u64>().ok());
        let limit = declared.map_or(Ok(MAX_REQUEST), |bytes| {
            let bytes = usize::try_from(bytes).ok();
            bytes
                .filter(|bytes| *bytes <= MAX_REQUEST)
                .ok_or_else(too_large)
        })?;
        HANDED_OVER.body(&self.0, launch, request, limit).await
    }
}

fn too_large() -> Refused {
    let why = "a request of git, with the pack of a push, can have 16 MiB: nothing was sent, and the \
               approval can still be used";
    Refused::Coded(StatusCode::PAYLOAD_TOO_LARGE, "too_large", why.to_owned())
}

/// The answer to a request below HTTP/1.1. There the end of the connection is the end of any answer,
/// so one that was cut would look whole.
fn no_last_chunk() -> Refused {
    let why = "git is answered only over HTTP/1.1 or later, as nothing in an older version says that \
               an answer was cut. The app, or a proxy between it and warden, used an older one: \
               nothing was sent, and the approval can still be used";
    Refused::Coded(
        StatusCode::HTTP_VERSION_NOT_SUPPORTED,
        "http_version",
        why.to_owned(),
    )
}

/// What an app is told that got nothing of git, if nobody knows what became of its call.
const fn unknown(action: &CallAction) -> &'static str {
    match action {
        CallAction::Github { .. } => MAY_BE_DONE,
        CallAction::Fetch {} => {
            "git gave no answer that warden passes on, or the call was ended before that. A fetch \
             changes nothing: to ask again, use a new nonce"
        }
        CallAction::PushRefs {} => {
            "git gave no answer that warden passes on, or the call was ended before that. The list \
             of branches changes nothing: to ask again, use a new nonce"
        }
        CallAction::Push { .. } => {
            "warden does not know what became of this push: the branch may have been updated. Never \
             send it again: look at GitHub first"
        }
    }
}

/// What the app gets before the first byte.
struct Head {
    media: String,
    /// Unix seconds. Nothing is given out from then on.
    expires: i64,
}

/// The end of the answer at the side of the broker.
struct Answer {
    /// Until the answer began.
    head: Option<oneshot::Sender<Result<Head, Refused>>>,
    frames: mpsc::Sender<Frame>,
    /// Set once the call ended without its last byte, so that what waits to be taken is withheld.
    ///
    /// The call ends when the check of it finds that it is over, which is made several times a
    /// second. Until then the frames that wait in `frames`, two at most, can still be taken: they
    /// passed their own check before. No other joins them, as each is checked first.
    is_cut: Arc<AtomicBool>,
}

impl Answer {
    fn begin(&mut self, head: Result<Head, Refused>) {
        if let Some(begun) = self.head.take() {
            // The app may have left.
            let _ = begun.send(head);
        }
    }

    async fn end(mut self, sent: Result<(), Refused>) {
        match sent {
            Ok(()) => {
                // As above.
                let _ = self.frames.send(Frame::Complete).await;
            }
            Err(refused) => {
                self.is_cut.store(true, Ordering::SeqCst);
                self.begin(Err(refused));
            }
        }
    }
}

/// One approved request whose bytes were found to be the approved ones.
struct Exchange {
    approved: Approved,
    commitment: Digest,
    destination: Digest,
    bytes: Bytes,
    /// The room of `bytes`.
    room: AppBody,
}

impl Exchange {
    /// Spend the approval, and send the call into `answer`.
    async fn send(self, state: &AppState, answer: &mut Answer) -> Result<(), Refused> {
        let Self {
            approved,
            commitment,
            destination,
            bytes,
            room,
        } = self;
        // `verify_git` found the bytes to do what is stored.
        let live = approved.live(state, approved.access.action.clone(), commitment);
        let dispatch = spend(state, &live, destination, &bytes).await?;
        let access = approved.access.clone();
        let frames = answer.frames.clone();
        let began = |stream: &git::Stream| {
            // Git has the bytes.
            drop(room);
            answer.begin(Ok(Head {
                media: stream.media.clone(),
                expires: stream.expires_at(),
            }));
        };
        let send = async |guard: Guard<'_>| send_git(guard, access, bytes, began, &frames).await;
        let done = dispatch.run(|| still_live(state, &live), send).await;
        done.map(drop)
            .map_err(|e| not_answered(&e, unknown(&approved.access.action)))
    }
}

/// Send the request of git that the body of `request` makes, once, if it is the `approved` one. The
/// place of it in `used` is held until the last byte of the answer was handed to the connection, or
/// it was cut.
pub(super) async fn use_git(
    state: AppState,
    approved: Approved,
    (used, bodies): (&AppBodies, &GitBodies),
    lookups: &AppLookups,
    request: Request,
) -> Result<Response, Refused> {
    if request.version() < Version::HTTP_11 {
        return Err(no_last_chunk());
    }
    let place = reserve(used, &approved.launch, USE_LIMIT)?;
    let (bytes, room) = bodies.read(&approved.launch, request).await?;
    let scope = approved.op.scope();
    let commitment = match verify_git(&approved.access, scope.call.as_ref(), &bytes) {
        Ok(commitment) => commitment,
        Err(e) => return Err(not_the_call(&state, &approved, &e).await),
    };
    let destination = current_destination(&state, lookups, &approved).await?;
    let access = approved.access.clone();
    let exchange = Exchange {
        approved,
        commitment,
        destination,
        bytes,
        room,
    };

    let (head, begun) = oneshot::channel();
    let (frames, taken) = mpsc::channel(2);
    let is_cut = Arc::new(AtomicBool::new(false));
    let mut answer = Answer {
        head: Some(head),
        frames,
        is_cut: is_cut.clone(),
    };
    let sending = state.clone();
    drop(state.requests.background().spawn(async move {
        let sent = exchange.send(&sending, &mut answer).await;
        drop(place);
        answer.end(sent).await;
    }));

    let begun = begun.await;
    let lost = |_| not_answered(&Error::Uncertain, unknown(&access.action));
    let Head { media, expires } = begun.map_err(lost)??;
    Ok(git::response(&media, taken, move || {
        let is_live = !is_cut.load(Ordering::SeqCst) && state.clock.now() < expires;
        std::future::ready(is_live)
    }))
}
