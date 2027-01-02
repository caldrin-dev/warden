//! The stream of what the launches of an app ask the owner for, to the approval screen of the same app,
//! and its acknowledgements. The formats are in `docs/approver-devices.md`.
//!
//! A stream keeps what it last said of each ask, and compares that with the database whenever
//! something may have changed. So it can miss any message of the bus, and nothing is kept for a screen
//! that is not connected.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use tokio::sync::{broadcast, watch};
use tokio::time::{Instant, Interval, MissedTickBehavior};
use warden_broker_proto::approver::asks::{
    AckAsk, AskingLaunch, CHANGED, ENDED, EndedAsk, WAITING, WaitingAsk,
};
use warden_broker_proto::operation::Digest;
use warden_broker_proto::{Access, AppRole, Id};

use super::ApiJson;
use super::approver::{Shown, no_request, receipt_of, signed};
use super::coded::Refused;
use crate::AppState;
use crate::approver::asks::{self, AskState, NotAcked, OpenAsk};
use crate::approver::display::{NoDisplay, display_offering};
use crate::identity::{ApprovalScreen, WithRole, is_held};
use crate::limit::Limit;
use crate::load::AskStream;
use crate::requests::automatic::OnOffer;
use crate::requests::{PendingView, RequestError};
use crate::serve::Connection;

/// Longest until a stream reads everything again, also what no message announces: the end of the role,
/// and a change of the rules that an approver device can save. It then sends a comment, which keeps the
/// connection open.
const READ_EVERY: Duration = Duration::from_secs(15);

/// Shortest from one read to the next that a message causes, in milliseconds. The messages are about
/// the requests of everybody, so without this anyone who asks often would have each stream read all
/// the time.
pub(crate) static READ_AGAIN_AFTER_MS: Limit = Limit::new(1000);

/// A comment, which a reader of the stream ignores.
const STILL_HERE: &str = ":\n\n";

/// `GET /v1/approver/asks`: every open ask of the app's launches, then what changes.
pub(super) async fn stream(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    connection: Option<Extension<Connection>>,
) -> Result<Response, Refused> {
    receipt_of(&state)?;
    let streams = state.requests.ask_streams();
    let place = streams.try_acquire(&app.id).ok_or_else(|| {
        let why = "this app has as many streams of its asks as it can have".to_owned();
        Refused::Coded(StatusCode::TOO_MANY_REQUESTS, "busy", why)
    })?;
    tracing::info!(app = %app.name, "an approval screen reads its asks");
    // The initial snapshot is explicit. An immediate timer racing a notification
    // can otherwise stay ready and trigger an extra read after that notification.
    let mut ticks = tokio::time::interval_at(Instant::now() + READ_EVERY, READ_EVERY);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let asks = Asks {
        // Before the first read, so that it misses nothing after that.
        changes: state.requests.bus().subscribe(),
        state,
        app: app.id,
        stopping: connection.map(|Extension(connection)| connection.stopping),
        ticks,
        read_at: None,
        told: HashMap::new(),
        unshown: HashSet::new(),
        to_tell: VecDeque::new(),
        _place: place,
    };
    let chunks = stream::unfold(asks, async |mut asks| {
        let chunk = asks.next().await?;
        Some((Ok::<_, Infallible>(chunk), asks))
    });
    let content_type = HeaderValue::from_static("text/event-stream");
    Ok((
        [(header::CONTENT_TYPE, content_type)],
        Body::from_stream(chunks),
    )
        .into_response())
}

/// What a stream last said of an ask.
#[derive(PartialEq, Eq)]
enum Told {
    Waiting {
        is_left: bool,
        /// Of the data of the event.
        digest: Digest,
    },
    Ended(EndedAsk),
}

/// Why a stream reads the asks again.
enum Woken {
    /// A request changed, or messages about that were missed.
    Changed,
    Tick,
}

/// One stream. It runs only while its reader takes what it gives.
struct Asks {
    state: AppState,
    app: Id,
    changes: broadcast::Receiver<Id>,
    /// Whether the listener stops. `None` if nothing listens, as in a test of the router alone.
    stopping: Option<watch::Receiver<bool>>,
    ticks: Interval,
    /// When it last read the asks.
    read_at: Option<Instant>,
    told: HashMap<Id, Told>,
    /// Those that wait and could not be shown since the last tick. The next one tries them again.
    unshown: HashSet<Id>,
    /// Those to look at before the next wait.
    to_tell: VecDeque<OpenAsk>,
    /// Only held, for its drop.
    _place: AskStream,
}

impl Asks {
    /// What to send next. `None` ends the stream: the app is no approval screen any more, the broker
    /// stops, or the database does not answer. The app connects again.
    async fn next(&mut self) -> Option<String> {
        loop {
            // Before each event, as the reader may have stood still since the last one.
            if !self.goes_on().await {
                return None;
            }
            while let Some(ask) = self.to_tell.pop_front() {
                match self.event(ask).await {
                    Ok(Some(event)) => return Some(event),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(app = %self.app, error = %e, "a stream of asks ends");
                        return None;
                    }
                }
            }
            let woken = self.woken().await?;
            if let Err(e) = self.read(&woken).await {
                tracing::warn!(app = %self.app, error = %e, "a stream of asks ends");
                return None;
            }
            if matches!(woken, Woken::Tick) {
                return Some(STILL_HERE.to_owned());
            }
        }
    }

    async fn goes_on(&self) -> bool {
        let is_stopping = self.stopping.as_ref().is_some_and(|stop| *stop.borrow());
        // By a wrong clock nobody can tell which roles have ended.
        let Some(now) = self.state.clock.usable_now().filter(|_| !is_stopping) else {
            return false;
        };
        let role = AppRole::ApprovalScreen;
        match is_held(&self.state.pool, &self.app, role, now).await {
            Ok(is_held) => is_held,
            Err(e) => {
                tracing::warn!(app = %self.app, error = %e, "reading an app's roles failed");
                false
            }
        }
    }

    /// Wait until there may be something to tell, and for a change until [`READ_AGAIN_AFTER_MS`] the last
    /// read. `None` if the broker stops.
    async fn woken(&mut self) -> Option<Woken> {
        if self.read_at.is_none() {
            return Some(Woken::Tick);
        }
        tokio::select! {
            () = stopped(self.stopping.as_mut()) => return None,
            _ = self.ticks.tick() => return Some(Woken::Tick),
            changed = self.changes.recv() => {
                if let Err(broadcast::error::RecvError::Closed) = changed {
                    return None;
                }
            }
        }
        if let Some(read_at) = self.read_at {
            let again_at = read_at + Duration::from_millis(READ_AGAIN_AFTER_MS.get());
            tokio::select! {
                () = stopped(self.stopping.as_mut()) => return None,
                () = tokio::time::sleep_until(again_at) => {}
            }
        }
        Some(Woken::Changed)
    }

    /// Find the asks to look at. Each tick has all that wait looked at again, as their display can
    /// change with a rule.
    async fn read(&mut self, woken: &Woken) -> Result<(), RequestError> {
        // What was announced until now is in the database, so one read is enough for all of it.
        self.changes = self.changes.resubscribe();
        self.read_at = Some(Instant::now());
        if matches!(woken, Woken::Tick) {
            self.unshown.clear();
        }
        let now = self.state.clock.now();
        let open = asks::open(&self.state.pool, &self.app, now).await?;
        let are_open: HashSet<&Id> = open.iter().map(|ask| &ask.request).collect();
        self.told.retain(|request, _| are_open.contains(request));
        for ask in open {
            let told = self.told.get(&ask.request);
            let is_told = match (&ask.state, told) {
                (AskState::Waiting { .. }, _) if self.unshown.contains(&ask.request) => true,
                (AskState::Waiting { is_left }, Some(Told::Waiting { is_left: told, .. })) => {
                    is_left == told && matches!(woken, Woken::Changed)
                }
                (AskState::Ended(ended), Some(Told::Ended(told))) => ended == told,
                (AskState::Overdue, _) => true,
                (AskState::Waiting { .. } | AskState::Ended(_), _) => false,
            };
            if !is_told {
                self.to_tell.push_back(ask);
            }
        }
        Ok(())
    }

    /// The event that says how `ask` stands, or `None` if the stream said the same before.
    async fn event(&mut self, ask: OpenAsk) -> Result<Option<String>, RequestError> {
        let told = self.told.get(&ask.request);
        let (name, data, now_told) = match ask.state {
            AskState::Overdue => return Ok(None),
            AskState::Ended(ended) => (ENDED, serde_json::to_string(&ended)?, Told::Ended(ended)),
            AskState::Waiting { .. } => {
                let waiting = match waiting(&self.state, &ask.request).await {
                    Ok(waiting) => waiting,
                    Err(e @ RequestError::Db(_)) => return Err(e),
                    // It ended since, which another read finds.
                    Err(RequestError::NotFound) => return Ok(None),
                    Err(e) => {
                        tracing::warn!(request = %ask.request, error = %e, "an ask cannot be shown");
                        self.unshown.insert(ask.request);
                        return Ok(None);
                    }
                };
                let data = serde_json::to_string(&waiting)?;
                let is_new = !matches!(told, Some(Told::Waiting { .. }));
                let now_told = Told::Waiting {
                    is_left: waiting.left,
                    digest: Digest::of(data.as_bytes()),
                };
                (if is_new { WAITING } else { CHANGED }, data, now_told)
            }
        };
        if told == Some(&now_told) {
            return Ok(None);
        }
        self.told.insert(ask.request, now_told);
        // JSON has no line feed outside of an escape, so the data is one line.
        Ok(Some(format!("event: {name}\ndata: {data}\n\n")))
    }
}

/// Return once the listener stops, and never if there is none.
async fn stopped(stopping: Option<&mut watch::Receiver<bool>>) {
    match stopping {
        // An error means that the listener is gone.
        Some(stopping) => drop(stopping.wait_for(|is_stopping| *is_stopping).await),
        None => std::future::pending().await,
    }
}

/// What an approval screen is told of the waiting call `request`. The backend is not read: whether the
/// call could still be approved is asked when an approver device wants to, and again when it does.
async fn waiting(state: &AppState, request: &Id) -> Result<WaitingAsk, RequestError> {
    let view = state.requests.pending_by_id(request).await?;
    let Access::Call(access) = &view.request.access else {
        return Err(RequestError::Internal("an ask that is no call"));
    };
    let launch = AskingLaunch {
        session: access.session.clone(),
        generation: access.generation.clone(),
        project: access.project.clone(),
        provider: asks::provider_of(&state.pool, access).await?,
    };
    let mut ask = WaitingAsk {
        request: view.id.clone(),
        launch,
        expires_at: view.expires_at,
        left: view.is_left,
        display: None,
        statement: None,
        signature: None,
        needs_passkey: None,
    };
    match shown(state, &view).await? {
        Ok(shown) => {
            ask.display = Some(shown.display);
            ask.statement = Some(shown.statement);
            ask.signature = Some(shown.signature);
        }
        Err(word) => ask.needs_passkey = Some(word.to_owned()),
    }
    Ok(ask)
}

/// What an approver device shows of `view`, or the word for why only the passkey can approve it.
async fn shown(
    state: &AppState,
    view: &PendingView,
) -> Result<Result<Shown, &'static str>, RequestError> {
    let rules = match state.requests.rules_on_offer(view).await {
        // It cannot be approved any more, but the owner still has to see that it waits, and can deny it.
        Err(RequestError::Rejected(_)) => OnOffer::default(),
        rules => rules?,
    };
    match display_offering(view, &rules) {
        Ok(display) => signed(state, view, display).map(Ok),
        Err(NoDisplay::NeedsPasskey(why)) => Ok(Err(why.word())),
        Err(NoDisplay::Inconsistent) => Err(RequestError::Internal(
            "a request does not match what it is for",
        )),
    }
}

/// `POST /v1/approver/asks/{request}/ack`: the approval screen has an event. It approves and denies
/// nothing.
pub(super) async fn acknowledge(
    WithRole { app, .. }: WithRole<ApprovalScreen>,
    State(state): State<AppState>,
    Path(request): Path<String>,
    ApiJson(ack): ApiJson<AckAsk>,
) -> Result<StatusCode, Refused> {
    let request: Id = request.parse().map_err(|_| no_request())?;
    let asking = (app.id, app.name);
    match state
        .requests
        .acknowledge_ask(asking, request, ack.event)
        .await?
    {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(NotAcked::NotFound) => Err(no_request()),
        Err(NotAcked::Waits) => {
            let why = "this request still waits, so it has no end to acknowledge".to_owned();
            Err(Refused::Coded(StatusCode::CONFLICT, "waiting", why))
        }
    }
}
