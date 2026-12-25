//! A scripted exec server. One client input unlocks one message per script line.
use axum::{body::Body, response::Response};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
};

pub(super) async fn answer(
    mut parts: http::request::Parts,
    reply: super::Scripted,
    tasks: &std::sync::Mutex<tokio::task::JoinSet<()>>,
) -> Response {
    if reply.status != 101 || !parts.headers.contains_key("sec-websocket-key") {
        return super::answer_scripted(reply).await;
    }
    let key = parts.headers["sec-websocket-key"].as_bytes();
    let data = reply.body;
    let expected = reply
        .headers
        .iter()
        .find(|(k, _)| k == "expected-input")
        .map(|(_, v)| v.clone());
    let accept = reply
        .headers
        .iter()
        .find(|(k, _)| k == "sec-websocket-accept")
        .map_or_else(|| derive_accept_key(key), |(_, v)| v.clone());
    let upgrade = parts
        .extensions
        .remove::<hyper::upgrade::OnUpgrade>()
        .unwrap();
    let mut tasks = tasks.lock().unwrap();
    while let Some(result) = tasks.try_join_next() {
        result.unwrap();
    }
    tasks.spawn(async move {
        let Ok(upgraded) = upgrade.await else { return };
        let mut ws = WebSocketStream::from_raw_socket(
            hyper_util::rt::TokioIo::new(upgraded),
            Role::Server,
            None,
        )
        .await;
        if let Some(Ok(Message::Text(text))) = ws.next().await
            && expected.is_none_or(|s| s == text.as_str())
        {
            for line in std::str::from_utf8(&data).unwrap().lines() {
                if ws.send(Message::text(line.to_owned())).await.is_err() {
                    break;
                }
            }
        }
    });
    Response::builder()
        .status(101)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-accept", accept)
        .body(Body::empty())
        .unwrap()
}
