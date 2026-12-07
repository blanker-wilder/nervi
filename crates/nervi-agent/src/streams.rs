//! A console on a socket of its own. When the hub opens a console it may add a one-time `stream` token to the request (only to agents that
//! say they can, `FEATURE_STREAM_SOCKETS`). The agent then dials the hub again, with the token, and that second WebSocket carries this
//! console's frames and nothing else: a big screen update on one console can no longer hold up the keystrokes of another, or the
//! heartbeat, because they no longer share one TCP connection. If the dial fails, the agent does nothing more; the hub gives up waiting
//! and asks again over the shared connection.

use crate::session::{connect_stream, ConsoleJob, Ws};
use futures_util::{SinkExt, StreamExt};
use nervi_proto::{Frame, FrameType};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

/// The hub pings every 20 s; nothing at all for this long means the path is dead.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
const CHECK_EVERY: Duration = Duration::from_secs(10);

/// Where the frames of a console go when it has a socket of its own: by channel.
#[derive(Clone, Default)]
pub struct Routes(Arc<Mutex<HashMap<u32, mpsc::Sender<Frame>>>>);

impl Routes {
    fn add(&self, channel: u32, to: mpsc::Sender<Frame>) {
        self.0.lock().unwrap().insert(channel, to);
    }

    fn remove(&self, channel: u32) {
        self.0.lock().unwrap().remove(&channel);
    }

    /// The frame to the console's own socket, or back when the console has none (or its socket just ended).
    pub async fn deliver(&self, frame: Frame) -> Result<(), Frame> {
        let to = self.0.lock().unwrap().get(&frame.channel).cloned();
        match to {
            Some(to) => to.send(frame).await.map_err(|e| e.0),
            None => Err(frame),
        }
    }
}

/// The token of an `Open` request that asks for a socket of its own.
pub fn token(open_payload: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(open_payload).ok()?;
    let token = value.get("stream")?.as_str()?;
    (!token.is_empty() && token.len() <= 128 && token.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| token.to_string())
}

/// `url` (the hub's agent address) with the token added.
pub fn stream_url(url: &str, token: &str) -> String {
    let joiner = if url.contains('?') { '&' } else { '?' };
    format!("{url}{joiner}stream={token}")
}

/// One console's socket, from dialling to its end. The console itself is opened (and closed) through `jobs`, as for any console.
pub async fn run(
    hub_url: String,
    insecure: bool,
    token: String,
    channel: u32,
    open_payload: Vec<u8>,
    routes: Routes,
    jobs: mpsc::Sender<ConsoleJob>,
) {
    let mut ws: Ws = match connect_stream(&stream_url(&hub_url, &token), insecure).await {
        Ok(ws) => ws,
        Err(e) => {
            eprintln!("nervi-agent: console {channel}: no socket of its own ({e}); the hub will use the shared one");
            return;
        }
    };
    let (to_socket, mut from_console) = mpsc::channel::<Frame>(256);
    // the route first, then the console: its first output must find the socket
    routes.add(channel, to_socket);
    if jobs
        .send(ConsoleJob::Open(channel, open_payload))
        .await
        .is_err()
    {
        routes.remove(channel);
        return;
    }
    let mut heard = Instant::now();
    let mut check = tokio::time::interval(CHECK_EVERY);
    let ended_by_viewer = loop {
        tokio::select! {
            _ = check.tick() => {
                if heard.elapsed() > SILENCE_LIMIT {
                    break true;
                }
            }
            frame = from_console.recv() => {
                let Some(frame) = frame else { break false };
                let last = frame.kind == FrameType::Close;
                if ws.send(Message::Binary(frame.encode().into())).await.is_err() {
                    break true;
                }
                if last {
                    // the console ended and said why; the hub passes that on and closes
                    let _ = ws.close(None).await;
                    break false;
                }
            }
            message = ws.next() => {
                heard = Instant::now();
                match message {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break true,
                    Some(Ok(Message::Binary(bytes))) => {
                        let Ok(frame) = Frame::decode(&bytes) else { break true };
                        let job = match frame.kind {
                            FrameType::Data => ConsoleJob::Data(channel, frame.payload),
                            FrameType::Resize => ConsoleJob::Resize(channel, frame.payload),
                            FrameType::Close => break true,
                            _ => continue,
                        };
                        // a console that cannot take more loses this one; the socket goes on
                        let _ = jobs.try_send(job);
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    };
    routes.remove(channel);
    if ended_by_viewer {
        let _ = jobs.send(ConsoleJob::Close(channel)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_token_is_taken() {
        assert_eq!(
            token(br#"{"kind":"serial","stream":"ab12CD"}"#).as_deref(),
            Some("ab12CD")
        );
        assert_eq!(token(br#"{"kind":"serial"}"#), None);
        assert_eq!(token(br#"{"stream":""}"#), None);
        assert_eq!(token(br#"{"stream":"a/b?c"}"#), None);
        assert_eq!(token(br#"{"stream":7}"#), None);
        assert_eq!(token(b"not json"), None);
    }

    #[test]
    fn the_token_joins_the_address() {
        assert_eq!(
            stream_url("wss://x.test/nervi/ws", "t1"),
            "wss://x.test/nervi/ws?stream=t1"
        );
        assert_eq!(
            stream_url("wss://x.test/nervi/ws?a=b", "t1"),
            "wss://x.test/nervi/ws?a=b&stream=t1"
        );
    }

    #[tokio::test]
    async fn frames_go_to_the_consoles_socket_or_come_back() {
        let routes = Routes::default();
        let (tx, mut rx) = mpsc::channel(4);
        routes.add(5, tx);
        assert!(routes
            .deliver(Frame::new(FrameType::Data, 5, b"x".to_vec()))
            .await
            .is_ok());
        assert_eq!(rx.recv().await.unwrap().payload, b"x");
        let back = routes
            .deliver(Frame::new(FrameType::Data, 6, b"y".to_vec()))
            .await;
        assert_eq!(back.unwrap_err().channel, 6);
        routes.remove(5);
        assert!(routes
            .deliver(Frame::new(FrameType::Data, 5, Vec::new()))
            .await
            .is_err());
    }
}
