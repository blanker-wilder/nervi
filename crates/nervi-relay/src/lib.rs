//! `nervi-relay`: carries the consoles between learners' browsers and lab computers on a machine that is near the learners, so the bytes
//! do not have to go to the site and back. It runs on any machine with a public address (a small cloud server, or a computer whose router
//! forwards the port), or behind a tunnel (Cloudflare Tunnel) or a web server that already has HTTPS; the browser needs `wss://`.
//!
//!  * A lab computer's agent dials in (`/relay/agent`, `Authorization: Bearer <pass>`) and stays connected. The pass is the site's signature
//!    (HMAC-SHA256 under the secret the site and the relay share) of "host N may link to this relay until T".
//!  * A learner's browser opens `/relay/console?ticket=…` with a ticket the site signed with the same secret: one console, one viewer, 60
//!    seconds, once (the hub's ticket format, `nervi_hub::ticket`). The relay opens that console on the computer's link and passes bytes both ways.
//!
//! It keeps no database and asks nobody: the secret is all it needs. It never sends the agent anything but a console request, and the agent
//! (`nervi_agent::relay`) accepts nothing else from it. It measures itself (`stats.rs`) and tells the site on `/relay/metrics`.
//!
//! What it refuses, it refuses before the WebSocket opens (an HTTP 403, 404 or 503), so a page can tell "this relay cannot carry that console"
//! from a console that is open and quiet, and goes to the site at once.

pub mod stats;

use crate::stats::{ping_payload, pong_seq, Meter, Stats};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use nervi_hub::hub::CLOSE_CONSOLE_ENDED;
use nervi_hub::ticket::{self, Used};
use nervi_proto::{Frame, FrameType, MAX_PAYLOAD};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How often each peer is pinged: the round trip and the jitter are measured from these.
pub const PING_EVERY: Duration = Duration::from_secs(5);
/// Nothing at all from a computer for this long means the link is dead.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
/// The largest message a browser may send to a console (typing, a VNC client's messages, a resize).
const VIEWER_MAX_MESSAGE: usize = 256 * 1024;
/// Close code when the console is fine but this relay lost its way to the computer (it left, linked again, or this viewer fell behind): the
/// page goes back to the site and opens the console again, where 4000 would end it.
pub const CLOSE_RELAY_LOST: u16 = 4006;

/// Is Cloudflare's tunnel connector (`cloudflared`, set up by its owner with Cloudflare's own installer) running on this machine? Read from the process
/// table (`dir` is `/proc`): a process whose name is `cloudflared`. This only says the connector is there; whether the tunnel routes to the relay is
/// shown by asking the relay's public name (the installer and the Test button do).
pub fn tunnel_connector_running(dir: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            && std::fs::read_to_string(entry.path().join("comm"))
                .is_ok_and(|name| name.trim() == "cloudflared")
    })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What a console brings back to the browser, with the moment it arrived (for the lag).
enum ToViewer {
    Data(Vec<u8>, Instant),
    /// The console ended on the computer, with its reason.
    Closed(String),
    /// This relay lost the computer.
    Lost(String),
}

/// A frame for a computer, with the moment it was queued (for the lag).
struct Outbound {
    frame: Frame,
    at: Instant,
}

impl Outbound {
    fn now(frame: Frame) -> Self {
        Self {
            frame,
            at: Instant::now(),
        }
    }
}

/// One computer that is linked.
struct AgentLink {
    /// frames for the computer
    tx: mpsc::Sender<Outbound>,
    /// the consoles open on it, by channel
    sinks: Mutex<HashMap<u32, mpsc::Sender<ToViewer>>>,
    next: AtomicU32,
    /// which link this is, so a link that was replaced does not remove its successor
    serial: u64,
    since: Instant,
    /// round trip and jitter of the link, and the lag of frames waiting to go to the computer
    meter: Meter,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

impl AgentLink {
    /// Tells every viewer this relay lost the computer, with the reason.
    fn end_all(&self, why: &str) {
        for (_, sink) in self.sinks.lock().unwrap().drain() {
            let _ = sink.try_send(ToViewer::Lost(why.to_string()));
        }
    }
}

/// One console that is open, as the metrics tell it.
struct ConsoleStat {
    id: u64,
    host: u64,
    user: u64,
    kind: String,
    lab: String,
    node: String,
    started: Instant,
    meter: Meter,
    to_browser: AtomicU64,
    to_computer: AtomicU64,
}

pub struct Relay {
    secret: String,
    max_consoles: usize,
    ping_every: Duration,
    used: Mutex<Used>,
    agents: Mutex<HashMap<u64, Arc<AgentLink>>>,
    consoles: AtomicUsize,
    serials: AtomicU64,
    live: Mutex<HashMap<u64, Arc<ConsoleStat>>>,
    stats: Stats,
}

/// A console's place among the relay's limit, and its entry among the open consoles; both are given back when it is dropped.
struct Slot {
    relay: Arc<Relay>,
    id: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.relay.consoles.fetch_sub(1, Ordering::SeqCst);
        self.relay.live.lock().unwrap().remove(&self.id);
    }
}

/// The pass the site gives a computer: `<payload>.<mac>` like a ticket, payload `{"role":"agent","host":N,"exp":T}`.
pub fn sign_pass(secret: &str, host: u64, exp: u64) -> String {
    let body =
        URL_SAFE_NO_PAD.encode(json!({"role": "agent", "host": host, "exp": exp}).to_string());
    let mac = URL_SAFE_NO_PAD.encode(ticket::hmac_sha256(secret.as_bytes(), body.as_bytes()));
    format!("{body}.{mac}")
}

/// The host a pass is for, or why not.
pub fn check_pass(secret: &str, pass: &str, at: u64) -> Result<u64, &'static str> {
    let (body, mac) = pass.split_once('.').ok_or("not a pass")?;
    let given = URL_SAFE_NO_PAD.decode(mac).map_err(|_| "not a pass")?;
    if !same(
        &given,
        &ticket::hmac_sha256(secret.as_bytes(), body.as_bytes()),
    ) {
        return Err("not signed by the site");
    }
    let payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).map_err(|_| "not a pass")?)
            .map_err(|_| "not a pass")?;
    if payload["role"] != "agent" {
        return Err("not a computer's pass");
    }
    if at >= payload["exp"].as_u64().ok_or("not a pass")? {
        return Err("the pass has expired");
    }
    payload["host"].as_u64().ok_or("not a pass")
}

/// Comparison that does not stop at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

impl Relay {
    pub fn new(secret: String, max_consoles: usize) -> Arc<Self> {
        Self::with_ping(secret, max_consoles, PING_EVERY)
    }

    /// [`new`], with the ping interval given (the tests make it short).
    pub fn with_ping(secret: String, max_consoles: usize, ping_every: Duration) -> Arc<Self> {
        Arc::new(Self {
            secret,
            max_consoles,
            ping_every,
            used: Mutex::new(Used::default()),
            agents: Mutex::new(HashMap::new()),
            consoles: AtomicUsize::new(0),
            serials: AtomicU64::new(1),
            live: Mutex::new(HashMap::new()),
            stats: Stats::default(),
        })
    }

    pub fn linked_hosts(&self) -> Vec<u64> {
        let mut hosts: Vec<u64> = self.agents.lock().unwrap().keys().copied().collect();
        hosts.sort_unstable();
        hosts
    }

    /// Everything the relay can say about how it is doing, for the site (`GET /relay/metrics`).
    pub fn metrics(&self) -> Value {
        let mut agents: Vec<(u64, Arc<AgentLink>)> = self
            .agents
            .lock()
            .unwrap()
            .iter()
            .map(|(h, l)| (*h, l.clone()))
            .collect();
        agents.sort_unstable_by_key(|(h, _)| *h);
        let agents: Vec<Value> = agents
            .iter()
            .map(|(host, link)| {
                let r = link.meter.reading();
                json!({
                    "host": host,
                    "since_s": link.since.elapsed().as_secs(),
                    "consoles": link.sinks.lock().unwrap().len(),
                    "rtt_ms": r.rtt_ms,
                    "jitter_ms": r.jitter_ms,
                    "lag_ms": r.lag_ms,
                    "lag_max_ms": r.lag_max_ms,
                    "bytes_from_computer": link.bytes_in.load(Ordering::Relaxed),
                    "bytes_to_computer": link.bytes_out.load(Ordering::Relaxed),
                })
            })
            .collect();
        let mut consoles: Vec<Arc<ConsoleStat>> =
            self.live.lock().unwrap().values().cloned().collect();
        consoles.sort_unstable_by_key(|c| c.id);
        let consoles: Vec<Value> = consoles
            .iter()
            .map(|c| {
                let r = c.meter.reading();
                json!({
                    "id": c.id,
                    "host": c.host,
                    "user": c.user,
                    "kind": c.kind,
                    "lab": c.lab,
                    "node": c.node,
                    "since_s": c.started.elapsed().as_secs(),
                    "rtt_ms": r.rtt_ms,
                    "jitter_ms": r.jitter_ms,
                    "lag_ms": r.lag_ms,
                    "lag_max_ms": r.lag_max_ms,
                    "bytes_to_browser": c.to_browser.load(Ordering::Relaxed),
                    "bytes_to_computer": c.to_computer.load(Ordering::Relaxed),
                })
            })
            .collect();
        json!({
            "ok": true,
            "version": VERSION,
            "tunnel_connector": tunnel_connector_running(std::path::Path::new("/proc")),
            "uptime_s": self.stats.started.elapsed().as_secs(),
            "max_consoles": self.max_consoles,
            "active_consoles": consoles.len(),
            "linked_computers": agents.len(),
            "agents": agents,
            "consoles": consoles,
            "window": self.stats.window_json(),
            "totals": self.stats.totals_json(),
        })
    }

    /// A computer's link, from the upgrade to its end.
    async fn agent(self: Arc<Self>, socket: WebSocket, host: u64) {
        let (mut sink, mut stream) = socket.split();
        let (tx, mut rx) = mpsc::channel::<Outbound>(1024);
        let link = Arc::new(AgentLink {
            tx,
            sinks: Mutex::new(HashMap::new()),
            next: AtomicU32::new(1),
            serial: self.serials.fetch_add(1, Ordering::Relaxed),
            since: Instant::now(),
            meter: Meter::default(),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        });
        if let Some(old) = self.agents.lock().unwrap().insert(host, link.clone()) {
            old.end_all("this computer linked again");
        }
        Stats::add(&self.stats.totals.agent_links, 1);
        eprintln!("nervi-relay: host {host} linked");
        let mut heard = tokio::time::Instant::now();
        let mut ping = tokio::time::interval(self.ping_every);
        let (mut seq, mut pending): (u64, Option<(u64, Instant)>) = (0, None);
        let why = loop {
            tokio::select! {
                _ = ping.tick() => {
                    if heard.elapsed() > SILENCE_LIMIT {
                        break "the computer has been silent too long";
                    }
                    seq += 1;
                    pending = Some((seq, Instant::now()));
                    if sink.send(Message::Ping(ping_payload(seq).into())).await.is_err() {
                        break "the link broke";
                    }
                }
                out = rx.recv() => {
                    let Some(out) = out else { break "the relay is stopping" };
                    let size = out.frame.payload.len() as u64;
                    if sink.send(Message::Binary(out.frame.encode().into())).await.is_err() {
                        break "the link broke";
                    }
                    link.meter.lag_sample(out.at.elapsed());
                    link.bytes_out.fetch_add(size, Ordering::Relaxed);
                    Stats::add(&self.stats.totals.bytes_to_computers, size);
                }
                message = stream.next() => {
                    heard = tokio::time::Instant::now();
                    match message {
                        None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break "the computer closed the link",
                        Some(Ok(Message::Pong(payload))) => {
                            if let (Some((want, sent)), Some(got)) = (pending, pong_seq(&payload)) {
                                if want == got {
                                    link.meter.rtt_sample(sent.elapsed());
                                    pending = None;
                                }
                            }
                        }
                        Some(Ok(Message::Binary(bytes))) => {
                            let Ok(frame) = Frame::decode(&bytes) else { break "the computer sent something that is not a frame" };
                            self.deliver_from_agent(&link, frame);
                        }
                        Some(Ok(_)) => {}
                    }
                }
            }
        };
        eprintln!("nervi-relay: host {host} left: {why}");
        let mut agents = self.agents.lock().unwrap();
        if agents.get(&host).is_some_and(|l| l.serial == link.serial) {
            agents.remove(&host);
        }
        drop(agents);
        link.end_all("the computer went offline");
    }

    /// A frame from a computer for one of its viewers.
    fn deliver_from_agent(&self, link: &AgentLink, frame: Frame) {
        match frame.kind {
            FrameType::Data => {
                let size = frame.payload.len() as u64;
                link.bytes_in.fetch_add(size, Ordering::Relaxed);
                let sink = link.sinks.lock().unwrap().get(&frame.channel).cloned();
                if let Some(sink) = sink {
                    // a viewer that cannot keep up is let go (the console is closed on the computer)
                    if sink
                        .try_send(ToViewer::Data(frame.payload, Instant::now()))
                        .is_err()
                    {
                        link.sinks.lock().unwrap().remove(&frame.channel);
                        Stats::add(&self.stats.totals.dropped_slow, 1);
                        let _ = link.tx.try_send(Outbound::now(Frame::new(
                            FrameType::Close,
                            frame.channel,
                            Vec::new(),
                        )));
                    }
                }
            }
            FrameType::Close => {
                let sink = link.sinks.lock().unwrap().remove(&frame.channel);
                if let Some(sink) = sink {
                    let why = String::from_utf8_lossy(&frame.payload).to_string();
                    let _ = sink.try_send(ToViewer::Closed(if why.is_empty() {
                        "the console ended".into()
                    } else {
                        why
                    }));
                }
            }
            _ => {}
        }
    }

    /// What must be right before a browser's socket is accepted: a valid ticket not used before, a computer that is linked here, and room.
    /// Err is the HTTP status and the words. The ticket is used up last, so a try that was refused for another reason can be made again.
    fn admit(
        self: &Arc<Self>,
        token: &str,
    ) -> Result<(ticket::Ticket, Arc<AgentLink>, Slot), (StatusCode, String)> {
        let at = now();
        let ticket = ticket::check(&self.secret, token, at).map_err(|r| {
            Stats::add(&self.stats.totals.refused_ticket, 1);
            (StatusCode::FORBIDDEN, r.words().to_string())
        })?;
        let link = self.agents.lock().unwrap().get(&ticket.host).cloned();
        let Some(link) = link else {
            Stats::add(&self.stats.totals.refused_not_linked, 1);
            return Err((
                StatusCode::NOT_FOUND,
                "This computer is not connected to this relay right now.".into(),
            ));
        };
        if self.consoles.fetch_add(1, Ordering::SeqCst) >= self.max_consoles {
            self.consoles.fetch_sub(1, Ordering::SeqCst);
            Stats::add(&self.stats.totals.refused_full, 1);
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "This relay is full right now.".into(),
            ));
        }
        let id = self.serials.fetch_add(1, Ordering::Relaxed);
        let slot = Slot {
            relay: self.clone(),
            id,
        };
        let taken = self.used.lock().unwrap().take(&ticket, at);
        taken.map_err(|r| {
            Stats::add(&self.stats.totals.refused_ticket, 1);
            (StatusCode::FORBIDDEN, r.words().to_string())
        })?;
        Stats::add(&self.stats.totals.consoles_opened, 1);
        self.live.lock().unwrap().insert(
            id,
            Arc::new(ConsoleStat {
                id,
                host: ticket.host,
                user: ticket.user,
                kind: ticket.kind.clone(),
                lab: ticket.lab.clone(),
                node: ticket.node.clone(),
                started: Instant::now(),
                meter: Meter::default(),
                to_browser: AtomicU64::new(0),
                to_computer: AtomicU64::new(0),
            }),
        );
        Ok((ticket, link, slot))
    }
}

/// One browser on a console, from the upgrade to its end.
async fn viewer(mut socket: WebSocket, ticket: ticket::Ticket, link: Arc<AgentLink>, slot: Slot) {
    let relay = slot.relay.clone();
    let Some(stat) = relay.live.lock().unwrap().get(&slot.id).cloned() else {
        return;
    };
    let channel = link.next.fetch_add(1, Ordering::Relaxed);
    let (sink, mut from_agent) = mpsc::channel::<ToViewer>(1024);
    link.sinks.lock().unwrap().insert(channel, sink);
    let open = json!({"kind": ticket.kind, "lab": ticket.lab, "node": ticket.node});
    if link
        .tx
        .send(Outbound::now(Frame::new(
            FrameType::Open,
            channel,
            open.to_string().into_bytes(),
        )))
        .await
        .is_err()
    {
        link.sinks.lock().unwrap().remove(&channel);
        return close(
            &mut socket,
            CLOSE_RELAY_LOST,
            "This relay lost the computer.",
        )
        .await;
    }
    eprintln!(
        "nervi-relay: user {} opened {} {}/{} on host {} (channel {channel})",
        ticket.user, ticket.kind, ticket.lab, ticket.node, ticket.host
    );
    let mut ping = tokio::time::interval(relay.ping_every);
    let (mut seq, mut pending): (u64, Option<(u64, Instant)>) = (0, None);
    loop {
        tokio::select! {
            _ = ping.tick() => {
                seq += 1;
                pending = Some((seq, Instant::now()));
                if socket.send(Message::Ping(ping_payload(seq).into())).await.is_err() { break; }
            }
            from = from_agent.recv() => match from {
                Some(ToViewer::Data(bytes, arrived)) => {
                    let size = bytes.len() as u64;
                    if socket.send(Message::Binary(bytes.into())).await.is_err() { break; }
                    stat.meter.lag_sample(arrived.elapsed());
                    stat.to_browser.fetch_add(size, Ordering::Relaxed);
                    Stats::add(&relay.stats.totals.bytes_to_browsers, size);
                }
                Some(ToViewer::Closed(why)) => return close(&mut socket, CLOSE_CONSOLE_ENDED, &why).await,
                Some(ToViewer::Lost(why)) => return close(&mut socket, CLOSE_RELAY_LOST, &why).await,
                None => {
                    close(&mut socket, CLOSE_RELAY_LOST, "this connection is too slow to follow the console").await;
                    break;
                }
            },
            message = socket.recv() => {
                let frame = match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        stat.to_computer.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                        Frame::new(FrameType::Data, channel, bytes.to_vec())
                    }
                    Some(Ok(Message::Text(text))) => match resize_from(&text) {
                        Some(size) => Frame::new(FrameType::Resize, channel, size.to_vec()),
                        None => continue,
                    },
                    Some(Ok(Message::Pong(payload))) => {
                        if let (Some((want, sent)), Some(got)) = (pending, pong_seq(&payload)) {
                            if want == got {
                                let rtt = sent.elapsed();
                                stat.meter.rtt_sample(rtt);
                                pending = None;
                                let jitter_us = stat.meter.reading().jitter_ms * 1000.0;
                                relay.stats.record(rtt, jitter_us, stat.meter.take_lag_max_us());
                            }
                        }
                        continue;
                    }
                    Some(Ok(Message::Ping(_))) => continue,
                    _ => break,
                };
                if link.tx.send(Outbound::now(frame)).await.is_err() { break; }
            }
        }
    }
    link.sinks.lock().unwrap().remove(&channel);
    let _ = link
        .tx
        .send(Outbound::now(Frame::new(
            FrameType::Close,
            channel,
            Vec::new(),
        )))
        .await;
}

/// `{"resize":[cols,rows]}` from the browser as the 4 bytes a RESIZE frame carries.
fn resize_from(text: &str) -> Option<[u8; 4]> {
    let value: Value = serde_json::from_str(text).ok()?;
    let size = value.get("resize")?.as_array()?;
    let cols = u16::try_from(size.first()?.as_u64()?).ok()?;
    let rows = u16::try_from(size.get(1)?.as_u64()?).ok()?;
    let (c, r) = (cols.to_be_bytes(), rows.to_be_bytes());
    Some([c[0], c[1], r[0], r[1]])
}

async fn close(socket: &mut WebSocket, code: u16, reason: &str) {
    let reason: String = reason.chars().take(100).collect(); // a close reason may be at most 123 bytes
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

async fn agent_handler(
    State(relay): State<Arc<Relay>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let host = match bearer(&headers)
        .ok_or("no pass")
        .and_then(|pass| check_pass(&relay.secret, pass, now()))
    {
        Ok(host) => host,
        Err(why) => return (StatusCode::UNAUTHORIZED, why).into_response(),
    };
    upgrade
        .max_message_size(MAX_PAYLOAD + 8)
        .on_upgrade(move |socket| relay.agent(socket, host))
}

#[derive(serde::Deserialize)]
struct TicketQuery {
    ticket: String,
}

async fn console_handler(
    State(relay): State<Arc<Relay>>,
    Query(query): Query<TicketQuery>,
    upgrade: WebSocketUpgrade,
) -> Response {
    match relay.admit(&query.ticket) {
        Ok((ticket, link, slot)) => upgrade
            .max_message_size(VIEWER_MAX_MESSAGE)
            .on_upgrade(move |socket| viewer(socket, ticket, link, slot)),
        Err((status, words)) => (status, words).into_response(),
    }
}

/// Answers anyone: the relay is up (what the site's Test button and a monitor ask).
async fn health() -> Json<Value> {
    Json(json!({"ok": true, "version": VERSION}))
}

/// Who is linked and how busy it is; only for whoever has the secret (the site).
async fn status(State(relay): State<Arc<Relay>>, headers: HeaderMap) -> Response {
    if !bearer(&headers).is_some_and(|given| same(given.as_bytes(), relay.secret.as_bytes())) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({
        "ok": true,
        "version": VERSION,
        "tunnel_connector": tunnel_connector_running(std::path::Path::new("/proc")),
        "hosts": relay.linked_hosts(),
        "consoles": relay.consoles.load(Ordering::SeqCst),
        "max_consoles": relay.max_consoles,
    }))
    .into_response()
}

/// How the relay is doing (round trips, jitter, lag, the open consoles, totals); only for whoever has the secret.
async fn metrics(State(relay): State<Arc<Relay>>, headers: HeaderMap) -> Response {
    if !bearer(&headers).is_some_and(|given| same(given.as_bytes(), relay.secret.as_bytes())) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(relay.metrics()).into_response()
}

pub fn router(relay: Arc<Relay>) -> Router {
    Router::new()
        .route("/relay/agent", get(agent_handler))
        .route("/relay/console", get(console_handler))
        .route("/relay/health", get(health))
        .route("/relay/status", get(status))
        .route("/relay/metrics", get(metrics))
        .with_state(relay)
}

/// What the site (Ruby, `Nervi::Relay#pass_for` and `#console_ticket`) made, with a fixed secret: proof that the two sides agree on the format.
#[cfg(test)]
mod made_by_the_site {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";
    /// pass_for(host 7, now: 1_800_000_000) => expires 1_800_000_000 + 365 days
    const PASS: &str = "eyJyb2xlIjoiYWdlbnQiLCJob3N0Ijo3LCJleHAiOjE4MzE1MzYwMDB9.wTfUMFebz0m-TUuOOADTGXFSH3IDCjZwkTAO3Gy1xJY";
    /// console_ticket(user 3, host 7, serial, l1/r1), expiring at 1_793_616_928
    const TICKET: &str = "eyJob3N0Ijo3LCJraW5kIjoic2VyaWFsIiwibGFiIjoibDEiLCJub2RlIjoicjEiLCJ1c2VyIjozLCJleHAiOjE3OTM2MTY5MjgsImp0aSI6ImIwZjU4MGZkOTM5ZTQ0ZTQzYWJkOWY3YiJ9.mGg3zodd0Jx8Ka-81Ye-WboxGp_vAq0KUB5fvDEyQy0";

    #[test]
    fn the_sites_pass_is_accepted_until_it_expires() {
        assert_eq!(check_pass(SECRET, PASS, 1_800_000_000), Ok(7));
        assert!(check_pass(SECRET, PASS, 1_831_536_000).is_err());
        assert!(check_pass("another-secret-of-some-length", PASS, 1).is_err());
    }

    #[test]
    fn the_sites_ticket_is_accepted_and_says_what_the_site_meant() {
        let t = ticket::check(SECRET, TICKET, 1_793_616_000).unwrap();
        assert_eq!(
            (
                t.host,
                t.kind.as_str(),
                t.lab.as_str(),
                t.node.as_str(),
                t.user
            ),
            (7, "serial", "l1", "r1", 3)
        );
        assert!(
            ticket::check(SECRET, TICKET, 1_793_616_928).is_err(),
            "it lasts a minute"
        );
        assert!(ticket::check("another-secret-of-some-length", TICKET, 1).is_err());
    }

    #[test]
    fn a_pass_is_not_a_ticket_and_a_ticket_is_not_a_pass() {
        assert!(ticket::check(SECRET, PASS, 1).is_err());
        assert!(check_pass(SECRET, TICKET, 1).is_err());
    }
}
