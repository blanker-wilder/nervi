//! The hub proper: the agents' WebSocket endpoint, the table of connected agents, and the sign-in of each agent.
//!
//! Sign-in: the hub sends a random nonce; the agent answers with its credentials and a signature of the nonce.
//!  * a known host (`auth`): Rails gives the host's public key (or refuses: revoked, unknown) and the hub checks the signature;
//!  * a new host (`enroll`): the hub checks the signature against the public key the agent offers (proof that it holds the private
//!    key), then Rails checks the one-time code, stores the key and answers with the new host's number.

use crate::rails::Rails;
use crate::ticket::{self, Used};
use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response as HttpResponse;
use axum::routing::get;
use axum::Router;
use ed25519_dalek::{Signature, VerifyingKey};
use nervi_proto::rpc::*;
use nervi_proto::{Frame, FrameType, CONTROL_CHANNEL, MAX_PAYLOAD};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};

/// Close code for "you are not allowed in"; the agent does not retry on it. Must match `nervi_agent::session::CLOSE_REFUSED`.
pub const CLOSE_REFUSED: u16 = 4001;
/// Close code for "try again later" (Rails could not be asked right now).
pub const CLOSE_TRY_AGAIN: u16 = 1013;
const CLOSE_REPLACED: u16 = 4002;

const SIGN_IN_LIMIT: Duration = Duration::from_secs(20);
/// Before an agent is signed in, frames this big are already too much.
const PRE_AUTH_MAX_FRAME: usize = 16 * 1024;
const PING_EVERY: Duration = Duration::from_secs(20);
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
/// How often a heartbeat is passed on to Rails (it only needs "last seen").
const SEEN_EVERY: Duration = Duration::from_secs(60);
const RPC_LIMIT: Duration = Duration::from_secs(15);
/// Powering on, defining, wiping or deleting a machine waits in the agent's queue behind the others and can take a while on a busy
/// computer; keep in step with HubClient::LONG_LIMIT in Rails.
const LONG_RPC_LIMIT: Duration = Duration::from_secs(120);
/// A course setup recipe may install packages for up to 30 minutes; keep in step with CourseSetup::MAX_TIMEOUT.
const PROVISION_RPC_LIMIT: Duration = Duration::from_secs(1830);

fn rpc_limit(method: &str) -> Duration {
    if method == "ct_provision" {
        return PROVISION_RPC_LIMIT;
    }
    let long = ["vm_", "ct_", "cisco_", "vpc_"].iter().any(|p| {
        method.strip_prefix(p).is_some_and(|rest| {
            matches!(
                rest,
                "apply" | "power" | "wipe" | "delete" | "gc" | "provision"
            )
        })
    }) || matches!(
        method,
        "devconfig_read" | "devconfig_write" | "mgmt_exec" | "mgmt_test" | "net_mgmt" | "ping_matrix"
    );
    if long {
        LONG_RPC_LIMIT
    } else {
        RPC_LIMIT
    }
}

/// What a console channel brings back to the browser's side of the hub.
pub enum ToViewer {
    Data(Vec<u8>),
    Closed(String),
}

pub enum Command {
    /// Starts a console stream on `channel`; the agent's answers for it go to `sink`.
    OpenChannel {
        channel: u32,
        payload: Vec<u8>,
        sink: mpsc::Sender<ToViewer>,
    },
    /// Starts a console that has a socket of its own (the payload carries the token the agent dials with): no sink, since the
    /// console's bytes do not come back over this connection.
    OpenStream {
        channel: u32,
        payload: Vec<u8>,
    },
    /// A frame from the viewer for the agent (typing, a resize, a viewer leaving).
    Forward(Frame),
    Rpc {
        method: String,
        params: Value,
        reply: oneshot::Sender<Response>,
    },
    Close {
        code: u16,
        reason: String,
    },
}

struct Agent {
    conn: u64,
    tx: mpsc::Sender<Command>,
    info: AgentInfo,
    since: u64,
    /// It opens a socket of its own for a console when asked (`FEATURE_STREAM_SOCKETS`).
    streams: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RpcFailure {
    Offline,
    Timeout,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct AgentSummary {
    pub host_id: u64,
    pub version: String,
    pub arch: String,
    pub hostname: String,
    pub since: u64,
}

pub struct Hub {
    pub rails: Rails,
    pub secret: String,
    agents: Mutex<HashMap<u64, Agent>>,
    next_conn: AtomicU64,
    next_channel: AtomicU32,
    used_tickets: Mutex<Used>,
    /// Consoles waiting for their agent's own socket: token -> where to hand it.
    waiting_streams: Mutex<HashMap<String, oneshot::Sender<WebSocket>>>,
}

struct Refusal {
    code: u16,
    reason: String,
}

fn refuse(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: CLOSE_REFUSED,
        reason: reason.into(),
    }
}

fn try_again(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: CLOSE_TRY_AGAIN,
        reason: reason.into(),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Hub {
    pub fn new(rails: Rails, secret: String) -> Arc<Self> {
        Arc::new(Self {
            rails,
            secret,
            agents: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(1),
            next_channel: AtomicU32::new(1),
            used_tickets: Mutex::new(Used::default()),
            waiting_streams: Mutex::new(HashMap::new()),
        })
    }

    pub fn list(&self) -> Vec<AgentSummary> {
        let agents = self.agents.lock().unwrap();
        let mut list: Vec<AgentSummary> = agents
            .iter()
            .map(|(id, a)| AgentSummary {
                host_id: *id,
                version: a.info.version.clone(),
                arch: a.info.arch.clone(),
                hostname: a.info.hostname.clone(),
                since: a.since,
            })
            .collect();
        list.sort_by_key(|a| a.host_id);
        list
    }

    /// Sends one request to a connected agent and waits for its answer.
    pub async fn rpc(
        &self,
        host_id: u64,
        method: &str,
        params: Value,
    ) -> Result<Response, RpcFailure> {
        let tx = self
            .agents
            .lock()
            .unwrap()
            .get(&host_id)
            .map(|a| a.tx.clone())
            .ok_or(RpcFailure::Offline)?;
        let (reply, answer) = oneshot::channel();
        tx.send(Command::Rpc {
            method: method.into(),
            params,
            reply,
        })
        .await
        .map_err(|_| RpcFailure::Offline)?;
        match tokio::time::timeout(rpc_limit(method), answer).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err(RpcFailure::Offline),
            Err(_) => Err(RpcFailure::Timeout),
        }
    }

    /// Disconnects an agent, telling it why. False when it was not connected.
    pub async fn disconnect(&self, host_id: u64, code: u16, reason: &str) -> bool {
        let tx = self
            .agents
            .lock()
            .unwrap()
            .get(&host_id)
            .map(|a| a.tx.clone());
        match tx {
            Some(tx) => tx
                .send(Command::Close {
                    code,
                    reason: reason.into(),
                })
                .await
                .is_ok(),
            None => false,
        }
    }

    /// Tells Rails something happened to an agent. A failure is logged and not retried: the next heartbeat carries the news again.
    async fn notify(&self, host_id: u64, event: &str, extra: Value) {
        let mut body = json!({"host_id": host_id, "event": event});
        if let (Some(map), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            map.extend(extra.clone());
        }
        match self.rails.post("/internal/nervi/agents/state", &body).await {
            Ok((status, _)) if status < 300 => {}
            Ok((status, _)) => {
                eprintln!("nervi-hub: Rails answered {status} to the {event} of host {host_id}")
            }
            Err(e) => eprintln!(
                "nervi-hub: could not tell Rails about the {event} of host {host_id}: {e}"
            ),
        }
    }

    /// Tells Rails that this hub just started, so no agent is connected: it marks every host offline until they dial in again.
    pub async fn announce_start(&self) -> Result<(), String> {
        match self
            .rails
            .post("/internal/nervi/hub/started", &json!({}))
            .await?
        {
            (status, _) if status < 300 => Ok(()),
            (status, _) => Err(format!("Rails answered {status}")),
        }
    }

    async fn authenticate(
        &self,
        socket: &mut WebSocket,
        nonce: &[u8],
    ) -> Result<(u64, AgentInfo), Refusal> {
        let hello = Request {
            id: 1,
            method: METHOD_HELLO.into(),
            params: json!(Hello {
                nonce: b64_encode(nonce),
                hub_version: crate::VERSION.into()
            }),
        };
        send_json(socket, FrameType::Rpc, &hello)
            .await
            .map_err(try_again)?;
        let frame = recv_frame(socket, PRE_AUTH_MAX_FRAME)
            .await
            .map_err(refuse)?;
        let answer: Response = serde_json::from_slice(&frame.payload)
            .map_err(|_| refuse("that is not an answer to the hello"))?;
        if frame.kind != FrameType::Rpc || answer.id != 1 {
            return Err(refuse("that is not an answer to the hello"));
        }
        let credentials: Credentials =
            answer
                .result
                .and_then(|r| serde_json::from_value(r).ok())
                .ok_or_else(|| refuse("the answer to the hello has no usable credentials"))?;

        match credentials {
            Credentials::Auth {
                host_id,
                signature,
                info,
            } => {
                let (status, body) = self
                    .rails
                    .post("/internal/nervi/agents/auth", &json!({"host_id": host_id}))
                    .await
                    .map_err(try_again)?;
                match status {
                    200 => {}
                    403 | 404 | 422 => {
                        return Err(refuse(rails_refusal(&body, "this host is not allowed")))
                    }
                    other => return Err(try_again(format!("Rails answered {other}"))),
                }
                let public_key = body["public_key"]
                    .as_str()
                    .ok_or_else(|| try_again("Rails sent no public key"))?;
                verify(public_key, nonce, &signature).map_err(refuse)?;
                Ok((host_id, info))
            }
            Credentials::Enroll {
                code,
                public_key,
                signature,
                info,
            } => {
                verify(&public_key, nonce, &signature).map_err(refuse)?;
                let request = json!({"code": code, "public_key": public_key, "version": info.version, "arch": info.arch, "hostname": info.hostname});
                let (status, body) = self
                    .rails
                    .post("/internal/nervi/agents/enroll", &request)
                    .await
                    .map_err(try_again)?;
                match status {
                    200 => {}
                    403 | 404 | 422 => {
                        return Err(refuse(rails_refusal(&body, "the code was not accepted")))
                    }
                    other => return Err(try_again(format!("Rails answered {other}"))),
                }
                let host_id = body["host_id"]
                    .as_u64()
                    .ok_or_else(|| try_again("Rails sent no host number"))?;
                Ok((host_id, info))
            }
        }
    }

    /// One agent connection, from the WebSocket opening to its end.
    async fn connection(self: Arc<Self>, mut socket: WebSocket) {
        let mut nonce = [0u8; 32];
        if getrandom::fill(&mut nonce).is_err() {
            return;
        }
        let signed_in =
            tokio::time::timeout(SIGN_IN_LIMIT, self.authenticate(&mut socket, &nonce)).await;
        let (host_id, info) = match signed_in {
            Ok(Ok(ok)) => ok,
            Ok(Err(refusal)) => return close(&mut socket, refusal.code, &refusal.reason).await,
            Err(_) => {
                return close(&mut socket, CLOSE_TRY_AGAIN, "the sign-in took too long").await
            }
        };

        let conn = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::channel::<Command>(32);
        let replaced = self.agents.lock().unwrap().insert(
            host_id,
            Agent {
                conn,
                tx,
                streams: info.features.iter().any(|f| f == FEATURE_STREAM_SOCKETS),
                info: info.clone(),
                since: now(),
            },
        );
        if let Some(old) = replaced {
            let _ = old
                .tx
                .send(Command::Close {
                    code: CLOSE_REPLACED,
                    reason: "this host connected again from somewhere else".into(),
                })
                .await;
        }
        let mut why = String::from("the hub could not greet it");
        if send_json(
            &mut socket,
            FrameType::Event,
            &Event {
                event: EVENT_READY.into(),
                data: json!(Ready { host_id }),
            },
        )
        .await
        .is_ok()
        {
            eprintln!(
                "nervi-hub: host {host_id} ({}, {}) connected",
                info.hostname, info.version
            );
            self.notify(
                host_id,
                "online",
                json!({"version": info.version, "arch": info.arch, "hostname": info.hostname}),
            )
            .await;
            why = self.serve(&mut socket, host_id, &mut rx).await;
        }

        let was_current = {
            let mut agents = self.agents.lock().unwrap();
            if agents.get(&host_id).is_some_and(|a| a.conn == conn) {
                agents.remove(&host_id);
                true
            } else {
                false
            }
        };
        if was_current {
            eprintln!("nervi-hub: host {host_id} disconnected: {why}");
            self.notify(host_id, "offline", json!({})).await;
        }
    }

    async fn serve(
        self: &Arc<Self>,
        socket: &mut WebSocket,
        host_id: u64,
        rx: &mut mpsc::Receiver<Command>,
    ) -> String {
        let mut pending: HashMap<u64, oneshot::Sender<Response>> = HashMap::new();
        let mut viewers: HashMap<u32, mpsc::Sender<ToViewer>> = HashMap::new();
        let mut next_id = 2u64;
        let mut ping = tokio::time::interval(PING_EVERY);
        let mut last_heard = Instant::now();
        let mut last_seen_sent: Option<Instant> = None;
        let why: String = loop {
            tokio::select! {
                _ = ping.tick() => {
                    if last_heard.elapsed() > SILENCE_LIMIT {
                        eprintln!("nervi-hub: host {host_id} went silent");
                        break format!("it sent nothing for {} s (the connection or the computer stalled)", SILENCE_LIMIT.as_secs());
                    }
                    if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                        break "the hub could not send it a keep-alive (the connection is gone)".to_string();
                    }
                }
                command = rx.recv() => match command {
                    None => break "the hub is shutting down".to_string(),
                    Some(Command::Close { code, reason }) => {
                        close(socket, code, &reason).await;
                        break format!("the hub closed it: {reason}");
                    }
                    Some(Command::OpenChannel { channel, payload, sink }) => {
                        viewers.insert(channel, sink);
                        let frame = Frame::new(FrameType::Open, channel, payload);
                        if socket.send(Message::Binary(frame.encode().into())).await.is_err() {
                            break "sending a console request failed (the connection is gone)".to_string();
                        }
                    }
                    Some(Command::OpenStream { channel, payload }) => {
                        let frame = Frame::new(FrameType::Open, channel, payload);
                        if socket.send(Message::Binary(frame.encode().into())).await.is_err() {
                            break "sending a console request failed (the connection is gone)".to_string();
                        }
                    }
                    Some(Command::Forward(frame)) => {
                        if frame.kind == FrameType::Close {
                            viewers.remove(&frame.channel);
                        }
                        if socket.send(Message::Binary(frame.encode().into())).await.is_err() {
                            break "sending to it failed (the connection is gone)".to_string();
                        }
                    }
                    Some(Command::Rpc { method, params, reply }) => {
                        let id = next_id;
                        next_id += 1;
                        pending.insert(id, reply);
                        if send_json(socket, FrameType::Rpc, &Request { id, method, params }).await.is_err() {
                            break "sending a request to it failed (the connection is gone)".to_string();
                        }
                    }
                },
                message = socket.recv() => {
                    let message = match message {
                        Some(Ok(message)) => message,
                        Some(Err(e)) => break format!("the connection broke: {e}"),
                        None => break "the connection closed without a goodbye".to_string(),
                    };
                    last_heard = Instant::now();
                    match message {
                        Message::Close(frame) => break match frame {
                            Some(f) => format!("the computer closed the connection (code {}, {:?})", f.code, f.reason.as_str()),
                            None => "the computer closed the connection".to_string(),
                        },
                        Message::Binary(bytes) => {
                            let Ok(frame) = Frame::decode(&bytes) else { break "it sent a frame the hub could not read".to_string() };
                            if frame.channel != CONTROL_CHANNEL {
                                // a console stream: pass it to its viewer
                                match frame.kind {
                                    FrameType::Data => {
                                        let full = viewers
                                            .get(&frame.channel)
                                            .is_some_and(|v| v.try_send(ToViewer::Data(frame.payload)).is_err());
                                        if full {
                                            // a viewer that cannot keep up is let go, not waited for
                                            if let Some(v) = viewers.remove(&frame.channel) {
                                                let _ = v.try_send(ToViewer::Closed("this connection is too slow to follow the console".into()));
                                            }
                                            let close = Frame::new(FrameType::Close, frame.channel, Vec::new());
                                            if socket.send(Message::Binary(close.encode().into())).await.is_err() {
                                                break "closing a slow viewer failed (the connection is gone)".to_string();
                                            }
                                        }
                                    }
                                    FrameType::Close => {
                                        if let Some(v) = viewers.remove(&frame.channel) {
                                            let _ = v.try_send(ToViewer::Closed(String::from_utf8_lossy(&frame.payload).into_owned()));
                                        }
                                    }
                                    _ => {}
                                }
                                continue;
                            }
                            match frame.kind {
                                FrameType::Rpc => {
                                    if let Ok(response) = serde_json::from_slice::<Response>(&frame.payload) {
                                        if let Some(reply) = pending.remove(&response.id) {
                                            let _ = reply.send(response);
                                        }
                                    }
                                }
                                FrameType::Event => {
                                    let Ok(event) = serde_json::from_slice::<Event>(&frame.payload) else { continue };
                                    match event.event.as_str() {
                                        EVENT_HEARTBEAT if last_seen_sent.is_none_or(|t| t.elapsed() >= SEEN_EVERY) => {
                                            last_seen_sent = Some(Instant::now());
                                            let hub = Arc::clone(self);
                                            tokio::spawn(async move { hub.notify(host_id, "seen", json!({})).await });
                                        }
                                        EVENT_FACTS => {
                                            let hub = Arc::clone(self);
                                            tokio::spawn(async move { hub.notify(host_id, "facts", json!({"facts": event.data})).await });
                                        }
                                        EVENT_TELEMETRY => {
                                            let hub = Arc::clone(self);
                                            tokio::spawn(async move { hub.notify(host_id, "telemetry", json!({"sample": event.data})).await });
                                        }
                                        EVENT_WORKLOADS => {
                                            let hub = Arc::clone(self);
                                            tokio::spawn(async move { hub.notify(host_id, "workloads", json!({"workloads": event.data})).await });
                                        }
                                        EVENT_DOCTOR => {
                                            let hub = Arc::clone(self);
                                            tokio::spawn(async move { hub.notify(host_id, "doctor", json!({"checks": event.data})).await });
                                        }
                                        EVENT_DEVICE_STATE => {
                                            let hub = Arc::clone(self);
                                            tokio::spawn(async move { hub.notify(host_id, "device_state", json!({"device_state": event.data})).await });
                                        }
                                        _ => {}
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
        };
        for (_, viewer) in viewers {
            let _ = viewer.try_send(ToViewer::Closed("the computer went offline".into()));
        }
        why
    }
}

/// Why Rails refused an agent: for a revoked host, the exact reason that tells the agent what to do with its data; else Rails' own words.
fn rails_refusal(body: &Value, fallback: &str) -> String {
    if body["revoked"] == true {
        revoked_reason(body["data"] == "delete").to_string()
    } else {
        body["error"].as_str().unwrap_or(fallback).to_string()
    }
}

fn verify(public_key_b64: &str, nonce: &[u8], signature_b64: &str) -> Result<(), &'static str> {
    let key_bytes: [u8; 32] = b64_decode(public_key_b64)
        .and_then(|b| b.try_into().ok())
        .ok_or("the public key is not a valid Ed25519 key")?;
    let key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| "the public key is not a valid Ed25519 key")?;
    let signature = b64_decode(signature_b64)
        .and_then(|b| Signature::from_slice(&b).ok())
        .ok_or("the signature is malformed")?;
    key.verify_strict(&auth_message(nonce), &signature)
        .map_err(|_| "the signature does not match this host's key")
}

async fn send_json(
    socket: &mut WebSocket,
    kind: FrameType,
    body: &impl Serialize,
) -> Result<(), String> {
    let payload = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    socket
        .send(Message::Binary(
            Frame::new(kind, CONTROL_CHANNEL, payload).encode().into(),
        ))
        .await
        .map_err(|e| e.to_string())
}

async fn recv_frame(socket: &mut WebSocket, max: usize) -> Result<Frame, String> {
    loop {
        match socket.recv().await {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => {
                return Err("the connection closed".into())
            }
            Some(Ok(Message::Binary(bytes))) if bytes.len() <= max => {
                return Frame::decode(&bytes).map_err(|e| e.to_string())
            }
            Some(Ok(Message::Binary(_))) => return Err("that message is too big".into()),
            Some(Ok(Message::Text(_))) => {
                return Err("text messages are not part of the protocol".into())
            }
            Some(Ok(_)) => {}
        }
    }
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

const VIEWER_PING: Duration = Duration::from_secs(25);
/// The largest message a browser may send to a console (typing, a VNC client's messages, a resize).
const VIEWER_MAX_MESSAGE: usize = 256 * 1024;
/// Close code the browser is given when a console ends; its reason says why.
pub const CLOSE_CONSOLE_ENDED: u16 = 4000;
/// Close code for a refused ticket.
pub const CLOSE_TICKET_REFUSED: u16 = 4003;
/// Close code for "that computer is not connected".
pub const CLOSE_NOT_CONNECTED: u16 = 4004;

impl Hub {
    /// Opens a stream of kind `payload` on a connected agent: the command channel to it, the channel number, and what the agent sends back.
    /// Err(reason) when the computer is not connected.
    pub async fn open_stream(
        &self,
        host: u64,
        payload: Value,
    ) -> Result<(mpsc::Sender<Command>, u32, mpsc::Receiver<ToViewer>), &'static str> {
        const OFFLINE: &str = "This computer is not connected right now.";
        let tx = self
            .agents
            .lock()
            .unwrap()
            .get(&host)
            .map(|a| a.tx.clone())
            .ok_or(OFFLINE)?;
        let channel = self.next_channel.fetch_add(1, Ordering::Relaxed);
        let (sink, from_agent) = mpsc::channel::<ToViewer>(1024);
        tx.send(Command::OpenChannel {
            channel,
            payload: payload.to_string().into_bytes(),
            sink,
        })
        .await
        .map_err(|_| OFFLINE)?;
        Ok((tx, channel, from_agent))
    }

    /// One browser viewer on a console, from the ticket check to its end.
    async fn viewer(self: Arc<Self>, mut socket: WebSocket, token: String) {
        let at = now();
        let ticket = match ticket::check(&self.secret, &token, at) {
            Ok(ticket) => ticket,
            Err(refused) => return close(&mut socket, CLOSE_TICKET_REFUSED, refused.words()).await,
        };
        let taken = self.used_tickets.lock().unwrap().take(&ticket, at);
        if let Err(refused) = taken {
            return close(&mut socket, CLOSE_TICKET_REFUSED, refused.words()).await;
        }
        let agent = self
            .agents
            .lock()
            .unwrap()
            .get(&ticket.host)
            .map(|a| (a.tx.clone(), a.streams));
        let Some((tx, streams)) = agent else {
            return close(
                &mut socket,
                CLOSE_NOT_CONNECTED,
                "This computer is not connected right now.",
            )
            .await;
        };
        if streams {
            match self.open_own_socket(&tx, &ticket).await {
                Some((channel, agent_socket)) => {
                    return self.relay(socket, agent_socket, channel, &ticket).await
                }
                None if !self.agents.lock().unwrap().contains_key(&ticket.host) => {
                    return close(
                        &mut socket,
                        CLOSE_NOT_CONNECTED,
                        "This computer is not connected right now.",
                    )
                    .await;
                }
                None => {} // it did not come up in time: this console shares the agent's connection, as before
            }
        }
        let channel = self.next_channel.fetch_add(1, Ordering::Relaxed);
        let (sink, mut from_agent) = mpsc::channel::<ToViewer>(1024);
        let open = json!({"kind": ticket.kind, "lab": ticket.lab, "node": ticket.node});
        if tx
            .send(Command::OpenChannel {
                channel,
                payload: open.to_string().into_bytes(),
                sink,
            })
            .await
            .is_err()
        {
            return close(
                &mut socket,
                CLOSE_NOT_CONNECTED,
                "This computer is not connected right now.",
            )
            .await;
        }
        eprintln!(
            "nervi-hub: user {} opened {} {}/{} on host {} (channel {channel})",
            ticket.user, ticket.kind, ticket.lab, ticket.node, ticket.host
        );
        let mut ping = tokio::time::interval(VIEWER_PING);
        loop {
            tokio::select! {
                _ = ping.tick() => {
                    if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                        eprintln!("nervi-hub: viewer on channel {channel} (host {}): the browser connection is gone (keep-alive failed)", ticket.host);
                        break;
                    }
                }
                from = from_agent.recv() => match from {
                    Some(ToViewer::Data(bytes)) => {
                        if socket.send(Message::Binary(bytes.into())).await.is_err() {
                            eprintln!("nervi-hub: viewer on channel {channel} (host {}): the browser connection is gone (a send failed)", ticket.host);
                            break;
                        }
                    }
                    Some(ToViewer::Closed(why)) => {
                        eprintln!("nervi-hub: viewer on channel {channel} (host {}) ended: {why}", ticket.host);
                        close(&mut socket, CLOSE_CONSOLE_ENDED, &why).await;
                        return;
                    }
                    None => {
                        // the sender is gone: the computer's connection ended, or this viewer fell too far behind and was let go
                        let connected = self.agents.lock().unwrap().contains_key(&ticket.host);
                        let why = if connected { "this connection is too slow to follow the console" } else { "the computer went offline" };
                        eprintln!("nervi-hub: viewer on channel {channel} (host {}) ended: {why}", ticket.host);
                        close(&mut socket, CLOSE_CONSOLE_ENDED, why).await;
                        return;
                    }
                },
                message = socket.recv() => {
                    let frame = match message {
                        Some(Ok(Message::Binary(bytes))) => Frame::new(FrameType::Data, channel, bytes.to_vec()),
                        Some(Ok(Message::Text(text))) => match resize_from(&text) {
                            Some(size) => Frame::new(FrameType::Resize, channel, size.to_vec()),
                            None => continue,
                        },
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        other => {
                            let how = match other {
                                Some(Ok(Message::Close(_))) => "the browser closed it",
                                Some(Err(_)) => "the browser connection broke",
                                None => "the browser went away without a goodbye",
                                _ => "the browser sent something the hub does not accept",
                            };
                            eprintln!("nervi-hub: viewer on channel {channel} (host {}) left: {how}", ticket.host);
                            break;
                        }
                    };
                    if tx.send(Command::Forward(frame)).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = tx
            .send(Command::Forward(Frame::new(
                FrameType::Close,
                channel,
                Vec::new(),
            )))
            .await;
    }
}

/// How long the agent has to open its socket for a console before that console goes over the shared connection.
const STREAM_WAIT: Duration = Duration::from_secs(4);
const STREAM_PING: Duration = Duration::from_secs(20);
const STREAM_SILENCE: Duration = Duration::from_secs(60);

fn stream_token() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl Hub {
    /// Asks the agent to open a console on a socket of its own and waits for that socket: the channel number and the agent's socket.
    /// None when it does not come in time (or no token could be made); the request is then cancelled on the agent.
    async fn open_own_socket(
        &self,
        tx: &mpsc::Sender<Command>,
        ticket: &ticket::Ticket,
    ) -> Option<(u32, WebSocket)> {
        let token = stream_token()?;
        let (handed, arrives) = oneshot::channel();
        self.waiting_streams
            .lock()
            .unwrap()
            .insert(token.clone(), handed);
        let channel = self.next_channel.fetch_add(1, Ordering::Relaxed);
        let open =
            json!({"kind": ticket.kind, "lab": ticket.lab, "node": ticket.node, "stream": token});
        let sent = tx
            .send(Command::OpenStream {
                channel,
                payload: open.to_string().into_bytes(),
            })
            .await;
        let mut arrives = arrives;
        let socket = if sent.is_ok() {
            match tokio::time::timeout(STREAM_WAIT, &mut arrives).await {
                Ok(Ok(socket)) => Some(socket),
                _ => None,
            }
        } else {
            None
        };
        self.waiting_streams.lock().unwrap().remove(&token);
        match socket {
            Some(socket) => Some((channel, socket)),
            None => {
                // it may have arrived just as the wait ended
                if let Ok(socket) = arrives.try_recv() {
                    return Some((channel, socket));
                }
                let _ = tx
                    .send(Command::Forward(Frame::new(
                        FrameType::Close,
                        channel,
                        Vec::new(),
                    )))
                    .await;
                None
            }
        }
    }

    /// An agent's socket for one console: handed to the browser's side, which is waiting for it. Refused when nothing is waiting for the
    /// token (never asked for, used already, or too late).
    async fn stream_socket(self: Arc<Self>, mut socket: WebSocket, token: String) {
        let waiting = self.waiting_streams.lock().unwrap().remove(&token);
        match waiting {
            Some(handed) => {
                if let Err(mut socket) = handed.send(socket) {
                    close(&mut socket, CLOSE_REFUSED, "that console was given up").await;
                }
            }
            None => {
                close(
                    &mut socket,
                    CLOSE_REFUSED,
                    "nothing is waiting for that socket",
                )
                .await
            }
        }
    }

    /// One browser viewer and the agent's socket for its console, joined: what one sends the other gets, with nothing else on either
    /// connection to wait for.
    async fn relay(
        &self,
        mut browser: WebSocket,
        mut agent: WebSocket,
        channel: u32,
        ticket: &ticket::Ticket,
    ) {
        eprintln!(
            "nervi-hub: user {} opened {} {}/{} on host {} (channel {channel}, own socket)",
            ticket.user, ticket.kind, ticket.lab, ticket.node, ticket.host
        );
        let mut browser_ping = tokio::time::interval(VIEWER_PING);
        let mut agent_ping = tokio::time::interval(STREAM_PING);
        let mut agent_heard = Instant::now();
        let ended: Option<String> = loop {
            tokio::select! {
                _ = browser_ping.tick() => {
                    if browser.send(Message::Ping(Bytes::new())).await.is_err() {
                        break None;
                    }
                }
                _ = agent_ping.tick() => {
                    if agent_heard.elapsed() > STREAM_SILENCE {
                        break Some("the connection to the computer stalled".into());
                    }
                    if agent.send(Message::Ping(Bytes::new())).await.is_err() {
                        break Some("the connection to the computer was lost".into());
                    }
                }
                message = browser.recv() => {
                    let frame = match message {
                        Some(Ok(Message::Binary(bytes))) => Frame::new(FrameType::Data, channel, bytes.to_vec()),
                        Some(Ok(Message::Text(text))) => match resize_from(&text) {
                            Some(size) => Frame::new(FrameType::Resize, channel, size.to_vec()),
                            None => continue,
                        },
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        _ => break None, // the browser left
                    };
                    if agent.send(Message::Binary(frame.encode().into())).await.is_err() {
                        break Some("the connection to the computer was lost".into());
                    }
                }
                message = agent.recv() => {
                    agent_heard = Instant::now();
                    match message {
                        Some(Ok(Message::Binary(bytes))) => {
                            let Ok(frame) = Frame::decode(&bytes) else { break Some("the computer sent something the hub could not read".into()) };
                            match frame.kind {
                                FrameType::Data => {
                                    if browser.send(Message::Binary(frame.payload.into())).await.is_err() {
                                        break None;
                                    }
                                }
                                FrameType::Close => break Some(String::from_utf8_lossy(&frame.payload).into_owned()),
                                _ => {}
                            }
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            break Some("the connection to the computer was lost".into());
                        }
                        Some(Ok(_)) => {}
                    }
                }
            }
        };
        match ended {
            Some(why) => {
                eprintln!(
                    "nervi-hub: console {channel} (host {}) ended: {why}",
                    ticket.host
                );
                close(&mut browser, CLOSE_CONSOLE_ENDED, &why).await;
                let _ = agent.send(Message::Close(None)).await;
            }
            None => {
                // the browser left (or could not be written to): tell the computer, so the machine's console lets go of it
                let goodbye = Frame::new(FrameType::Close, channel, Vec::new());
                let _ = agent.send(Message::Binary(goodbye.encode().into())).await;
                let _ = agent.send(Message::Close(None)).await;
            }
        }
    }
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

#[derive(serde::Deserialize)]
struct TicketQuery {
    ticket: String,
}

async fn console_handler(
    State(hub): State<Arc<Hub>>,
    axum::extract::Query(query): axum::extract::Query<TicketQuery>,
    upgrade: WebSocketUpgrade,
) -> HttpResponse {
    upgrade
        .max_message_size(VIEWER_MAX_MESSAGE)
        .on_upgrade(move |socket| hub.viewer(socket, query.ticket))
}

#[derive(serde::Deserialize)]
struct AgentQuery {
    /// Present when the agent is opening the socket of one console (see `Hub::open_own_socket`) and not signing in.
    stream: Option<String>,
}

async fn ws_handler(
    State(hub): State<Arc<Hub>>,
    axum::extract::Query(query): axum::extract::Query<AgentQuery>,
    upgrade: WebSocketUpgrade,
) -> HttpResponse {
    let upgrade = upgrade.max_message_size(MAX_PAYLOAD + 8);
    match query.stream {
        Some(token) => upgrade.on_upgrade(move |socket| hub.stream_socket(socket, token)),
        None => upgrade.on_upgrade(move |socket| hub.connection(socket)),
    }
}

/// The endpoint agents dial (nginx forwards `/nervi/ws` to it).
pub fn ws_router(hub: Arc<Hub>) -> Router {
    Router::new()
        .route("/nervi/ws", get(ws_handler))
        .route("/nervi/console", get(console_handler))
        .with_state(hub)
}

#[cfg(test)]
mod rpc_limit_tests {
    use super::*;

    #[test]
    fn a_job_that_waits_in_the_agents_queue_gets_longer_than_a_question() {
        for method in [
            "vm_power",
            "vm_apply",
            "vm_wipe",
            "vm_delete",
            "ct_power",
            "ct_apply",
            "ct_gc",
            "cisco_power",
            "cisco_apply",
            "devconfig_read",
            "devconfig_write",
            "mgmt_exec",
            "net_mgmt",
            "ping_matrix",
        ] {
            assert_eq!(rpc_limit(method), LONG_RPC_LIMIT, "{method}");
        }
        assert_eq!(rpc_limit("ct_provision"), PROVISION_RPC_LIMIT);
        for method in [
            "vm_list",
            "ct_list",
            "cisco_list",
            "ping",
            "doctor",
            "net_list",
            "rtc_answer",
        ] {
            assert_eq!(rpc_limit(method), RPC_LIMIT, "{method}");
        }
    }
}
