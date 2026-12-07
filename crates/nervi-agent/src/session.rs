//! The agent's tunnel to the hub: one outbound WebSocket. The agent dials out, so it works behind a home router. It answers the hub's
//! challenge by signing a nonce, then sends heartbeats and answers the few requests the protocol defines. If the connection drops, it
//! reconnects with a growing pause; running labs do not depend on it.

use crate::identity::{new_key, Identity};
use crate::images;
use crate::streams::{self, Routes};
use crate::sysinfo::{self, Sampler};
use crate::workloads::Collector;
use crate::{doctor, hostname, VERSION};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use nervi_proto::rpc::*;
use nervi_proto::{Frame, FrameType, CONTROL_CHANNEL};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async_with_config, MaybeTlsStream, WebSocketStream};

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// The close code the hub uses to say "you are not allowed in" (revoked host, wrong or used-up code). Retrying cannot help.
pub const CLOSE_REFUSED: u16 = 4001;

const HEARTBEAT_EVERY: Duration = Duration::from_secs(15);
/// The hub pings every 20 s; nothing at all for this long means the path is dead.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(20);
const STREAM_CONNECT_LIMIT: Duration = Duration::from_secs(3);
const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub enum SessionError {
    /// The hub said no, with a reason. Do not retry.
    Refused(String),
    /// The connection failed or dropped. Retry.
    Failed(String),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(why) => write!(f, "refused by the hub: {why}"),
            Self::Failed(why) => write!(f, "{why}"),
        }
    }
}

fn failed(e: impl std::fmt::Display) -> SessionError {
    SessionError::Failed(e.to_string())
}

/// `wss://` always; plain `ws://` only to this machine (for development), because nothing secret must cross the internet unencrypted.
/// `insecure` (TEMPORARY, `--insecure`) lifts that for testing on a local network.
pub fn check_url(url: &str, insecure: bool) -> Result<(), String> {
    if url.starts_with("wss://") {
        return Ok(());
    }
    if insecure && url.starts_with("ws://") {
        return Ok(());
    }
    let rest = url
        .strip_prefix("ws://")
        .ok_or("the hub address must start with wss://")?;
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    if matches!(host, "localhost" | "127.0.0.1" | "::1") {
        Ok(())
    } else {
        Err("plain ws:// is only allowed to this machine; use wss://".into())
    }
}

fn info() -> AgentInfo {
    AgentInfo {
        version: VERSION.into(),
        arch: std::env::consts::ARCH.into(),
        hostname: hostname(),
        features: vec![FEATURE_STREAM_SOCKETS.into()],
    }
}

async fn connect(url: &str, insecure: bool) -> Result<Ws, SessionError> {
    check_url(url, insecure).map_err(SessionError::Refused)?;
    // TCP_NODELAY (the `true`): a keystroke or a screen update goes out at once, not after the previous packet is acknowledged
    let (ws, _) = tokio::time::timeout(HANDSHAKE_LIMIT, connect_async_with_config(url, None, true))
        .await
        .map_err(|_| failed("timed out connecting to the hub"))?
        .map_err(failed)?;
    Ok(ws)
}

/// The socket of one console (`streams.rs`): the hub already knows this agent, because the address carries a token that only came over
/// the signed-in connection, so there is no sign-in here. A short time to connect: if it is not up in a few seconds the hub has moved on.
pub async fn connect_stream(url: &str, insecure: bool) -> Result<Ws, SessionError> {
    check_url(url, insecure).map_err(SessionError::Refused)?;
    let (ws, _) = tokio::time::timeout(
        STREAM_CONNECT_LIMIT,
        connect_async_with_config(url, None, true),
    )
    .await
    .map_err(|_| failed("timed out connecting to the hub"))?
    .map_err(failed)?;
    Ok(ws)
}

async fn send(
    ws: &mut Ws,
    kind: FrameType,
    body: &impl serde::Serialize,
) -> Result<(), SessionError> {
    let payload = serde_json::to_vec(body).map_err(failed)?;
    ws.send(Message::Binary(
        Frame::new(kind, CONTROL_CHANNEL, payload).encode().into(),
    ))
    .await
    .map_err(failed)
}

/// A close from the hub as the error it means.
fn closed(frame: Option<CloseFrame>) -> SessionError {
    match frame {
        Some(f) if u16::from(f.code) == CLOSE_REFUSED => {
            SessionError::Refused(f.reason.to_string())
        }
        Some(f) if !f.reason.is_empty() => {
            SessionError::Failed(format!("the hub closed the connection: {}", f.reason))
        }
        _ => SessionError::Failed("the hub closed the connection".into()),
    }
}

/// The next control frame from the hub (pings and other WebSocket traffic are skipped).
async fn next_frame(ws: &mut Ws) -> Result<Frame, SessionError> {
    loop {
        match ws.next().await {
            None => return Err(failed("the connection closed")),
            Some(Err(e)) => return Err(failed(e)),
            Some(Ok(Message::Close(frame))) => return Err(closed(frame)),
            Some(Ok(Message::Binary(bytes))) => return Frame::decode(&bytes).map_err(failed),
            Some(Ok(_)) => {}
        }
    }
}

/// Answers the hub's challenge with `credentials` (given the signature) and waits for "ready".
async fn handshake(
    ws: &mut Ws,
    key: &SigningKey,
    credentials: impl FnOnce(String) -> Credentials,
) -> Result<Ready, SessionError> {
    tokio::time::timeout(HANDSHAKE_LIMIT, async {
        let frame = next_frame(ws).await?;
        let request: Request = serde_json::from_slice(&frame.payload).map_err(failed)?;
        if frame.kind != FrameType::Rpc || request.method != METHOD_HELLO {
            return Err(failed("the hub did not start with a hello"));
        }
        let hello: Hello = serde_json::from_value(request.params).map_err(failed)?;
        let nonce =
            b64_decode(&hello.nonce).ok_or_else(|| failed("the hub's nonce is not base64"))?;
        let signature = b64_encode(&key.sign(&auth_message(&nonce)).to_bytes());
        let answer = Response::ok(
            request.id,
            serde_json::to_value(credentials(signature)).map_err(failed)?,
        );
        send(ws, FrameType::Rpc, &answer).await?;

        let frame = next_frame(ws).await?;
        let event: Event = serde_json::from_slice(&frame.payload).map_err(failed)?;
        if frame.kind != FrameType::Event || event.event != EVENT_READY {
            return Err(failed("the hub did not say ready"));
        }
        serde_json::from_value(event.data).map_err(failed)
    })
    .await
    .map_err(|_| failed("the hub did not finish the sign-in in time"))?
}

/// Makes a key pair, registers its public half with the hub using the one-time `code`, and saves the identity in `state_dir`.
pub async fn enroll(
    hub_url: &str,
    code: &str,
    state_dir: &Path,
    insecure: bool,
) -> Result<Identity, SessionError> {
    let (secret_key, public_key) = new_key().map_err(failed)?;
    let identity = Identity {
        hub_url: hub_url.into(),
        host_id: 0,
        secret_key,
        insecure,
    };
    let key = identity.signing_key().map_err(failed)?;
    let mut ws = connect(hub_url, insecure).await?;
    let code = code.trim().to_string();
    let ready = handshake(&mut ws, &key, |signature| Credentials::Enroll {
        code,
        public_key,
        signature,
        info: info(),
    })
    .await?;
    let _ = ws.close(None).await;
    let identity = Identity {
        host_id: ready.host_id,
        ..identity
    };
    identity.save(state_dir).map_err(failed)?;
    Ok(identity)
}

/// Stays connected for good: reconnects with a growing pause. Returns only when the hub refuses this host (revoked).
pub async fn run(identity: &Identity) -> String {
    let mut pause = BACKOFF_START;
    loop {
        let mut was_ready = false;
        match session(identity, &mut was_ready).await {
            Err(SessionError::Refused(why)) => return why,
            Err(SessionError::Failed(why)) => eprintln!("nervi-agent: disconnected: {why}"),
            Ok(()) => {}
        }
        if was_ready {
            pause = BACKOFF_START;
        }
        // up to a quarter more, so a restarted hub is not hit by every agent at once
        let jitter = Duration::from_millis(
            u64::from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.subsec_millis()),
            ) % (pause.as_millis() as u64 / 4 + 1),
        );
        eprintln!(
            "nervi-agent: reconnecting in {:.1}s",
            (pause + jitter).as_secs_f32()
        );
        tokio::time::sleep(pause + jitter).await;
        pause = (pause * 2).min(BACKOFF_MAX);
    }
}

/// One connection, from dialling to its end. `was_ready` tells the caller whether signing in succeeded before it ended.
pub async fn session(identity: &Identity, was_ready: &mut bool) -> Result<(), SessionError> {
    let key = identity.signing_key().map_err(SessionError::Refused)?;
    let mut ws = connect(&identity.hub_url, identity.insecure).await?;
    let host_id = identity.host_id;
    handshake(&mut ws, &key, |signature| Credentials::Auth {
        host_id,
        signature,
        info: info(),
    })
    .await?;
    *was_ready = true;
    eprintln!("nervi-agent: connected to the hub as host {host_id}");
    crate::update::confirm_connected();
    serve(&mut ws, identity.insecure, &identity.hub_url).await
}

/// A frame for the hub's control channel, ready to write.
fn control_message(kind: FrameType, body: &impl serde::Serialize) -> Result<Message, SessionError> {
    let payload = serde_json::to_vec(body).map_err(failed)?;
    Ok(Message::Binary(
        Frame::new(kind, CONTROL_CHANNEL, payload).encode().into(),
    ))
}

/// What a console is asked to do, in the order the hub asked it. The receiving loop never waits for a console: a console that is stuck
/// must not stop the agent from hearing the hub, answering requests or sending its heartbeat.
pub enum ConsoleJob {
    Open(u32, Vec<u8>),
    Data(u32, Vec<u8>),
    Resize(u32, Vec<u8>),
    Close(u32),
}

/// Three jobs run side by side, so none can hold up another:
///   the writer    owns the sending half of the connection; heartbeats, readings and answers always go before console output;
///   the ticker    the heartbeat, the telemetry and the machine list, on their own clock;
///   the reader    (this function) the hub's frames: requests are answered in tasks of their own, console frames are passed on.
/// If any of them ends, so does the connection (the error says why).
async fn serve(ws: &mut Ws, insecure: bool, hub_url: &str) -> Result<(), SessionError> {
    let checks = tokio::task::spawn_blocking(doctor::run_checks)
        .await
        .map_err(failed)?;
    send(
        ws,
        FrameType::Event,
        &Event {
            event: EVENT_DOCTOR.into(),
            data: serde_json::to_value(&checks).map_err(failed)?,
        },
    )
    .await?;
    // what the machine is, once
    let facts = sysinfo::read_facts(hostname());
    send(
        ws,
        FrameType::Event,
        &Event {
            event: EVENT_FACTS.into(),
            data: serde_json::to_value(&facts).map_err(failed)?,
        },
    )
    .await?;

    let (mut sink, mut stream) = ws.split();
    // what must not wait (heartbeats, readings, answers), and what may (console output)
    let (control_tx, mut control_rx) = tokio::sync::mpsc::channel::<Message>(256);
    let (console_tx, mut console_rx) = tokio::sync::mpsc::channel::<Frame>(256);
    let heard = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let started = Instant::now();

    let writer = async {
        loop {
            let message = tokio::select! {
                biased;
                Some(message) = control_rx.recv() => message,
                Some(frame) = console_rx.recv() => Message::Binary(frame.encode().into()),
                else => return Ok::<(), SessionError>(()),
            };
            sink.send(message).await.map_err(failed)?;
        }
    };

    // what the machine is doing, every 15 s (the first reading is the baseline the rates are measured from). The machines are read by
    // commands that may take a few seconds, so that happens off to the side: the result arrives on a channel, and a new round only
    // starts when the last one is done.
    let ticker = {
        let control_tx = control_tx.clone();
        let heard = heard.clone();
        async move {
            let mut sampler = Sampler::new();
            let collector = std::sync::Arc::new(std::sync::Mutex::new(Collector::new()));
            let busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (found_tx, mut found_rx) =
                tokio::sync::mpsc::channel::<nervi_proto::rpc::Workloads>(1);
            let start_reading = {
                let (collector, busy, found_tx) =
                    (collector.clone(), busy.clone(), found_tx.clone());
                move || {
                    if busy.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        return;
                    }
                    let (collector, busy, found_tx) =
                        (collector.clone(), busy.clone(), found_tx.clone());
                    tokio::task::spawn_blocking(move || {
                        let found = collector.lock().map(|mut c| {
                            let mut found = c.collect();
                            // said on the machine's page until the owner has run it once
                            if let Some(note) = crate::disk_helper::needs_setup() {
                                found.notes.insert(0, note);
                            }
                            found
                        });
                        busy.store(false, std::sync::atomic::Ordering::SeqCst);
                        if let Ok(found) = found {
                            let _ = found_tx.blocking_send(found);
                        }
                    });
                }
            };
            start_reading();
            let mut heartbeat = tokio::time::interval_at(
                tokio::time::Instant::now() + HEARTBEAT_EVERY,
                HEARTBEAT_EVERY,
            );
            let push = |message: Result<Message, SessionError>| {
                let control_tx = control_tx.clone();
                async move {
                    control_tx
                        .send(message?)
                        .await
                        .map_err(|_| failed("the sending side ended"))
                }
            };
            loop {
                tokio::select! {
                    _ = heartbeat.tick() => {
                        // nothing at all from the hub for this long means the path is dead
                        let quiet = started.elapsed().as_secs().saturating_sub(heard.load(std::sync::atomic::Ordering::Relaxed));
                        if quiet > SILENCE_LIMIT.as_secs() {
                            return Err::<(), SessionError>(failed("the hub has been silent too long"));
                        }
                        push(control_message(FrameType::Event, &Event { event: EVENT_HEARTBEAT.into(), data: serde_json::Value::Null })).await?;
                        start_reading();
                        if let Some(sample) = sampler.sample() {
                            push(control_message(FrameType::Event, &Event { event: EVENT_TELEMETRY.into(), data: serde_json::to_value(&sample).map_err(failed)? })).await?;
                        }
                    }
                    Some(found) = found_rx.recv() => {
                        push(control_message(FrameType::Event, &Event { event: EVENT_WORKLOADS.into(), data: serde_json::to_value(&found).map_err(failed)? })).await?;
                    }
                }
            }
        }
    };

    // consoles: their frames for the hub go out over `console_tx`; what the hub asks of them is done in order (`consoles`)
    let routes = Routes::default();
    let (job_tx, console_jobs) = consoles_with(
        crate::vm::Paths::from_env().run,
        console_tx,
        crate::direct::get(),
        routes.clone(),
    );
    let _detach = crate::direct::get().map(|d| {
        d.attach(job_tx.clone());
        Detach(d)
    });
    let console_jobs = async move {
        console_jobs.await;
        Ok::<(), SessionError>(())
    };

    let reader = {
        let heard = heard.clone();
        let hub_url = hub_url.to_string();
        async move {
            // the consoles that have a socket of their own; dropping this (the session ends) ends them
            let mut sockets = tokio::task::JoinSet::new();
            loop {
                let message = stream.next().await;
                heard.store(
                    started.elapsed().as_secs(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                match message {
                    None => return Err::<(), SessionError>(failed("the connection closed")),
                    Some(Err(e)) => return Err(failed(e)),
                    Some(Ok(Message::Close(frame))) => return Err(closed(frame)),
                    Some(Ok(Message::Binary(bytes))) => {
                        let frame = Frame::decode(&bytes).map_err(failed)?;
                        if frame.channel != CONTROL_CHANNEL {
                            let job = match frame.kind {
                                FrameType::Open => match streams::token(&frame.payload) {
                                    Some(token) => {
                                        while sockets.try_join_next().is_some() {}
                                        sockets.spawn(streams::run(
                                            hub_url.clone(),
                                            insecure,
                                            token,
                                            frame.channel,
                                            frame.payload,
                                            routes.clone(),
                                            job_tx.clone(),
                                        ));
                                        None
                                    }
                                    None => Some(ConsoleJob::Open(frame.channel, frame.payload)),
                                },
                                FrameType::Data => {
                                    Some(ConsoleJob::Data(frame.channel, frame.payload))
                                }
                                FrameType::Resize => {
                                    Some(ConsoleJob::Resize(frame.channel, frame.payload))
                                }
                                FrameType::Close => Some(ConsoleJob::Close(frame.channel)),
                                _ => None,
                            };
                            // a console that cannot take more (4096 waiting) loses this one; the agent goes on
                            if let Some(job) = job {
                                let _ = job_tx.try_send(job);
                            }
                        } else if frame.kind == FrameType::Rpc {
                            if let Ok(request) = serde_json::from_slice::<Request>(&frame.payload) {
                                let control_tx = control_tx.clone();
                                tokio::spawn(async move {
                                    let method = request.method.clone();
                                    let params = request.params.clone();
                                    let answer = handle(request, insecure).await;
                                    // After a power action succeeds, push the new device state to the hub.
                                    // A start (action=="on") pushes "booting" and spawns a watcher; all other actions push the final state.
                                    if answer.error.is_none() && (method == "vm_power" || method == "ct_power") {
                                        let action = params.get("action").and_then(|v| v.as_str()).unwrap_or("");
                                        if let (Some(lab), Some(node)) = (
                                            params.get("lab").and_then(|v| v.as_str()),
                                            params.get("node").and_then(|v| v.as_str()),
                                        ) {
                                            if action == "on" {
                                                // Emit "booting" immediately; the watcher will push "ready" when the login prompt appears.
                                                let evt = Event {
                                                    event: EVENT_DEVICE_STATE.into(),
                                                    data: serde_json::json!({"lab": lab, "node": node, "state": "booting"}),
                                                };
                                                if let Ok(msg) = control_message(FrameType::Event, &evt) {
                                                    let _ = control_tx.send(msg).await;
                                                }
                                                let is_vm = method == "vm_power";
                                                let paths = crate::vm::Paths::from_env();
                                                let node_dir = paths.node_dir(lab, node);
                                                crate::bootwatch::spawn(control_tx.clone(), lab.to_string(), node.to_string(), is_vm, node_dir);
                                            } else if let Some(state) = answer.result.as_ref().and_then(|r| r["state"].as_str()) {
                                                let evt = Event {
                                                    event: EVENT_DEVICE_STATE.into(),
                                                    data: serde_json::json!({"lab": lab, "node": node, "state": state}),
                                                };
                                                if let Ok(msg) = control_message(FrameType::Event, &evt) {
                                                    let _ = control_tx.send(msg).await;
                                                }
                                            }
                                        }
                                    }
                                    if let Ok(message) = control_message(FrameType::Rpc, &answer) {
                                        let _ = control_tx.send(message).await;
                                    }
                                });
                            }
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    };

    tokio::select! {
        done = writer => done,
        done = ticker => done,
        done = reader => done,
        done = console_jobs => done,
    }
}

/// The consoles of one hub session: where requests for them go, and the task that does them in order (it never ends by itself). Their
/// frames go to `to_hub`, except those of direct viewers (`direct.rs`), which are channels of the same consoles: those are taken out on the
/// way and handed to `direct`.
pub fn consoles(
    run_dir: std::path::PathBuf,
    to_hub: tokio::sync::mpsc::Sender<Frame>,
    direct: Option<std::sync::Arc<crate::direct::Direct>>,
) -> (
    tokio::sync::mpsc::Sender<ConsoleJob>,
    impl std::future::Future<Output = ()>,
) {
    consoles_with(run_dir, to_hub, direct, Routes::default())
}

/// [`consoles`], where the frames of the consoles in `routes` (those with a socket of their own) go to that socket instead of `to_hub`.
pub fn consoles_with(
    run_dir: std::path::PathBuf,
    to_hub: tokio::sync::mpsc::Sender<Frame>,
    direct: Option<std::sync::Arc<crate::direct::Direct>>,
    routes: Routes,
) -> (
    tokio::sync::mpsc::Sender<ConsoleJob>,
    impl std::future::Future<Output = ()>,
) {
    let (job_tx, mut job_rx) = tokio::sync::mpsc::channel::<ConsoleJob>(4096);
    let (frames_tx, mut frames_rx) = tokio::sync::mpsc::channel::<Frame>(256);
    let sorting = async move {
        while let Some(frame) = frames_rx.recv().await {
            if crate::direct::owns(frame.channel) {
                if let Some(direct) = &direct {
                    direct.deliver(frame);
                }
            } else if let Err(frame) = routes.deliver(frame).await {
                if to_hub.send(frame).await.is_err() {
                    break;
                }
            }
        }
    };
    let jobs = async move {
        let consoles = crate::console::Consoles::new(run_dir, frames_tx);
        while let Some(job) = job_rx.recv().await {
            match job {
                ConsoleJob::Open(channel, payload) => consoles.open(channel, &payload).await,
                ConsoleJob::Data(channel, bytes) => consoles.data(channel, bytes).await,
                ConsoleJob::Resize(channel, payload) => consoles.resize(channel, &payload).await,
                ConsoleJob::Close(channel) => consoles.close(channel).await,
            }
        }
    };
    let both = async move {
        tokio::join!(sorting, jobs);
        std::future::pending::<()>().await
    };
    (job_tx, both)
}

/// Ends the direct viewers when the session (and its consoles) ends.
struct Detach(std::sync::Arc<crate::direct::Direct>);

impl Drop for Detach {
    fn drop(&mut self) {
        self.0.detach();
    }
}

/// The requests the agent answers. There is no "run this command": a method not listed here is refused.
async fn handle(request: Request, insecure: bool) -> Response {
    if request.method.starts_with("image") {
        if let Some(answer) = images::handle(&request.method, &request.params, insecure).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method == "net_trace" {
        if let Some(answer) = crate::trace::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("net_") || request.method == "mgmt_test" {
        if let Some(answer) = crate::mgmtnet::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("net_") || request.method == "ping_matrix" {
        if let Some(answer) = crate::net::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if let Some(answer) = crate::slice::handle(&request.method, &request.params).await {
        return match answer {
            Ok(result) => Response::ok(request.id, result),
            Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
        };
    }
    if request.method.starts_with("ct_") {
        if let Some(answer) = crate::ct::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("agent_") {
        if let Some(answer) =
            crate::update::handle(&request.method, &request.params, insecure).await
        {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("install_") {
        if let Some(answer) = crate::install::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("cisco_") {
        if let Some(answer) = crate::cisco::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("devconfig_") {
        if let Some(answer) = crate::devconfig::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method == "mgmt_exec" {
        if let Some(answer) = crate::mgmt::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("configdisk_") {
        if let Some(answer) = crate::config_disk::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("configiso_") {
        if let Some(answer) = crate::config_iso::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("vpc_") {
        if let Some(answer) = crate::vpc::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("vm_") {
        if let Some(answer) = crate::vm::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    if request.method.starts_with("guest_") {
        if let Some(answer) = crate::guestchan::handle(&request.method, &request.params).await {
            return match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            };
        }
    }
    match request.method.as_str() {
        METHOD_PING => Response::ok(request.id, serde_json::json!({"pong": true})),
        "direct_setup" => match (crate::direct::get(), crate::update::state_dir()) {
            (Some(direct), Some(dir)) => {
                match direct.setup(&request.params, &dir, crate::direct::unix_now()) {
                    Ok(result) => Response::ok(request.id, result),
                    Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
                }
            }
            _ => Response::ok(request.id, serde_json::json!({"listening": false})),
        },
        "direct_request" | "direct_install" | "direct_disable" => {
            let (Some(direct), Some(dir)) = (crate::direct::get(), crate::update::state_dir())
            else {
                return Response::err(
                    request.id,
                    ERR_BAD_REQUEST,
                    "direct consoles are not available in this agent".to_string(),
                );
            };
            let answer = match request.method.as_str() {
                "direct_request" => direct.request(&request.params, &dir),
                "direct_install" => direct.install(&request.params, &dir).await,
                _ => direct.disable(&dir),
            };
            match answer {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            }
        }
        "rtc_answer" => match crate::rtc::answer(&request.params).await {
            Ok(result) => Response::ok(request.id, result),
            Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
        },
        "direct_kick" => match crate::direct::get() {
            Some(direct) => match direct.kick(&request.params) {
                Ok(result) => Response::ok(request.id, result),
                Err(why) => Response::err(request.id, ERR_BAD_REQUEST, why),
            },
            None => Response::ok(request.id, serde_json::json!({"ended": 0})),
        },
        METHOD_DOCTOR => match tokio::task::spawn_blocking(doctor::run_checks).await {
            Ok(checks) => {
                Response::ok(request.id, serde_json::to_value(checks).unwrap_or_default())
            }
            Err(e) => Response::err(request.id, -32603, e.to_string()),
        },
        other => Response::err(
            request.id,
            ERR_UNKNOWN_METHOD,
            format!("unknown method {other}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_wss_or_loopback_ws_is_allowed() {
        assert!(check_url("wss://lab.example.org/nervi/ws", false).is_ok());
        assert!(check_url("ws://127.0.0.1:7421/nervi/ws", false).is_ok());
        assert!(check_url("ws://localhost/nervi/ws", false).is_ok());
        assert!(check_url("ws://[::1]:7421/", false).is_ok());
        assert!(check_url("ws://example.com/nervi/ws", false).is_err());
        assert!(check_url("ws://127.0.0.1.evil.test/", false).is_err());
        assert!(check_url("https://example.com/", false).is_err());
    }

    #[test]
    fn insecure_allows_plain_ws_to_any_host_but_nothing_else() {
        assert!(check_url("ws://192.168.64.2:8080/nervi/ws", true).is_ok());
        assert!(check_url("https://192.168.64.2/", true).is_err());
        assert!(check_url("http://192.168.64.2/", true).is_err());
    }

    #[tokio::test]
    async fn unknown_methods_are_refused() {
        let answer = handle(
            Request {
                id: 4,
                method: "run".into(),
                params: serde_json::json!({"cmd": "id"}),
            },
            false,
        )
        .await;
        assert_eq!(answer.error.unwrap().code, ERR_UNKNOWN_METHOD);
        assert_eq!(
            handle(
                Request {
                    id: 5,
                    method: "ping".into(),
                    params: serde_json::Value::Null
                },
                false
            )
            .await
            .result
            .unwrap()["pong"],
            true
        );
    }
}
