//! Direct consoles (docs/nervi/DIRECT_CONNECT.md): a browser on the same network opens `wss://<name>:<port>/nervi/console` with a ticket
//! Rails signed, and the console's bytes go between the two without passing through the site. Off unless the computer's owner switches it
//! on (the site then gets this computer a name and a certificate: `direct_request`, `direct_install`) or starts the agent with `--direct`;
//! the hub's path stays, and is what the page falls back to.
//!
//! The key, the certificate and where to listen are kept in `<state dir>/direct/`, so the listener comes back when the agent restarts. The
//! key is made here and never leaves the computer: the site gets a certificate request.
//!
//! A direct viewer is one more channel of the hub session's `Consoles` (numbers from `CHANNEL_BASE` up, which the hub never uses), so it
//! shares the one serial connection, the scrollback, the rate limit and the typing with the viewers that come through the hub. Its frames
//! are taken out of what goes to the hub and handed to it here. While the agent is not connected to the hub there are no consoles, and a
//! direct viewer is told so.

pub mod ticket;

use crate::session::ConsoleJob;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing;
use axum::Router;
use bytes::Bytes;
use ed25519_dalek::{Signature, VerifyingKey};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use nervi_proto::rpc::b64_decode;
use nervi_proto::{Frame, FrameType};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use tokio_rustls::TlsAcceptor;

pub use ticket::{Clock, Keyring, Ticket};

/// Channel numbers of direct viewers start here; the hub counts up from 1.
pub const CHANNEL_BASE: u32 = 0x8000_0000;
/// The subprotocol the page asks for and the agent answers with. The ticket travels as a second one (`ticket.<ticket>`), never in the URL,
/// so it is in no access log.
pub const PROTOCOL: &str = "nervi.v1";
const TICKET_PREFIX: &str = "ticket.";
/// What the site's key list says it is, so no other signed text (a release manifest) can be taken for one.
const KEYS_PURPOSE: &str = "nervi-console-keys";
/// Connections at once (TLS handshakes included); more wait.
const MAX_CONNECTIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest message a browser may send (as on the hub).
const MAX_MESSAGE: usize = 256 * 1024;
/// Frames waiting for one viewer; a viewer further behind than this is let go (as on the hub).
const VIEWER_QUEUE: usize = 1024;
const PING_EVERY: Duration = Duration::from_secs(25);

/// Close codes, the hub's: the console ended (the reason says why), the computer is not connected.
pub const CLOSE_CONSOLE_ENDED: u16 = 4000;
pub const CLOSE_NOT_CONNECTED: u16 = 4004;

const NOT_CONNECTED: &str = "This computer is not connected to the site right now.";

struct Viewer {
    tx: mpsc::Sender<Frame>,
    user: u64,
    lab: String,
}

/// Where the listener is, and the certificate it serves (replaced in place when it is renewed: the next connection uses the new one).
struct Listening {
    name: String,
    address: IpAddr,
    port: u16,
    tls: TlsCell,
    task: tokio::task::AbortHandle,
}

/// The TLS settings a listener serves, read at every connection.
pub type TlsCell = Arc<RwLock<Arc<rustls::ServerConfig>>>;

#[derive(Serialize, Deserialize)]
struct Saved {
    name: String,
    address: IpAddr,
    port: u16,
}

pub struct Direct {
    host: u64,
    /// None while no listener runs
    listening: Mutex<Option<Listening>>,
    keys: RwLock<Keyring>,
    clock: RwLock<Clock>,
    used: Mutex<ticket::Used>,
    /// where the current hub session's consoles take their requests; None while the agent is not connected
    link: Mutex<Option<mpsc::Sender<ConsoleJob>>>,
    viewers: Mutex<HashMap<u32, Viewer>>,
    next: AtomicU32,
}

static DIRECT: OnceLock<Arc<Direct>> = OnceLock::new();

/// The direct consoles' state (a running agent has one, whether or not it listens).
pub fn get() -> Option<Arc<Direct>> {
    DIRECT.get().cloned()
}

pub fn owns(channel: u32) -> bool {
    channel >= CHANNEL_BASE
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyList {
    purpose: String,
    keys: HashMap<String, String>,
}

/// The port a listener takes when the site does not say.
pub const DEFAULT_PORT: u16 = 7443;
const KEY_FILE: &str = "key.pem";
const CERT_FILE: &str = "cert.pem";
const SAVED_FILE: &str = "direct.json";

fn folder(state_dir: &Path) -> PathBuf {
    state_dir.join("direct")
}

/// The address this computer uses on its network: the one its packets to the internet leave from (nothing is sent to find it).
pub fn lan_address() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:53").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

/// A DNS name the site may give this computer: lowercase letters, digits, `-` and dots, at least two labels.
fn valid_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

impl Direct {
    pub fn new(host: u64) -> Arc<Self> {
        Arc::new(Direct {
            host,
            listening: Mutex::new(None),
            keys: RwLock::new(Keyring::default()),
            clock: RwLock::new(Clock::default()),
            used: Mutex::new(ticket::Used::new(unix_now())),
            link: Mutex::new(None),
            viewers: Mutex::new(HashMap::new()),
            next: AtomicU32::new(0),
        })
    }

    /// Makes this the agent's direct consoles' state (once).
    pub fn register(self: &Arc<Self>) {
        let _ = DIRECT.set(Arc::clone(self));
    }

    /// A hub session started: its consoles take direct viewers from now on.
    pub fn attach(&self, jobs: mpsc::Sender<ConsoleJob>) {
        *self.link.lock().unwrap() = Some(jobs);
    }

    /// The hub session ended, and its consoles with it: every direct viewer is told.
    pub fn detach(&self) {
        *self.link.lock().unwrap() = None;
        for (channel, viewer) in self.viewers.lock().unwrap().drain() {
            let why = b"the computer's connection to the site ended".to_vec();
            let _ = viewer
                .tx
                .try_send(Frame::new(FrameType::Close, channel, why));
        }
    }

    /// A frame the consoles made for a direct viewer. One that is too far behind is let go: its queue is dropped and it closes.
    pub fn deliver(&self, frame: Frame) {
        let mut viewers = self.viewers.lock().unwrap();
        let Some(viewer) = viewers.get(&frame.channel) else {
            return;
        };
        let channel = frame.channel;
        if viewer.tx.try_send(frame).is_err() {
            viewers.remove(&channel);
        }
    }

    /// `direct_setup`: the site's console keys (a list signed with the release key this agent already trusts) and the site's clock.
    pub fn setup(&self, params: &Value, state_dir: &Path, local_now: u64) -> Result<Value, String> {
        let text = |name: &str| {
            params
                .get(name)
                .and_then(Value::as_str)
                .ok_or(format!("{name} is missing"))
        };
        let (list, signature, key) = (text("manifest")?, text("signature")?, text("key")?);
        let site_now = params
            .get("now")
            .and_then(Value::as_u64)
            .ok_or("now is missing")?;
        let trusted = crate::update::trusted_key(state_dir).ok_or(
            "this computer trusts no release key yet: direct consoles start after its first signed update",
        )?;
        if trusted != key {
            return Err(
                "the key list is signed by a release key this computer does not trust".into(),
            );
        }
        let key: [u8; 32] = b64_decode(key)
            .and_then(|b| b.try_into().ok())
            .ok_or("the release key is not an Ed25519 key")?;
        let signature = b64_decode(signature)
            .and_then(|b| Signature::from_slice(&b).ok())
            .ok_or("the signature is malformed")?;
        VerifyingKey::from_bytes(&key)
            .map_err(|_| "the release key is not an Ed25519 key")?
            .verify_strict(list.as_bytes(), &signature)
            .map_err(|_| "the key list was not signed by the release key")?;
        let list: KeyList =
            serde_json::from_str(list).map_err(|_| "the key list is not readable")?;
        if list.purpose != KEYS_PURPOSE || list.keys.is_empty() {
            return Err("that is not a list of console keys".into());
        }
        let mut keys = Keyring::default();
        for (kid, public) in &list.keys {
            let bytes: [u8; 32] = b64_decode(public)
                .and_then(|b| b.try_into().ok())
                .ok_or("a console key is not an Ed25519 key")?;
            let key = VerifyingKey::from_bytes(&bytes)
                .map_err(|_| "a console key is not an Ed25519 key")?;
            keys.insert(kid, key);
        }
        *self.keys.write().unwrap() = keys;
        *self.clock.write().unwrap() = Clock::from_hello(site_now, local_now);
        Ok(self.status())
    }

    /// What the site is told: whether it listens, as what and where, and the address the computer has on its network now (when that is
    /// not where it listens, the computer moved and the site sets it up again).
    pub fn status(&self) -> Value {
        let lan = lan_address().map(|ip| ip.to_string());
        match &*self.listening.lock().unwrap() {
            Some(l) => {
                json!({"listening": true, "name": l.name, "port": l.port, "address": l.address.to_string(), "lan": lan})
            }
            None => json!({"listening": false, "lan": lan}),
        }
    }

    /// Listens on `address:port` with `config` as `name`. Already listening there: only the certificate and name change, and open consoles
    /// stay. Returns the port (0 asks for any free one).
    pub async fn listen(
        self: &Arc<Self>,
        address: IpAddr,
        port: u16,
        name: &str,
        config: Arc<rustls::ServerConfig>,
    ) -> Result<u16, String> {
        {
            let mut current = self.listening.lock().unwrap();
            if let Some(l) = current.as_mut() {
                if l.address == address && l.port == port && port != 0 {
                    *l.tls.write().unwrap() = config;
                    l.name = name.to_string();
                    return Ok(port);
                }
            }
        }
        self.stop();
        let listener = TcpListener::bind((address, port))
            .await
            .map_err(|e| format!("cannot listen on {address}:{port}: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let tls: TlsCell = Arc::new(RwLock::new(config));
        let task = tokio::spawn(serve(listener, Some(tls.clone()), router(Arc::clone(self))));
        *self.listening.lock().unwrap() = Some(Listening {
            name: name.to_string(),
            address,
            port,
            tls,
            task: task.abort_handle(),
        });
        Ok(port)
    }

    /// Stops listening (consoles already open stay until they end).
    pub fn stop(&self) {
        if let Some(old) = self.listening.lock().unwrap().take() {
            old.task.abort();
        }
    }

    /// `direct_request {name}`: a certificate request for `name` with this computer's key (made the first time and kept), and the
    /// address the name should point to.
    pub fn request(&self, params: &Value, state_dir: &Path) -> Result<Value, String> {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        if !valid_dns_name(name) {
            return Err("that is not a name this computer can have".into());
        }
        let address = lan_address().ok_or("this computer has no network address to give")?;
        let dir = folder(state_dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
        let key_path = dir.join(KEY_FILE);
        let key = match std::fs::read_to_string(&key_path) {
            Ok(pem) => rcgen::KeyPair::from_pem(&pem)
                .map_err(|e| format!("the key in {}: {e}", key_path.display()))?,
            Err(_) => {
                let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
                write_private(&key_path, key.serialize_pem().as_bytes())?;
                key
            }
        };
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()])
            .map_err(|e| format!("cannot make the certificate request: {e}"))?;
        // the name and nothing else: rcgen's default subject ("rcgen self signed cert") is taken by Let's Encrypt as a second name and refused
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let csr = params
            .serialize_request(&key)
            .and_then(|r| r.pem())
            .map_err(|e| format!("cannot make the certificate request: {e}"))?;
        Ok(json!({"csr": csr, "address": address.to_string()}))
    }

    /// `direct_install {name, address, port, chain}`: the certificate the site got for this computer's key; listens with it and keeps it
    /// for the next start.
    pub async fn install(
        self: &Arc<Self>,
        params: &Value,
        state_dir: &Path,
    ) -> Result<Value, String> {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        if !valid_dns_name(name) {
            return Err("that is not a name this computer can have".into());
        }
        let address: IpAddr = params
            .get("address")
            .and_then(Value::as_str)
            .and_then(|a| a.parse().ok())
            .ok_or("address is missing")?;
        let port = match params.get("port").and_then(Value::as_u64) {
            None => DEFAULT_PORT,
            Some(p) => u16::try_from(p)
                .ok()
                .filter(|p| *p > 0)
                .ok_or("that is not a port")?,
        };
        let chain = params
            .get("chain")
            .and_then(Value::as_str)
            .ok_or("chain is missing")?;
        let dir = folder(state_dir);
        let key = std::fs::read(dir.join(KEY_FILE))
            .map_err(|_| "this computer has no key: ask for a certificate request first")?;
        let config = tls_config(chain.as_bytes(), &key)?;
        let port = self.listen(address, port, name, config).await?;
        write_private(&dir.join(CERT_FILE), chain.as_bytes())?;
        let saved = Saved {
            name: name.to_string(),
            address,
            port,
        };
        write_private(
            &dir.join(SAVED_FILE),
            &serde_json::to_vec(&saved).map_err(|e| e.to_string())?,
        )?;
        Ok(self.status())
    }

    /// `direct_disable`: stops listening and forgets the key and certificate.
    pub fn disable(&self, state_dir: &Path) -> Result<Value, String> {
        self.stop();
        match std::fs::remove_dir_all(folder(state_dir)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("cannot remove the direct console files: {e}"))
            }
            _ => {}
        }
        Ok(self.status())
    }

    /// At start: listens again as it did before, when it was set up. Ok(None) when it was not.
    pub async fn resume(self: &Arc<Self>, state_dir: &Path) -> Result<Option<String>, String> {
        let dir = folder(state_dir);
        let Ok(saved) = std::fs::read(dir.join(SAVED_FILE)) else {
            return Ok(None);
        };
        let saved: Saved =
            serde_json::from_slice(&saved).map_err(|_| "direct.json is not readable")?;
        let cert = std::fs::read(dir.join(CERT_FILE)).map_err(|_| "the certificate is missing")?;
        let key = std::fs::read(dir.join(KEY_FILE)).map_err(|_| "the key is missing")?;
        let config = tls_config(&cert, &key)?;
        let port = self
            .listen(saved.address, saved.port, &saved.name, config)
            .await?;
        Ok(Some(format!(
            "{}:{port} as wss://{}",
            saved.address, saved.name
        )))
    }

    /// `direct_kick`: ends the direct viewers of a person (`user`), of a lab (`lab`), or of a person in a lab (both).
    pub fn kick(&self, params: &Value) -> Result<Value, String> {
        let user = params.get("user").and_then(Value::as_u64);
        let lab = params.get("lab").and_then(Value::as_str);
        if user.is_none() && lab.is_none() {
            return Err("say whose consoles to end (user, lab or both)".into());
        }
        let mut viewers = self.viewers.lock().unwrap();
        let chosen: Vec<u32> = viewers
            .iter()
            .filter(|(_, v)| user.is_none_or(|u| v.user == u) && lab.is_none_or(|l| v.lab == l))
            .map(|(c, _)| *c)
            .collect();
        for channel in &chosen {
            if let Some(viewer) = viewers.remove(channel) {
                let why = b"access to this console was withdrawn".to_vec();
                let _ = viewer
                    .tx
                    .try_send(Frame::new(FrameType::Close, *channel, why));
            }
        }
        Ok(json!({"ended": chosen.len()}))
    }

    fn check(&self, token: Option<&str>, origin: Option<&str>) -> Result<Ticket, ticket::Refused> {
        let now = self.clock.read().unwrap().now(unix_now());
        let token = token.ok_or(ticket::Refused::Malformed)?;
        let ticket = ticket::check(&self.keys.read().unwrap(), self.host, origin, token, now)?;
        self.used.lock().unwrap().take(&ticket, now)?;
        Ok(ticket)
    }

    /// The current hub session's console requests, or None while the agent is not connected (there are no consoles then).
    pub fn jobs(&self) -> Option<mpsc::Sender<ConsoleJob>> {
        self.link.lock().unwrap().clone()
    }

    /// A viewer joins a console (`kind` serial, screen or shell) as one more channel of the session's consoles: its channel number and
    /// what the console sends it. The WebSocket viewer and the WebRTC one (`rtc.rs`) both come in here; `leave` when it ends.
    pub async fn join(
        &self,
        jobs: &mpsc::Sender<ConsoleJob>,
        kind: &str,
        lab: &str,
        node: &str,
        user: u64,
    ) -> Result<(u32, mpsc::Receiver<Frame>), String> {
        let channel = CHANNEL_BASE + self.next.fetch_add(1, Ordering::Relaxed) % CHANNEL_BASE;
        let (tx, from_console) = mpsc::channel::<Frame>(VIEWER_QUEUE);
        self.viewers.lock().unwrap().insert(
            channel,
            Viewer {
                tx,
                user,
                lab: lab.to_string(),
            },
        );
        let open = json!({"kind": kind, "lab": lab, "node": node});
        if jobs
            .send(ConsoleJob::Open(channel, open.to_string().into_bytes()))
            .await
            .is_err()
        {
            self.viewers.lock().unwrap().remove(&channel);
            return Err(NOT_CONNECTED.into());
        }
        Ok((channel, from_console))
    }

    /// A viewer left: the console stops sending to it.
    pub async fn leave(&self, jobs: &mpsc::Sender<ConsoleJob>, channel: u32) {
        self.viewers.lock().unwrap().remove(&channel);
        let _ = jobs.send(ConsoleJob::Close(channel)).await;
    }

    /// One browser viewer, from the ticket check to its end (the same steps as the hub's viewer).
    async fn viewer(
        self: Arc<Self>,
        mut socket: WebSocket,
        ticket: Ticket,
        jobs: mpsc::Sender<ConsoleJob>,
    ) {
        let Ok((channel, mut from_console)) = self
            .join(
                &jobs,
                ticket.kind.as_str(),
                &ticket.lab,
                &ticket.node,
                ticket.sub,
            )
            .await
        else {
            return close(&mut socket, CLOSE_NOT_CONNECTED, NOT_CONNECTED).await;
        };
        eprintln!(
            "nervi-agent: user {} opened {} {}/{} directly (channel {channel})",
            ticket.sub,
            ticket.kind.as_str(),
            ticket.lab,
            ticket.node
        );
        let mut ping = tokio::time::interval(PING_EVERY);
        loop {
            tokio::select! {
                _ = ping.tick() => {
                    if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                        break;
                    }
                }
                from = from_console.recv() => match from {
                    Some(frame) if frame.kind == FrameType::Data => {
                        if socket.send(Message::Binary(frame.payload.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(frame) if frame.kind == FrameType::Close => {
                        let why = String::from_utf8_lossy(&frame.payload).into_owned();
                        let why = if why.is_empty() { "the console closed".to_string() } else { why };
                        eprintln!("nervi-agent: direct viewer on channel {channel} ended: {why}");
                        close(&mut socket, CLOSE_CONSOLE_ENDED, &why).await;
                        break;
                    }
                    Some(_) => {}
                    None => {
                        close(&mut socket, CLOSE_CONSOLE_ENDED, "this connection is too slow to follow the console").await;
                        break;
                    }
                },
                message = socket.recv() => {
                    let job = match message {
                        Some(Ok(Message::Binary(bytes))) => ConsoleJob::Data(channel, bytes.to_vec()),
                        Some(Ok(Message::Text(text))) => match resize_from(&text) {
                            Some(size) => ConsoleJob::Resize(channel, size.to_vec()),
                            None => continue,
                        },
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        _ => break,
                    };
                    if jobs.send(job).await.is_err() {
                        break;
                    }
                }
            }
        }
        self.leave(&jobs, channel).await;
    }
}

async fn close(socket: &mut WebSocket, code: u16, why: &str) {
    let reason = Utf8Bytes::from(why.chars().take(120).collect::<String>());
    let _ = socket
        .send(Message::Close(Some(CloseFrame { code, reason })))
        .await;
}

/// `{"resize":[cols,rows]}` from the browser as the 4 bytes a RESIZE frame carries (as on the hub).
fn resize_from(text: &str) -> Option<[u8; 4]> {
    let value: Value = serde_json::from_str(text).ok()?;
    let size = value.get("resize")?.as_array()?;
    let cols = u16::try_from(size.first()?.as_u64()?).ok()?;
    let rows = u16::try_from(size.get(1)?.as_u64()?).ok()?;
    let (c, r) = (cols.to_be_bytes(), rows.to_be_bytes());
    Some([c[0], c[1], r[0], r[1]])
}

/// The ticket among the subprotocols the browser offered.
fn offered_ticket(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .find_map(|p| p.strip_prefix(TICKET_PREFIX))
        .map(str::to_owned)
}

/// `GET /nervi/console`. A ticket that is refused, or a computer not connected to the site, is answered before the upgrade (403, 503): the
/// page sees the socket fail before it opens and falls back to the site's path, which says why if it fails too. (Closing after the upgrade
/// would hand noVNC a socket that is about to close.)
async fn console(
    State(direct): State<Arc<Direct>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let token = offered_ticket(&headers);
    let ticket = match direct.check(token.as_deref(), origin.as_deref()) {
        Ok(ticket) => ticket,
        Err(refused) => return (StatusCode::FORBIDDEN, refused.words()).into_response(),
    };
    let Some(jobs) = direct.link.lock().unwrap().clone() else {
        return (StatusCode::SERVICE_UNAVAILABLE, NOT_CONNECTED).into_response();
    };
    ws.protocols([PROTOCOL])
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| direct.viewer(socket, ticket, jobs))
}

pub fn router(direct: Arc<Direct>) -> Router {
    Router::new()
        .route("/nervi/console", routing::get(console))
        .with_state(direct)
}

/// The TLS settings from the computer's certificate chain and key (PEM). HTTP/1.1 only: a WebSocket over HTTP/2 needs extended CONNECT,
/// which gains nothing for one long-lived stream.
pub fn tls_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("the certificate: {e}"))?;
    if certs.is_empty() {
        return Err("the certificate file has no certificate".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("the key: {e}"))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Serves `app` on `listener`, over TLS when `tls` is given (plain only in tests). The certificate is read at every connection, so a
/// renewed one is used from the next connection on.
pub async fn serve(listener: TcpListener, tls: Option<TlsCell>, app: Router) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        let Ok((tcp, _peer)) = listener.accept().await else {
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = tls
            .as_ref()
            .map(|cell| TlsAcceptor::from(cell.read().unwrap().clone()));
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let mut builder =
                hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).http1_only();
            // a client that never finishes its request would hold a slot for ever
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(HANDSHAKE_TIMEOUT);
            match acceptor {
                Some(acceptor) => {
                    let Ok(Ok(tls)) =
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
                    else {
                        return;
                    };
                    let _ = builder
                        .serve_connection_with_upgrades(TokioIo::new(tls), service)
                        .await;
                }
                None => {
                    let _ = builder
                        .serve_connection_with_upgrades(TokioIo::new(tcp), service)
                        .await;
                }
            }
        });
    }
}

/// Starts the listener for `--direct ADDR:PORT --direct-name NAME --direct-cert FILE --direct-key FILE` (certificate files the owner
/// provides, instead of the site's).
pub async fn start(
    direct: &Arc<Direct>,
    listen: &str,
    name: &str,
    cert: &Path,
    key: &Path,
) -> Result<u16, String> {
    let cert = std::fs::read(cert).map_err(|e| format!("cannot read {}: {e}", cert.display()))?;
    let key = std::fs::read(key).map_err(|e| format!("cannot read {}: {e}", key.display()))?;
    let config = tls_config(&cert, &key)?;
    let at: std::net::SocketAddr = listen
        .parse()
        .map_err(|_| format!("{listen} is not an address and port"))?;
    direct.listen(at.ip(), at.port(), name, config).await
}
