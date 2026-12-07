//! Consoles: what the hub's OPEN / DATA / RESIZE / CLOSE frames reach on this computer.
//!
//!  * `serial`: a VM's serial console. QEMU serves it on a unix socket and takes one client, so the agent holds that one connection and fans
//!    its output out to every viewer, keeping the last 256 KB so a viewer that arrives later sees the current screen. Every viewer may type.
//!  * `shell`: a login shell in a container (`lxc-attach` on a pseudo-terminal), shared by its viewers in the same way.
//!  * `port`: a TCP port of a container on its lab's cloud (a Playground's published port). The hub opens one connection per browser request
//!    and the bytes pass through untouched, so plain HTTP and WebSockets both work. The address comes from the cloud's DHCP leases.
//!  * `screen`: a VM's VNC. QEMU's VNC server shares one desktop between clients, so every viewer gets its own connection and the bytes
//!    pass through untouched.
//!
//! A console is named by lab and node, both `[a-z0-9-]` ids; the socket path and the container name are built from them and nothing else.

use crate::vm::{domain_name, valid_name};
use nervi_proto::{Frame, FrameType};
use serde::Deserialize;
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::AbortHandle;

/// How much of a console's past output a new viewer is given.
pub const SCROLLBACK: usize = 256 * 1024;
const CHUNK: usize = 16 * 1024;
/// The most a serial console or shell may push to the hub: a sustained rate and a burst on top (a router's boot messages arrive at once). A console
/// that prints faster than this is a loop or a flood, and sending all of it would fill the connection to the site: the agent's one loop would
/// then stall on the send, miss the hub's pings and be dropped as silent. The excess is not sent (the scrollback still keeps the end).
const CONSOLE_RATE: u64 = 64 * 1024;
const CONSOLE_BURST: u64 = 256 * 1024;
/// What is kept of output that cannot be sent yet, and how often it is tried again while the console is quiet.
const HELD_MAX: usize = 16 * 1024;
/// Output is gathered for up to this long (or until FLUSH_BYTES are waiting) before it is sent as one frame: a console that prints a
/// character at a time (a boot spinner) would otherwise make thousands of tiny frames a minute. It is also how often a throttled
/// console tries again.
const HELD_RETRY: Duration = Duration::from_millis(10);
const FLUSH_BYTES: usize = 8 * 1024;

/// Sends what was held to every viewer, with a note first when some output before it was thrown away.
async fn send_held(viewers: &mut Viewers, held: &mut Vec<u8>, dropped: &mut usize) {
    let mut chunk = Vec::with_capacity(held.len() + 128);
    if *dropped > 0 {
        chunk.extend_from_slice(
            format!(
                "\r\n[nervi: {dropped} bytes of console output were not shown: it came faster than the connection can carry]\r\n"
            )
            .as_bytes(),
        );
        *dropped = 0;
    }
    chunk.append(held);
    fan_out(viewers, &chunk).await;
}

/// A token bucket: `allow` says whether `n` more bytes may be sent now.
pub struct Throttle {
    rate: f64,
    burst: f64,
    tokens: f64,
    at: std::time::Instant,
}

impl Throttle {
    pub fn new(rate: u64, burst: u64) -> Self {
        Self {
            rate: rate as f64,
            burst: burst as f64,
            tokens: burst as f64,
            at: std::time::Instant::now(),
        }
    }

    pub fn allow(&mut self, n: usize) -> bool {
        self.allow_at(std::time::Instant::now(), n)
    }

    /// `allow` at a given moment (tests move the clock).
    pub fn allow_at(&mut self, now: std::time::Instant, n: usize) -> bool {
        let gained = now.saturating_duration_since(self.at).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + gained).min(self.burst);
        self.at = now;
        if self.tokens >= n as f64 {
            self.tokens -= n as f64;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Deserialize)]
struct OpenRequest {
    kind: String,
    lab: String,
    node: String,
    /// for `port`: the TCP port inside the container
    #[serde(default)]
    port: Option<u32>,
}

/// Why a console went away, as the viewer is told.
fn gone(why: &str) -> Vec<u8> {
    why.as_bytes().to_vec()
}

/// A connection to a console's far end, readable and writable from several tasks at once.
enum Source {
    Socket(UnixStream),
    Tcp(TcpStream),
    Pty(AsyncFd<OwnedFd>),
}

impl Source {
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Source::Socket(s) => loop {
                s.readable().await?;
                match s.try_read(buf) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    other => return other,
                }
            },
            Source::Tcp(s) => loop {
                s.readable().await?;
                match s.try_read(buf) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    other => return other,
                }
            },
            Source::Pty(fd) => loop {
                let mut guard = fd.readable().await?;
                let done = guard.try_io(|inner| {
                    // SAFETY: `buf` is valid for `buf.len()` bytes and the descriptor is open while `fd` lives.
                    let n = unsafe {
                        libc::read(inner.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                match done {
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => return Ok(0), // the shell exited
                    Ok(result) => return result,
                    Err(_) => continue,
                }
            },
        }
    }

    async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let written = match self {
                Source::Socket(s) => {
                    s.writable().await?;
                    match s.try_write(data) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        other => other?,
                    }
                }
                Source::Tcp(s) => {
                    s.writable().await?;
                    match s.try_write(data) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        other => other?,
                    }
                }
                Source::Pty(fd) => {
                    let mut guard = fd.writable().await?;
                    let done = guard.try_io(|inner| {
                        // SAFETY: `data` is valid for `data.len()` bytes and the descriptor is open while `fd` lives.
                        let n = unsafe {
                            libc::write(inner.as_raw_fd(), data.as_ptr().cast(), data.len())
                        };
                        if n < 0 {
                            Err(io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    });
                    match done {
                        Ok(result) => result?,
                        Err(_) => continue,
                    }
                }
            };
            data = &data[written..];
        }
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) {
        if let Source::Pty(fd) = self {
            let size = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: TIOCSWINSZ reads a `winsize` from the pointer; the descriptor is open while `fd` lives.
            unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSWINSZ, &size) };
        }
    }
}

/// A pseudo-terminal: (master, slave).
/// Sets O_NONBLOCK on a descriptor (for one that tokio waits on).
pub fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: fcntl on an open descriptor this function borrows
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn open_pty() -> io::Result<(OwnedFd, OwnedFd)> {
    // SAFETY: plain libc calls; each descriptor is wrapped in an OwnedFd right after it is created, and the buffer is large enough for ptsname_r.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if m < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = OwnedFd::from_raw_fd(m);
        if libc::grantpt(m) != 0 || libc::unlockpt(m) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut name = [0 as libc::c_char; 128];
        if libc::ptsname_r(m, name.as_mut_ptr(), name.len()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let s = libc::open(
            name.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if s < 0 {
            return Err(io::Error::last_os_error());
        }
        let slave = OwnedFd::from_raw_fd(s);
        // The master stays blocking: the console bridge reads it on a thread of its own, and a non-blocking read returns EAGAIN at
        // once, which used to drop every byte the device printed (an IOU licence error, a boot log, a prompt).
        Ok((master, slave))
    }
}

/// The program that gives a container's viewers their shell: `argv` after the container's name. Tests replace it.
/// The Unix account a container's shell logs in as (set by `ct_account`); none means root's own shell.
fn login_of(lab: &str, node: &str) -> Option<String> {
    let path = crate::vm::Paths::from_env()
        .node_dir(lab, node)
        .join("node.json");
    let meta: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    meta["login"]
        .as_str()
        .filter(|u| crate::ct::check_account(u, "placeholder-password").is_ok())
        .map(String::from)
}

fn default_shell() -> Vec<String> {
    [
        "/bin/sh",
        "-c",
        "if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi",
    ]
    .map(String::from)
    .to_vec()
}

enum Input {
    Bytes(Vec<u8>),
    Resize(u16, u16),
}

/// A viewer of a shared console: a channel on one link (the hub session, a relay link). Its frames go to that link's `out`.
struct Viewer {
    link: Weak<Inner>,
    channel: u32,
}

struct Viewers {
    scrollback: Vec<u8>,
    channels: Vec<Viewer>,
    /// How many bytes at the end of `scrollback` are held and not yet sent to the viewers in `channels`: a viewer joining now gets the
    /// scrollback without them and receives them with the flush, so they reach it once, not twice.
    held: usize,
    /// Programs reading the console along with the viewers (the configuration export and import, `tap`): they get every byte as it arrives.
    taps: Vec<mpsc::UnboundedSender<Vec<u8>>>,
}

/// Every serial console and shell open on this computer, for every link at once (the hub session, each relay link, the configuration
/// export and import). QEMU takes one client on a serial socket, so a device's console must be held once and shared: a console a relay
/// viewer opened is the one a hub viewer and a configuration read join. The key starts with the run folder, so tests with their own
/// folders never meet.
static REGISTRY: StdMutex<Option<HashMap<String, Arc<Shared>>>> = StdMutex::new(None);

/// Starting a console is done one at a time: two links asking for the same serial at once must not both dial QEMU's socket.
static STARTING: Mutex<()> = Mutex::const_new(());

/// The links that are up, newest last: a configuration read that finds no console open starts one in the newest link's run folder.
static LINKS: StdMutex<Vec<Weak<Inner>>> = StdMutex::new(Vec::new());

static NEXT_LINK: AtomicU64 = AtomicU64::new(1);

fn registry_get(key: &str) -> Option<Arc<Shared>> {
    REGISTRY.lock().unwrap().as_ref()?.get(key).cloned()
}

/// Who keeps a shared console open: the links that opened a viewer on it (until the link ends) and the taps reading it now. When nobody
/// does, the console is closed.
#[derive(Default)]
struct Holds {
    links: Vec<u64>,
    taps: usize,
}

/// One console held open for all its viewers.
struct Shared {
    key: String,
    viewers: Mutex<Viewers>,
    input: mpsc::Sender<Input>,
    holds: StdMutex<Holds>,
    tasks: StdMutex<Vec<AbortHandle>>,
}

impl Shared {
    /// Takes a hold for `link` (None: a tap) on the console registered under its key. False when the console has ended meanwhile.
    fn hold(self: &Arc<Self>, link: Option<u64>) -> bool {
        let registry = REGISTRY.lock().unwrap();
        let live = registry
            .as_ref()
            .and_then(|r| r.get(&self.key))
            .is_some_and(|s| Arc::ptr_eq(s, self));
        if live {
            let mut holds = self.holds.lock().unwrap();
            match link {
                Some(id) if !holds.links.contains(&id) => holds.links.push(id),
                Some(_) => {}
                None => holds.taps += 1,
            }
        }
        live
    }

    /// Gives a hold back, and closes the console when nobody holds it any more.
    fn release(self: &Arc<Self>, link: Option<u64>) {
        let mut registry = REGISTRY.lock().unwrap();
        let mut holds = self.holds.lock().unwrap();
        match link {
            Some(id) => holds.links.retain(|l| *l != id),
            None => holds.taps = holds.taps.saturating_sub(1),
        }
        if holds.links.is_empty() && holds.taps == 0 {
            if let Some(r) = registry.as_mut() {
                if r.get(&self.key).is_some_and(|s| Arc::ptr_eq(s, self)) {
                    r.remove(&self.key);
                }
            }
            for task in self.tasks.lock().unwrap().drain(..) {
                task.abort();
            }
        }
    }
}

enum Stream {
    Shared {
        shared: Arc<Shared>,
    },
    Raw {
        input: mpsc::Sender<Vec<u8>>,
        reader: AbortHandle,
    },
}

struct Inner {
    id: u64,
    run_dir: PathBuf,
    /// The command that starts a shell in a container, with `{name}` standing for the container; None uses `lxc-attach`.
    shell: Option<Vec<String>>,
    out: mpsc::Sender<Frame>,
    /// the shared consoles this link opened a viewer on: it keeps them open until it ends
    shared: StdMutex<HashMap<String, Arc<Shared>>>,
    streams: StdMutex<HashMap<u32, Stream>>,
    tasks: StdMutex<Vec<AbortHandle>>,
}

/// The consoles of one link (the hub connection, a relay link). Dropping it ends its own viewers and screens; a shared console another
/// link or a configuration read still holds stays open for them.
pub struct Consoles {
    inner: Arc<Inner>,
}

impl Drop for Consoles {
    fn drop(&mut self) {
        for task in self.inner.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        let held: Vec<Arc<Shared>> = self
            .inner
            .shared
            .lock()
            .unwrap()
            .drain()
            .map(|(_, s)| s)
            .collect();
        for shared in held {
            shared.release(Some(self.inner.id));
        }
        LINKS
            .lock()
            .unwrap()
            .retain(|l| l.upgrade().is_some_and(|l| l.id != self.inner.id));
    }
}

impl Consoles {
    /// `out` is where frames for the hub go.
    pub fn new(run_dir: PathBuf, out: mpsc::Sender<Frame>) -> Self {
        Self::build(run_dir, out, None)
    }

    /// A test hook: the shell for `shell` consoles is this program instead of `lxc-attach`.
    pub fn with_shell(run_dir: PathBuf, out: mpsc::Sender<Frame>, shell: Vec<String>) -> Self {
        Self::build(run_dir, out, Some(shell))
    }

    fn build(run_dir: PathBuf, out: mpsc::Sender<Frame>, shell: Option<Vec<String>>) -> Self {
        let consoles = Self {
            inner: Arc::new(Inner {
                id: NEXT_LINK.fetch_add(1, Ordering::Relaxed),
                run_dir,
                shell,
                out,
                shared: StdMutex::new(HashMap::new()),
                streams: StdMutex::new(HashMap::new()),
                tasks: StdMutex::new(Vec::new()),
            }),
        };
        let mut links = LINKS.lock().unwrap();
        links.retain(|l| l.strong_count() > 0);
        links.push(Arc::downgrade(&consoles.inner));
        consoles
    }

    /// The hub asks for a console on `channel`; `payload` says which.
    pub async fn open(&self, channel: u32, payload: &[u8]) {
        let request: OpenRequest = match serde_json::from_slice(payload) {
            Ok(r) => r,
            Err(_) => {
                return self
                    .inner
                    .refuse(channel, "that is not a console request")
                    .await
            }
        };
        if !valid_name(&request.lab) || !valid_name(&request.node) {
            return self
                .inner
                .refuse(channel, "that is not a machine name")
                .await;
        }
        if self.inner.streams.lock().unwrap().contains_key(&channel) {
            return;
        }
        match request.kind.as_str() {
            "serial" | "shell" => self.inner.open_shared(channel, &request).await,
            "screen" => self.inner.open_screen(channel, &request).await,
            "port" => self.inner.open_port(channel, &request).await,
            _ => {
                self.inner
                    .refuse(channel, "that console does not exist")
                    .await
            }
        }
    }

    /// Bytes a viewer typed (or, for a screen, what the VNC client sent).
    pub async fn data(&self, channel: u32, bytes: Vec<u8>) {
        let target = {
            let streams = self.inner.streams.lock().unwrap();
            match streams.get(&channel) {
                Some(Stream::Shared { shared, .. }) => Some(Ok(shared.input.clone())),
                Some(Stream::Raw { input, .. }) => Some(Err(input.clone())),
                None => None,
            }
        };
        match target {
            Some(Ok(input)) => {
                let _ = input.send(Input::Bytes(bytes)).await;
            }
            Some(Err(input)) => {
                let _ = input.send(bytes).await;
            }
            None => {}
        }
    }

    /// A terminal was resized: `cols u16 BE, rows u16 BE`.
    pub async fn resize(&self, channel: u32, payload: &[u8]) {
        let [c1, c2, r1, r2] = payload else { return };
        let (cols, rows) = (
            u16::from_be_bytes([*c1, *c2]),
            u16::from_be_bytes([*r1, *r2]),
        );
        if cols == 0 || rows == 0 {
            return;
        }
        let input = match self.inner.streams.lock().unwrap().get(&channel) {
            Some(Stream::Shared { shared, .. }) => Some(shared.input.clone()),
            _ => None,
        };
        if let Some(input) = input {
            let _ = input.send(Input::Resize(cols, rows)).await;
        }
    }

    /// A viewer left.
    pub async fn close(&self, channel: u32) {
        let stream = self.inner.streams.lock().unwrap().remove(&channel);
        match stream {
            Some(Stream::Shared { shared, .. }) => {
                let id = self.inner.id;
                shared.viewers.lock().await.channels.retain(|v| {
                    !(v.channel == channel && v.link.upgrade().is_some_and(|l| l.id == id))
                });
            }
            Some(Stream::Raw { reader, .. }) => reader.abort(), // the connection to the screen closes with it
            None => {}
        }
    }

    /// The machines this link has a console open on right now (for tests and the doctor): `kind:lab/node`.
    pub fn open_consoles(&self) -> Vec<String> {
        let mut held = self.inner.shared.lock().unwrap();
        held.retain(|key, shared| registry_get(key).is_some_and(|s| Arc::ptr_eq(&s, shared)));
        let prefix = key_prefix(&self.inner.run_dir);
        let mut keys: Vec<String> = held
            .keys()
            .map(|k| k.strip_prefix(&prefix).unwrap_or(k).to_string())
            .collect();
        keys.sort();
        keys
    }
}

/// The start of a shared console's key in the registry: the run folder its sockets are in.
fn key_prefix(run_dir: &std::path::Path) -> String {
    format!("{}#", run_dir.display())
}

fn shared_key(run_dir: &std::path::Path, kind: &str, lab: &str, node: &str) -> String {
    format!("{}{kind}:{lab}/{node}", key_prefix(run_dir))
}

/// The shared console under `key`, joined or started (with a hold taken for `link`, or for a tap when None).
async fn join_or_start(
    run_dir: &std::path::Path,
    shell: Option<&Vec<String>>,
    key: &str,
    request: &OpenRequest,
    link: Option<u64>,
) -> Result<Arc<Shared>, String> {
    let _one = STARTING.lock().await;
    if let Some(shared) = registry_get(key) {
        if shared.hold(link) {
            return Ok(shared);
        }
    }
    let shared = start_shared(run_dir, shell, key, request).await?;
    if !shared.hold(link) {
        return Err("the console closed".into());
    }
    Ok(shared)
}

/// Sends `chunk` to every viewer whose link is still up, and forgets the others.
async fn fan_out(viewers: &mut Viewers, chunk: &[u8]) {
    let mut alive = Vec::with_capacity(viewers.channels.len());
    for viewer in viewers.channels.drain(..) {
        if let Some(link) = viewer.link.upgrade() {
            let _ = link
                .out
                .send(Frame::new(FrameType::Data, viewer.channel, chunk.to_vec()))
                .await;
            alive.push(viewer);
        }
    }
    viewers.channels = alive;
}

/// Opens the far end of a serial console (QEMU's socket) or a container's shell, registers it, and starts the tasks that carry its bytes.
/// It belongs to no link: it lives while a link or a tap holds it, or until the machine closes it.
async fn start_shared(
    run_dir: &std::path::Path,
    shell: Option<&Vec<String>>,
    key: &str,
    request: &OpenRequest,
) -> Result<Arc<Shared>, String> {
    let mut tasks = Vec::new();
    let source = if request.kind == "serial" {
        let path = run_dir
            .join(&request.lab)
            .join(format!("{}.serial", request.node));
        let socket = UnixStream::connect(&path).await.map_err(|_| {
            "this machine has no serial console right now (is it switched on?)".to_string()
        })?;
        Source::Socket(socket)
    } else {
        start_shell(
            shell,
            &domain_name(&request.lab, &request.node),
            &request.lab,
            &request.node,
            &mut tasks,
        )
        .await?
    };
    let source = Arc::new(source);
    let (input, mut input_rx) = mpsc::channel::<Input>(64);
    let shared = Arc::new(Shared {
        key: key.to_string(),
        viewers: Mutex::new(Viewers {
            scrollback: Vec::new(),
            channels: Vec::new(),
            held: 0,
            taps: Vec::new(),
        }),
        input,
        holds: StdMutex::new(Holds::default()),
        tasks: StdMutex::new(Vec::new()),
    });
    REGISTRY
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(key.to_string(), Arc::clone(&shared));

    let writer = Arc::clone(&source);
    let writing = tokio::spawn(async move {
        while let Some(input) = input_rx.recv().await {
            match input {
                Input::Bytes(bytes) => {
                    if writer.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                Input::Resize(cols, rows) => writer.resize(cols, rows),
            }
        }
    });
    tasks.push(writing.abort_handle());

    // the reader holds the console only weakly: when the last hold is given back the console ends, and its tasks are stopped
    let fan = Arc::downgrade(&shared);
    let reading = tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK];
        let mut throttle = Throttle::new(CONSOLE_RATE, CONSOLE_BURST);
        // output that is not sent yet because the console is too fast: its end (a router's last prompt must still arrive), and how many
        // bytes before that were thrown away
        let mut held: Vec<u8> = Vec::new();
        let mut dropped = 0usize;
        // when the oldest byte in `held` arrived; None while nothing is waiting
        let mut since: Option<std::time::Instant> = None;
        let why = loop {
            let read = match since {
                None => source.read(&mut buf).await,
                Some(first) => {
                    let wait = HELD_RETRY.saturating_sub(first.elapsed());
                    match tokio::time::timeout(wait, source.read(&mut buf)).await {
                        Ok(read) => read,
                        Err(_) => {
                            let Some(fan) = fan.upgrade() else { return };
                            let mut viewers = fan.viewers.lock().await;
                            if throttle.allow(held.len()) {
                                send_held(&mut viewers, &mut held, &mut dropped).await;
                                since = None;
                            } else {
                                // over the rate: try again in a moment
                                since = Some(std::time::Instant::now());
                            }
                            viewers.held = held.len();
                            continue;
                        }
                    }
                }
            };
            let Some(fan) = fan.upgrade() else { return };
            match read {
                Ok(0) => break "the machine closed its console",
                Err(_) => break "the console broke",
                Ok(n) => {
                    let mut viewers = fan.viewers.lock().await;
                    viewers
                        .taps
                        .retain(|tap| tap.send(buf[..n].to_vec()).is_ok());
                    viewers.scrollback.extend_from_slice(&buf[..n]);
                    if viewers.scrollback.len() > SCROLLBACK {
                        let extra = viewers.scrollback.len() - SCROLLBACK;
                        viewers.scrollback.drain(..extra);
                    }
                    held.extend_from_slice(&buf[..n]);
                    if held.len() > HELD_MAX {
                        let extra = held.len() - HELD_MAX;
                        held.drain(..extra);
                        dropped += extra;
                    }
                    let first = *since.get_or_insert_with(std::time::Instant::now);
                    let due = held.len() >= FLUSH_BYTES || first.elapsed() >= HELD_RETRY;
                    if due && throttle.allow(held.len()) {
                        send_held(&mut viewers, &mut held, &mut dropped).await;
                        since = None;
                    }
                    viewers.held = held.len();
                }
            }
        };
        let Some(fan) = fan.upgrade() else { return };
        if let Some(r) = REGISTRY.lock().unwrap().as_mut() {
            if r.get(&fan.key).is_some_and(|s| Arc::ptr_eq(s, &fan)) {
                r.remove(&fan.key);
            }
        }
        let mut viewers = fan.viewers.lock().await;
        // the taps learn it from their channel closing
        viewers.taps.clear();
        for viewer in std::mem::take(&mut viewers.channels) {
            if let Some(link) = viewer.link.upgrade() {
                link.streams.lock().unwrap().remove(&viewer.channel);
                link.shared.lock().unwrap().remove(&fan.key);
                let _ = link
                    .out
                    .send(Frame::new(FrameType::Close, viewer.channel, gone(why)))
                    .await;
            }
        }
        for task in fan.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    });
    tasks.push(reading.abort_handle());
    shared.tasks.lock().unwrap().extend(tasks);
    Ok(shared)
}

/// The argv for a login shell in container `name`: the program itself first (the caller removes it), then LXC's folder, then the
/// container and, for a container made for a learner, `su -l <user>` instead of the default shell. A `-P` placed before the program
/// name makes the spawn look for a program called `-P` (os error 2), so the order is asserted in the tests below.
fn container_shell_argv(dir: &str, name: &str, login: Option<&str>) -> Vec<String> {
    let mut v: Vec<String> = [
        "lxc-attach",
        "-P",
        dir,
        "-n",
        name,
        "--clear-env",
        "-v",
        "TERM=xterm-256color",
        "-v",
        "HOME=/root",
        "-v",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "--",
    ]
    .map(String::from)
    .to_vec();
    match login {
        // a container made for a learner: the shell is theirs, not root's
        Some(user) => v.extend(["su".to_string(), "-l".to_string(), user.to_string()]),
        None => v.extend(default_shell()),
    }
    v
}

/// A login shell in a container on a new pseudo-terminal: `shell` (tests) or `lxc-attach`.
async fn start_shell(
    shell: Option<&Vec<String>>,
    name: &str,
    lab: &str,
    node: &str,
    tasks: &mut Vec<AbortHandle>,
) -> Result<Source, String> {
    let (master, slave) = open_pty().map_err(|e| format!("no terminal could be made: {e}"))?;
    let mut argv: Vec<String> = match shell {
        Some(custom) => custom.clone(),
        None => container_shell_argv(
            &crate::lxc::dir().to_string_lossy(),
            name,
            login_of(lab, node).as_deref(),
        ),
    };
    // The root helper runs the shell as root inside the account's own container, on the pty the agent opened: an unprivileged agent
    // cannot enter a container that sits in a lab's CPU slice. Without the helper (an older install) the plain spawn below is used.
    let helper = shell.is_none() && crate::disk_helper::available();
    if helper {
        use std::os::unix::io::AsRawFd;
        // only the command itself travels: the options before `--` (the empty environment and its variables) belong to the
        // `lxc-attach` the helper builds, which adds the same ones for a console
        let command: Vec<String> = argv
            .iter()
            .skip_while(|a| *a != "--")
            .skip(1)
            .cloned()
            .collect();
        if command.is_empty() {
            return Err("the shell has no command".into());
        }
        crate::disk_helper::attach_shell(lab, node, &command, slave.as_raw_fd())
            .map_err(|e| format!("the shell could not start: {e}"))?;
        drop(slave);
    } else {
        let program = argv.remove(0);
        let stdio = |fd: &OwnedFd| fd.try_clone().map(Stdio::from);
        let mut command = crate::reserve::ordinary_tokio(tokio::process::Command::new(program));
        command
            .args(argv)
            .stdin(stdio(&slave).map_err(|e| e.to_string())?)
            .stdout(stdio(&slave).map_err(|e| e.to_string())?)
            .stderr(stdio(&slave).map_err(|e| e.to_string())?)
            .kill_on_drop(true);
        // SAFETY: only async-signal-safe calls (setsid, ioctl) run between fork and exec.
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY, 0);
                Ok(())
            });
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("the shell could not start: {e}"))?;
        drop(slave);
        let waiter = tokio::spawn(async move {
            let _ = child.wait().await;
        });
        tasks.push(waiter.abort_handle());
    }
    // I-238 (2026-11-24): tokio's AsyncFd needs a non-blocking descriptor. open_pty leaves the master blocking for the serial bridge,
    // which reads on a thread of its own; here a read after a stale "readable" blocked a runtime worker for good, the whole agent stopped
    // (no heartbeat, the hub dropped it, SIGTERM unanswered) while a container console was open with nothing to read.
    set_nonblocking(&master)
        .map_err(|e| format!("the terminal could not be made non-blocking: {e}"))?;
    // SAFETY: `master` is an open descriptor owned by the AsyncFd from here on and nothing else closes it.
    let fd = unsafe { AsyncFd::register(master) }.map_err(|e| e.to_string())?;
    let source = Source::Pty(fd);
    Ok(source)
}

impl Inner {
    async fn refuse(&self, channel: u32, why: &str) {
        let _ = self
            .out
            .send(Frame::new(FrameType::Close, channel, gone(why)))
            .await;
    }

    fn track(&self, task: AbortHandle) {
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|t| !t.is_finished());
        tasks.push(task);
    }

    async fn open_shared(self: &Arc<Self>, channel: u32, request: &OpenRequest) {
        let key = shared_key(&self.run_dir, &request.kind, &request.lab, &request.node);
        let shared = match join_or_start(
            &self.run_dir,
            self.shell.as_ref(),
            &key,
            request,
            Some(self.id),
        )
        .await
        {
            Ok(shared) => shared,
            Err(why) => return self.refuse(channel, &why).await,
        };
        self.shared.lock().unwrap().insert(key, Arc::clone(&shared));
        // Join under the lock that the fan-out holds while it sends, so the scrollback and the live output follow each other exactly.
        let mut viewers = shared.viewers.lock().await;
        self.streams.lock().unwrap().insert(
            channel,
            Stream::Shared {
                shared: Arc::clone(&shared),
            },
        );
        let before_held = viewers.scrollback.len().saturating_sub(viewers.held);
        if before_held > 0 {
            let _ = self
                .out
                .send(Frame::new(
                    FrameType::Data,
                    channel,
                    viewers.scrollback[..before_held].to_vec(),
                ))
                .await;
        }
        viewers.channels.push(Viewer {
            link: Arc::downgrade(self),
            channel,
        });
    }

    async fn open_screen(self: &Arc<Self>, channel: u32, request: &OpenRequest) {
        let path = self
            .run_dir
            .join(&request.lab)
            .join(format!("{}.vnc", request.node));
        let socket = match UnixStream::connect(&path).await {
            Ok(s) => s,
            Err(_) => {
                return self
                    .refuse(
                        channel,
                        "this machine has no screen right now (is it switched on?)",
                    )
                    .await
            }
        };
        self.relay(channel, Source::Socket(socket), "the screen closed");
    }

    /// A TCP port of a container: the address is the container's lease on its lab's cloud.
    async fn open_port(self: &Arc<Self>, channel: u32, request: &OpenRequest) {
        let Some(port) = request
            .port
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
        else {
            return self.refuse(channel, "that is not a port").await;
        };
        let Some(ip) = container_ip(&self.run_dir, &request.lab, &request.node) else {
            return self
                .refuse(
                    channel,
                    "this container has no address yet (is it switched on and plugged into its internet?)",
                )
                .await;
        };
        let connect = TcpStream::connect((ip.as_str(), port));
        match tokio::time::timeout(std::time::Duration::from_secs(5), connect).await {
            Ok(Ok(socket)) => self.relay(channel, Source::Tcp(socket), "the connection closed"),
            _ => {
                self.refuse(
                    channel,
                    &format!("nothing answers on port {port} of this container"),
                )
                .await
            }
        }
    }

    /// Passes bytes between a viewer's channel and `source` until either side ends.
    fn relay(self: &Arc<Self>, channel: u32, source: Source, ended: &'static str) {
        let source = Arc::new(source);
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(64);
        let writer = Arc::clone(&source);
        let writing = tokio::spawn(async move {
            while let Some(bytes) = input_rx.recv().await {
                if writer.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
        let inner = Arc::clone(self);
        let reading = tokio::spawn(async move {
            let mut buf = vec![0u8; CHUNK];
            let why = loop {
                match source.read(&mut buf).await {
                    Ok(0) | Err(_) => break ended,
                    Ok(n) => {
                        if inner
                            .out
                            .send(Frame::new(FrameType::Data, channel, buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            };
            writing.abort();
            // a viewer that already left has nobody to tell
            if inner.streams.lock().unwrap().remove(&channel).is_some() {
                let _ = inner
                    .out
                    .send(Frame::new(FrameType::Close, channel, gone(why)))
                    .await;
            }
        });
        self.track(reading.abort_handle());
        self.streams.lock().unwrap().insert(
            channel,
            Stream::Raw {
                input,
                reader: reading.abort_handle(),
            },
        );
    }
}

/// The address a container got from its lab's cloud: the lease for the MAC of its first port, newest first.
pub fn container_ip(run_dir: &std::path::Path, lab: &str, node: &str) -> Option<String> {
    let mac = crate::vm::mac_for(lab, node, 0).to_lowercase();
    let leases = std::fs::read_to_string(run_dir.join(lab).join("dnsmasq.leases")).ok()?;
    leases
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() >= 3 && f[1].to_lowercase() == mac)
                .then(|| (f[0].parse::<u64>().unwrap_or(0), f[2].to_string()))
        })
        .max_by_key(|(expiry, _)| *expiry)
        .map(|(_, ip)| ip)
        .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
}

/// A program's view of a machine's serial console: it reads what the machine prints and types to it. It joins the console the learners
/// already have open (QEMU takes one client, and the agent holds it), so a person watching sees the commands go in and the answers come out.
pub struct Tap {
    shared: Arc<Shared>,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    /// what arrived and has not been taken yet
    pending: Vec<u8>,
}

/// Joins the serial console of `lab`/`node`, whichever link opened it, or opens it when nobody has it open yet. The console stays open
/// while the tap lives, even if the link that opened it ends meanwhile.
pub async fn tap(lab: &str, node: &str) -> Result<Tap, String> {
    // every link of the agent uses the same run folder; the newest link's is taken so a test's own folder is used
    let newest = LINKS.lock().unwrap().iter().rev().find_map(Weak::upgrade);
    let run_dir = newest.map_or_else(|| crate::vm::Paths::from_env().run, |l| l.run_dir.clone());
    tap_in(&run_dir, lab, node).await
}

/// [`tap`] for the consoles in `run_dir`.
pub async fn tap_in(run_dir: &std::path::Path, lab: &str, node: &str) -> Result<Tap, String> {
    if !valid_name(lab) || !valid_name(node) {
        return Err("that is not a machine name".into());
    }
    let links: Vec<Arc<Inner>> = LINKS
        .lock()
        .unwrap()
        .iter()
        .rev()
        .filter_map(Weak::upgrade)
        .filter(|l| l.run_dir == run_dir)
        .collect();
    let request = OpenRequest {
        kind: "serial".into(),
        lab: lab.into(),
        node: node.into(),
        port: None,
    };
    let key = shared_key(run_dir, "serial", lab, node);
    let shared = join_or_start(run_dir, None, &key, &request, None).await?;
    // the newest link keeps the console open after the tap, as a viewer's link does: the next read finds it and its scrollback
    if let Some(link) = links.first() {
        if shared.hold(Some(link.id)) {
            link.shared.lock().unwrap().insert(key, Arc::clone(&shared));
        }
    }
    let (tx, rx) = mpsc::unbounded_channel();
    shared.viewers.lock().await.taps.push(tx);
    Ok(Tap {
        shared,
        rx,
        pending: Vec::new(),
    })
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.shared.release(None);
    }
}

impl Tap {
    /// Types `bytes` into the console.
    pub async fn send(&self, bytes: &[u8]) -> Result<(), String> {
        self.shared
            .input
            .send(Input::Bytes(bytes.to_vec()))
            .await
            .map_err(|_| "the console closed".to_string())
    }

    /// Forgets what has arrived so far.
    pub fn clear(&mut self) {
        while let Ok(more) = self.rx.try_recv() {
            drop(more);
        }
        self.pending.clear();
    }

    /// Reads until `done(everything since the last clear)` is true, or `quiet` passes with nothing arriving (then what came is returned
    /// with `Ok(false)`), or `limit` passes. `Ok(true)` means `done` was satisfied.
    pub async fn read_until(
        &mut self,
        done: impl Fn(&str) -> bool,
        quiet: Duration,
        limit: Duration,
    ) -> Result<(bool, String), String> {
        let start = std::time::Instant::now();
        loop {
            let text = String::from_utf8_lossy(&self.pending).to_string();
            if !text.is_empty() && done(&text) {
                return Ok((true, text));
            }
            let left = limit.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok((false, text));
            }
            match tokio::time::timeout(quiet.min(left), self.rx.recv()).await {
                Ok(Some(chunk)) => self.pending.extend_from_slice(&chunk),
                Ok(None) => return Err("the console closed".into()),
                Err(_) => {
                    let text = String::from_utf8_lossy(&self.pending).to_string();
                    return Ok((!text.is_empty() && done(&text), text));
                }
            }
        }
    }
}

#[cfg(test)]
mod shell_argv_tests {
    use super::container_shell_argv;

    // Regression: the LXC folder was put before `lxc-attach`, so the process spawn looked for a program called `-P` and every
    // container shell died with "the shell could not start: No such file or directory (os error 2)".
    #[test]
    fn the_program_comes_first_and_the_lxc_folder_follows_it() {
        let argv = container_shell_argv("/home/navy-agent/.local/share/lxc", "nervi-pg1-c1", None);
        assert_eq!(argv[0], "lxc-attach");
        assert_eq!(&argv[1..3], &["-P", "/home/navy-agent/.local/share/lxc"]);
        assert!(argv.windows(2).any(|w| w == ["-n", "nervi-pg1-c1"]));
    }

    #[test]
    fn a_learner_shell_runs_as_their_user() {
        let argv = container_shell_argv("/srv/lxc", "nervi-l1-c1", Some("ada"));
        assert_eq!(&argv[argv.len() - 3..], &["su", "-l", "ada"]);
    }
}

#[cfg(test)]
mod pty_tests {
    use super::{open_pty, set_nonblocking};
    use std::io;
    use std::os::fd::AsRawFd;

    // I-238: a read with nothing to read must not wait (it used to block a runtime worker and stop the whole agent)
    #[test]
    fn a_shell_terminal_never_blocks_a_read() {
        let (master, _slave) = open_pty().unwrap();
        set_nonblocking(&master).unwrap();
        let mut buf = [0u8; 16];
        let started = std::time::Instant::now();
        // SAFETY: buf is valid for its length and master is open
        let n = unsafe { libc::read(master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(n, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EAGAIN)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
