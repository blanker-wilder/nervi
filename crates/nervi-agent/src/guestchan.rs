//! The guest channel (2026-11-29): the host-provided way to reach a node's `nervi-guest`, instead of the guest's old HTTP path.
//!
//! The guest speaks newline-delimited JSON over one Unix socket:
//!
//! * **a virtual machine**: QEMU binds the socket at `<node dir>/guest.sock`, as a virtio-serial channel named `org.nervi.guest`
//!   (`vm::domain_xml_mgmt`); the agent connects to it and keeps the connection while the machine runs;
//! * **a container**: the agent makes the socket itself in `<run>/<lab>/<node>/guest.sock` (mounted at `/run/nervi` inside the
//!   container) and accepts the guest's connection.
//!
//! In both cases one thread per node owns the connection: it reads lines, keeps `hello`/`heartbeat` in memory (version, last_seen),
//! and hands a `result` to the request that is waiting for that id. There is no token and no site address: the channel itself is the
//! identity. A request that needs the guest is answered only while the channel is up; a node with no guest gets a clear error.
//!
//! The status (`online`, `version`, `last_seen`) is how the site learns the guest is alive (`vm_list`, `ct_list`).

use crate::vm::{valid_name, Paths};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The socket's name, in a VM's own folder and inside `/run/nervi` for a container.
pub const SOCKET_NAME: &str = "guest.sock";
/// The virtio-serial port's name in the domain XML.
pub const VIRTIO_PORT: &str = "org.nervi.guest";
/// The socket's folder inside a container (the host's node folder is mounted here).
pub const CONTAINER_DIR: &str = "/run/nervi";
/// The socket as the guest unit of a container names it (`NERVI_GUEST_CHANNEL`).
pub const CONTAINER_SOCKET: &str = "/run/nervi/guest.sock";
/// How long a probe waits for its `result` before it gives up.
pub const PROBE_WAIT: Duration = Duration::from_secs(10);
const BACKOFF_START: Duration = Duration::from_millis(200);
const BACKOFF_MAX: Duration = Duration::from_secs(5);
const ACCEPT_POLL: Duration = Duration::from_millis(100);
const MAX_COUNT: u64 = 20;
const MAX_SIZE: u64 = 65_507;

/// The socket QEMU binds for a VM: in the node's own folder.
pub fn vm_socket(paths: &Paths, lab: &str, node: &str) -> PathBuf {
    paths.node_dir(lab, node).join(SOCKET_NAME)
}

/// The folder mounted at [`CONTAINER_DIR`] in a container: the node's own runtime folder.
pub fn ct_dir(paths: &Paths, lab: &str, node: &str) -> PathBuf {
    paths.run.join(lab).join(node)
}

/// The socket the agent listens on for a container (the same file the guest sees at [`CONTAINER_SOCKET`]).
pub fn ct_socket(paths: &Paths, lab: &str, node: &str) -> PathBuf {
    ct_dir(paths, lab, node).join(SOCKET_NAME)
}

fn key(lab: &str, node: &str) -> String {
    format!("{lab}/{node}")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What is known of one node's guest.
#[derive(Default)]
struct GuestState {
    online: bool,
    version: String,
    arch: String,
    hostname: String,
    last_seen: u64,
}

/// A live connection. The reader runs on its own clone of the stream; writes go through here.
struct Link {
    gen: u64,
    writer: Mutex<UnixStream>,
}

struct Worker {
    gen: u64,
    stop: Arc<AtomicBool>,
}

/// A pending probe: the node key, the connection's generation, and where its answer goes.
type Waiter = (String, u64, mpsc::Sender<Result<Value, String>>);

#[derive(Default)]
struct State {
    next_gen: u64,
    next_id: u64,
    guests: HashMap<String, GuestState>,
    links: HashMap<String, Arc<Link>>,
    /// id -> its waiter
    waiters: HashMap<String, Waiter>,
    workers: HashMap<String, Worker>,
}

fn state() -> MutexGuard<'static, State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The guest status of one node, for `vm_list` / `ct_list`: `{online, version, last_seen}`. A node that never had a guest is offline
/// with an empty version and a last_seen of 0.
pub fn status(lab: &str, node: &str) -> Value {
    let st = state();
    let guest = st.guests.get(&key(lab, node));
    json!({
        "online": guest.is_some_and(|g| g.online),
        "version": guest.map(|g| g.version.as_str()).unwrap_or(""),
        "last_seen": guest.map(|g| g.last_seen).unwrap_or(0),
    })
}

/// A status as if the guest had just said hello and sent a heartbeat. Tests only: the real status comes from a live connection.
#[cfg(test)]
pub(crate) fn record_for_test(lab: &str, node: &str, version: &str, last_seen: u64) {
    let mut st = state();
    let guest = st.guests.entry(key(lab, node)).or_default();
    guest.online = true;
    guest.version = version.into();
    guest.arch = "x86_64".into();
    guest.last_seen = last_seen;
}

/// How a node's channel is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// QEMU binds the socket; the agent connects (a VM).
    Connect,
    /// The agent binds the socket and accepts (a container).
    Listen,
}

/// Starts (or keeps) the broker of a VM: a connection to the socket QEMU binds, retried with backoff while the machine runs.
pub fn start_vm(paths: &Paths, lab: &str, node: &str) {
    start(paths, lab, node, Mode::Connect, None);
}

/// Starts (or keeps) the broker of a container: the agent binds the socket and accepts the guest's connection. `owner` is the
/// container's root on the host (the first mapped id), when the container is unprivileged; the folder is given to it, or left
/// permissive when the map is not known.
pub fn start_ct(paths: &Paths, lab: &str, node: &str, owner: Option<u32>) {
    start(paths, lab, node, Mode::Listen, owner);
}

fn start(paths: &Paths, lab: &str, node: &str, mode: Mode, owner: Option<u32>) {
    if !valid_name(lab) || !valid_name(node) {
        return;
    }
    let k = key(lab, node);
    let (socket, gen, stop) = {
        let mut st = state();
        // one broker per node: a second start (a poll, or a start of an already running machine) keeps the live one
        if st
            .workers
            .get(&k)
            .is_some_and(|w| !w.stop.load(Ordering::SeqCst))
        {
            return;
        }
        // a worker of the same node that is stopping is replaced: the new generation wins, and the old one stops at its next look
        if let Some(old) = st.workers.get(&k) {
            old.stop.store(true, Ordering::SeqCst);
        }
        st.next_gen += 1;
        let gen = st.next_gen;
        let stop = Arc::new(AtomicBool::new(false));
        st.workers.insert(
            k.clone(),
            Worker {
                gen,
                stop: stop.clone(),
            },
        );
        // a fresh start: nothing is known of this guest until it says hello
        if let Some(guest) = st.guests.get_mut(&k) {
            guest.online = false;
        }
        let socket = match mode {
            Mode::Connect => vm_socket(paths, lab, node),
            Mode::Listen => ct_socket(paths, lab, node),
        };
        (socket, gen, stop)
    };
    if mode == Mode::Listen {
        prepare_container_dir(paths, lab, node, owner);
    }
    let key = k.clone();
    let spawned = std::thread::Builder::new()
        .name(format!("nervi-guest-{lab}-{node}"))
        .spawn(move || match mode {
            Mode::Connect => connect_loop(&key, &socket, gen, &stop),
            Mode::Listen => accept_loop(&key, &socket, gen, &stop),
        });
    if spawned.is_err() {
        let mut st = state();
        if st.workers.get(&k).is_some_and(|w| w.gen == gen) {
            st.workers.remove(&k);
        }
    }
}

/// Stops the broker of a node (its machine stopped or was deleted) and forgets the guest.
pub fn stop(lab: &str, node: &str) {
    if !valid_name(lab) || !valid_name(node) {
        return;
    }
    let k = key(lab, node);
    let mut st = state();
    if let Some(worker) = st.workers.remove(&k) {
        worker.stop.store(true, Ordering::SeqCst);
    }
    if let Some(link) = st.links.remove(&k) {
        let _ = link.writer.lock().map(|w| w.shutdown(std::net::Shutdown::Both));
    }
    if let Some(guest) = st.guests.get_mut(&k) {
        guest.online = false;
    }
    fail_waiters(&mut st, &k, "the guest agent was stopped");
}

/// The folder a container's guest socket lives in, given to the container's root (or left permissive when the id map is not known).
fn prepare_container_dir(paths: &Paths, lab: &str, node: &str, owner: Option<u32>) {
    let dir = ct_dir(paths, lab, node);
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    // An unprivileged container's root is a mapped high id on this computer and must walk to the socket, as it walks to the image
    // layers (`ct::make_home_traversable` does the same for the home folder).
    if unsafe { libc::geteuid() } != 0 {
        for path in [&paths.run, &paths.run.join(lab), &dir] {
            if let Ok(meta) = std::fs::metadata(path) {
                let _ = std::fs::set_permissions(
                    path,
                    std::fs::Permissions::from_mode(meta.permissions().mode() | 0o055),
                );
            }
        }
    }
    match owner {
        Some(id) => {
            // a root agent can give the folder to the container's root; an ordinary one cannot (the id is only mapped inside the
            // container's namespace), so the folder stays the agent's and is left writable by both sides instead
            let given = std::os::unix::fs::chown(&dir, Some(id), Some(id)).is_ok();
            let mode = if given && unsafe { libc::geteuid() } == 0 { 0o755 } else { 0o777 };
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
        }
        // no map known: the guest may still connect, and the agent still binds the socket
        None => {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777));
        }
    }
}

/// A VM: keep trying the socket QEMU binds while the machine runs.
fn connect_loop(k: &str, socket: &Path, gen: u64, stop: &AtomicBool) {
    let mut pause = BACKOFF_START;
    while !stop.load(Ordering::SeqCst) {
        if let Ok(stream) = UnixStream::connect(socket) {
            pause = BACKOFF_START;
            serve(k, gen, stream, stop);
        }
        sleep_while_stopped(stop, pause);
        pause = (pause * 2).min(BACKOFF_MAX);
    }
    retire(k, gen);
}

/// A container: bind the socket and accept the guest, one connection at a time, while the container runs.
fn accept_loop(k: &str, socket: &Path, gen: u64, stop: &AtomicBool) {
    let mut pause = BACKOFF_START;
    while !stop.load(Ordering::SeqCst) {
        let _ = std::fs::remove_file(socket);
        if let Some(parent) = socket.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match UnixListener::bind(socket) {
            Ok(listener) => {
                let _ = std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o666));
                if listener.set_nonblocking(true).is_ok() {
                    loop {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        match listener.accept() {
                            Ok((stream, _)) => {
                                if stream.set_nonblocking(false).is_ok() {
                                    serve(k, gen, stream, stop);
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(ACCEPT_POLL);
                            }
                            Err(_) => {
                                std::thread::sleep(ACCEPT_POLL);
                            }
                        }
                    }
                }
                break;
            }
            Err(_) => {
                sleep_while_stopped(stop, pause);
                pause = (pause * 2).min(BACKOFF_MAX);
            }
        }
    }
    // the socket was ours: take it away so a stopped container leaves nothing behind
    let _ = std::fs::remove_file(socket);
    retire(k, gen);
}

fn sleep_while_stopped(stop: &AtomicBool, pause: Duration) {
    let deadline = std::time::Instant::now() + pause;
    while std::time::Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20).min(pause));
    }
}

/// One connection: read the guest's lines until it goes away.
fn serve(k: &str, gen: u64, stream: UnixStream, stop: &AtomicBool) {
    let Ok(read) = stream.try_clone() else {
        return;
    };
    let link = Arc::new(Link {
        gen,
        writer: Mutex::new(stream),
    });
    {
        let mut st = state();
        // a new generation replaced this worker while it was connecting: this stream is not the node's channel any more
        if st.workers.get(k).is_none_or(|w| w.gen != gen) || st.workers.get(k).is_some_and(|w| w.stop.load(Ordering::SeqCst)) {
            return;
        }
        st.links.insert(k.to_string(), link);
    }
    let mut reader = BufReader::new(read);
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => handle_line(k, gen, &line),
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }
    }
    // the guest went away (or the worker is stopping): nobody waits on it any more
    let mut st = state();
    if st.links.get(k).is_some_and(|l| l.gen == gen) {
        st.links.remove(k);
        if let Some(guest) = st.guests.get_mut(k) {
            guest.online = false;
        }
        fail_waiters(&mut st, k, "the guest agent disconnected");
    }
}

/// One line of the guest's protocol. A malformed line is ignored: the connection stays up.
fn handle_line(k: &str, gen: u64, line: &str) {
    let line = line.trim();
    if line.is_empty() {
        return;
    }
    let Ok(message) = serde_json::from_str::<Value>(line) else {
        return;
    };
    let mut st = state();
    // only the node's current connection may say what the guest is
    if st.links.get(k).is_none_or(|l| l.gen != gen) {
        return;
    }
    match message["type"].as_str().unwrap_or("") {
        "hello" => {
            let at = now();
            let guest = st.guests.entry(k.to_string()).or_default();
            guest.online = true;
            guest.version = message["version"].as_str().unwrap_or("").to_string();
            guest.arch = message["arch"].as_str().unwrap_or("").to_string();
            guest.hostname = message["hostname"].as_str().unwrap_or("").to_string();
            guest.last_seen = at;
        }
        "heartbeat" => {
            let at = message["at"].as_u64().unwrap_or_else(now);
            let guest = st.guests.entry(k.to_string()).or_default();
            guest.online = true;
            guest.last_seen = at;
        }
        "result" => {
            let Some(id) = message["id"].as_str() else {
                return;
            };
            let Some((_, _, tx)) = st.waiters.remove(id) else {
                return;
            };
            let mut answer = json!({
                "ok": message["ok"].as_bool().unwrap_or(false),
                "out": message["out"].as_str().unwrap_or(""),
                "route": message["route"].as_str().unwrap_or(""),
                "arp": message["arp"].as_str().unwrap_or(""),
            });
            if let Some(error) = message["error"].as_str().filter(|e| !e.is_empty()) {
                answer["error"] = json!(error);
            }
            let _ = tx.send(Ok(answer));
        }
        _ => {}
    }
}

fn fail_waiters(st: &mut State, k: &str, why: &str) {
    let ids: Vec<String> = st
        .waiters
        .iter()
        .filter(|(_, (key, _, _))| key == k)
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        if let Some((_, _, tx)) = st.waiters.remove(&id) {
            let _ = tx.send(Err(why.to_string()));
        }
    }
}

/// The worker ended: forget its link and its worker entry, if they are still its own.
fn retire(k: &str, gen: u64) {
    let mut st = state();
    if st.workers.get(k).is_some_and(|w| w.gen == gen) {
        st.workers.remove(k);
    }
    if st.links.get(k).is_some_and(|l| l.gen == gen) {
        st.links.remove(k);
        if let Some(guest) = st.guests.get_mut(k) {
            guest.online = false;
        }
    }
}

/// One probe's settings, as the site sends them.
#[derive(Clone, Debug)]
pub struct Probe<'a> {
    pub lab: &'a str,
    pub node: &'a str,
    pub kind: &'a str,
    pub target: &'a str,
    pub port: Option<u16>,
    pub count: u64,
    pub size: u64,
}

/// Sends one probe and waits for the `result` with the same id. `wait` is how long the guest has.
pub fn probe(request: Probe<'_>, wait: Duration) -> Result<Value, String> {
    let Probe {
        lab,
        node,
        kind,
        target,
        port,
        count,
        size,
    } = request;
    if !valid_name(lab) || !valid_name(node) {
        return Err("a lab or node name is not allowed".into());
    }
    if !matches!(kind, "icmp" | "tcp" | "udp") {
        return Err("the probe kind must be icmp, tcp or udp".into());
    }
    let k = key(lab, node);
    let (link, id, rx) = {
        let mut st = state();
        let Some(link) = st.links.get(&k).cloned() else {
            return Err(format!(
                "the guest agent of {node} is not connected; start the machine and check that nervi-guest is running"
            ));
        };
        st.next_id += 1;
        let id = format!("{}-{}", std::process::id(), st.next_id);
        let (tx, rx) = mpsc::channel();
        st.waiters.insert(id.clone(), (k.clone(), link.gen, tx));
        (link, id, rx)
    };
    let mut message = json!({"type": "probe", "id": id, "kind": kind, "target": target, "count": count, "size": size});
    if let Some(port) = port {
        message["port"] = json!(port);
    }
    let mut line = String::new();
    let _ = writeln!(line, "{message}");
    let written = link
        .writer
        .lock()
        .map_err(|_| "the guest channel is not usable".to_string())
        .and_then(|mut writer| {
            writer
                .write_all(line.as_bytes())
                .and_then(|_| writer.flush())
                .map_err(|e| format!("the guest channel could not be written: {e}"))
        });
    if let Err(e) = written {
        state().waiters.remove(&id);
        return Err(e);
    }
    let answer = rx.recv_timeout(wait);
    match answer {
        Ok(answer) => answer,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            state().waiters.remove(&id);
            Err(format!(
                "the guest agent of {node} did not answer in {} s",
                wait.as_secs().max(1)
            ))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(format!(
            "the guest agent of {node} went away before it answered"
        )),
    }
}

fn text<'a>(params: &'a Value, field: &str) -> Result<&'a str, String> {
    params
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field} is missing"))
}

/// The `guest_probe` request: its fields checked, then [`probe`] with the default wait.
pub fn probe_from(params: &Value) -> Result<Value, String> {
    let lab = text(params, "lab")?;
    let node = text(params, "node")?;
    let kind = text(params, "kind")?;
    if !matches!(kind, "icmp" | "tcp" | "udp") {
        return Err("the probe kind must be icmp, tcp or udp".into());
    }
    let target = text(params, "target")?.trim();
    target
        .parse::<IpAddr>()
        .map_err(|_| "the target must be an IP address".to_string())?;
    let port = match params.get("port").and_then(Value::as_u64) {
        Some(port) => Some(
            u16::try_from(port)
                .ok()
                .filter(|p| *p > 0)
                .ok_or("the port must be 1 to 65535")?,
        ),
        None => None,
    };
    if kind != "icmp" && port.is_none() {
        return Err(format!("a {kind} probe needs a port"));
    }
    let count = params.get("count").and_then(Value::as_u64).unwrap_or(3);
    if !(1..=MAX_COUNT).contains(&count) {
        return Err(format!("the count must be 1 to {MAX_COUNT}"));
    }
    let size = params.get("size").and_then(Value::as_u64).unwrap_or(64);
    if size > MAX_SIZE {
        return Err(format!("the size must be at most {MAX_SIZE} bytes"));
    }
    probe(
        Probe {
            lab,
            node,
            kind,
            target,
            port,
            count,
            size,
        },
        PROBE_WAIT,
    )
}

/// The `guest_*` requests. Returns None for a method that is not one of them.
pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if method != "guest_probe" {
        return None;
    }
    let params = params.clone();
    Some(
        tokio::task::spawn_blocking(move || probe_from(&params))
            .await
            .unwrap_or_else(|e| Err(e.to_string())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "nervi-guestchan-{name}-{}-{}",
                std::process::id(),
                now()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn paths(dir: &Dir) -> Paths {
        Paths {
            labs: dir.0.join("labs"),
            run: dir.0.join("run"),
            images: dir.0.join("images"),
        }
    }

    /// Connect to the agent's listener, giving it a moment to bind.
    fn connect(path: &Path) -> UnixStream {
        for _ in 0..100 {
            if let Ok(stream) = UnixStream::connect(path) {
                return stream;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the broker never listened on {}", path.display());
    }

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..200 {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("{what} did not happen");
    }

    fn ask<'a>(lab: &'a str, node: &'a str, kind: &'a str, target: &'a str, port: Option<u16>, count: u64, size: u64) -> Probe<'a> {
        Probe { lab, node, kind, target, port, count, size }
    }

    #[test]
    fn the_broker_speaks_the_guests_protocol_over_a_real_socket() {
        let dir = Dir::new("proto");
        let paths = paths(&dir);
        start_ct(&paths, "lproto", "n1", None);
        let socket = ct_socket(&paths, "lproto", "n1");
        let client = connect(&socket);
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);

        writer
            .write_all(b"{\"type\":\"hello\",\"version\":\"0.2.130\",\"arch\":\"x86_64\",\"hostname\":\"pc1\"}\n")
            .unwrap();
        wait_until("the hello", || status("lproto", "n1")["online"] == json!(true));
        let seen = status("lproto", "n1");
        assert_eq!(seen["version"], "0.2.130");
        assert!(seen["last_seen"].as_u64().unwrap() > 0);

        // a malformed line does not end the channel
        writer.write_all(b"this is not json\n").unwrap();
        writer.write_all(b"{\"type\":\"heartbeat\",\"at\":1750000000}\n").unwrap();
        wait_until("the heartbeat", || status("lproto", "n1")["last_seen"] == json!(1750000000));

        // the probe arrives as one line; the answer with its id comes back
        let guest = std::thread::spawn(move || {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let probe: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(probe["type"], "probe");
            assert_eq!(probe["kind"], "icmp");
            assert_eq!(probe["target"], "10.0.0.1");
            assert_eq!(probe["count"], 3);
            assert_eq!(probe["size"], 64);
            let answer = json!({"type": "result", "id": probe["id"], "ok": true, "out": "3 packets transmitted",
                                "route": "default via 10.0.0.254", "arp": "10.0.0.1 ether aa:bb"});
            writer
                .write_all(format!("{answer}\n").as_bytes())
                .unwrap();
            writer.flush().unwrap();
            // a moment later the guest goes away, which is what the test checks next
            std::thread::sleep(Duration::from_millis(300));
        });
        let answer = probe(ask("lproto", "n1", "icmp", "10.0.0.1", None, 3, 64), Duration::from_secs(5))
            .unwrap();
        assert_eq!(answer["ok"], json!(true));
        assert_eq!(answer["out"], "3 packets transmitted");
        assert_eq!(answer["route"], "default via 10.0.0.254");
        assert_eq!(answer["arp"], "10.0.0.1 ether aa:bb");
        guest.join().unwrap();

        // the guest goes away: the node is offline, and a probe says so clearly
        wait_until("the disconnect", || status("lproto", "n1")["online"] == json!(false));
        let refused = probe(ask("lproto", "n1", "icmp", "10.0.0.1", None, 3, 64), Duration::from_millis(200))
            .unwrap_err();
        assert!(refused.contains("not connected"), "{refused}");
        stop("lproto", "n1");
        let _ = std::fs::remove_file(&socket);
    }

    #[test]
    fn a_guest_that_never_answers_times_out_cleanly() {
        let dir = Dir::new("timeout");
        let paths = paths(&dir);
        start_ct(&paths, "ltimeout", "n1", None);
        let mut client = connect(&ct_socket(&paths, "ltimeout", "n1"));
        client
            .write_all(b"{\"type\":\"hello\",\"version\":\"1\",\"arch\":\"x86_64\",\"hostname\":\"pc\"}\n")
            .unwrap();
        wait_until("the hello", || status("ltimeout", "n1")["online"] == json!(true));
        let started = std::time::Instant::now();
        let answer = probe(ask("ltimeout", "n1", "tcp", "10.0.0.9", Some(443), 1, 0), Duration::from_millis(200))
            .unwrap_err();
        assert!(answer.contains("did not answer"), "{answer}");
        assert!(started.elapsed() < Duration::from_secs(5), "it waits only as long as it was told");
        // the probe line really reached the guest
        let mut line = String::new();
        BufReader::new(client.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let probe: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(probe["type"], "probe");
        assert_eq!(probe["port"], 443);
        stop("ltimeout", "n1");
    }

    #[test]
    fn a_node_without_a_guest_is_a_clear_error() {
        let answer = probe(ask("labsent", "n1", "icmp", "127.0.0.1", None, 3, 64), Duration::from_millis(50))
            .unwrap_err();
        assert!(answer.contains("not connected"), "{answer}");
        assert_eq!(
            status("labsent", "n1"),
            json!({"online": false, "version": "", "last_seen": 0})
        );
    }

    #[test]
    fn the_request_is_checked_before_anything_is_sent() {
        let ask = |value: Value| probe_from(&value).unwrap_err();
        assert!(ask(json!({"lab": "l1", "node": "n1", "kind": "http", "target": "10.0.0.1"})).contains("kind"));
        assert!(ask(json!({"lab": "l1", "node": "n1", "kind": "icmp", "target": "ten.example"})).contains("IP address"));
        assert!(ask(json!({"lab": "l1", "node": "n1", "kind": "tcp", "target": "10.0.0.1"})).contains("port"));
        assert!(ask(json!({"lab": "l1", "node": "n1", "kind": "tcp", "target": "10.0.0.1", "port": 0})).contains("port"));
        assert!(ask(json!({"lab": "l1", "node": "n1", "kind": "icmp", "target": "10.0.0.1", "count": 0})).contains("count"));
        assert!(ask(json!({"lab": "l1", "node": "n1", "kind": "icmp", "target": "10.0.0.1", "size": 70000})).contains("size"));
        for (lab, node) in [("../x", "n1"), ("l1", "n/1"), ("", "n1")] {
            let bad = json!({"lab": lab, "node": node, "kind": "icmp", "target": "10.0.0.1"});
            assert!(probe_from(&bad).is_err(), "{lab}/{node}");
        }
        // a valid one only fails because no guest is connected
        let good = json!({"lab": "l1", "node": "n1", "kind": "icmp", "target": "10.0.0.1"});
        assert!(probe_from(&good).unwrap_err().contains("not connected"));
    }

    #[test]
    fn a_listener_does_not_take_a_second_nodes_connection() {
        let dir = Dir::new("two");
        let paths = paths(&dir);
        start_ct(&paths, "ltwo", "n1", None);
        start_ct(&paths, "ltwo", "n2", None);
        let mut one = connect(&ct_socket(&paths, "ltwo", "n1"));
        one.write_all(b"{\"type\":\"hello\",\"version\":\"1\",\"arch\":\"x86_64\",\"hostname\":\"a\"}\n")
            .unwrap();
        wait_until("n1's hello", || status("ltwo", "n1")["online"] == json!(true));
        assert_eq!(status("ltwo", "n2")["online"], json!(false));
        // the same socket path gets its own link: a probe for n2 has nowhere to go
        assert!(probe(ask("ltwo", "n2", "icmp", "10.0.0.1", None, 1, 0), Duration::from_millis(50))
            .unwrap_err()
            .contains("not connected"));
        stop("ltwo", "n1");
        stop("ltwo", "n2");
    }
}
