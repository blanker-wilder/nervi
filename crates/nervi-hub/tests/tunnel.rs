//! The tunnel end to end, in one process: a fake Rails, the real hub, and the real agent library.

use nervi_agent::identity::Identity;
use nervi_agent::session::{self, SessionError};
use nervi_hub::hub::{ws_router, Hub};
use nervi_hub::rails::{Rails, Target};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};

const SECRET: &str = "a-test-secret-of-16+";

#[derive(Default)]
struct RailsState {
    keys: HashMap<u64, String>,
    revoked: HashSet<u64>,
    events: Vec<(u64, String)>,
    bodies: Vec<Value>,
    started: u32,
}

/// Just enough of Rails' internal API: one valid code, "GOODCODE", and the calls the hub makes.
async fn fake_rails() -> (SocketAddr, Arc<Mutex<RailsState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(RailsState::default()));
    let shared = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let state = Arc::clone(&shared);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let (head_len, content_len) = loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..p]).to_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (p + 4, len);
                    }
                };
                while raw.len() < head_len + content_len {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&raw[..head_len]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                let authorized = head.contains(&format!("Bearer {SECRET}"));
                let body: Value = serde_json::from_slice(&raw[head_len..]).unwrap_or(Value::Null);
                let (status, reply) = if !authorized {
                    (401, json!({"error": "unauthorized"}))
                } else {
                    route(&state, &path, &body)
                };
                let text = reply.to_string();
                let response = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    (addr, state)
}

fn route(state: &Mutex<RailsState>, path: &str, body: &Value) -> (u16, Value) {
    let mut s = state.lock().unwrap();
    match path {
        "/internal/nervi/hub/started" => {
            s.started += 1;
            (200, json!({}))
        }
        "/internal/nervi/agents/enroll" => {
            if body["code"] != "GOODCODE" {
                return (
                    422,
                    json!({"error": "that code is not valid or has expired"}),
                );
            }
            let id = s.keys.len() as u64 + 1;
            s.keys
                .insert(id, body["public_key"].as_str().unwrap().to_string());
            (200, json!({"host_id": id}))
        }
        "/internal/nervi/agents/auth" => {
            let id = body["host_id"].as_u64().unwrap_or(0);
            if s.revoked.contains(&id) {
                return (
                    403,
                    json!({"error": "this computer was revoked", "revoked": true, "data": "keep"}),
                );
            }
            match s.keys.get(&id) {
                Some(key) => (200, json!({"public_key": key})),
                None => (404, json!({"error": "unknown host"})),
            }
        }
        "/internal/nervi/agents/state" => {
            s.bodies.push(body.clone());
            s.events.push((
                body["host_id"].as_u64().unwrap(),
                body["event"].as_str().unwrap().to_string(),
            ));
            (200, json!({}))
        }
        _ => (404, json!({})),
    }
}

/// The hub on its own runtime in its own thread, so stopping it really drops every connection (like a restart does).
struct RunningHub {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RunningHub {
    fn start(rails: SocketAddr, ws: SocketAddr, api: SocketAddr, ports: SocketAddr) -> Self {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (up_tx, up_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let hub = Hub::new(
                    Rails {
                        target: Target::Tcp(rails.to_string()),
                        host: "rails.test".into(),
                        secret: SECRET.into(),
                    },
                    SECRET.into(),
                );
                let bind = |addr: SocketAddr| async move {
                    let socket = TcpSocket::new_v4().unwrap();
                    socket.set_reuseaddr(true).unwrap();
                    socket.bind(addr).unwrap();
                    socket.listen(128).unwrap()
                };
                let (ws_listener, api_listener, ports_listener) =
                    (bind(ws).await, bind(api).await, bind(ports).await);
                let announcer = Arc::clone(&hub);
                tokio::spawn(async move { announcer.announce_start().await.unwrap() });
                tokio::spawn(axum::serve(ws_listener, ws_router(Arc::clone(&hub))).into_future());
                tokio::spawn(nervi_hub::ports::serve(ports_listener, Arc::clone(&hub)));
                tokio::spawn(axum::serve(api_listener, nervi_hub::api::router(hub)).into_future());
                up_tx.send(()).unwrap();
                let _ = stopped.await;
            });
        });
        up_rx.recv().unwrap();
        Self {
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn stop(&mut self) {
        let _ = self.stop.take().map(|s| s.send(()));
        let _ = self.thread.take().map(|t| t.join());
    }
}

impl Drop for RunningHub {
    fn drop(&mut self) {
        self.stop();
    }
}

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

struct World {
    rails: Arc<Mutex<RailsState>>,
    rails_addr: SocketAddr,
    ws: SocketAddr,
    api: SocketAddr,
    ports: SocketAddr,
    hub: RunningHub,
}

impl World {
    async fn new() -> Self {
        let (rails_addr, rails) = fake_rails().await;
        let (ws, api, ports) = (free_addr(), free_addr(), free_addr());
        let hub = RunningHub::start(rails_addr, ws, api, ports);
        Self {
            rails,
            rails_addr,
            ws,
            api,
            ports,
            hub,
        }
    }

    fn url(&self) -> String {
        format!("ws://{}/nervi/ws", self.ws)
    }

    fn api(&self) -> Rails {
        Rails {
            target: Target::Tcp(self.api.to_string()),
            host: "hub".into(),
            secret: SECRET.into(),
        }
    }

    fn restart_hub(&mut self) {
        self.hub.stop();
        self.hub = RunningHub::start(self.rails_addr, self.ws, self.api, self.ports);
    }

    async fn events_include(&self, host: u64, event: &str, at_least: usize) {
        for _ in 0..200 {
            if self
                .rails
                .lock()
                .unwrap()
                .events
                .iter()
                .filter(|(h, e)| *h == host && e == event)
                .count()
                >= at_least
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "Rails never heard {event} x{at_least} for host {host}; it heard {:?}",
            self.rails.lock().unwrap().events
        );
    }
}

fn state_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("nervi-tunnel-test-{name}-{}", std::process::id()))
}

fn fresh_state_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nervi-tunnel-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

async fn enrolled(world: &World, name: &str) -> Identity {
    let identity = session::enroll(&world.url(), "GOODCODE", &fresh_state_dir(name), false)
        .await
        .expect("enrol");
    // the enrolment connection counts as the host being online until the hub notices it closed; let it go before the test goes on
    for _ in 0..100 {
        let (_, list) = world.api().request("GET", "/agents", None).await.unwrap();
        if list == json!([]) {
            return identity;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the hub kept the enrolment connection");
}

#[tokio::test]
async fn an_agent_enrols_connects_and_answers_requests() {
    let world = World::new().await;
    let identity = enrolled(&world, "enrol").await;
    assert_eq!(identity.host_id, 1);
    assert_eq!(
        Identity::load(&state_dir("enrol")).unwrap().host_id,
        1,
        "the identity was saved"
    );

    let running = tokio::spawn({
        let identity = identity.clone();
        async move { session::run(&identity).await }
    });
    world.connected(1).await;
    world.events_include(1, "doctor", 1).await;
    assert!(
        world.rails.lock().unwrap().started >= 1,
        "Rails was told the hub started"
    );

    let api = world.api();
    let (status, agents) = api.request("GET", "/agents", None).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(agents[0]["host_id"], 1);
    assert_eq!(agents[0]["version"], nervi_agent::VERSION);

    let (_, pong) = api
        .post("/agents/1/rpc", &json!({"method": "ping"}))
        .await
        .unwrap();
    assert_eq!(pong["result"]["pong"], true);
    let (_, doctor) = api
        .post("/agents/1/rpc", &json!({"method": "doctor"}))
        .await
        .unwrap();
    assert!(doctor["result"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "iproute2"));
    let (_, unknown) = api
        .post(
            "/agents/1/rpc",
            &json!({"method": "run", "params": {"cmd": "id"}}),
        )
        .await
        .unwrap();
    assert_eq!(
        unknown["error"]["code"], -32601,
        "there is no run-a-command method"
    );
    let (status, _) = api
        .post("/agents/99/rpc", &json!({"method": "ping"}))
        .await
        .unwrap();
    assert_eq!(status, 404, "an agent that is not connected");

    let stranger = Rails {
        secret: "not-the-secret-at-all".into(),
        ..api
    };
    assert_eq!(
        stranger.request("GET", "/agents", None).await.unwrap().0,
        401
    );
    running.abort();
}

#[tokio::test]
async fn a_wrong_or_used_code_is_refused() {
    let world = World::new().await;
    let result = session::enroll(&world.url(), "NOPE", &fresh_state_dir("badcode"), false).await;
    assert_eq!(
        result.unwrap_err(),
        SessionError::Refused("that code is not valid or has expired".into())
    );
    assert!(
        Identity::load(&state_dir("badcode")).is_err(),
        "nothing was saved"
    );
}

#[tokio::test]
async fn a_signature_from_another_key_is_refused() {
    let world = World::new().await;
    let identity = enrolled(&world, "forged").await;
    let (other_secret, _) = nervi_agent::identity::new_key().unwrap();
    let forged = Identity {
        secret_key: other_secret,
        ..identity
    };
    let mut ready = false;
    let result = session::session(&forged, &mut ready).await;
    assert!(matches!(result, Err(SessionError::Refused(why)) if why.contains("signature")));
    assert!(!ready);
}

#[tokio::test]
async fn a_revoked_agent_is_disconnected_and_cannot_return() {
    let world = World::new().await;
    let identity = enrolled(&world, "revoke").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;

    world.rails.lock().unwrap().revoked.insert(1);
    let (status, _) = world
        .api()
        .post("/agents/1/revoke", &json!({}))
        .await
        .unwrap();
    assert_eq!(status, 204);
    let why = tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .expect("the agent stops")
        .unwrap();
    assert_eq!(why, nervi_proto::rpc::REVOKED_KEEP_DATA);
    world.events_include(1, "offline", 1).await;
    assert_eq!(
        world.api().request("GET", "/agents", None).await.unwrap().1,
        json!([])
    );

    let again = Identity::load(&state_dir("revoke")).unwrap();
    let mut ready = false;
    assert_eq!(
        session::session(&again, &mut ready).await,
        Err(SessionError::Refused(
            nervi_proto::rpc::REVOKED_KEEP_DATA.into()
        ))
    );
}

#[tokio::test]
async fn an_agent_survives_a_hub_restart() {
    let mut world = World::new().await;
    let identity = enrolled(&world, "restart").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;

    world.restart_hub();
    world.connected(1).await; // the agent found the new hub by itself
    for _ in 0..50 {
        if world.rails.lock().unwrap().started >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        world.rails.lock().unwrap().started >= 2,
        "the restarted hub told Rails"
    );
    let (status, pong) = world
        .api()
        .post("/agents/1/rpc", &json!({"method": "ping"}))
        .await
        .unwrap();
    assert_eq!(status, 200, "{pong}");
    assert_eq!(pong["result"]["pong"], true);
    running.abort();
}

impl World {
    /// Waits until the hub lists host `id` as connected.
    async fn connected(&self, id: u64) {
        for _ in 0..200 {
            let (_, list) = self
                .api()
                .request("GET", "/agents", None)
                .await
                .unwrap_or((0, Value::Null));
            if list
                .as_array()
                .is_some_and(|l| l.iter().any(|a| a["host_id"] == id))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("host {id} never showed up in the hub's list");
    }
}

#[tokio::test]
async fn the_owners_choice_about_the_data_reaches_the_agent() {
    let world = World::new().await;
    let identity = enrolled(&world, "wipe").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;

    let (status, _) = world
        .api()
        .post("/agents/1/revoke", &json!({"data": "delete"}))
        .await
        .unwrap();
    assert_eq!(status, 204);
    let why = tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .expect("the agent stops")
        .unwrap();
    assert_eq!(why, nervi_proto::rpc::REVOKED_DELETE_DATA);
}

#[tokio::test]
async fn the_agent_reports_what_the_machine_is_and_then_what_it_is_doing() {
    let world = World::new().await;
    let identity = enrolled(&world, "telemetry").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;

    // facts come at once
    world.events_include(1, "facts", 1).await;
    let facts = world
        .rails
        .lock()
        .unwrap()
        .bodies
        .iter()
        .find(|b| b["event"] == "facts")
        .cloned()
        .unwrap();
    assert!(facts["facts"]["mem_total"].as_u64().unwrap() > 0);
    assert!(facts["facts"]["cpu_cores"].as_u64().unwrap() > 0);
    assert_eq!(facts["facts"]["arch"], std::env::consts::ARCH);

    // the first reading comes after one 15-second interval
    for _ in 0..200 {
        if world
            .rails
            .lock()
            .unwrap()
            .events
            .iter()
            .any(|(_, e)| e == "telemetry")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let sample = world
        .rails
        .lock()
        .unwrap()
        .bodies
        .iter()
        .find(|b| b["event"] == "telemetry")
        .cloned()
        .expect("a telemetry event within 20 s");
    let s = &sample["sample"];
    assert!(s["mem_total"].as_u64().unwrap() >= s["mem_used"].as_u64().unwrap());
    assert!((0.0..=100.0).contains(&s["cpu_pct"].as_f64().unwrap()));
    assert!(s["load1"].as_f64().unwrap() >= 0.0);
    running.abort();
}

#[tokio::test]
async fn the_agent_lists_the_machines_on_the_computer_at_once() {
    let world = World::new().await;
    let identity = enrolled(&world, "workloads").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;

    world.events_include(1, "workloads", 1).await;
    let body = world
        .rails
        .lock()
        .unwrap()
        .bodies
        .iter()
        .find(|b| b["event"] == "workloads")
        .cloned()
        .unwrap();
    // whatever tools this machine has: the machines and the notes are both lists, and a missing tool is a note, not silence
    assert!(body["workloads"]["machines"].is_array());
    assert!(body["workloads"]["notes"].is_array());
    for machine in body["workloads"]["machines"].as_array().unwrap() {
        assert!(["vm", "container"].contains(&machine["kind"].as_str().unwrap()));
        assert!(
            ["running", "paused", "stopped", "other"].contains(&machine["state"].as_str().unwrap())
        );
    }
    running.abort();
}

// ---- consoles ----

/// The agent's run folder, one per test process (the agent reads it from the environment, so tests that need it must agree on it and use
/// folders of their own inside it).
fn shared_run_dir() -> PathBuf {
    static RUN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    RUN.get_or_init(|| {
        let run = std::env::temp_dir().join(format!("nervi-hub-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run).unwrap();
        std::env::set_var("NERVI_RUN_DIR", &run);
        run
    })
    .clone()
}

type Viewer =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn ticket_for(host: u64, kind: &str, lab: &str, node: &str, exp_in: i64, jti: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    nervi_hub::ticket::sign(
        SECRET,
        &json!({"host": host, "kind": kind, "lab": lab, "node": node, "user": 1, "exp": now + exp_in, "jti": jti}),
    )
}

async fn viewer(world: &World, ticket: &str) -> Viewer {
    let url = format!("ws://{}/nervi/console?ticket={ticket}", world.ws);
    tokio_tungstenite::connect_async(url)
        .await
        .expect("the browser connects")
        .0
}

/// The next message of a viewer: its bytes, or the close it got.
async fn heard(v: &mut Viewer) -> Result<Vec<u8>, (u16, String)> {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), v.next())
            .await
            .expect("something within 5 s");
        match message {
            Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
            Some(Ok(Message::Close(Some(frame)))) => {
                return Err((frame.code.into(), frame.reason.to_string()))
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            None | Some(Err(_)) | Some(Ok(Message::Close(None))) => {
                return Err((0, "dropped".into()))
            }
            Some(Ok(_)) => continue,
        }
    }
}

async fn said(v: &mut Viewer, data: Message) {
    use futures_util::SinkExt;
    v.send(data).await.unwrap();
}

use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn three_browser_tabs_share_a_console_and_a_screen() {
    let run = shared_run_dir();
    let _ = std::fs::remove_dir_all(run.join("lab1"));
    std::fs::create_dir_all(run.join("lab1")).unwrap();
    let serial = tokio::net::UnixListener::bind(run.join("lab1/r1.serial")).unwrap();
    let vnc = tokio::net::UnixListener::bind(run.join("lab1/r1.vnc")).unwrap();

    let world = World::new().await;
    let identity = enrolled(&world, "console").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;

    // three tabs on the terminal
    let mut tabs = Vec::new();
    for i in 0..3 {
        tabs.push(
            viewer(
                &world,
                &ticket_for(1, "serial", "lab1", "r1", 60, &format!("s{i}")),
            )
            .await,
        );
    }
    let (mut qemu, _) = serial.accept().await.unwrap();
    qemu.write_all(b"R1 login: ").await.unwrap();
    // a tab that joined a moment later still gets the line, either as scrollback or live
    for tab in &mut tabs {
        let mut got = Vec::new();
        while got.len() < 10 {
            got.extend(heard(tab).await.expect("output"));
        }
        assert_eq!(got, b"R1 login: ");
    }
    // the third tab types; the machine hears it
    said(&mut tabs[2], Message::Binary(b"admin\r".to_vec().into())).await;
    let mut typed = [0u8; 6];
    qemu.read_exact(&mut typed).await.unwrap();
    assert_eq!(&typed, b"admin\r");

    // three tabs on the screen at the same time
    let mut screens = Vec::new();
    let mut vnc_ends = Vec::new();
    for i in 0..3 {
        screens.push(
            viewer(
                &world,
                &ticket_for(1, "screen", "lab1", "r1", 60, &format!("v{i}")),
            )
            .await,
        );
        vnc_ends.push(vnc.accept().await.unwrap().0);
    }
    for (i, end) in vnc_ends.iter_mut().enumerate() {
        end.write_all(format!("RFB-{i}").as_bytes()).await.unwrap();
    }
    for (i, screen) in screens.iter_mut().enumerate() {
        assert_eq!(
            heard(screen).await.expect("screen bytes"),
            format!("RFB-{i}").as_bytes()
        );
    }
    said(&mut screens[1], Message::Binary(vec![9, 8, 7].into())).await;
    let mut got = [0u8; 3];
    vnc_ends[1].read_exact(&mut got).await.unwrap();
    assert_eq!(got, [9, 8, 7]);

    // the machine's console ends: every tab is told why, in the close frame
    drop(qemu);
    for tab in &mut tabs {
        let (code, reason) = heard(tab).await.expect_err("closed");
        assert_eq!(
            (code, reason.as_str()),
            (4000, "the machine closed its console")
        );
    }
    running.abort();
    let _ = std::fs::remove_dir_all(run.join("lab1"));
}

#[tokio::test]
async fn bad_tickets_are_refused_with_a_reason() {
    let world = World::new().await;
    let identity = enrolled(&world, "tickets").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;

    // forged, expired, used twice, and for a computer that is not connected
    let mut forged = viewer(
        &world,
        &ticket_for(1, "serial", "lab1", "r1", 60, "f1").replace('.', "x."),
    )
    .await;
    assert_eq!(heard(&mut forged).await.unwrap_err().0, 4003);

    let mut expired = viewer(&world, &ticket_for(1, "serial", "lab1", "r1", -5, "e1")).await;
    let (code, reason) = heard(&mut expired).await.unwrap_err();
    assert_eq!(code, 4003);
    assert!(reason.contains("expired"), "{reason}");

    let once = ticket_for(1, "serial", "nolab", "zz", 60, "u1");
    let mut first = viewer(&world, &once).await; // no QEMU socket, so the agent refuses, but the ticket is spent
    let _ = heard(&mut first).await;
    let mut second = viewer(&world, &once).await;
    let (code, reason) = heard(&mut second).await.unwrap_err();
    assert_eq!(code, 4003);
    assert!(reason.contains("already used"), "{reason}");

    let mut away = viewer(&world, &ticket_for(77, "serial", "lab1", "r1", 60, "a1")).await;
    assert_eq!(heard(&mut away).await.unwrap_err().0, 4004);
    running.abort();
}

#[tokio::test]
async fn a_machine_that_is_off_says_so_in_the_close() {
    let world = World::new().await;
    let identity = enrolled(&world, "off").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;
    let mut tab = viewer(&world, &ticket_for(1, "serial", "lab1", "r9", 60, "o1")).await;
    let (code, reason) = heard(&mut tab).await.unwrap_err();
    assert_eq!(code, 4000);
    assert!(reason.contains("switched on"), "{reason}");
    running.abort();
}

/// An agent written by hand: signs in like the real one, says it can open a socket of its own for a console, and then does what the
/// test tells it, so the hub's answer to an agent that does not open the socket can be seen.
async fn fake_agent(world: &World, identity: &Identity) -> Viewer {
    use futures_util::{SinkExt, StreamExt};
    use nervi_proto::rpc::*;
    use nervi_proto::{Frame, FrameType};
    let (mut ws, _) = tokio_tungstenite::connect_async(world.url()).await.unwrap();
    let hello = loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Binary(bytes) => break Frame::decode(&bytes).unwrap(),
            _ => continue,
        }
    };
    let request: Request = serde_json::from_slice(&hello.payload).unwrap();
    let hello: Hello = serde_json::from_value(request.params).unwrap();
    let nonce = b64_decode(&hello.nonce).unwrap();
    let signature = {
        use ed25519_dalek::Signer;
        b64_encode(
            &identity
                .signing_key()
                .unwrap()
                .sign(&auth_message(&nonce))
                .to_bytes(),
        )
    };
    let credentials = Credentials::Auth {
        host_id: identity.host_id,
        signature,
        info: AgentInfo {
            version: "0.2.99".into(),
            arch: "x86_64".into(),
            hostname: "fake".into(),
            features: vec![FEATURE_STREAM_SOCKETS.into()],
        },
    };
    let answer = Response::ok(request.id, serde_json::to_value(credentials).unwrap());
    let frame = Frame::new(FrameType::Rpc, 0, serde_json::to_vec(&answer).unwrap());
    ws.send(Message::Binary(frame.encode().into()))
        .await
        .unwrap();
    ws
}

/// The next frame of a hand-made agent's connection.
async fn frame_of(ws: &mut Viewer) -> nervi_proto::Frame {
    use futures_util::StreamExt;
    loop {
        let message = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("a frame within 10 s")
            .expect("the hub is still there")
            .expect("no error");
        if let Message::Binary(bytes) = message {
            let frame = nervi_proto::Frame::decode(&bytes).unwrap();
            if frame.channel != 0 {
                return frame;
            }
        }
    }
}

#[tokio::test]
async fn a_console_whose_agent_does_not_open_its_socket_goes_over_the_shared_connection() {
    use futures_util::SinkExt;
    use nervi_proto::{Frame, FrameType};
    let world = World::new().await;
    let identity = enrolled(&world, "fallback").await;
    let mut agent = fake_agent(&world, &identity).await;
    world.connected(1).await;

    let mut tab = viewer(&world, &ticket_for(1, "serial", "lab1", "r1", 60, "f1")).await;
    // asked first for a socket of its own, with a one-time token...
    let first = frame_of(&mut agent).await;
    assert_eq!(first.kind, FrameType::Open);
    let asked: Value = serde_json::from_slice(&first.payload).unwrap();
    assert_eq!(asked["kind"], "serial");
    assert!(
        asked["stream"].as_str().is_some_and(|t| t.len() >= 32),
        "{asked}"
    );
    // ...which this agent never opens; after the wait the request is cancelled and made again, now without a token
    let cancelled = frame_of(&mut agent).await;
    assert_eq!(
        (cancelled.kind, cancelled.channel),
        (FrameType::Close, first.channel)
    );
    let again = frame_of(&mut agent).await;
    assert_eq!(again.kind, FrameType::Open);
    assert_ne!(again.channel, first.channel);
    let again_asked: Value = serde_json::from_slice(&again.payload).unwrap();
    assert!(again_asked.get("stream").is_none(), "{again_asked}");
    // and the console works over the shared connection, both ways
    let output = Frame::new(FrameType::Data, again.channel, b"R1> ".to_vec());
    agent
        .send(Message::Binary(output.encode().into()))
        .await
        .unwrap();
    assert_eq!(heard(&mut tab).await.unwrap(), b"R1> ");
    said(&mut tab, Message::Binary(b"show\r".to_vec().into())).await;
    let typed = frame_of(&mut agent).await;
    assert_eq!(
        (typed.kind, typed.channel, typed.payload),
        (FrameType::Data, again.channel, b"show\r".to_vec())
    );
}

#[tokio::test]
async fn a_socket_nobody_asked_for_is_refused() {
    let world = World::new().await;
    let url = format!(
        "ws://{}/nervi/ws?stream=0123456789abcdef0123456789abcdef",
        world.ws
    );
    let mut socket = tokio_tungstenite::connect_async(url).await.unwrap().0;
    let (code, reason) = heard(&mut socket).await.unwrap_err();
    assert_eq!(code, 4001);
    assert!(reason.contains("nothing is waiting"), "{reason}");
}

// ---- published ports ----

fn target_for(host: u64, lab: &str, node: &str, port: u16, exp_in: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    nervi_hub::ticket::sign(
        SECRET,
        &json!({"host": host, "lab": lab, "node": node, "port": port, "exp": now + exp_in}),
    )
}

/// One web request to the hub's port listener, the way nginx makes it; everything the hub sends back until it hangs up.
async fn web_request(world: &World, target: Option<&str>, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(world.ports).await.unwrap();
    let header = target
        .map(|t| format!("X-Nervi-Target: {t}\r\n"))
        .unwrap_or_default();
    stream
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: abc.labs.test\r\n{header}Connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer))
        .await
        .expect("an answer within 10 s")
        .unwrap();
    String::from_utf8_lossy(&answer).into_owned()
}

#[tokio::test]
async fn a_web_request_with_a_signed_target_reaches_the_containers_port() {
    let run = shared_run_dir();
    std::fs::create_dir_all(run.join("pg1")).unwrap();
    // a container's web server, and the lease that says where it is
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = web.local_addr().unwrap().port();
    let mac = nervi_agent::vm::mac_for("pg1", "c1", 0);
    std::fs::write(
        run.join("pg1/dnsmasq.leases"),
        format!("9999999999 {mac} 127.0.0.1 c1 *\n"),
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(String::new()));
    let seen_by_server = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = web.accept().await.unwrap();
            let seen = Arc::clone(&seen_by_server);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                *seen.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = conn
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
            });
        }
    });

    let world = World::new().await;
    let identity = enrolled(&world, "ports").await;
    let running = tokio::spawn(async move { session::run(&identity).await });
    world.connected(1).await;

    let answer = web_request(
        &world,
        Some(&target_for(1, "pg1", "c1", port, 60)),
        "/page?x=1",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    assert!(answer.ends_with("hello"), "{answer}");
    let request = seen.lock().unwrap().clone();
    assert!(
        request.starts_with("GET /page?x=1 HTTP/1.1\r\nHost: abc.labs.test\r\n"),
        "{request}"
    );
    assert!(
        !request.to_lowercase().contains("x-nervi-target"),
        "the container never sees the target: {request}"
    );

    // refused: no target, a target for another secret or one that ran out, a computer that is not connected
    assert!(web_request(&world, None, "/")
        .await
        .starts_with("HTTP/1.1 403"));
    assert!(web_request(&world, Some("junk.junk"), "/")
        .await
        .starts_with("HTTP/1.1 403"));
    assert!(
        web_request(&world, Some(&target_for(1, "pg1", "c1", port, -5)), "/")
            .await
            .starts_with("HTTP/1.1 403")
    );
    let offline = web_request(&world, Some(&target_for(77, "pg1", "c1", port, 60)), "/").await;
    assert!(
        offline.starts_with("HTTP/1.1 502") && offline.contains("not connected"),
        "{offline}"
    );
    // nothing listens on that port: the reason reaches the browser as a plain 502
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let nothing = web_request(
        &world,
        Some(&target_for(1, "pg1", "c1", closed_port, 60)),
        "/",
    )
    .await;
    assert!(
        nothing.starts_with("HTTP/1.1 502") && nothing.contains("nothing answers"),
        "{nothing}"
    );
    running.abort();
    let _ = std::fs::remove_dir_all(run.join("pg1"));
}
