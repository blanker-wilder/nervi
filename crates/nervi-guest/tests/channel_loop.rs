//! End-to-end tests of the guest's channel against a temp Unix socket that stands in for the host.
//!
//! The probe runner is a stub in every test, so nothing here sends a packet or runs a command: only the message layer and
//! the open/close loop are exercised.

use nervi_guest::channel::{Channel, Settings};
use nervi_guest::probe::PathProbe;
use nervi_guest::protocol::{ProbeMsg, DEFAULT_COUNT, DEFAULT_SIZE};
use nervi_guest::VERSION;
use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nervi-guest-channel-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A quiet heartbeat, so only the message under test arrives while it runs.
fn quiet() -> Settings {
    Settings {
        heartbeat: Duration::from_secs(30),
        backoff_min: Duration::from_millis(20),
        backoff_max: Duration::from_millis(50),
    }
}

fn no_probe() -> PathProbe {
    panic!("this test sends no probe")
}

/// The host's end of the channel: reads one JSON object per line, and fails the test instead of hanging.
struct Host {
    stream: UnixStream,
    buffer: Vec<u8>,
}

impl Host {
    fn send(&mut self, line: &str) {
        self.stream.write_all(line.as_bytes()).unwrap();
        self.stream.flush().unwrap();
    }

    fn next_json(&mut self) -> Value {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                let text = String::from_utf8_lossy(&line);
                return serde_json::from_str(text.trim()).unwrap();
            }
            if Instant::now() >= deadline {
                panic!("the guest sent no line in 5 s");
            }
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => panic!("the guest closed the channel"),
                Ok(read) => self.buffer.extend_from_slice(&chunk[..read]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => panic!("could not read from the guest: {e}"),
            }
        }
    }
}

struct Fixture {
    dir: PathBuf,
    listener: UnixListener,
    stop: Arc<AtomicBool>,
    lines: Arc<Mutex<Vec<String>>>,
    guest: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn start<F>(settings: Settings, run: F) -> (Self, Host)
    where
        F: FnMut(&ProbeMsg) -> PathProbe + Send + 'static,
    {
        let dir = temp_dir("loop");
        let socket = dir.join("guest.sock");
        let listener = UnixListener::bind(&socket).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let lines = Arc::new(Mutex::new(Vec::new()));
        let guest_stop = Arc::clone(&stop);
        let guest_lines = Arc::clone(&lines);
        let guest = thread::spawn(move || {
            let mut channel = Channel::with(vec![socket], settings, Box::new(run));
            let mut log = |line: &str| guest_lines.lock().unwrap().push(line.to_string());
            channel.serve(&guest_stop, &mut log);
        });

        let mut fixture = Self {
            dir,
            listener,
            stop,
            lines,
            guest: Some(guest),
        };
        let host = fixture.accept();
        (fixture, host)
    }

    fn accept(&mut self) -> Host {
        self.listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    return Host {
                        stream,
                        buffer: Vec::new(),
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        panic!("the guest did not open the channel in 5 s");
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("could not accept the guest: {e}"),
            }
        }
    }

    fn logged(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(guest) = self.guest.take() {
            let _ = guest.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_guest_says_hello_on_the_channel_it_opens() {
    let (fixture, mut host) = Fixture::start(quiet(), |_| no_probe());
    let hello = host.next_json();
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["version"], VERSION);
    assert_eq!(hello["arch"], std::env::consts::ARCH);
    let hostname = hello["hostname"].as_str().unwrap();
    assert!(!hostname.is_empty(), "{hostname}");
    assert!(fixture.logged().contains("opened"), "{}", fixture.logged());
}

#[test]
fn a_heartbeat_follows_the_interval_and_carries_the_time() {
    let settings = Settings {
        heartbeat: Duration::from_millis(100),
        ..quiet()
    };
    let (_fixture, mut host) = Fixture::start(settings, |_| no_probe());
    assert_eq!(host.next_json()["type"], "hello");

    let beat = host.next_json();
    assert_eq!(beat["type"], "heartbeat");
    let at = beat["at"].as_u64().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(at.abs_diff(now) <= 5, "at {at}, now {now}");

    let second = host.next_json();
    assert_eq!(second["type"], "heartbeat");
    assert!(second["at"].as_u64().unwrap() >= at);
}

#[test]
fn a_probe_gets_one_result_with_the_same_id_and_the_three_texts() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_by_stub = Arc::clone(&seen);
    let (fixture, mut host) = Fixture::start(quiet(), move |probe: &ProbeMsg| {
        seen_by_stub.lock().unwrap().push(probe.clone());
        PathProbe {
            ok: true,
            out: format!("ran {} on {}", probe.kind, probe.target),
            route: "Iface\tDestination\n".into(),
            arp: "10.0.0.1 52:54:00:00:00:01\n".into(),
        }
    });
    assert_eq!(host.next_json()["type"], "hello");

    host.send(
        "{\"type\":\"probe\",\"id\":\"probe-1\",\"kind\":\"tcp\",\"target\":\"10.0.0.1\",\"port\":443,\"count\":3,\"size\":64}\n",
    );
    let result = host.next_json();
    assert_eq!(result["type"], "result");
    assert_eq!(result["id"], "probe-1");
    assert_eq!(result["ok"], true);
    assert_eq!(result["out"], "ran tcp on 10.0.0.1");
    assert_eq!(result["route"], "Iface\tDestination\n");
    assert_eq!(result["arp"], "10.0.0.1 52:54:00:00:00:01\n");

    let entries = seen.lock().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, "probe-1");
    assert_eq!(
        (
            entries[0].kind.as_str(),
            entries[0].target.as_str(),
            entries[0].port,
            entries[0].count,
            entries[0].size,
        ),
        ("tcp", "10.0.0.1", 443, 3, 64)
    );
    drop(entries);

    // defaults fill in what the host leaves out
    host.send(
        "{\"type\":\"probe\",\"id\":\"probe-2\",\"kind\":\"icmp\",\"target\":\"10.0.0.1\"}\n",
    );
    assert_eq!(host.next_json()["id"], "probe-2");
    let entries = seen.lock().unwrap();
    assert_eq!(
        (entries[1].port, entries[1].count, entries[1].size),
        (0, DEFAULT_COUNT, DEFAULT_SIZE)
    );
    assert!(fixture.logged().contains("probe probe-1"));
}

#[test]
fn a_malformed_line_is_logged_and_the_loop_keeps_reading() {
    let (fixture, mut host) = Fixture::start(quiet(), |probe: &ProbeMsg| PathProbe {
        ok: false,
        out: format!("no {} here", probe.kind),
        route: String::new(),
        arp: String::new(),
    });
    assert_eq!(host.next_json()["type"], "hello");

    host.send("this is not json\n");
    host.send("{\"type\":\"nope\",\"id\":\"x\"}\n");
    host.send("\n");
    host.send("{\"type\":\"probe\",\"id\":\"after-the-noise\",\"kind\":\"udp\",\"target\":\"10.0.0.9\",\"port\":53}\n");

    let result = host.next_json();
    assert_eq!(result["id"], "after-the-noise");
    assert_eq!(result["type"], "result");
    assert_eq!(result["ok"], false);
    assert_eq!(result["out"], "no udp here");
    assert_eq!(result["route"], "");
    assert_eq!(result["arp"], "");

    let logs = fixture.logged();
    assert!(logs.contains("the line is not a probe"), "{logs}");
    assert!(logs.contains("is not probe"), "{logs}");
}

#[test]
fn a_closed_channel_is_opened_again() {
    let (mut fixture, mut host) = Fixture::start(quiet(), |_| PathProbe {
        ok: true,
        out: "stub".into(),
        route: String::new(),
        arp: String::new(),
    });
    assert_eq!(host.next_json()["type"], "hello");
    drop(host);

    let mut second = fixture.accept();
    let hello = second.next_json();
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["version"], VERSION);
    assert!(
        fixture.logged().contains("the channel closed"),
        "{}",
        fixture.logged()
    );
    assert!(fixture.logged().contains("opened"), "{}", fixture.logged());
}
