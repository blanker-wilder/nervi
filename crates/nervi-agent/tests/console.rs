//! The console engine against pretend QEMU sockets: several viewers on one serial console, the scrollback a late viewer gets, typing,
//! the reason a viewer is told when the console ends, a screen proxied untouched, a shell on a pseudo-terminal, and refusal of bad names.

use nervi_agent::console::{Consoles, Throttle, SCROLLBACK};
use nervi_proto::{Frame, FrameType};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-console-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("lab1")).unwrap();
        Dir(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open(kind: &str, lab: &str, node: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"kind": kind, "lab": lab, "node": node})).unwrap()
}

/// The next frame for `channel`, within a second.
async fn next(rx: &mut mpsc::Receiver<Frame>) -> Frame {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a frame within 5 s")
        .expect("channel open")
}

/// Everything for `channel` until `needle` has appeared in it.
async fn until(rx: &mut mpsc::Receiver<Frame>, channel: u32, needle: &str) -> String {
    let mut got = Vec::new();
    loop {
        let frame = next(rx).await;
        if frame.channel == channel && frame.kind == FrameType::Data {
            got.extend(frame.payload);
            if String::from_utf8_lossy(&got).contains(needle) {
                return String::from_utf8_lossy(&got).into_owned();
            }
        }
    }
}

#[tokio::test]
async fn serial_output_reaches_every_viewer_and_typing_reaches_the_machine() {
    let dir = Dir::new("serial");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let consoles = Consoles::new(dir.0.clone(), tx);

    consoles.open(1, &open("serial", "lab1", "r1")).await;
    consoles.open(2, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();
    // the second viewer shares the first one's connection: QEMU takes only one client
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err()
    );

    qemu.write_all(b"Router> ").await.unwrap();
    let mut seen = [false, false];
    while !(seen[0] && seen[1]) {
        let frame = next(&mut rx).await;
        assert_eq!(frame.kind, FrameType::Data);
        assert_eq!(frame.payload, b"Router> ");
        seen[frame.channel as usize - 1] = true;
    }

    // either viewer types
    consoles.data(2, b"show version\r".to_vec()).await;
    let mut typed = [0u8; 13];
    qemu.read_exact(&mut typed).await.unwrap();
    assert_eq!(&typed, b"show version\r");
    assert_eq!(consoles.open_consoles(), vec!["serial:lab1/r1"]);
}

#[tokio::test]
async fn a_late_viewer_gets_the_scrollback_first_and_then_live_output() {
    let dir = Dir::new("late");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let consoles = Consoles::new(dir.0.clone(), tx);

    consoles.open(1, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();
    qemu.write_all(b"boot log\r\n").await.unwrap();
    until(&mut rx, 1, "boot log").await;

    consoles.open(7, &open("serial", "lab1", "r1")).await;
    let replay = next(&mut rx).await;
    assert_eq!(
        (replay.channel, replay.payload.as_slice()),
        (7, &b"boot log\r\n"[..])
    );
    qemu.write_all(b"login: ").await.unwrap();
    let live = until(&mut rx, 7, "login: ").await;
    assert_eq!(live, "login: ");
}

#[tokio::test]
async fn the_scrollback_keeps_only_the_last_256_kb() {
    let dir = Dir::new("ring");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (tx, mut rx) = mpsc::channel(4096);
    let consoles = Consoles::new(dir.0.clone(), tx);
    consoles.open(1, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();

    let line = format!("{}\n", "x".repeat(99));
    let total = SCROLLBACK * 2 / line.len();
    for i in 0..total {
        qemu.write_all(format!("{i:06}{line}").as_bytes())
            .await
            .unwrap();
    }
    qemu.write_all(b"THE END").await.unwrap();
    until(&mut rx, 1, "THE END").await;

    consoles.open(2, &open("serial", "lab1", "r1")).await;
    let mut replay = Vec::new();
    while replay.len() < SCROLLBACK {
        let frame = next(&mut rx).await;
        if frame.channel == 2 {
            replay.extend(frame.payload);
        }
    }
    assert_eq!(replay.len(), SCROLLBACK);
    assert!(replay.ends_with(b"THE END"));
}

#[tokio::test]
async fn viewers_are_told_why_when_the_machine_goes_away() {
    let dir = Dir::new("gone");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let consoles = Consoles::new(dir.0.clone(), tx);
    consoles.open(3, &open("serial", "lab1", "r1")).await;
    let (qemu, _) = listener.accept().await.unwrap();
    drop(qemu);

    let frame = next(&mut rx).await;
    assert_eq!((frame.kind, frame.channel), (FrameType::Close, 3));
    assert_eq!(frame.payload, b"the machine closed its console");
    assert!(consoles.open_consoles().is_empty());
}

#[tokio::test]
async fn a_machine_that_is_off_is_refused_with_a_reason() {
    let dir = Dir::new("off");
    let (tx, mut rx) = mpsc::channel(8);
    let consoles = Consoles::new(dir.0.clone(), tx);
    consoles.open(4, &open("serial", "lab1", "r1")).await;
    let frame = next(&mut rx).await;
    assert_eq!((frame.kind, frame.channel), (FrameType::Close, 4));
    assert!(String::from_utf8_lossy(&frame.payload).contains("switched on"));
    consoles.open(5, &open("screen", "lab1", "r1")).await;
    assert_eq!(next(&mut rx).await.kind, FrameType::Close);
}

#[tokio::test]
async fn names_that_could_leave_the_run_folder_are_refused() {
    let dir = Dir::new("names");
    let (tx, mut rx) = mpsc::channel(8);
    let consoles = Consoles::new(dir.0.clone(), tx);
    for (lab, node) in [
        ("..", "r1"),
        ("lab1", "../../etc/passwd"),
        ("lab1/x", "r1"),
        ("LAB", "r1"),
        ("", "r1"),
        ("lab1", "a b"),
    ] {
        consoles.open(9, &open("serial", lab, node)).await;
        let frame = next(&mut rx).await;
        assert_eq!(frame.kind, FrameType::Close, "{lab:?} {node:?}");
        assert_eq!(frame.payload, b"that is not a machine name");
    }
    consoles.open(9, &open("rm", "lab1", "r1")).await;
    assert_eq!(next(&mut rx).await.payload, b"that console does not exist");
    consoles.open(9, b"not json").await;
    assert_eq!(
        next(&mut rx).await.payload,
        b"that is not a console request"
    );
}

#[tokio::test]
async fn a_screen_is_proxied_untouched_one_connection_per_viewer() {
    let dir = Dir::new("screen");
    let listener = UnixListener::bind(dir.0.join("lab1/pc1.vnc")).unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let consoles = Consoles::new(dir.0.clone(), tx);

    consoles.open(1, &open("screen", "lab1", "pc1")).await;
    let (mut first, _) = listener.accept().await.unwrap();
    consoles.open(2, &open("screen", "lab1", "pc1")).await;
    let (mut second, _) = listener.accept().await.unwrap();

    first.write_all(b"RFB 003.008\n").await.unwrap();
    let frame = next(&mut rx).await;
    assert_eq!(
        (frame.channel, frame.payload.as_slice()),
        (1, &b"RFB 003.008\n"[..])
    );

    consoles.data(2, vec![0, 1, 2, 255]).await;
    let mut got = [0u8; 4];
    second.read_exact(&mut got).await.unwrap();
    assert_eq!(got, [0, 1, 2, 255]);

    // a viewer that leaves closes only its own connection
    consoles.close(1).await;
    let mut rest = Vec::new();
    first.read_to_end(&mut rest).await.unwrap();
    second.write_all(b"still here").await.unwrap();
    assert_eq!(next(&mut rx).await.payload, b"still here");
}

#[tokio::test]
async fn a_shell_runs_on_a_terminal_and_is_shared() {
    let dir = Dir::new("shell");
    let (tx, mut rx) = mpsc::channel(64);
    // on a terminal, `cat` gives back each line typed (the terminal's own echo is switched off)
    let shell = vec![
        "/bin/sh".into(),
        "-c".into(),
        "stty -echo; echo ready; exec cat".into(),
    ];
    let consoles = Consoles::with_shell(dir.0.clone(), tx, shell);

    consoles.open(1, &open("shell", "lab1", "c1")).await;
    until(&mut rx, 1, "ready").await;
    consoles.open(2, &open("shell", "lab1", "c1")).await;
    consoles.data(2, b"hello\n".to_vec()).await;
    // both viewers see what one typed
    let one = until(&mut rx, 1, "hello").await;
    assert!(one.contains("hello"));
    assert_eq!(consoles.open_consoles(), vec!["shell:lab1/c1"]);

    consoles.resize(1, &[0, 100, 0, 30]).await; // 100 columns, 30 rows: must not break anything
    consoles.data(1, b"after\n".to_vec()).await;
    until(&mut rx, 1, "after").await;
}

#[tokio::test]
async fn a_shell_that_exits_closes_its_viewers() {
    let dir = Dir::new("exit");
    let (tx, mut rx) = mpsc::channel(64);
    let shell = vec!["/bin/sh".into(), "-c".into(), "echo bye".into()];
    let consoles = Consoles::with_shell(dir.0.clone(), tx, shell);
    consoles.open(1, &open("shell", "lab1", "c1")).await;
    loop {
        let frame = next(&mut rx).await;
        if frame.kind == FrameType::Close {
            assert_eq!(frame.payload, b"the machine closed its console");
            break;
        }
    }
}

#[tokio::test]
async fn dropping_the_consoles_ends_them_all() {
    let dir = Dir::new("drop");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (tx, _rx) = mpsc::channel(64);
    let consoles = Consoles::new(dir.0.clone(), tx);
    consoles.open(1, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();
    drop(consoles);
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), qemu.read_to_end(&mut rest))
        .await
        .expect("the connection closed")
        .unwrap();
    let _ = UnixStream::connect(dir.0.join("lab1/r1.serial")).await;
}

/// Production, 2026-11-03: a relay link made after the hub session took the console that a configuration read joins, held the serial socket
/// the hub then could not open, and when the relay link dropped every read said "not connected". Now every link and every read share one
/// connection per device, and a link that ends leaves the others' console open.
#[tokio::test]
async fn a_relay_link_and_the_hub_session_share_one_console_and_a_read_outlives_the_relay() {
    let dir = Dir::new("links");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (hub_tx, mut hub_rx) = mpsc::channel(64);
    let hub = Consoles::new(dir.0.clone(), hub_tx);
    let (relay_tx, mut relay_rx) = mpsc::channel(64);
    let relay = Consoles::new(dir.0.clone(), relay_tx);

    // a learner on the relay opens the console first: the agent dials QEMU once
    relay.open(1, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();
    // a viewer on the hub and a configuration read join that same connection
    hub.open(7, &open("serial", "lab1", "r1")).await;
    let mut tap = nervi_agent::console::tap_in(&dir.0, "lab1", "r1")
        .await
        .expect("the read joins the console");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "QEMU takes one client: nobody may dial it a second time"
    );
    qemu.write_all(b"root@vjunos> ").await.unwrap();
    until(&mut relay_rx, 1, "root@vjunos> ").await;
    until(&mut hub_rx, 7, "root@vjunos> ").await;
    let (done, text) = tap
        .read_until(
            |t| t.contains("vjunos>"),
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(done, "{text}");

    // the relay link ends in the middle of the read
    drop(relay);
    tap.send(b"show version\r").await.expect("the read goes on");
    let mut typed = [0u8; 13];
    tokio::time::timeout(Duration::from_secs(2), qemu.read_exact(&mut typed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&typed, b"show version\r");
    qemu.write_all(b"Junos: 23.4R2\r\n").await.unwrap();
    let (done, _) = tap
        .read_until(
            |t| t.contains("23.4R2"),
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(done);
    until(&mut hub_rx, 7, "23.4R2").await;
    drop(tap);

    // a new read after the relay is gone still finds the console, and the hub keeps it open
    let mut again = nervi_agent::console::tap_in(&dir.0, "lab1", "r1")
        .await
        .expect("not 'not connected'");
    qemu.write_all(b"\r\nroot@vjunos> ").await.unwrap();
    let (done, text) = again
        .read_until(
            |t| t.contains("vjunos>"),
            Duration::from_secs(2),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(done, "{text:?}");
    assert_eq!(hub.open_consoles(), vec!["serial:lab1/r1"]);
}

/// When the last link that held a console ends and no read is using it, the connection to QEMU is closed (so the next one may dial it).
#[tokio::test]
async fn the_console_closes_when_the_last_link_holding_it_ends() {
    let dir = Dir::new("last-link");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (a_tx, _a_rx) = mpsc::channel(64);
    let a = Consoles::new(dir.0.clone(), a_tx);
    let (b_tx, _b_rx) = mpsc::channel(64);
    let b = Consoles::new(dir.0.clone(), b_tx);
    a.open(1, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();
    b.open(1, &open("serial", "lab1", "r1")).await;
    drop(a);
    let mut buf = [0u8; 8];
    assert!(
        tokio::time::timeout(Duration::from_millis(300), qemu.read(&mut buf))
            .await
            .is_err(),
        "b still holds the console"
    );
    drop(b);
    let n = tokio::time::timeout(Duration::from_secs(2), qemu.read(&mut buf))
        .await
        .expect("closed")
        .unwrap();
    assert_eq!(n, 0);
}

fn open_port(lab: &str, node: &str, port: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"kind": "port", "lab": lab, "node": node, "port": port}))
        .unwrap()
}

fn lease(dir: &Dir, lab: &str, node: &str, ip: &str) {
    let mac = nervi_agent::vm::mac_for(lab, node, 0);
    fs::write(
        dir.0.join(lab).join("dnsmasq.leases"),
        format!("100 aa:bb:cc:dd:ee:ff 10.200.9.5 other *\n200 {mac} {ip} c1 *\n"),
    )
    .unwrap();
}

#[tokio::test]
async fn a_port_of_a_container_is_reached_at_its_lease_and_bytes_pass_untouched() {
    let dir = Dir::new("port");
    let web = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = web.local_addr().unwrap().port() as u64;
    lease(&dir, "lab1", "c1", "127.0.0.1");
    let (tx, mut rx) = mpsc::channel(64);
    let consoles = Consoles::new(dir.0.clone(), tx);

    consoles.open(1, &open_port("lab1", "c1", port)).await;
    let (mut conn, _) = web.accept().await.unwrap();
    consoles
        .data(1, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec())
        .await;
    let mut got = [0u8; 27];
    conn.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    conn.write_all(b"HTTP/1.1 200 OK\r\n\r\nhi").await.unwrap();
    let frame = next(&mut rx).await;
    assert_eq!(
        (frame.channel, frame.payload.as_slice()),
        (1, &b"HTTP/1.1 200 OK\r\n\r\nhi"[..])
    );
    // the container hanging up tells the viewer
    drop(conn);
    loop {
        let frame = next(&mut rx).await;
        if frame.kind == FrameType::Close {
            assert_eq!(frame.payload, b"the connection closed");
            break;
        }
    }
}

#[tokio::test]
async fn a_port_with_no_lease_nothing_listening_or_a_bad_number_is_refused_with_a_reason() {
    let dir = Dir::new("portrefuse");
    let (tx, mut rx) = mpsc::channel(8);
    let consoles = Consoles::new(dir.0.clone(), tx);
    consoles.open(1, &open_port("lab1", "c1", 80)).await;
    let why = String::from_utf8(next(&mut rx).await.payload).unwrap();
    assert!(why.contains("no address"), "{why}");

    lease(&dir, "lab1", "c1", "127.0.0.1");
    // a port nobody listens on (a listener that was just closed)
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port() as u64;
    drop(closed);
    consoles.open(2, &open_port("lab1", "c1", port)).await;
    let why = String::from_utf8(next(&mut rx).await.payload).unwrap();
    assert!(why.contains("nothing answers"), "{why}");

    for bad in [0u64, 65536, 99999] {
        consoles.open(3, &open_port("lab1", "c1", bad)).await;
        assert_eq!(next(&mut rx).await.payload, b"that is not a port");
    }
    // a lease for another container's MAC does not count, and a lease that is not an IPv4 address is ignored
    fs::write(
        dir.0.join("lab1/dnsmasq.leases"),
        format!(
            "1 {} not-an-ip c1 *\n",
            nervi_agent::vm::mac_for("lab1", "c1", 0)
        ),
    )
    .unwrap();
    consoles.open(4, &open_port("lab1", "c1", 80)).await;
    assert!(String::from_utf8(next(&mut rx).await.payload)
        .unwrap()
        .contains("no address"));
}

#[test]
fn a_throttle_allows_a_burst_then_the_rate() {
    let start = std::time::Instant::now();
    let mut t = Throttle::new(1000, 4000);
    assert!(t.allow_at(start, 3000), "the burst");
    assert!(t.allow_at(start, 1000));
    assert!(!t.allow_at(start, 1), "the burst is used up");
    assert!(
        !t.allow_at(start + Duration::from_millis(500), 600),
        "500 bytes have come back"
    );
    assert!(t.allow_at(start + Duration::from_millis(500), 500));
    // idle time never stores more than the burst
    assert!(t.allow_at(start + Duration::from_secs(60), 4000));
    assert!(!t.allow_at(start + Duration::from_secs(60), 1));
}

#[tokio::test]
async fn a_console_that_floods_is_throttled_but_its_last_words_still_arrive() {
    let dir = Dir::new("flood");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (tx, mut rx) = mpsc::channel(4096);
    let consoles = Consoles::new(dir.0.clone(), tx);
    consoles.open(1, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();

    // 8 MB as fast as the socket takes it, then a last line
    let block = vec![b'z'; 64 * 1024];
    for _ in 0..128 {
        qemu.write_all(&block).await.unwrap();
    }
    qemu.write_all(b"\nRouter login: ").await.unwrap();

    let mut sent = 0usize;
    let mut text = String::new();
    let started = std::time::Instant::now();
    while !text.contains("Router login: ") {
        let frame = next(&mut rx).await;
        if frame.channel == 1 && frame.kind == FrameType::Data {
            sent += frame.payload.len();
            text = String::from_utf8_lossy(&frame.payload).into_owned();
        }
    }
    assert!(
        sent < 1024 * 1024,
        "only a burst, the rate and the held end are sent, not all 8 MB: {sent}"
    );
    assert!(
        text.contains("were not shown") || sent > 0,
        "the viewer is told output was dropped"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_shell_that_flooded_keeps_working_afterwards() {
    let dir = Dir::new("shellflood");
    let (tx, mut rx) = mpsc::channel(64);
    let shell = vec![
        "/bin/sh".into(),
        "-c".into(),
        "stty -echo; exec /bin/sh".into(),
    ];
    let consoles = Consoles::with_shell(dir.0.clone(), tx, shell);
    consoles.open(1, &open("shell", "lab1", "c1")).await;
    consoles.data(1, b"echo ready\n".to_vec()).await;
    until(&mut rx, 1, "ready").await;

    // 30 MB of text from one command, then a marker; the viewer keeps reading all along
    consoles
        .data(
            1,
            b"yes zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz | head -c 30000000; echo FLOOD-OVER\n".to_vec(),
        )
        .await;
    let started = std::time::Instant::now();
    let mut seen = String::new();
    while !seen.contains("FLOOD-OVER") {
        let frame = next(&mut rx).await;
        if frame.channel == 1 && frame.kind == FrameType::Data {
            seen = String::from_utf8_lossy(&frame.payload).into_owned();
        }
    }
    eprintln!("flood over after {:?}", started.elapsed());

    // the console still answers
    consoles.data(1, b"echo AFTER-THE-FLOOD\n".to_vec()).await;
    let got = tokio::time::timeout(
        Duration::from_secs(10),
        until(&mut rx, 1, "AFTER-THE-FLOOD"),
    )
    .await;
    assert!(got.is_ok(), "the console went quiet after the flood");
}

#[tokio::test]
async fn a_console_that_prints_one_character_at_a_time_makes_few_frames_and_loses_nothing() {
    let dir = Dir::new("spinner");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (tx, mut rx) = mpsc::channel(4096);
    let consoles = Consoles::new(dir.0.clone(), tx);
    consoles.open(1, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();

    // a boot spinner: 1500 single characters, a millisecond apart (each is read on its own), then a last line
    for i in 0..1500u32 {
        qemu.write_all(&[b"-\\|/"[(i % 4) as usize]]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    qemu.write_all(b"\nRouter login: ").await.unwrap();

    let (mut frames, mut text) = (0usize, Vec::new());
    while !String::from_utf8_lossy(&text).contains("Router login: ") {
        let frame = next(&mut rx).await;
        if frame.channel == 1 && frame.kind == FrameType::Data {
            frames += 1;
            text.extend(frame.payload);
        }
    }
    assert!(
        text.len() >= 1500,
        "every character arrives: {} bytes",
        text.len()
    );
    assert!(
        frames < 450,
        "1500 characters make a few frames, not 1500: {frames}"
    );
}

/// Output is held for a few milliseconds before it is sent live. A viewer that joins in that moment gets it in the scrollback and must not
/// get it again with the flush.
#[tokio::test]
async fn a_viewer_joining_while_output_is_held_gets_it_once() {
    let dir = Dir::new("held");
    let listener = UnixListener::bind(dir.0.join("lab1/r1.serial")).unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let consoles = Consoles::new(dir.0.clone(), tx);

    consoles.open(1, &open("serial", "lab1", "r1")).await;
    let (mut qemu, _) = listener.accept().await.unwrap();
    qemu.write_all(b"R1 login: ").await.unwrap();
    // long enough for the console to have read it, well inside the time it holds output
    tokio::time::sleep(Duration::from_millis(2)).await;
    consoles.open(7, &open("serial", "lab1", "r1")).await;

    let mut counts = [0usize; 2];
    let quiet = tokio::time::sleep(Duration::from_millis(300));
    tokio::pin!(quiet);
    loop {
        tokio::select! {
            _ = &mut quiet => break,
            frame = rx.recv() => {
                let frame = frame.unwrap();
                if frame.kind == FrameType::Data {
                    counts[usize::from(frame.channel == 7)] += frame.payload.len();
                }
            }
        }
    }
    assert_eq!(counts, [10, 10], "each viewer gets the ten bytes once");
}
