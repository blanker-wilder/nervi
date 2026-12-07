//! The relay with a real browser-side client, the agent's real link code (`nervi_agent::relay`), and a small console engine standing in for
//! the lab: opening a console says "hello <kind> <lab>/<node>", bytes typed are echoed, a resize is reported, "quit\n" ends the console.

use futures_util::{SinkExt, StreamExt};
use nervi_agent::relay::serve_with;
use nervi_agent::session::ConsoleJob;
use nervi_proto::{Frame, FrameType};
use nervi_relay::{router, sign_pass, Relay};
use serde_json::json;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

const SECRET: &str = "a-shared-secret-of-some-length";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn start(max: usize) -> (String, Arc<Relay>) {
    let relay = Relay::new(SECRET.into(), max);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let app = router(relay.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, relay)
}

fn ticket(host: u64, jti: &str, exp: u64) -> String {
    nervi_hub::ticket::sign(
        SECRET,
        &json!({"host": host, "kind": "serial", "lab": "l1", "node": "r1", "user": 3, "exp": exp, "jti": jti}),
    )
}

/// The agent side: the real link code, with a stand-in engine.
fn link_agent(addr: &str, host: u64) -> tokio::task::JoinHandle<Result<(), String>> {
    let url = format!("ws://{addr}/relay/agent");
    let pass = sign_pass(SECRET, host, now() + 3600);
    tokio::spawn(async move {
        let mut request = url.as_str().into_client_request().unwrap();
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {pass}").parse().unwrap());
        let (ws, _) = tokio_tungstenite::connect_async(request)
            .await
            .map_err(|e| e.to_string())?;
        serve_with(ws, |frames: mpsc::Sender<Frame>| {
            let (job_tx, mut job_rx) = mpsc::channel::<ConsoleJob>(64);
            let engine = async move {
                while let Some(job) = job_rx.recv().await {
                    let (channel, bytes) = match job {
                        ConsoleJob::Open(c, p) => {
                            let o: serde_json::Value = serde_json::from_slice(&p).unwrap();
                            (
                                c,
                                format!(
                                    "hello {} {}/{}",
                                    o["kind"].as_str().unwrap(),
                                    o["lab"].as_str().unwrap(),
                                    o["node"].as_str().unwrap()
                                )
                                .into_bytes(),
                            )
                        }
                        ConsoleJob::Data(c, b) if b == b"quit\n" => {
                            let _ = frames
                                .send(Frame::new(
                                    FrameType::Close,
                                    c,
                                    b"the console was closed".to_vec(),
                                ))
                                .await;
                            continue;
                        }
                        ConsoleJob::Data(c, b) => (c, [b"echo:".to_vec(), b].concat()),
                        ConsoleJob::Resize(c, p) => (
                            c,
                            format!(
                                "size {}x{}",
                                u16::from_be_bytes([p[0], p[1]]),
                                u16::from_be_bytes([p[2], p[3]])
                            )
                            .into_bytes(),
                        ),
                        ConsoleJob::Close(_) => continue,
                    };
                    let _ = frames
                        .send(Frame::new(FrameType::Data, channel, bytes))
                        .await;
                }
            };
            (job_tx, engine)
        })
        .await
    })
}

async fn wait_linked(relay: &Relay, host: u64) {
    for _ in 0..100 {
        if relay.linked_hosts().contains(&host) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("host {host} never linked");
}

type Browser =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn browser(addr: &str, token: &str) -> Browser {
    tokio_tungstenite::connect_async(format!("ws://{addr}/relay/console?ticket={token}"))
        .await
        .unwrap()
        .0
}

/// The HTTP status a refused browser is given at the door (the socket never opens).
async fn refused(addr: &str, token: &str) -> u16 {
    match tokio_tungstenite::connect_async(format!("ws://{addr}/relay/console?ticket={token}"))
        .await
    {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => response.status().as_u16(),
        other => panic!(
            "expected the door to refuse, got {:?}",
            other.map(|_| "an open socket")
        ),
    }
}

async fn next_binary(ws: &mut Browser) -> String {
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("no message in time")
        {
            Some(Ok(Message::Binary(b))) => return String::from_utf8_lossy(&b).to_string(),
            Some(Ok(Message::Ping(payload))) => ws.send(Message::Pong(payload)).await.unwrap(),
            Some(Ok(Message::Pong(_))) => {}
            other => panic!("expected bytes, got {other:?}"),
        }
    }
}

async fn closed_with(ws: &mut Browser) -> (u16, String) {
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("no close in time")
        {
            Some(Ok(Message::Close(Some(f)))) => return (u16::from(f.code), f.reason.to_string()),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("expected a close, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_console_goes_from_the_browser_through_the_relay_to_the_computer_and_back() {
    let (addr, relay) = start(10).await;
    link_agent(&addr, 7);
    wait_linked(&relay, 7).await;
    let mut ws = browser(&addr, &ticket(7, "t1", now() + 60)).await;
    assert_eq!(next_binary(&mut ws).await, "hello serial l1/r1");
    ws.send(Message::Binary(b"show version\n".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut ws).await, "echo:show version\n");
    ws.send(Message::Text(r#"{"resize":[120,40]}"#.into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut ws).await, "size 120x40");
    // the console ends on the computer: the browser is told why, with the code the site's pages already know
    ws.send(Message::Binary(b"quit\n".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(
        closed_with(&mut ws).await,
        (4000, "the console was closed".into())
    );
}

#[tokio::test]
async fn two_consoles_on_one_computer_stay_apart() {
    let (addr, relay) = start(10).await;
    link_agent(&addr, 7);
    wait_linked(&relay, 7).await;
    let mut a = browser(&addr, &ticket(7, "a", now() + 60)).await;
    let mut b = browser(&addr, &ticket(7, "b", now() + 60)).await;
    next_binary(&mut a).await;
    next_binary(&mut b).await;
    a.send(Message::Binary(b"from a".to_vec().into()))
        .await
        .unwrap();
    b.send(Message::Binary(b"from b".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut a).await, "echo:from a");
    assert_eq!(next_binary(&mut b).await, "echo:from b");
}

#[tokio::test]
async fn a_bad_ticket_a_used_ticket_and_no_computer_are_refused_at_the_door() {
    let (addr, relay) = start(10).await;
    link_agent(&addr, 7);
    wait_linked(&relay, 7).await;
    assert_eq!(refused(&addr, "nonsense").await, 403);
    assert_eq!(refused(&addr, &nervi_hub::ticket::sign("another-secret-of-some-length", &json!({"host": 7, "kind": "serial", "lab": "l1", "node": "r1", "user": 1, "exp": now() + 60, "jti": "z"}))).await, 403);
    assert_eq!(refused(&addr, &ticket(7, "old", now() - 5)).await, 403);
    let token = ticket(7, "once", now() + 60);
    let mut first = browser(&addr, &token).await;
    next_binary(&mut first).await;
    assert_eq!(refused(&addr, &token).await, 403, "a ticket works once");
    // a computer that is not linked here: refused with 404, and the ticket is not spent, so it can still be used where the computer is
    let elsewhere = ticket(99, "n", now() + 60);
    assert_eq!(refused(&addr, &elsewhere).await, 404);
    assert_eq!(refused(&addr, &elsewhere).await, 404);
}

#[tokio::test]
async fn only_a_pass_the_site_signed_for_a_computer_may_link() {
    let (addr, _relay) = start(10).await;
    let try_pass = |pass: String| {
        let addr = addr.clone();
        async move {
            let mut request = format!("ws://{addr}/relay/agent")
                .into_client_request()
                .unwrap();
            request
                .headers_mut()
                .insert("authorization", format!("Bearer {pass}").parse().unwrap());
            tokio_tungstenite::connect_async(request).await
        }
    };
    assert!(try_pass(sign_pass(SECRET, 7, now() + 60)).await.is_ok());
    assert!(
        try_pass(sign_pass("another-secret-of-some-length", 7, now() + 60))
            .await
            .is_err()
    );
    assert!(
        try_pass(sign_pass(SECRET, 7, now() - 1)).await.is_err(),
        "expired"
    );
    assert!(
        try_pass(ticket(7, "t", now() + 60)).await.is_err(),
        "a learner's ticket is not a computer's pass"
    );
    assert!(try_pass("junk".into()).await.is_err());
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{addr}/relay/agent"))
            .await
            .is_err(),
        "no pass at all"
    );
}

#[tokio::test]
async fn when_the_computer_goes_away_its_consoles_are_told_and_a_new_link_replaces_an_old_one() {
    let (addr, relay) = start(10).await;
    let agent = link_agent(&addr, 7);
    wait_linked(&relay, 7).await;
    let mut ws = browser(&addr, &ticket(7, "t1", now() + 60)).await;
    next_binary(&mut ws).await;
    agent.abort();
    assert_eq!(
        closed_with(&mut ws).await,
        (4006, "the computer went offline".into())
    );
    for _ in 0..100 {
        if relay.linked_hosts().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(relay.linked_hosts().is_empty());
    // linked twice: the second one wins and the first one's console is ended
    link_agent(&addr, 8);
    wait_linked(&relay, 8).await;
    let mut old = browser(&addr, &ticket(8, "t2", now() + 60)).await;
    next_binary(&mut old).await;
    link_agent(&addr, 8);
    assert_eq!(
        closed_with(&mut old).await,
        (4006, "this computer linked again".into())
    );
    let mut fresh = browser(&addr, &ticket(8, "t3", now() + 60)).await;
    assert_eq!(next_binary(&mut fresh).await, "hello serial l1/r1");
}

#[tokio::test]
async fn a_full_relay_says_so_and_status_is_for_the_site_only() {
    let (addr, relay) = start(1).await;
    link_agent(&addr, 7);
    wait_linked(&relay, 7).await;
    let mut one = browser(&addr, &ticket(7, "a", now() + 60)).await;
    next_binary(&mut one).await;
    let spare = ticket(7, "b", now() + 60);
    assert_eq!(
        refused(&addr, &spare).await,
        503,
        "full: refused at the door"
    );

    let get = |path: &str, bearer: Option<&str>| {
        let (addr, path, bearer) = (addr.clone(), path.to_string(), bearer.map(str::to_string));
        async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
            let auth = bearer
                .map(|b| format!("Authorization: Bearer {b}\r\n"))
                .unwrap_or_default();
            s.write_all(
                format!("GET {path} HTTP/1.1\r\nHost: x\r\n{auth}Connection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        }
    };
    assert!(get("/relay/health", None).await.contains(r#""ok":true"#));
    assert!(get("/relay/status", None).await.starts_with("HTTP/1.1 401"));
    assert!(get("/relay/status", Some("wrong-secret-of-some-length"))
        .await
        .starts_with("HTTP/1.1 401"));
    let status = get("/relay/status", Some(SECRET)).await;
    assert!(
        status.contains(r#""tunnel_connector":"#),
        "the relay says whether a Cloudflare connector is running on its machine: {status}"
    );
    assert!(
        status.contains(r#""hosts":[7]"#)
            && status.contains(r#""consoles":1"#)
            && status.contains(r#""max_consoles":1"#),
        "{status}"
    );
    assert!(!get("/relay/health", None).await.contains(SECRET));

    // the console that ends gives its place back, and the ticket that was refused for want of room was not spent
    one.send(Message::Binary(b"quit\n".to_vec().into()))
        .await
        .unwrap();
    closed_with(&mut one).await;
    let mut tries = 0;
    while tokio_tungstenite::connect_async(format!("ws://{addr}/relay/console?ticket={spare}"))
        .await
        .is_err()
    {
        tries += 1;
        assert!(tries < 100, "the place was never given back");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn start_fast(max: usize) -> (String, Arc<Relay>) {
    let relay = Relay::with_ping(SECRET.into(), max, std::time::Duration::from_millis(100));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let app = router(relay.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, relay)
}

/// Reads the browser's side until `done` says the relay's metrics show what is being waited for (the browser answers pings as it reads).
async fn read_until(
    ws: &mut Browser,
    relay: &Relay,
    done: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let m = relay.metrics();
        if done(&m) {
            return m;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the metrics never showed it: {m}"
        );
        if let Ok(Some(Ok(Message::Ping(payload)))) =
            tokio::time::timeout(std::time::Duration::from_millis(50), ws.next()).await
        {
            ws.send(Message::Pong(payload)).await.unwrap();
        }
    }
}

#[tokio::test]
async fn the_metrics_show_the_open_console_its_round_trip_jitter_lag_and_bytes_and_forget_it_when_it_ends(
) {
    let (addr, relay) = start_fast(10).await;
    link_agent(&addr, 7);
    wait_linked(&relay, 7).await;
    let mut ws = browser(&addr, &ticket(7, "m1", now() + 60)).await;
    assert_eq!(next_binary(&mut ws).await, "hello serial l1/r1");
    ws.send(Message::Binary(b"show version\n".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut ws).await, "echo:show version\n");

    let m = read_until(&mut ws, &relay, |m| {
        m["consoles"][0]["rtt_ms"].is_number()
            && m["agents"][0]["rtt_ms"].is_number()
            && m["window"]["samples"].as_u64().unwrap_or(0) >= 2
    })
    .await;
    assert_eq!(
        (
            m["active_consoles"].as_u64(),
            m["linked_computers"].as_u64(),
            m["max_consoles"].as_u64()
        ),
        (Some(1), Some(1), Some(10))
    );
    let c = &m["consoles"][0];
    assert_eq!(
        (
            c["host"].as_u64(),
            c["user"].as_u64(),
            c["kind"].as_str(),
            c["lab"].as_str(),
            c["node"].as_str()
        ),
        (Some(7), Some(3), Some("serial"), Some("l1"), Some("r1"))
    );
    assert!(
        c["rtt_ms"].as_f64().unwrap() >= 0.0 && c["rtt_ms"].as_f64().unwrap() < 1000.0,
        "{c}"
    );
    assert!(
        c["jitter_ms"].as_f64().unwrap() >= 0.0 && c["lag_ms"].as_f64().unwrap() >= 0.0,
        "{c}"
    );
    // "hello serial l1/r1" (18 bytes) and "echo:show version\n" (18) went to the browser; "show version\n" (13) came from it
    assert!(c["bytes_to_browser"].as_u64().unwrap() >= 36, "{c}");
    assert_eq!(c["bytes_to_computer"].as_u64(), Some(13));
    let a = &m["agents"][0];
    assert_eq!(a["host"].as_u64(), Some(7));
    assert!(
        a["rtt_ms"].as_f64().unwrap() < 1000.0,
        "the computer's pong is prompt now: {a}"
    );
    assert_eq!(a["consoles"].as_u64(), Some(1));
    let w = &m["window"];
    assert!(
        w["rtt_p50_ms"].is_number()
            && w["rtt_p95_ms"].is_number()
            && w["jitter_avg_ms"].is_number()
            && w["lag_p95_ms"].is_number(),
        "{w}"
    );
    let t = &m["totals"];
    assert_eq!(
        (t["consoles_opened"].as_u64(), t["agent_links"].as_u64()),
        (Some(1), Some(1))
    );

    // the console ends: it is gone from the open list at once, and its history stays in the window and the totals
    ws.send(Message::Binary(b"quit\n".to_vec().into()))
        .await
        .unwrap();
    closed_with(&mut ws).await;
    let m = read_until(&mut ws, &relay, |m| {
        m["active_consoles"].as_u64() == Some(0)
    })
    .await;
    assert_eq!(m["consoles"].as_array().unwrap().len(), 0);
    assert!(m["window"]["samples"].as_u64().unwrap() >= 2);
    assert!(m["totals"]["bytes_to_browsers"].as_u64().unwrap() >= 36);
}

#[tokio::test]
async fn refusals_are_counted_by_reason() {
    let (addr, relay) = start_fast(1).await;
    link_agent(&addr, 7);
    wait_linked(&relay, 7).await;
    assert_eq!(refused(&addr, "nonsense").await, 403);
    assert_eq!(refused(&addr, &ticket(99, "nl", now() + 60)).await, 404);
    let mut one = browser(&addr, &ticket(7, "ok", now() + 60)).await;
    next_binary(&mut one).await;
    assert_eq!(refused(&addr, &ticket(7, "full", now() + 60)).await, 503);
    let t = relay.metrics()["totals"].clone();
    assert_eq!(
        (
            t["refused_ticket"].as_u64(),
            t["refused_not_linked"].as_u64(),
            t["refused_full"].as_u64(),
            t["consoles_opened"].as_u64()
        ),
        (Some(1), Some(1), Some(1), Some(1))
    );
}

#[tokio::test]
async fn the_metrics_are_for_the_site_only() {
    let (addr, _relay) = start_fast(10).await;
    let get = |bearer: Option<&str>| {
        let (addr, bearer) = (addr.clone(), bearer.map(str::to_string));
        async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
            let auth = bearer
                .map(|b| format!("Authorization: Bearer {b}\r\n"))
                .unwrap_or_default();
            s.write_all(
                format!(
                    "GET /relay/metrics HTTP/1.1\r\nHost: x\r\n{auth}Connection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        }
    };
    assert!(get(None).await.starts_with("HTTP/1.1 401"));
    assert!(get(Some("wrong-secret-of-some-length"))
        .await
        .starts_with("HTTP/1.1 401"));
    let ok = get(Some(SECRET)).await;
    assert!(
        ok.starts_with("HTTP/1.1 200")
            && ok.contains(r#""active_consoles":0"#)
            && ok.contains(r#""window""#)
            && ok.contains(r#""totals""#),
        "{ok}"
    );
    assert!(!ok.contains(SECRET));
}
