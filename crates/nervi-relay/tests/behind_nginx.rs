//! The relay behind a web server that already owns the site (the `--use-existing-webserver` case): the same console as in relay.rs, but the
//! agent link and the browser both go through nginx's `/relay/` block, which the installer prints. Ignored by default: it needs an nginx listening on
//! `NERVI_NGINX_ADDR` (default 127.0.0.1:8099) that passes `/relay/` to 127.0.0.1:7431.
//!   cargo test -p nervi-relay --test behind_nginx -- --ignored --nocapture

use futures_util::{SinkExt, StreamExt};
use nervi_agent::relay::serve_with;
use nervi_agent::session::ConsoleJob;
use nervi_proto::{Frame, FrameType};
use nervi_relay::{router, sign_pass, Relay};
use serde_json::json;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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

#[tokio::test]
#[ignore]
async fn a_console_passes_through_nginx_both_ways_and_stays_open_past_the_default_timeout() {
    let front = std::env::var("NERVI_NGINX_ADDR").unwrap_or_else(|_| "127.0.0.1:8099".into());
    let relay = Relay::new(SECRET.into(), 10);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:7431")
        .await
        .expect("port 7431 must be free");
    let app = router(relay.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });

    // the computer's link, through nginx
    let mut request = format!("ws://{front}/relay/agent")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", sign_pass(SECRET, 7, now() + 3600))
            .parse()
            .unwrap(),
    );
    let (ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .expect("the link opens through nginx");
    tokio::spawn(serve_with(ws, |frames: mpsc::Sender<Frame>| {
        let (job_tx, mut job_rx) = mpsc::channel::<ConsoleJob>(64);
        let engine = async move {
            while let Some(job) = job_rx.recv().await {
                if let ConsoleJob::Data(c, b) = job {
                    let _ = frames
                        .send(Frame::new(
                            FrameType::Data,
                            c,
                            [b"echo:".to_vec(), b].concat(),
                        ))
                        .await;
                }
            }
        };
        (job_tx, engine)
    }));
    for _ in 0..100 {
        if relay.linked_hosts().contains(&7) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        relay.linked_hosts().contains(&7),
        "the computer linked through nginx"
    );

    // a browser, through nginx
    let ticket = nervi_hub::ticket::sign(
        SECRET,
        &json!({"host": 7, "kind": "serial", "lab": "l1", "node": "r1", "user": 3, "exp": now() + 60, "jti": "nginx1"}),
    );
    let (mut browser, _) =
        tokio_tungstenite::connect_async(format!("ws://{front}/relay/console?ticket={ticket}"))
            .await
            .expect("the browser opens through nginx");
    browser
        .send(Message::Binary(b"show version\n".to_vec().into()))
        .await
        .unwrap();
    let answer = loop {
        match tokio::time::timeout(Duration::from_secs(5), browser.next())
            .await
            .expect("an answer in time")
        {
            Some(Ok(Message::Binary(b))) => break String::from_utf8_lossy(&b).to_string(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("expected bytes, got {other:?}"),
        }
    };
    assert_eq!(answer, "echo:show version\n");

    // idle longer than nginx's default 60 s proxy_read_timeout: the console must stay open (the block raises it to an hour; pings keep it alive)
    tokio::time::sleep(Duration::from_secs(70)).await;
    browser
        .send(Message::Binary(b"still here\n".to_vec().into()))
        .await
        .unwrap();
    let again = loop {
        match tokio::time::timeout(Duration::from_secs(5), browser.next())
            .await
            .expect("an answer after the wait")
        {
            Some(Ok(Message::Binary(b))) => break String::from_utf8_lossy(&b).to_string(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("the console did not survive the idle time: {other:?}"),
        }
    };
    assert_eq!(again, "echo:still here\n");
}
