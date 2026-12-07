//! Consoles over WebRTC, with a real second peer standing in for the browser: offer, the agent's answer, a data channel to a pretend serial
//! console (its output, typing, a resize, and the reason when it ends), and the refusals (a relay server, a bad name, no session).

use bytes::BytesMut;
use nervi_agent::direct::Direct;
use nervi_agent::session::consoles;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::mpsc;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
    RTCIceGatheringState, RTCSessionDescription,
};

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Gathered(mpsc::UnboundedSender<()>);

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Gathered {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.0.send(());
        }
    }
}

async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), f)
        .await
        .expect("within 15 s")
}

/// The next message on the channel: (is text, bytes).
async fn message(channel: &Arc<dyn DataChannel>) -> (bool, Vec<u8>) {
    loop {
        match within(channel.poll()).await {
            Some(DataChannelEvent::OnMessage(m)) => return (m.is_string, m.data.to_vec()),
            Some(DataChannelEvent::OnClose) => panic!("closed"),
            None => panic!("no more events"),
            Some(_) => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_peer_reaches_the_console_without_any_server_in_between() {
    let dir = Dir(std::env::temp_dir().join(format!("nervi-rtc-{}", std::process::id())));
    let _ = fs::remove_dir_all(&dir.0);
    fs::create_dir_all(dir.0.join("run/lab1")).unwrap();
    let qemu = UnixListener::bind(dir.0.join("run/lab1/r1.serial")).unwrap();

    let offer_for = |sdp: &str| json!({"sdp": sdp, "kind": "serial", "lab": "lab1", "node": "r1", "user": 9, "stun": []});
    // nothing to join before the computer is connected to the site
    assert!(nervi_agent::rtc::answer(&offer_for("v=0"))
        .await
        .unwrap_err()
        .contains("not available"));

    let direct = Direct::new(4);
    direct.register();
    assert!(nervi_agent::rtc::answer(&offer_for("v=0"))
        .await
        .unwrap_err()
        .contains("not connected"));
    let (hub_tx, _to_hub) = mpsc::channel(256);
    let (jobs, running) = consoles(dir.0.join("run"), hub_tx, Some(direct.clone()));
    tokio::spawn(running);
    direct.attach(jobs);

    // refused before any connection is made: a relay, a bad name, an unknown console
    let mut relay = offer_for("v=0");
    relay["stun"] = json!(["turn:relay.example:3478"]);
    assert!(nervi_agent::rtc::answer(&relay)
        .await
        .unwrap_err()
        .contains("stun"));
    let mut bad = offer_for("v=0");
    bad["lab"] = json!("../x");
    assert!(nervi_agent::rtc::answer(&bad).await.is_err());
    let mut port = offer_for("v=0");
    port["kind"] = json!("port");
    assert!(nervi_agent::rtc::answer(&port).await.is_err());

    // the browser: a data channel, an offer with all its addresses
    let (gathered_tx, mut gathered) = mpsc::unbounded_channel();
    let browser = PeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_handler(Arc::new(Gathered(gathered_tx)))
        .with_runtime(webrtc::runtime::default_runtime().unwrap())
        .with_udp_addrs(vec!["127.0.0.1:0".to_string()])
        .build()
        .await
        .unwrap();
    let channel = browser.create_data_channel("console", None).await.unwrap();
    let offer = browser.create_offer(None).await.unwrap();
    browser.set_local_description(offer).await.unwrap();
    within(gathered.recv()).await;
    let offer = browser.local_description().await.unwrap().sdp;

    // the agent's answer, through "the site"
    let answer = nervi_agent::rtc::answer(&offer_for(&offer)).await.unwrap();
    browser
        .set_remote_description(
            RTCSessionDescription::answer(answer["sdp"].as_str().unwrap().to_string()).unwrap(),
        )
        .await
        .unwrap();
    loop {
        if let Some(DataChannelEvent::OnOpen) = within(channel.poll()).await {
            break;
        }
    }

    // the console: its output reaches the browser, the browser's typing reaches it, a resize is not typed
    let (mut serial, _) = within(qemu.accept()).await.unwrap();
    serial.write_all(b"Router> ").await.unwrap();
    assert_eq!(message(&channel).await, (false, b"Router> ".to_vec()));
    channel
        .send_text(&json!({"resize": [120, 40]}).to_string())
        .await
        .unwrap();
    channel
        .send(BytesMut::from(&b"show version\r"[..]))
        .await
        .unwrap();
    let mut typed = vec![0u8; 13];
    within(serial.read_exact(&mut typed)).await.unwrap();
    assert_eq!(typed, b"show version\r");

    // the console ends: the browser is told why, in the last text message
    drop(serial);
    let (is_text, last) = message(&channel).await;
    assert!(is_text);
    let why: serde_json::Value = serde_json::from_slice(&last).unwrap();
    assert!(why["closed"].as_str().unwrap().contains("closed"), "{why}");
    let _ = browser.close().await;
}
