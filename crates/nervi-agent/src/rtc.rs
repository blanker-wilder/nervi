//! Consoles over WebRTC, peer to peer (PROMPT.md §10.2 item 69): the browser and this computer exchange an offer and an answer through the
//! site (`rtc_answer`, the only part that passes the hub), find each other with STUN, and the console's bytes then go between them on a
//! data channel, encrypted by WebRTC itself (DTLS, the fingerprints are in the offer and answer). A relay (a TURN server near the learners
//! and the labs, set in the site's Admin > Console relays, PROMPT.md §10.2 item 75) is used by WebRTC only when the two sides cannot reach
//! each other directly, and carries bytes it cannot read; the site gives this side the relay's address with a name and password made for the
//! one console. Without a relay, a network that blocks a direct path gets no console from here.
//!
//! A data channel is one more viewer of the session's consoles (`Direct::join`), so it shares the serial connection, the scrollback and
//! the typing with every other viewer. Binary messages are the console's bytes; a text message from the browser is a resize
//! (`{"resize":[cols,rows]}`); the one text message this side sends is why the console ended (`{"closed":"…"}`), just before closing,
//! since a data channel's close carries no reason.

use crate::session::ConsoleJob;
use bytes::BytesMut;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
    RTCIceGatheringState, RTCIceServer, RTCPeerConnectionState, RTCSessionDescription,
};

/// How long the answer waits for this computer's addresses (its own, and the public one STUN gives).
const GATHER_WAIT: Duration = Duration::from_secs(5);
/// How long a connection may take to open its console after the answer.
const OPEN_WAIT: Duration = Duration::from_secs(30);
const MAX_OFFER: usize = 64 * 1024;

/// What a peer connection reports, passed to the task that owns it.
enum Happened {
    Gathered,
    State(RTCPeerConnectionState),
    Channel(Arc<dyn DataChannel>),
}

struct Handler {
    tx: mpsc::UnboundedSender<Happened>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.tx.send(Happened::Gathered);
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        let _ = self.tx.send(Happened::State(state));
    }

    async fn on_data_channel(&self, channel: Arc<dyn DataChannel>) {
        let _ = self.tx.send(Happened::Channel(channel));
    }
}

/// The STUN servers (addresses only): they tell this computer its public address.
fn stun_servers(params: &Value) -> Result<Vec<String>, String> {
    let list: Vec<String> = params
        .get("stun")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if list.len() > 4
        || list.iter().any(|u| {
            !u.starts_with("stun:")
                || u.len() > 200
                || !u[5..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        })
    {
        return Err("only up to four stun: servers are allowed".into());
    }
    Ok(list)
}

/// The relays the site offers for this console, `turn: [{urls, username, credential}]`: only `turn:` and `turns:` addresses made of plain
/// characters, a name and password without spaces or control characters, at most three relays of four addresses each. Anything else is
/// refused, so a mistake on the site can never make this computer reach for an odd address.
fn turn_servers(params: &Value) -> Result<Vec<RTCIceServer>, String> {
    let Some(list) = params.get("turn").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let plain = |text: &str, extra: &[u8]| {
        !text.is_empty()
            && text.len() <= 200
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    let secret = |text: &str| {
        !text.is_empty() && text.len() <= 200 && text.bytes().all(|b| b.is_ascii_graphic())
    };
    if list.len() > 3 {
        return Err("only up to three relays are allowed".into());
    }
    let mut servers = Vec::new();
    for entry in list {
        let urls: Vec<String> = entry
            .get("urls")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let username = entry.get("username").and_then(Value::as_str).unwrap_or("");
        let credential = entry
            .get("credential")
            .and_then(Value::as_str)
            .unwrap_or("");
        let well_formed = !urls.is_empty()
            && urls.len() <= 4
            && urls.iter().all(|u| {
                (u.starts_with("turn:") || u.starts_with("turns:")) && plain(u, b".-:[]?=_")
            })
            && secret(username)
            && secret(credential);
        if !well_formed {
            return Err("that relay is not well formed".into());
        }
        servers.push(RTCIceServer {
            urls,
            username: username.to_string(),
            credential: credential.to_string(),
        });
    }
    Ok(servers)
}

/// The `host:port` of each STUN and TURN server of a console, in the order they were given.
fn probe_targets(config: &webrtc::peer_connection::RTCConfiguration) -> Vec<String> {
    config
        .ice_servers()
        .iter()
        .flat_map(|server| server.urls.iter())
        .filter_map(|url| {
            let rest = url
                .strip_prefix("stun:")
                .or_else(|| url.strip_prefix("turn:"))
                .or_else(|| url.strip_prefix("turns:"))?;
            Some(rest.split('?').next().unwrap_or(rest).to_string())
        })
        .collect()
}

/// The one local address this computer uses to reach the console's servers (the one its default route leaves from), as `ip:0`, or `0.0.0.0:0`
/// when it cannot be found. A wildcard makes WebRTC use EVERY interface (a computer that runs labs has the lab bridges and taps too: eight on
/// SVR-04), and each one asks the STUN server and takes its own relay allocation, so one console used up to eight of the relay's ports.
/// A UDP "connect" sends nothing: it only makes the system choose the route.
async fn uplink_address(targets: &[String]) -> String {
    for target in targets {
        let Ok(found) = tokio::net::lookup_host(target.as_str()).await else {
            continue;
        };
        for server in found.filter(|addr| addr.is_ipv4()) {
            let Ok(probe) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
                continue;
            };
            if probe.connect(server).await.is_err() {
                continue;
            }
            if let Ok(local) = probe.local_addr() {
                if !local.ip().is_loopback() && !local.ip().is_unspecified() {
                    return format!("{}:0", local.ip());
                }
            }
        }
    }
    "0.0.0.0:0".to_string()
}

/// `rtc_answer {sdp, kind, lab, node, user, stun, turn}`: the browser's offer for one console; answers with this computer's side and keeps the
/// connection until the console ends. Rails has checked the person may open that console before asking.
pub async fn answer(params: &Value) -> Result<Value, String> {
    let text = |name: &str| {
        params
            .get(name)
            .and_then(Value::as_str)
            .ok_or(format!("{name} is missing"))
    };
    let (offer, kind, lab, node) = (text("sdp")?, text("kind")?, text("lab")?, text("node")?);
    if offer.len() > MAX_OFFER {
        return Err("the offer is too long".into());
    }
    if !["serial", "screen", "shell"].contains(&kind) {
        return Err("that console does not exist".into());
    }
    if !crate::vm::valid_name(lab) || !crate::vm::valid_name(node) {
        return Err("that is not a machine name".into());
    }
    let user = params.get("user").and_then(Value::as_u64).unwrap_or(0);
    let stun = stun_servers(params)?;
    let relays = turn_servers(params)?;
    let direct = crate::direct::get().ok_or("consoles are not available in this agent")?;
    let jobs = direct
        .jobs()
        .ok_or("this computer is not connected to the site right now")?;

    let (tx, mut happened) = mpsc::unbounded_channel();
    let runtime = webrtc::runtime::default_runtime().ok_or("no runtime for WebRTC")?;
    let config = RTCConfigurationBuilder::new()
        .with_ice_servers({
            let mut servers = vec![RTCIceServer {
                urls: stun,
                ..Default::default()
            }];
            servers.extend(relays);
            servers
        })
        .build();
    let local = uplink_address(&probe_targets(&config)).await;
    let peer = PeerConnectionBuilder::new()
        .with_configuration(config)
        .with_handler(Arc::new(Handler { tx }))
        .with_runtime(runtime)
        .with_udp_addrs(vec![local])
        .build()
        .await
        .map_err(|e| format!("could not start WebRTC: {e}"))?;
    let peer: Arc<dyn PeerConnection> = Arc::new(peer);

    let answered = async {
        let offer = RTCSessionDescription::offer(offer.to_string())
            .map_err(|e| format!("the offer is not readable: {e}"))?;
        peer.set_remote_description(offer)
            .await
            .map_err(|e| format!("the offer was refused: {e}"))?;
        let answer = peer
            .create_answer(None)
            .await
            .map_err(|e| format!("no answer: {e}"))?;
        peer.set_local_description(answer)
            .await
            .map_err(|e| format!("no answer: {e}"))?;
        // the answer goes out with every address at once (no trickling): one message each way through the site
        let _ = tokio::time::timeout(GATHER_WAIT, async {
            while let Some(event) = happened.recv().await {
                if matches!(event, Happened::Gathered) {
                    break;
                }
            }
        })
        .await;
        peer.local_description()
            .await
            .map(|d| d.sdp)
            .ok_or_else(|| "no answer".to_string())
    }
    .await;
    let sdp = match answered {
        Ok(sdp) => sdp,
        Err(why) => {
            let _ = peer.close().await;
            return Err(why);
        }
    };

    let (kind, lab, node) = (kind.to_string(), lab.to_string(), node.to_string());
    // what each side offered, for the log: no connection from outside the lab network usually means a side had no public address
    let (offered, answered) = (candidate_summary(offer), candidate_summary(&sdp));
    eprintln!("nervi-agent: peer-to-peer {kind} {lab}/{node}: the browser offered [{offered}], this computer answered [{answered}]");
    tokio::spawn(async move {
        let mut last_state = None;
        let channel = tokio::time::timeout(OPEN_WAIT, async {
            while let Some(event) = happened.recv().await {
                match event {
                    Happened::Channel(channel) => return Some(channel),
                    Happened::State(state) => {
                        last_state = Some(state);
                        if matches!(
                            state,
                            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                        ) {
                            return None;
                        }
                    }
                    _ => {}
                }
            }
            None
        })
        .await
        .ok()
        .flatten();
        if let Some(channel) = channel {
            serve(
                &direct,
                jobs,
                channel,
                &mut happened,
                &kind,
                &lab,
                &node,
                user,
            )
            .await;
        } else {
            eprintln!("nervi-agent: a peer-to-peer {kind} console for {lab}/{node} never connected (the networks found no direct path; connection state {last_state:?}; the browser offered [{offered}], this computer answered [{answered}])");
        }
        let _ = peer.close().await;
    });
    Ok(json!({"sdp": sdp}))
}

/// The open data channel as one viewer of the console, until either side ends.
#[allow(clippy::too_many_arguments)]
async fn serve(
    direct: &crate::direct::Direct,
    jobs: mpsc::Sender<ConsoleJob>,
    channel: Arc<dyn DataChannel>,
    happened: &mut mpsc::UnboundedReceiver<Happened>,
    kind: &str,
    lab: &str,
    node: &str,
    user: u64,
) {
    // the console is joined once the channel is open, so its first bytes (a screen's greeting, the scrollback) are not sent too early
    loop {
        match channel.poll().await {
            Some(DataChannelEvent::OnOpen) => break,
            Some(DataChannelEvent::OnClose) | None => return,
            _ => {}
        }
    }
    let Ok((number, mut from_console)) = direct.join(&jobs, kind, lab, node, user).await else {
        let _ = channel
            .send_text(
                &json!({"closed": "this computer is not connected to the site right now"})
                    .to_string(),
            )
            .await;
        drain(&channel).await;
        let _ = channel.close().await;
        return;
    };
    eprintln!(
        "nervi-agent: user {user} opened {kind} {lab}/{node} peer to peer (channel {number})"
    );
    // the channel's events are read by a task of their own: `poll` is not to be dropped half-way, as a select! would do whenever the
    // console sends first (the channel then closed)
    let (events_tx, mut events) = mpsc::channel::<DataChannelEvent>(256);
    let reader = {
        let channel = Arc::clone(&channel);
        tokio::spawn(async move {
            while let Some(event) = channel.poll().await {
                let closed = matches!(event, DataChannelEvent::OnClose);
                if events_tx.send(event).await.is_err() || closed {
                    break;
                }
            }
        })
    };
    let why = loop {
        tokio::select! {
            frame = from_console.recv() => match frame {
                Some(frame) if frame.kind == nervi_proto::FrameType::Data => {
                    if let Err(e) = channel.send(BytesMut::from(&frame.payload[..])).await {
                        break format!("sending failed: {e}");
                    }
                }
                Some(frame) if frame.kind == nervi_proto::FrameType::Close => {
                    let why = String::from_utf8_lossy(&frame.payload).into_owned();
                    let why = if why.is_empty() { "the console closed".to_string() } else { why };
                    let _ = channel.send_text(&json!({"closed": why}).to_string()).await;
                    break why;
                }
                Some(_) => {}
                None => {
                    let _ = channel.send_text(&json!({"closed": "this connection is too slow to follow the console"}).to_string()).await;
                    break "too slow".into();
                }
            },
            event = events.recv() => match event {
                Some(DataChannelEvent::OnMessage(message)) => {
                    let job = if message.is_string {
                        match resize_from(&message.data) {
                            Some(size) => ConsoleJob::Resize(number, size.to_vec()),
                            None => continue,
                        }
                    } else {
                        ConsoleJob::Data(number, message.data.to_vec())
                    };
                    if jobs.send(job).await.is_err() {
                        break "the computer's connection to the site ended".into();
                    }
                }
                Some(DataChannelEvent::OnClose) | None => break "the browser closed it".into(),
                _ => {}
            },
            event = happened.recv() => match event {
                Some(Happened::State(RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed)) | None => {
                    break "the connection was lost".into()
                }
                _ => {}
            },
        }
    };
    eprintln!("nervi-agent: peer-to-peer channel {number} ended: {why}");
    reader.abort();
    direct.leave(&jobs, number).await;
    drain(&channel).await;
    let _ = channel.close().await;
}

/// Waits (at most 2 s) until what was sent has left, so the last message (why the console ended) is not cut off by the close.
async fn drain(channel: &Arc<dyn DataChannel>) {
    for _ in 0..40 {
        if channel.outstanding_bytes().await.map_or(true, |n| n == 0) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// How many addresses of each kind an offer or an answer carries, for the log (`host`: the machine's own, `srflx`: the public one a STUN
/// server saw, `relay`: one on a relay). The addresses themselves are not logged.
fn candidate_summary(sdp: &str) -> String {
    let (mut host, mut srflx, mut relay) = (0, 0, 0);
    for line in sdp.lines().filter(|l| l.starts_with("a=candidate:")) {
        match line
            .split(" typ ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
        {
            Some("host") => host += 1,
            Some("srflx" | "prflx") => srflx += 1,
            Some("relay") => relay += 1,
            _ => {}
        }
    }
    format!("host {host}, srflx {srflx}, relay {relay}")
}

/// `{"resize":[cols,rows]}` as the 4 bytes a RESIZE frame carries.
fn resize_from(text: &[u8]) -> Option<[u8; 4]> {
    let value: Value = serde_json::from_slice(text).ok()?;
    let size = value.get("resize")?.as_array()?;
    let cols = u16::try_from(size.first()?.as_u64()?).ok()?;
    let rows = u16::try_from(size.get(1)?.as_u64()?).ok()?;
    let (c, r) = (cols.to_be_bytes(), rows.to_be_bytes());
    Some([c[0], c[1], r[0], r[1]])
}

#[cfg(test)]
mod tests {
    use super::{
        candidate_summary, probe_targets, turn_servers, uplink_address, RTCConfigurationBuilder,
        RTCIceServer,
    };
    use serde_json::json;

    #[test]
    fn the_log_counts_each_kind_of_address_and_never_prints_one() {
        let sdp = "v=0\r\na=candidate:1 1 udp 2130706431 192.168.1.5 5000 typ host\r\n\
                   a=candidate:2 1 udp 1694498815 198.51.100.7 5002 typ srflx raddr 192.168.1.5 rport 5000\r\n\
                   a=candidate:3 1 udp 2130706431 abcd.local 5003 typ host\r\n\
                   a=candidate:4 1 udp 5 203.0.113.9 3478 typ relay\r\na=end-of-candidates\r\n";
        let summary = candidate_summary(sdp);
        assert_eq!(summary, "host 2, srflx 1, relay 1");
        assert!(!summary.contains("198.51"));
        assert_eq!(candidate_summary(""), "host 0, srflx 0, relay 0");
    }

    fn turn(value: serde_json::Value) -> Result<usize, String> {
        turn_servers(&json!({ "turn": value })).map(|servers| servers.len())
    }

    #[tokio::test]
    async fn one_address_is_chosen_not_every_interface() {
        // a server on this very computer: the route is loopback, which is no use to a peer, so the wildcard stays
        assert_eq!(
            uplink_address(&["127.0.0.1:3478".to_string()]).await,
            "0.0.0.0:0"
        );
        assert_eq!(uplink_address(&[]).await, "0.0.0.0:0");
        assert_eq!(
            uplink_address(&["no-such-host.invalid:3478".to_string()]).await,
            "0.0.0.0:0"
        );
        // an address that exists on this computer comes back as that one address with port 0 (when there is a network at all)
        let chosen = uplink_address(&["192.0.2.1:3478".to_string()]).await;
        assert!(
            chosen == "0.0.0.0:0" || chosen.ends_with(":0") && !chosen.starts_with("127."),
            "{chosen}"
        );
    }

    #[test]
    fn the_servers_to_probe_are_the_stun_and_relay_addresses_without_their_options() {
        let config = RTCConfigurationBuilder::new()
            .with_ice_servers(vec![
                RTCIceServer {
                    urls: vec!["stun:stun.example.org:19302".into()],
                    ..Default::default()
                },
                RTCIceServer {
                    urls: vec![
                        "turn:203.0.113.7:3478?transport=udp".into(),
                        "turns:relay.example.ng:5349?transport=tcp".into(),
                    ],
                    ..Default::default()
                },
            ])
            .build();
        assert_eq!(
            probe_targets(&config),
            [
                "stun.example.org:19302",
                "203.0.113.7:3478",
                "relay.example.ng:5349"
            ]
        );
    }

    #[test]
    fn a_relay_with_a_name_and_password_is_taken_and_anything_odd_is_not() {
        let good = json!({
            "urls": ["turn:203.0.113.7:3478?transport=udp", "turns:relay.example.ng:5349?transport=tcp"],
            "username": "1999999999:u1-abc123",
            "credential": "q9Yx+/=Zpw8Hn0Z2k3vF5JZbF1A="
        });
        assert_eq!(turn(json!([good.clone()])), Ok(1));
        assert_eq!(
            turn_servers(&json!({})).map(|s| s.len()),
            Ok(0),
            "no relay is not an error"
        );
        let servers = turn_servers(&json!({ "turn": [good.clone()] })).unwrap();
        assert_eq!(servers[0].username, "1999999999:u1-abc123");
        assert_eq!(servers[0].urls.len(), 2);

        let with = |field: &str, value: serde_json::Value| {
            let mut odd = good.clone();
            odd[field] = value;
            turn(json!([odd]))
        };
        assert!(
            with("urls", json!(["stun:x.example:3478"])).is_err(),
            "a relay is turn: or turns:"
        );
        assert!(with("urls", json!(["http://x.example"])).is_err());
        assert!(with("urls", json!(["turn:x.example/../etc"])).is_err());
        assert!(with("urls", json!(["turn:a b"])).is_err());
        assert!(with("urls", json!([])).is_err());
        assert!(with(
            "urls",
            json!(["turn:a", "turn:b", "turn:c", "turn:d", "turn:e"])
        )
        .is_err());
        assert!(with("username", json!("")).is_err());
        assert!(with("username", json!("two words")).is_err());
        assert!(with("credential", json!("line\nbreak")).is_err());
        assert!(with("credential", json!("x".repeat(201))).is_err());
        assert!(
            turn(json!([good.clone(), good.clone(), good.clone(), good])).is_err(),
            "at most three"
        );
    }
}
