//! Console links to Nervi relays (`nervi-relay`, a program the owner runs on a machine with a public address, near the learners).
//!
//! The agent dials out to each relay it was given, as it does to the hub, so a lab computer behind any router works. A relay link carries
//! consoles and nothing else: the relay's frames become console jobs (open a serial, shell or screen console, bytes, a resize, a close), and
//! every control request, every other kind of stream and every event is ignored. A relay therefore cannot change, start, delete or read anything
//! on this computer except the consoles of the labs a learner holds a ticket for (the relay checks the ticket; see PROMPT item 79 for what a
//! compromised relay could still do).
//!
//! What a relay is: `{url, pass}` pairs the site sends over the hub connection (`agent_relays_set`) and the agent keeps in `relays.json` in its
//! state folder. `pass` is the site's signature of "this host may link to this relay"; the relay checks it. A link is kept for good: it
//! reconnects with a growing pause, and a relay taken out of the list is dropped within seconds.

use crate::session::{consoles_with, ConsoleJob};
use crate::streams::Routes;
use futures_util::{SinkExt, StreamExt};
use nervi_proto::{Frame, FrameType};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async_with_config, MaybeTlsStream};

/// The kinds of console a relay may ask for.
const KINDS: [&str; 3] = ["serial", "shell", "screen"];
const MAX_RELAYS: usize = 8;
const MAX_PASS: usize = 600;
const PING_EVERY: Duration = Duration::from_secs(20);
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
const CONNECT_LIMIT: Duration = Duration::from_secs(15);
const RESCAN_EVERY: Duration = Duration::from_secs(5);
const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Entry {
    /// `wss://relay.example.com` (the relay's address; the path is added here)
    pub url: String,
    /// The site's signed permission for this host to link to this relay.
    pub pass: String,
}

fn file(state_dir: &Path) -> PathBuf {
    state_dir.join("relays.json")
}

/// The relays this computer links to ([] when none were given, or the file is not readable).
pub fn load(state_dir: &Path) -> Vec<Entry> {
    std::fs::read_to_string(file(state_dir))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// What may be kept: an address that is `wss://` (or `ws://` to this machine, or anything with `insecure`), and a pass that is plain text.
pub fn check(entries: &[Entry], insecure: bool) -> Result<(), String> {
    if entries.len() > MAX_RELAYS {
        return Err(format!("at most {MAX_RELAYS} relays"));
    }
    for e in entries {
        crate::session::check_url(&e.url, insecure)?;
        if e.url.len() > 200 || e.url.contains(['?', '#', ' ']) {
            return Err("that relay address is not an address".into());
        }
        let plain = |t: &str| t.bytes().all(|b| b.is_ascii_graphic());
        if e.pass.is_empty() || e.pass.len() > MAX_PASS || !plain(&e.pass) {
            return Err("that relay pass is not a pass".into());
        }
    }
    Ok(())
}

pub fn save(state_dir: &Path, entries: &[Entry]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let target = file(state_dir);
    let temp = state_dir.join("relays.json.new");
    let text = serde_json::to_string(entries).map_err(|e| e.to_string())?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|e| e.to_string())?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&temp, &target).map_err(|e| e.to_string())
}

/// `agent_relays_set {relays: [{url, pass}]}` from the site: the whole list, replacing the one kept.
pub fn set(params: &Value, insecure: bool) -> Result<Value, String> {
    let state_dir =
        crate::update::state_dir().ok_or("this agent was not started by `nervi-agent run`")?;
    let entries: Vec<Entry> =
        serde_json::from_value(params.get("relays").cloned().unwrap_or(Value::Null))
            .map_err(|_| "relays must be a list of {url, pass}".to_string())?;
    check(&entries, insecure)?;
    save(&state_dir, &entries)?;
    Ok(json!({ "relays": entries.len() }))
}

/// A relay's frame as a console job, or None for everything a relay may not ask: control requests and events, a console of any other kind
/// (a TCP port, a capture), and a stream that wants a socket of its own.
pub fn job_for(frame: Frame) -> Option<ConsoleJob> {
    match frame.kind {
        FrameType::Open => {
            let open: Value = serde_json::from_slice(&frame.payload).ok()?;
            let kind = open.get("kind")?.as_str()?;
            (KINDS.contains(&kind) && open.get("stream").is_none() && open.get("token").is_none())
                .then_some(ConsoleJob::Open(frame.channel, frame.payload))
        }
        FrameType::Data => Some(ConsoleJob::Data(frame.channel, frame.payload)),
        FrameType::Resize => Some(ConsoleJob::Resize(frame.channel, frame.payload)),
        FrameType::Close => Some(ConsoleJob::Close(frame.channel)),
        FrameType::Rpc | FrameType::Event => None,
    }
}

/// Keeps the links named in `relays.json` up for good. Never returns.
pub async fn run(state_dir: PathBuf, insecure: bool) {
    let mut running: HashMap<Entry, tokio::task::JoinHandle<()>> = HashMap::new();
    loop {
        let wanted = load(&state_dir);
        running.retain(|entry, task| {
            let keep = wanted.contains(entry) && !task.is_finished();
            if !keep {
                task.abort();
            }
            keep
        });
        for entry in wanted {
            if check(std::slice::from_ref(&entry), insecure).is_ok()
                && !running.contains_key(&entry)
            {
                running.insert(entry.clone(), tokio::spawn(keep(entry, insecure)));
            }
        }
        tokio::time::sleep(RESCAN_EVERY).await;
    }
}

/// One relay, reconnecting with a growing pause.
async fn keep(entry: Entry, insecure: bool) {
    let mut pause = BACKOFF_START;
    loop {
        let began = Instant::now();
        match link(&entry, insecure).await {
            Ok(()) => {}
            Err(why) => eprintln!("nervi-agent: relay {}: {why}", entry.url),
        }
        // a link that stayed up for a while starts the pause again
        if began.elapsed() > Duration::from_secs(60) {
            pause = BACKOFF_START;
        }
        let jitter = Duration::from_millis(
            u64::from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.subsec_millis()),
            ) % (pause.as_millis() as u64 / 4 + 1),
        );
        tokio::time::sleep(pause + jitter).await;
        pause = (pause * 2).min(BACKOFF_MAX);
    }
}

/// One connection to a relay, from dialling to its end.
pub async fn link(entry: &Entry, insecure: bool) -> Result<(), String> {
    let url = format!("{}/relay/agent", entry.url.trim_end_matches('/'));
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", entry.pass)
            .parse()
            .map_err(|_| "that pass cannot be sent".to_string())?,
    );
    let _ = insecure;
    let (ws, _) = tokio::time::timeout(
        CONNECT_LIMIT,
        connect_async_with_config(request, None, true),
    )
    .await
    .map_err(|_| "timed out connecting".to_string())?
    .map_err(|e| e.to_string())?;
    eprintln!("nervi-agent: linked to relay {}", entry.url);
    serve(ws, crate::vm::Paths::from_env().run).await
}

type Stream = tokio_tungstenite::WebSocketStream<MaybeTlsStream<TcpStream>>;

/// The consoles asked for over one link, until it ends.
pub async fn serve(ws: Stream, run_dir: PathBuf) -> Result<(), String> {
    serve_with(ws, |frames| {
        consoles_with(run_dir, frames, None, Routes::default())
    })
    .await
}

/// [`serve`] with the console engine given (a test gives a small one): it is called with where the consoles' frames go, and returns where
/// the jobs go and the future that does them.
pub async fn serve_with<Fut>(
    ws: Stream,
    engine: impl FnOnce(
        tokio::sync::mpsc::Sender<Frame>,
    ) -> (tokio::sync::mpsc::Sender<ConsoleJob>, Fut),
) -> Result<(), String>
where
    Fut: std::future::Future<Output = ()>,
{
    let (mut sink, mut stream) = ws.split();
    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<Frame>(256);
    let (job_tx, jobs) = engine(frame_tx);
    // a ping from the relay is answered at once from the writer: the library queues its own reply, but only sends it with the next write, which
    // could be many seconds away on a quiet link, and the relay times its round trip from it
    let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let started = Instant::now();
    let heard = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

    let writer = {
        let heard = heard.clone();
        async move {
            let mut ping = tokio::time::interval(PING_EVERY);
            loop {
                tokio::select! {
                    _ = ping.tick() => {
                        let quiet = started.elapsed().as_secs().saturating_sub(heard.load(std::sync::atomic::Ordering::Relaxed));
                        if quiet > SILENCE_LIMIT.as_secs() {
                            return Err::<(), String>("the relay has been silent too long".into());
                        }
                        sink.send(Message::Ping(Vec::new().into())).await.map_err(|e| e.to_string())?;
                    }
                    Some(payload) = pong_rx.recv() => {
                        sink.send(Message::Pong(payload.into())).await.map_err(|e| e.to_string())?;
                    }
                    frame = frame_rx.recv() => match frame {
                        Some(frame) => sink.send(Message::Binary(frame.encode().into())).await.map_err(|e| e.to_string())?,
                        None => return Ok(()),
                    },
                }
            }
        }
    };
    let reader = {
        let heard = heard.clone();
        async move {
            loop {
                let message = stream.next().await;
                heard.store(
                    started.elapsed().as_secs(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                match message {
                    None => return Err::<(), String>("the relay closed the connection".into()),
                    Some(Err(e)) => return Err(e.to_string()),
                    Some(Ok(Message::Close(frame))) => {
                        return Err(frame
                            .map_or("the relay closed the connection".to_string(), |f| {
                                format!("the relay closed the connection: {}", f.reason)
                            }))
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = pong_tx.try_send(payload.to_vec());
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Some(job) = Frame::decode(&bytes).ok().and_then(job_for) {
                            // a console that cannot take more loses this one; the link goes on
                            let _ = job_tx.try_send(job);
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    };
    let jobs = async move {
        jobs.await;
        Ok::<(), String>(())
    };
    tokio::select! {
        done = writer => done,
        done = reader => done,
        done = jobs => done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: FrameType, payload: &str) -> Frame {
        Frame::new(kind, 7, payload.as_bytes().to_vec())
    }

    #[test]
    fn a_relay_may_ask_for_a_console_and_nothing_else() {
        for kind in ["serial", "shell", "screen"] {
            let open = frame(
                FrameType::Open,
                &format!(r#"{{"kind":"{kind}","lab":"l1","node":"r1"}}"#),
            );
            assert!(
                matches!(job_for(open), Some(ConsoleJob::Open(7, _))),
                "{kind}"
            );
        }
        // a TCP port or a capture is not a console; a socket of its own is the hub's business; control requests and events are ignored
        for refused in [
            frame(
                FrameType::Open,
                r#"{"kind":"port","lab":"l1","node":"r1","port":22}"#,
            ),
            frame(
                FrameType::Open,
                r#"{"kind":"capture","lab":"l1","node":"r1"}"#,
            ),
            frame(
                FrameType::Open,
                r#"{"kind":"serial","lab":"l1","node":"r1","stream":"x"}"#,
            ),
            frame(FrameType::Open, "not json"),
            frame(FrameType::Open, r#"{"lab":"l1"}"#),
            frame(
                FrameType::Rpc,
                r#"{"id":1,"method":"vm_delete","params":{}}"#,
            ),
            frame(FrameType::Event, "{}"),
        ] {
            assert!(job_for(refused).is_none());
        }
        assert!(matches!(
            job_for(frame(FrameType::Data, "x")),
            Some(ConsoleJob::Data(7, _))
        ));
        assert!(matches!(
            job_for(frame(FrameType::Resize, "xxxx")),
            Some(ConsoleJob::Resize(7, _))
        ));
        assert!(matches!(
            job_for(frame(FrameType::Close, "")),
            Some(ConsoleJob::Close(7))
        ));
    }

    #[test]
    fn only_safe_addresses_and_plain_passes_are_kept() {
        let e = |url: &str, pass: &str| Entry {
            url: url.into(),
            pass: pass.into(),
        };
        assert!(check(&[e("wss://relay.example.com", "abc.def")], false).is_ok());
        assert!(check(&[e("ws://127.0.0.1:7431", "abc")], false).is_ok());
        assert!(
            check(&[e("ws://relay.example.com", "abc")], false).is_err(),
            "plain ws:// away from this machine"
        );
        assert!(
            check(&[e("ws://relay.example.com", "abc")], true).is_ok(),
            "unless --insecure"
        );
        assert!(check(&[e("wss://relay.example.com/x?y=1", "abc")], false).is_err());
        assert!(check(&[e("wss://relay.example.com", "")], false).is_err());
        assert!(check(&[e("wss://relay.example.com", "a b")], false).is_err());
        assert!(check(&vec![e("wss://r.example.com", "p"); 9], false).is_err());
    }

    #[test]
    fn the_list_is_kept_and_read_back() {
        let dir = std::env::temp_dir().join(format!("nervi-relay-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir).is_empty());
        let list = vec![Entry {
            url: "wss://r.example.com".into(),
            pass: "p.q".into(),
        }];
        save(&dir, &list).unwrap();
        assert_eq!(load(&dir), list);
        save(&dir, &[]).unwrap();
        assert!(load(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
