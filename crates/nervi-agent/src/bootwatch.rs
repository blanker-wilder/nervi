//! Boot watcher (L4 + A4): after a device starts, watches for the login prompt and pushes
//! `device_state` events so the browser can show the booting→ready transition and the last
//! console line without polling.

use nervi_proto::{Frame, FrameType, CONTROL_CHANNEL};
use serde_json::json;
use std::path::PathBuf;
use tokio::time::{sleep, Duration, Instant};
use tokio_tungstenite::tungstenite::Message;

const BOOT_TIMEOUT: Duration = Duration::from_secs(600);
const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Patterns in the serial console output that mean the device is ready for login.
const LOGIN_PATTERNS: &[&str] = &[
    " login:", "\nlogin:", "\r\nlogin:", "Password:", " # ", " $ ",
];

/// Spawns a background task that watches a just-started VM or container and emits
/// `device_state` events (booting + last console line, then ready) on `control_tx`.
pub fn spawn(
    control_tx: tokio::sync::mpsc::Sender<Message>,
    lab: String,
    node: String,
    is_vm: bool,
    node_dir: PathBuf,
) {
    tokio::spawn(async move {
        let deadline = Instant::now() + BOOT_TIMEOUT;
        if is_vm {
            watch_vm(control_tx, lab, node, node_dir, deadline).await;
        } else {
            watch_ct(control_tx, lab, node, deadline).await;
        }
    });
}

async fn watch_vm(
    control_tx: tokio::sync::mpsc::Sender<Message>,
    lab: String,
    node: String,
    node_dir: PathBuf,
    deadline: Instant,
) {
    let log_path = node_dir.join("serial.log");
    let mut offset: usize = 0;
    let mut last_line = String::new();

    while Instant::now() < deadline {
        sleep(POLL_INTERVAL).await;

        if let Ok(content) = tokio::fs::read(&log_path).await {
            if content.len() > offset {
                let new_text = String::from_utf8_lossy(&content[offset..]);
                offset = content.len();

                for raw in new_text.lines() {
                    let trimmed = strip_ansi(raw.trim());
                    if !trimmed.is_empty() {
                        last_line = trimmed.chars().take(80).collect();
                    }
                }

                if LOGIN_PATTERNS.iter().any(|p| new_text.contains(p)) {
                    send_state(&control_tx, &lab, &node, "ready", "").await;
                    return;
                }
            }
        }

        send_state(&control_tx, &lab, &node, "booting", &last_line).await;
    }

    send_state(&control_tx, &lab, &node, "running", "").await;
}

async fn watch_ct(
    control_tx: tokio::sync::mpsc::Sender<Message>,
    lab: String,
    node: String,
    deadline: Instant,
) {
    let container_name = format!("nervi-{lab}-{node}");
    let lxc_dir = crate::lxc::dir();
    let lxc_str = lxc_dir.to_string_lossy().into_owned();

    while Instant::now() < deadline {
        sleep(POLL_INTERVAL).await;

        let ready = tokio::process::Command::new("lxc-attach")
            .args(["-P", &lxc_str, "-n", &container_name, "--", "true"])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);

        if ready {
            send_state(&control_tx, &lab, &node, "ready", "").await;
            return;
        }

        send_state(&control_tx, &lab, &node, "booting", "").await;
    }

    send_state(&control_tx, &lab, &node, "running", "").await;
}

async fn send_state(
    tx: &tokio::sync::mpsc::Sender<Message>,
    lab: &str,
    node: &str,
    state: &str,
    boot_line: &str,
) {
    let mut data = json!({"lab": lab, "node": node, "state": state});
    if !boot_line.is_empty() {
        data["boot_line"] = json!(boot_line);
    }
    let evt = nervi_proto::rpc::Event {
        event: nervi_proto::rpc::EVENT_DEVICE_STATE.into(),
        data,
    };
    if let Ok(payload) = serde_json::to_vec(&evt) {
        let frame = Frame::new(FrameType::Event, CONTROL_CHANNEL, payload);
        let _ = tx.send(Message::Binary(frame.encode().into())).await;
    }
}

/// Strips ANSI/VT100 escape sequences from a terminal line so we store plain text.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next(); // consume '['
            loop {
                match chars.next() {
                    Some(c) if c.is_ascii_alphabetic() => break,
                    None => break,
                    _ => {}
                }
            }
        } else if c == '\x1b' {
            // other ESC sequences: skip next char
            chars.next();
        } else {
            out.push(c);
        }
    }
    out
}
