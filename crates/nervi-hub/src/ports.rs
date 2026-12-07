//! Published ports: web requests for a container's port, on their way from nginx to the container through the tunnel.
//!
//! nginx has already asked Rails who the address belongs to; Rails answered with a signed `X-Nervi-Target` header (which container port of
//! which computer, for a minute), and nginx forwards the request here, on a loopback port. The hub checks the signature, takes the header out,
//! opens a `port` stream to the agent, and from then on only moves bytes both ways, so plain HTTP and WebSockets both work. nginx opens one
//! connection per request, so a connection is one target. A request without a valid target is refused, so reaching this port by hand gets
//! nothing.

use crate::hub::{Command, Hub, ToViewer};
use crate::ticket;
use nervi_proto::{Frame, FrameType};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HEAD_LIMIT: usize = 64 * 1024;
const HEAD_TIME: Duration = Duration::from_secs(10);
const CHUNK: usize = 16 * 1024;
const TARGET_HEADER: &str = "x-nervi-target";

/// Accepts connections from nginx until the listener fails.
pub async fn serve(listener: TcpListener, hub: Arc<Hub>) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let hub = Arc::clone(&hub);
        tokio::spawn(async move { request(hub, stream).await });
    }
}

async fn answer(stream: &mut TcpStream, status: &str, words: &str) {
    let body = format!("{words}\n");
    let text = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(text.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// The head up to and including the blank line, plus whatever followed it in the same reads.
async fn read_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if data.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(data);
        }
        if data.len() > HEAD_LIMIT {
            return None;
        }
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    }
}

/// Takes the target header out of the head: (its value, the head without it).
pub fn take_target(head: &[u8]) -> Option<(String, Vec<u8>)> {
    let end = head.windows(4).position(|w| w == b"\r\n\r\n")? + 2;
    let (lines, rest) = head.split_at(end);
    let mut value = None;
    let mut kept = Vec::with_capacity(head.len());
    for (i, line) in lines.split(|b| *b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(line);
        let is_target = i > 0
            && text
                .split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case(TARGET_HEADER));
        if is_target {
            value = value.or_else(|| text.split_once(':').map(|(_, v)| v.trim().to_string()));
        } else {
            kept.extend_from_slice(line);
            kept.push(b'\n');
        }
    }
    kept.extend_from_slice(rest);
    value.map(|v| (v, kept))
}

async fn request(hub: Arc<Hub>, mut stream: TcpStream) {
    let head = match tokio::time::timeout(HEAD_TIME, read_head(&mut stream)).await {
        Ok(Some(head)) => head,
        _ => return answer(&mut stream, "400 Bad Request", "Not a web request.").await,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let target = take_target(&head).and_then(|(token, head)| {
        ticket::check_target(&hub.secret, &token, now)
            .ok()
            .map(|t| (t, head))
    });
    let Some((target, head)) = target else {
        return answer(&mut stream, "403 Forbidden", "This address is not open.").await;
    };
    let open = json!({"kind": "port", "lab": target.lab, "node": target.node, "port": target.port});
    let (tx, channel, mut from_agent) = match hub.open_stream(target.host, open).await {
        Ok(opened) => opened,
        Err(why) => return answer(&mut stream, "502 Bad Gateway", why).await,
    };
    let send = |bytes: Vec<u8>| Command::Forward(Frame::new(FrameType::Data, channel, bytes));
    let mut sent_to_client = false;
    // the request head, and any body bytes that arrived with it
    for part in head.chunks(CHUNK) {
        if tx.send(send(part.to_vec())).await.is_err() {
            return answer(&mut stream, "502 Bad Gateway", "The computer went away.").await;
        }
    }
    let (mut reader, mut writer) = stream.into_split();
    let mut buf = vec![0u8; CHUNK];
    loop {
        tokio::select! {
            read = reader.read(&mut buf) => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(send(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            },
            from = from_agent.recv() => match from {
                Some(ToViewer::Data(bytes)) => {
                    sent_to_client = true;
                    if writer.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                Some(ToViewer::Closed(why)) => {
                    if !sent_to_client {
                        let body = format!("{why}\n");
                        let text = format!(
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = writer.write_all(text.as_bytes()).await;
                    }
                    let _ = writer.shutdown().await;
                    return; // the agent ended the stream: nothing more to tell it
                }
                None => {
                    let _ = writer.shutdown().await;
                    return;
                }
            },
        }
    }
    let _ = tx
        .send(Command::Forward(Frame::new(
            FrameType::Close,
            channel,
            Vec::new(),
        )))
        .await;
    let _ = writer.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::take_target;

    #[test]
    fn the_target_header_is_taken_out_and_the_rest_is_kept() {
        let head =
            b"GET /a HTTP/1.1\r\nHost: x\r\nX-Nervi-Target: abc.def\r\nAccept: */*\r\n\r\nBODY";
        let (value, rest) = take_target(head).unwrap();
        assert_eq!(value, "abc.def");
        assert_eq!(
            rest,
            b"GET /a HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\nBODY"
        );
        assert!(take_target(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
        // a request line that looks like the header is not one
        assert!(take_target(b"X-Nervi-Target: z HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
    }

    #[test]
    fn the_first_target_header_wins_and_every_copy_is_removed() {
        let head =
            b"GET / HTTP/1.1\r\nx-nervi-target: one\r\nHost: h\r\nX-NERVI-TARGET: two\r\n\r\n";
        let (value, rest) = take_target(head).unwrap();
        assert_eq!(value, "one");
        assert_eq!(rest, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    }
}
