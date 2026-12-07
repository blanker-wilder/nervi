//! A small HTTP/1.1 client for the calls to Rails, over its unix socket (production) or TCP (development). Hand-written because it only
//! ever makes one JSON request per connection, and an HTTP library with unix-socket support would be a lot of code for that.

use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const TIMEOUT: Duration = Duration::from_secs(10);
/// Rails answers with small JSON; anything bigger is wrong.
const MAX_RESPONSE: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Unix(PathBuf),
    /// `host:port`
    Tcp(String),
}

#[derive(Clone, Debug)]
pub struct Rails {
    pub target: Target,
    /// The `Host` header Rails expects (its configured APP_HOST).
    pub host: String,
    /// Sent as `Authorization: Bearer`.
    pub secret: String,
}

/// Where to reach Rails and what Host header it expects, from the settings the hub is given (all optional): the URL itself, else Puma's
/// socket (`unix:<PUMA_SOCKET>`), else the development server; the host itself, else the first of APP_HOST (a comma or space separated list).
pub fn defaults(
    url: Option<&str>,
    puma_socket: Option<&str>,
    host: Option<&str>,
    app_host: Option<&str>,
) -> (String, Option<String>) {
    fn non_empty(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|v| !v.is_empty())
    }
    let url = match (non_empty(url), non_empty(puma_socket)) {
        (Some(url), _) => url.to_string(),
        (None, Some(socket)) => format!("unix:{socket}"),
        (None, None) => "http://127.0.0.1:3000".to_string(),
    };
    let host = non_empty(host).map(str::to_string).or_else(|| {
        non_empty(app_host)
            .and_then(|list| list.split([',', ' ']).find(|h| !h.is_empty()))
            .map(str::to_string)
    });
    (url, host)
}

impl Rails {
    /// `unix:/path/to/puma.sock` or `http://host:port`. `host` defaults to the URL's own host.
    pub fn parse(url: &str, host: Option<&str>, secret: &str) -> Result<Self, String> {
        let (target, default_host) = if let Some(path) = url.strip_prefix("unix:") {
            (Target::Unix(PathBuf::from(path)), "localhost".to_string())
        } else if let Some(rest) = url.strip_prefix("http://") {
            let authority = rest.trim_end_matches('/');
            if authority.is_empty() || authority.contains('/') {
                return Err(format!("{url:?} must be http://host:port"));
            }
            let with_port = if authority.contains(':') {
                authority.to_string()
            } else {
                format!("{authority}:80")
            };
            (Target::Tcp(with_port), authority.to_string())
        } else {
            return Err(format!("{url:?} must start with unix: or http://"));
        };
        Ok(Self {
            target,
            host: host.map(str::to_string).unwrap_or(default_host),
            secret: secret.to_string(),
        })
    }

    /// One JSON request; returns the status and the JSON body (`null` when the body is empty or not JSON).
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), String> {
        tokio::time::timeout(TIMEOUT, self.exchange(method, path, body))
            .await
            .map_err(|_| format!("Rails did not answer {method} {path} in time"))?
    }

    pub async fn post(&self, path: &str, body: &Value) -> Result<(u16, Value), String> {
        self.request("POST", path, Some(body)).await
    }

    async fn exchange(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), String> {
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            self.host,
            self.secret,
            payload.len()
        );
        let raw = match &self.target {
            Target::Unix(path) => {
                talk(
                    tokio::net::UnixStream::connect(path)
                        .await
                        .map_err(|e| format!("cannot reach Rails at {}: {e}", path.display()))?,
                    &request,
                )
                .await?
            }
            Target::Tcp(addr) => {
                talk(
                    tokio::net::TcpStream::connect(addr)
                        .await
                        .map_err(|e| format!("cannot reach Rails at {addr}: {e}"))?,
                    &request,
                )
                .await?
            }
        };
        let (status, body) = parse_response(&raw)?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }
}

async fn talk<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &str,
) -> Result<Vec<u8>, String> {
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream
        .take(MAX_RESPONSE as u64 + 1)
        .read_to_end(&mut raw)
        .await
        .map_err(|e| e.to_string())?;
    if raw.len() > MAX_RESPONSE {
        return Err("Rails sent too much".into());
    }
    Ok(raw)
}

/// The status and body of a whole HTTP/1.1 response (read until the connection closed); handles chunked bodies.
pub fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("incomplete response from Rails")?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| "Rails sent a non-text header")?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("bad status line from Rails")?;
    let chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding") && v.trim().eq_ignore_ascii_case("chunked")
        })
    });
    Ok((
        status,
        if chunked {
            dechunk(body)?
        } else {
            body.to_vec()
        },
    ))
}

fn dechunk(mut body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let eol = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("bad chunk from Rails")?;
        let size = std::str::from_utf8(&body[..eol])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next().unwrap_or("").trim(), 16).ok())
            .ok_or("bad chunk size from Rails")?;
        body = &body[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 {
            return Err("truncated chunk from Rails".into());
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rails_is_found_from_the_settings_the_service_has() {
        let none = |v: &str| (v.to_string(), None::<String>);
        assert_eq!(
            defaults(None, None, None, None),
            none("http://127.0.0.1:3000")
        );
        assert_eq!(
            defaults(
                None,
                Some("/srv/puma.sock"),
                None,
                Some("site.test, other.test")
            ),
            (
                "unix:/srv/puma.sock".to_string(),
                Some("site.test".to_string())
            )
        );
        assert_eq!(
            defaults(
                Some("http://127.0.0.1:3100"),
                Some("/srv/puma.sock"),
                Some("my.host"),
                Some("site.test")
            ),
            (
                "http://127.0.0.1:3100".to_string(),
                Some("my.host".to_string())
            )
        );
        assert_eq!(
            defaults(Some(""), Some(""), Some(""), Some("")),
            none("http://127.0.0.1:3000")
        );
        assert_eq!(
            defaults(None, None, None, Some("a.test b.test"))
                .1
                .as_deref(),
            Some("a.test")
        );
    }

    #[test]
    fn urls_parse() {
        let unix = Rails::parse("unix:/run/puma.sock", Some("site.test"), "s").unwrap();
        assert_eq!(
            (unix.target, unix.host.as_str()),
            (Target::Unix("/run/puma.sock".into()), "site.test")
        );
        let tcp = Rails::parse("http://127.0.0.1:3000", None, "s").unwrap();
        assert_eq!(
            (tcp.target, tcp.host.as_str()),
            (Target::Tcp("127.0.0.1:3000".into()), "127.0.0.1:3000")
        );
        assert_eq!(
            Rails::parse("http://localhost", None, "s").unwrap().target,
            Target::Tcp("localhost:80".into())
        );
        assert!(Rails::parse("https://example.com", None, "s").is_err());
        assert!(Rails::parse("http://host/path", None, "s").is_err());
    }

    #[test]
    fn plain_and_chunked_bodies_parse() {
        let plain = b"HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"a\":\"bcd\"}";
        assert_eq!(
            parse_response(plain).unwrap(),
            (422, b"{\"a\":\"bcd\"}".to_vec())
        );
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n6\r\n\"bcd\"}\r\n0\r\n\r\n";
        assert_eq!(
            parse_response(chunked).unwrap(),
            (200, b"{\"a\":\"bcd\"}".to_vec())
        );
    }

    #[test]
    fn broken_responses_are_errors() {
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n").is_err());
        assert!(parse_response(b"garbage\r\n\r\n").is_err());
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err()
        );
        assert!(parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nshort\r\n"
        )
        .is_err());
    }
}
