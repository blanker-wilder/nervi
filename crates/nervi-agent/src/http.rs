//! A small HTTP/1.1 client for downloading images: `http://` and `https://` (rustls with the web's root certificates), `Range` for
//! resuming, `Authorization: Bearer`, chunked bodies, and redirects that never downgrade https to http. It exists so the static agent
//! needs no `curl`; it reads only into the sink it is given and holds nothing in memory but one buffer.

use rustls::pki_types::ServerName;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_REDIRECTS: u8 = 5;
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn parse(text: &str) -> Result<Url, String> {
        let (https, rest) = if let Some(rest) = text.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = text.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err("the address must start with http:// or https://".into());
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
            Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
            None => (rest, "/".to_string()),
        };
        if authority.contains('@') {
            return Err("an address with a user name or password is not accepted".into());
        }
        if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err("the address has spaces or control characters".into());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
                let port = p.parse::<u16>().map_err(|_| "the port is not a number")?;
                (h.trim_matches(['[', ']']).to_string(), port)
            }
            _ => (
                authority.trim_matches(['[', ']']).to_string(),
                if https { 443 } else { 80 },
            ),
        };
        if host.is_empty() || host.bytes().any(|b| b <= b' ') {
            return Err("the address has no host".into());
        }
        Ok(Url {
            https,
            host,
            port,
            path,
        })
    }

    fn origin(&self) -> String {
        format!(
            "{}://{}:{}",
            if self.https { "https" } else { "http" },
            self.host,
            self.port
        )
    }

    fn join(&self, location: &str) -> Result<Url, String> {
        if location.starts_with("http://") || location.starts_with("https://") {
            Url::parse(location)
        } else if location.starts_with('/') {
            Url::parse(&format!("{}{}", self.origin(), location))
        } else {
            let dir = self.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            Url::parse(&format!("{}{}/{}", self.origin(), dir, location))
        }
    }
}

/// The host of an `http://`, `https://`, `ws://` or `wss://` address, without the port, the brackets around an IPv6 literal or a user
/// name. None when the address has no such start, or no host.
pub fn host_of(url: &str) -> Option<String> {
    let rest = ["https://", "http://", "wss://", "ws://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Is this host this computer itself? `--insecure` and plain http are allowed only to these.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Is this host a literal address on a private network: 10/8, 172.16/12, 192.168/16, the carriers' and Tailscale's 100.64/10, or IPv6
/// unique-local fc00::/7? Only a literal address counts: a name could resolve anywhere, so it is never trusted here.
pub fn is_private_network_host(host: &str) -> bool {
    match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let [first, second, ..] = v4.octets();
            v4.is_private() || (first == 100 && (64..=127).contains(&second))
        }
        Ok(std::net::IpAddr::V6(v6)) => (v6.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

/// `insecure` (`--insecure`) lifts https/wss for a development site (the owner, 2026-11-23: "https is only for the production"). Nothing is
/// encrypted, so it is allowed only to a hub or site on this computer or at a literal private-network address (a test site on the LAN,
/// such as http://192.168.100.41); never to a public address or a name, where it would send secrets across the internet in the open.
pub fn check_insecure(url: &str, insecure: bool) -> Result<(), String> {
    if !insecure {
        return Ok(());
    }
    let host = host_of(url).ok_or("the address has no host")?;
    if is_loopback_host(&host) || is_private_network_host(&host) {
        return Ok(());
    }
    Err(format!(
        "--insecure is only for a hub or site on this computer or a private network address (such as 192.168.x.x or 10.x.x.x); {host} is not one. Use wss:// or https://."
    ))
}

/// An address a download must never reach: this computer or a private network. `100.64/10` is the shared space carriers use for NAT;
/// `169.254.169.254` is the cloud's metadata service, which answers with credentials.
pub fn is_forbidden_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [first, second, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || first == 100 && (64..=127).contains(&second) // 100.64.0.0/10
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.to_ipv4_mapped().is_some_and(|v4| is_forbidden_ip(v4.into()))
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7, unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10, link local
        }
    }
}

/// Refuses a URL whose host is this computer or a private network (see `is_forbidden_ip`), so a web page cannot make the agent read the
/// site's own services, the cloud metadata service or another machine on the local network.
///
/// The name is resolved once, here, and wget resolves it again when it connects: a name whose answer changes in between (DNS rebinding)
/// is not caught. GNU wget is also told to follow no redirects, so a public address cannot send it to a private one; BusyBox wget has no
/// such option, and follows a redirect (see `images::Store::download_with_wget`).
pub fn check_public_url(url: &Url) -> Result<(), String> {
    let addrs: Vec<_> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("could not look up {}: {e}", url.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("could not look up {}", url.host));
    }
    if addrs.iter().any(|a| is_forbidden_ip(a.ip())) {
        return Err(format!(
            "{} is on a private or local network; only a public address can be imported",
            url.host
        ));
    }
    Ok(())
}

/// What to ask for.
#[derive(Debug, Clone, Default)]
pub struct Get {
    pub url: String,
    pub bearer: Option<String>,
    /// resume from this byte
    pub from: u64,
    /// allow `http://` (plain)
    pub allow_plain: bool,
}

/// How the download ended up. `from` is where the bytes began (the requested start, or 0 when the server ignored `Range`).
#[derive(Debug, PartialEq, Eq)]
pub struct Done {
    pub from: u64,
    pub received: u64,
    pub total: Option<u64>,
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

async fn connect(url: &Url) -> Result<Box<dyn Io>, String> {
    let tcp = TcpStream::connect((url.host.as_str(), url.port))
        .await
        .map_err(|e| format!("could not connect to {}: {e}", url.host))?;
    if !url.https {
        return Ok(Box::new(tcp));
    }
    let name = ServerName::try_from(url.host.clone()).map_err(|_| "the host name is not valid")?;
    let tls = TlsConnector::from(tls_config())
        .connect(name, tcp)
        .await
        .map_err(|e| format!("the secure connection to {} failed: {e}", url.host))?;
    Ok(Box::new(tls))
}

struct Head {
    status: u16,
    headers: Vec<(String, String)>,
    /// body bytes that arrived with the head
    rest: Vec<u8>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_head(io: &mut dyn Io) -> Result<Head, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        let n = io.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("the server closed the connection before answering".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("the server's answer is too long".into());
        }
    };
    let text = String::from_utf8_lossy(&buf[..end]).to_string();
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("the server's answer is not HTTP")?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Ok(Head {
        status,
        headers,
        rest: buf[end + 4..].to_vec(),
    })
}

/// Reads a chunked body into `sink`.
async fn read_chunked(
    io: &mut dyn Io,
    mut pending: Vec<u8>,
    sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
) -> Result<u64, String> {
    let mut total = 0u64;
    let mut chunk = [0u8; 16 * 1024];
    loop {
        // the size line
        let line_end = loop {
            if let Some(i) = pending.windows(2).position(|w| w == b"\r\n") {
                break i;
            }
            let n = io.read(&mut chunk).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("the download ended early".into());
            }
            pending.extend_from_slice(&chunk[..n]);
        };
        let size_text = String::from_utf8_lossy(&pending[..line_end]).to_string();
        let size = u64::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "the server sent a bad chunk")?;
        pending.drain(..line_end + 2);
        if size == 0 {
            return Ok(total);
        }
        let mut left = size;
        while left > 0 {
            if pending.is_empty() {
                let n = io.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("the download ended early".into());
                }
                pending.extend_from_slice(&chunk[..n]);
            }
            let take = (pending.len() as u64).min(left) as usize;
            sink(&pending[..take])?;
            pending.drain(..take);
            left -= take as u64;
            total += take as u64;
        }
        // the CRLF after the chunk
        while pending.len() < 2 {
            let n = io.read(&mut chunk).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("the download ended early".into());
            }
            pending.extend_from_slice(&chunk[..n]);
        }
        pending.drain(..2);
    }
}

/// Downloads `get.url`, handing the body to `sink` piece by piece. `begin` is told where the bytes start and the size of the whole file (when
/// known) before the first piece, so a caller can truncate its partial file when the server restarted from 0. `limit` is the most bytes accepted.
pub async fn download(
    get: &Get,
    limit: u64,
    begin: &mut (dyn FnMut(u64, Option<u64>) -> Result<(), String> + Send),
    sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
) -> Result<Done, String> {
    let mut url = Url::parse(&get.url)?;
    let mut bearer = get.bearer.clone();
    let first_origin = url.origin();
    for _ in 0..=MAX_REDIRECTS {
        if !url.https && !get.allow_plain {
            return Err("plain http:// is not allowed here; use https://".into());
        }
        if url.origin() != first_origin {
            bearer = None; // a token is for the site that gave it
        }
        let mut io = connect(&url).await?;
        let mut request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nervi-agent\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            url.path, url.host
        );
        if let Some(token) = &bearer {
            if token.bytes().any(|b| b <= b' ' || b == 0x7f) {
                return Err("the download token is not valid".into());
            }
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if get.from > 0 {
            request.push_str(&format!("Range: bytes={}-\r\n", get.from));
        }
        request.push_str("\r\n");
        io.write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let head = read_head(&mut *io).await?;
        match head.status {
            301 | 302 | 303 | 307 | 308 => {
                let location = head
                    .header("location")
                    .ok_or("a redirect with no place to go")?;
                let next = url.join(location)?;
                if url.https && !next.https {
                    return Err("the server redirected from https to plain http; refused".into());
                }
                url = next;
                continue;
            }
            200 | 206 => {}
            404 => return Err("the server has no such file (404)".into()),
            401 | 403 => return Err(format!("the server refused the download ({})", head.status)),
            other => return Err(format!("the server answered {other}")),
        }
        let length = head
            .header("content-length")
            .and_then(|v| v.parse::<u64>().ok());
        let (start, total) = if head.status == 206 {
            // Content-Range: bytes 100-999/1000
            let range = head.header("content-range").unwrap_or("");
            let start = range
                .strip_prefix("bytes ")
                .and_then(|r| r.split('-').next())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(get.from);
            let total = range.rsplit('/').next().and_then(|s| s.parse::<u64>().ok());
            (start, total.or(length.map(|l| l + start)))
        } else {
            (0, length)
        };
        if total.is_some_and(|t| t > limit) {
            return Err(format!("the file is larger than the {limit} byte limit"));
        }
        begin(start, total)?;
        let mut received = 0u64;
        let chunked = head
            .header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let mut count = |bytes: &[u8]| -> Result<(), String> {
            received += bytes.len() as u64;
            if start + received > limit {
                return Err(format!("the file is larger than the {limit} byte limit"));
            }
            sink(bytes)
        };
        if chunked {
            read_chunked(&mut *io, head.rest, &mut count).await?;
        } else {
            let mut left = length;
            if !head.rest.is_empty() {
                count(&head.rest)?;
                left = left.map(|l| l.saturating_sub(head.rest.len() as u64));
            }
            let mut chunk = vec![0u8; 256 * 1024];
            while left != Some(0) {
                let n = io.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                count(&chunk[..n])?;
                left = left.map(|l| l.saturating_sub(n as u64));
            }
            if left.is_some_and(|l| l > 0) {
                return Err("the download ended early".into());
            }
        }
        return Ok(Done {
            from: start,
            received,
            total,
        });
    }
    Err("too many redirects".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// Answers each connection with `respond(request text)` and closes it.
    async fn server(respond: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let respond = Arc::new(respond);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let respond = Arc::clone(&respond);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]).to_string();
                    let _ = socket.write_all(&respond(&text)).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        port
    }

    async fn fetch(
        get: Get,
        limit: u64,
    ) -> Result<(Done, Vec<u8>, Vec<(u64, Option<u64>)>), String> {
        let mut body = Vec::new();
        let mut begins = Vec::new();
        let done = download(
            &get,
            limit,
            &mut |s, t| {
                begins.push((s, t));
                Ok(())
            },
            &mut |b| {
                body.extend_from_slice(b);
                Ok(())
            },
        )
        .await?;
        Ok((done, body, begins))
    }

    fn get(port: u16, path: &str) -> Get {
        Get {
            url: format!("http://127.0.0.1:{port}{path}"),
            allow_plain: true,
            ..Get::default()
        }
    }

    #[test]
    fn urls_are_parsed_and_odd_ones_refused() {
        let u = Url::parse("https://example.com/a/b.qcow2?x=1").unwrap();
        assert_eq!(
            (u.https, u.host.as_str(), u.port, u.path.as_str()),
            (true, "example.com", 443, "/a/b.qcow2?x=1")
        );
        let u = Url::parse("http://10.0.0.5:8080").unwrap();
        assert_eq!((u.port, u.path.as_str()), (8080, "/"));
        assert_eq!(Url::parse("http://[::1]:9/x").unwrap().host, "::1");
        assert!(Url::parse("ftp://x/y").is_err());
        assert!(Url::parse("http://user:pw@host/x").is_err());
        assert!(Url::parse("http:///x").is_err());
        assert!(Url::parse("http://host/a b").is_err());
        assert!(Url::parse("http://host:port/").is_err());
    }

    #[test]
    fn addresses_on_this_computer_or_a_private_network_are_forbidden() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_forbidden_ip(ip), "{ip} must be refused");
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_forbidden_ip(ip), "{ip} must be allowed");
        }
        // the two boundaries of the shared 100.64/10 space
        assert!(is_forbidden_ip(Ipv4Addr::new(100, 64, 0, 0).into()));
        assert!(is_forbidden_ip(Ipv4Addr::new(100, 127, 255, 255).into()));
        assert!(!is_forbidden_ip(Ipv4Addr::new(100, 63, 255, 255).into()));
        assert!(!is_forbidden_ip(Ipv4Addr::new(100, 128, 0, 0).into()));
        assert!(is_forbidden_ip(
            Ipv6Addr::new(0xfdff, 0, 0, 0, 0, 0, 0, 1).into()
        ));
        assert!(!is_forbidden_ip(
            Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1).into()
        ));
    }

    #[test]
    fn a_private_address_is_refused_before_anything_is_downloaded() {
        for address in [
            "http://127.0.0.1/disk.qcow2",
            "https://127.0.0.1/disk.qcow2",
            "http://169.254.169.254/latest/meta-data/iam/",
            "http://10.0.0.1/disk.qcow2",
            "http://192.168.1.1/disk.qcow2",
            "http://[::1]:9/disk.qcow2",
            "http://[fe80::1]:9/disk.qcow2",
        ] {
            let url = Url::parse(address).unwrap();
            let why = check_public_url(&url).unwrap_err();
            assert!(why.contains("private or local network"), "{address}: {why}");
        }
        // a public address is accepted (a literal, so nothing is looked up)
        for address in ["https://1.1.1.1/disk.qcow2", "http://8.8.8.8/disk.qcow2"] {
            let url = Url::parse(address).unwrap();
            assert!(check_public_url(&url).is_ok(), "{address}");
        }
    }

    #[test]
    fn insecure_is_kept_to_this_computer_and_private_networks() {
        assert!(check_insecure("wss://example.com/nervi/ws", false).is_ok());
        assert!(check_insecure("ws://127.0.0.1:7421/nervi/ws", true).is_ok());
        assert!(check_insecure("ws://localhost:7421/nervi/ws", true).is_ok());
        assert!(check_insecure("ws://[::1]:7421/nervi/ws", true).is_ok());
        // a development site on the LAN (the owner, 2026-11-23): private addresses, written as addresses
        assert!(check_insecure("ws://192.168.64.2:8080/nervi/ws", true).is_ok());
        assert!(check_insecure("ws://192.168.100.41/nervi/ws", true).is_ok());
        assert!(check_insecure("http://10.0.0.5:3000/x", true).is_ok());
        assert!(check_insecure("ws://172.20.1.9/nervi/ws", true).is_ok());
        assert!(check_insecure("ws://100.101.5.6/nervi/ws", true).is_ok());
        assert!(check_insecure("ws://[fd12::5]/nervi/ws", true).is_ok());
        // never the internet, and never a name (it could resolve anywhere)
        assert!(check_insecure("ws://example.com/nervi/ws", true).is_err());
        assert!(check_insecure("ws://8.8.8.8/nervi/ws", true).is_err());
        assert!(check_insecure("ws://172.32.0.1/nervi/ws", true).is_err());
        assert!(check_insecure("ws://100.128.0.1/nervi/ws", true).is_err());
        assert!(check_insecure("ws://devbox.lan/nervi/ws", true).is_err());
        assert!(check_insecure("ws://[2001:db8::1]/nervi/ws", true).is_err());
        assert_eq!(
            host_of("wss://example.com/a?b").as_deref(),
            Some("example.com")
        );
        assert_eq!(host_of("ws://[::1]:9/a").as_deref(), Some("::1"));
        assert_eq!(
            host_of("https://user:pw@host.example/a").as_deref(),
            Some("host.example")
        );
        assert_eq!(host_of("nonsense"), None);
    }

    #[test]
    fn redirects_resolve_against_the_current_address() {
        let u = Url::parse("https://a.test/dir/file").unwrap();
        assert_eq!(u.join("/x").unwrap().path, "/x");
        assert_eq!(u.join("other").unwrap().path, "/dir/other");
        assert_eq!(u.join("http://b.test/y").unwrap().host, "b.test");
    }

    #[tokio::test]
    async fn a_plain_body_with_a_length() {
        let port = server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec()).await;
        let (done, body, begins) = fetch(get(port, "/f"), 100).await.unwrap();
        assert_eq!(body, b"hello");
        assert_eq!((done.from, done.received, done.total), (0, 5, Some(5)));
        assert_eq!(begins, vec![(0, Some(5))]);
    }

    #[tokio::test]
    async fn a_chunked_body() {
        let port = server(|_| b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec()).await;
        let (done, body, _) = fetch(get(port, "/f"), 100).await.unwrap();
        assert_eq!(body, b"hello world");
        assert_eq!(done.received, 11);
    }

    #[tokio::test]
    async fn resuming_asks_for_a_range_and_reports_where_the_bytes_begin() {
        let port = server(|req| {
            assert!(req.contains("Range: bytes=3-"), "{req}");
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-4/5\r\nContent-Length: 2\r\n\r\nlo".to_vec()
        })
        .await;
        let (done, body, begins) = fetch(
            Get {
                from: 3,
                ..get(port, "/f")
            },
            100,
        )
        .await
        .unwrap();
        assert_eq!(body, b"lo");
        assert_eq!((done.from, done.total), (3, Some(5)));
        assert_eq!(begins, vec![(3, Some(5))]);
    }

    #[tokio::test]
    async fn a_server_that_ignores_range_restarts_from_zero() {
        let port = server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec()).await;
        let (done, _, begins) = fetch(
            Get {
                from: 3,
                ..get(port, "/f")
            },
            100,
        )
        .await
        .unwrap();
        assert_eq!(done.from, 0);
        assert_eq!(begins, vec![(0, Some(5))]);
    }

    #[tokio::test]
    async fn the_token_is_sent_and_redirects_are_followed() {
        let port = server(|req| {
            if req.starts_with("GET /start") {
                assert!(req.contains("Authorization: Bearer tok123"));
                b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                assert!(req.starts_with("GET /final"));
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
            }
        })
        .await;
        let (_, body, _) = fetch(
            Get {
                bearer: Some("tok123".into()),
                ..get(port, "/start")
            },
            100,
        )
        .await
        .unwrap();
        assert_eq!(body, b"ok");
    }

    #[tokio::test]
    async fn a_token_is_not_sent_to_another_site() {
        let other = server(|req| {
            assert!(!req.contains("Authorization"), "{req}");
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
        })
        .await;
        let first = server(move |_| format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other}/x\r\nContent-Length: 0\r\n\r\n").into_bytes()).await;
        let (_, body, _) = fetch(
            Get {
                bearer: Some("secret".into()),
                ..get(first, "/a")
            },
            100,
        )
        .await
        .unwrap();
        assert_eq!(body, b"ok");
    }

    #[tokio::test]
    async fn too_big_truncated_missing_and_refused_downloads_fail_with_a_reason() {
        let big = server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n".to_vec()).await;
        assert!(fetch(get(big, "/"), 10)
            .await
            .unwrap_err()
            .contains("larger"));
        let liar = server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort".to_vec()).await;
        assert!(fetch(get(liar, "/"), 100)
            .await
            .unwrap_err()
            .contains("ended early"));
        let unbounded = server(|_| b"HTTP/1.1 200 OK\r\n\r\n0123456789ABCDEF".to_vec()).await;
        assert!(fetch(get(unbounded, "/"), 8)
            .await
            .unwrap_err()
            .contains("larger"));
        let missing =
            server(|_| b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
        assert!(fetch(get(missing, "/"), 100)
            .await
            .unwrap_err()
            .contains("404"));
        let denied =
            server(|_| b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
        assert!(fetch(get(denied, "/"), 100)
            .await
            .unwrap_err()
            .contains("refused"));
        let loops = server(|_| {
            b"HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n".to_vec()
        })
        .await;
        assert!(fetch(get(loops, "/"), 100)
            .await
            .unwrap_err()
            .contains("redirects"));
    }

    #[tokio::test]
    async fn plain_http_needs_permission() {
        let port = server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
        let denied = Get {
            allow_plain: false,
            ..get(port, "/")
        };
        assert!(fetch(denied, 100).await.unwrap_err().contains("plain http"));
    }
}
