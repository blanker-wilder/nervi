//! Direct consoles: the ticket checks, the site's signed key list, and a browser viewer on a pretend serial console that shares it with a
//! viewer through the hub (scrollback, typing, output to both), is refused before the upgrade when it should be, and is ended when the session
//! ends or the site withdraws access; the same over TLS; and the certificate the site gets for the computer's own key: installed,
//! renewed without dropping open consoles, back after a restart, and removed.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use nervi_agent::direct::ticket::{self, Clock, Keyring, Refused, Used};
use nervi_agent::direct::{self, Direct};
use nervi_agent::session::{consoles, ConsoleJob};
use nervi_proto::{Frame, FrameType};
use rustls::pki_types::pem::PemObject;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

const HOST: u64 = 4;
const ORIGIN: &str = "https://lab.example.org";

fn console_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn release_key() -> SigningKey {
    SigningKey::from_bytes(&[3u8; 32])
}

fn keyring() -> Keyring {
    let mut keys = Keyring::default();
    keys.insert("k1", console_key().verifying_key());
    keys
}

fn sign(key: &SigningKey, payload: serde_json::Value) -> String {
    let body = URL_SAFE_NO_PAD.encode(payload.to_string());
    let mut signed = b"nervi-direct-v1.".to_vec();
    signed.extend_from_slice(body.as_bytes());
    format!(
        "v1.{body}.{}",
        URL_SAFE_NO_PAD.encode(key.sign(&signed).to_bytes())
    )
}

fn payload(now: u64, jti: &str) -> serde_json::Value {
    json!({"kid": "k1", "aud": HOST, "sub": 9, "lab": "lab1", "node": "r1", "kind": "serial", "origin": ORIGIN,
           "iat": now, "exp": now + 30, "jti": jti})
}

fn now() -> u64 {
    direct::unix_now()
}

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-direct-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("run/lab1")).unwrap();
        fs::create_dir_all(p.join("state")).unwrap();
        Dir(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What Rails sends in `direct_setup`, signed with `signer`, whose public half is offered as the release key.
fn setup_params(signer: &SigningKey, list: &serde_json::Value) -> serde_json::Value {
    let text = list.to_string();
    json!({"manifest": text, "signature": STANDARD.encode(signer.sign(text.as_bytes()).to_bytes()),
           "key": STANDARD.encode(signer.verifying_key().to_bytes()), "now": now()})
}

fn key_list() -> serde_json::Value {
    json!({"purpose": "nervi-console-keys", "keys": {"k1": STANDARD.encode(console_key().verifying_key().to_bytes())}})
}

fn pin_release_key(dir: &Dir) {
    fs::write(
        dir.0.join("state/release_key"),
        STANDARD.encode(release_key().verifying_key().to_bytes()),
    )
    .unwrap();
}

#[test]
fn a_good_ticket_is_accepted() {
    let t = now();
    let ticket = ticket::check(
        &keyring(),
        HOST,
        Some(ORIGIN),
        &sign(&console_key(), payload(t, "a")),
        t,
    )
    .unwrap();
    assert_eq!(
        (ticket.lab.as_str(), ticket.node.as_str(), ticket.kind),
        ("lab1", "r1", ticket::Kind::Serial)
    );
}

#[test]
fn what_a_ticket_check_refuses() {
    let t = now();
    let check = |p: serde_json::Value, origin: Option<&str>, at: u64| {
        ticket::check(&keyring(), HOST, origin, &sign(&console_key(), p), at)
    };
    let with = |k: &str, v: serde_json::Value| {
        let mut p = payload(t, "a");
        p[k] = v;
        p
    };
    assert_eq!(
        check(with("aud", json!(5)), Some(ORIGIN), t),
        Err(Refused::WrongComputer)
    );
    assert_eq!(
        check(payload(t, "a"), Some("https://evil.example"), t),
        Err(Refused::WrongOrigin)
    );
    assert_eq!(check(payload(t, "a"), None, t), Err(Refused::WrongOrigin));
    assert_eq!(
        check(payload(t, "a"), Some(ORIGIN), t + 36),
        Err(Refused::Expired)
    );
    assert_eq!(
        check(payload(t, "a"), Some(ORIGIN), t - 10),
        Err(Refused::NotYet)
    );
    assert_eq!(
        check(with("exp", json!(t + 3600)), Some(ORIGIN), t),
        Err(Refused::TooLong)
    );
    assert_eq!(
        check(with("kid", json!("k9")), Some(ORIGIN), t),
        Err(Refused::UnknownKey)
    );
    assert_eq!(
        check(with("lab", json!("../etc")), Some(ORIGIN), t),
        Err(Refused::Malformed)
    );
    assert_eq!(
        check(with("kind", json!("port")), Some(ORIGIN), t),
        Err(Refused::Malformed)
    );
    assert_eq!(
        check(with("extra", json!(1)), Some(ORIGIN), t),
        Err(Refused::Malformed)
    );

    let forged = sign(&SigningKey::from_bytes(&[8u8; 32]), payload(t, "a"));
    assert_eq!(
        ticket::check(&keyring(), HOST, Some(ORIGIN), &forged, t),
        Err(Refused::BadSignature)
    );
    let good = sign(&console_key(), payload(t, "a"));
    let sig = good.rsplit('.').next().unwrap();
    let changed = format!(
        "v1.{}.{sig}",
        URL_SAFE_NO_PAD.encode(payload(t, "a").to_string().replace("lab1", "lab2"))
    );
    assert_eq!(
        ticket::check(&keyring(), HOST, Some(ORIGIN), &changed, t),
        Err(Refused::BadSignature)
    );
    assert_eq!(
        ticket::check(&keyring(), HOST, Some(ORIGIN), "v2.x.y", t),
        Err(Refused::Malformed)
    );
}

#[test]
fn a_ticket_works_once_and_not_after_a_restart() {
    let t = now();
    let ticket = ticket::check(
        &keyring(),
        HOST,
        Some(ORIGIN),
        &sign(&console_key(), payload(t, "a")),
        t,
    )
    .unwrap();
    let mut used = Used::new(t - 100);
    assert_eq!(used.take(&ticket, t), Ok(()));
    assert_eq!(used.take(&ticket, t), Err(Refused::Used));
    assert_eq!(Used::new(t + 20).take(&ticket, t + 20), Err(Refused::Used));
}

#[test]
fn a_computer_with_a_wrong_clock_uses_the_sites() {
    let site = now();
    let local = site - 600;
    let token = sign(&console_key(), payload(site, "a"));
    assert_eq!(
        ticket::check(&keyring(), HOST, Some(ORIGIN), &token, local),
        Err(Refused::NotYet)
    );
    assert!(ticket::check(
        &keyring(),
        HOST,
        Some(ORIGIN),
        &token,
        Clock::from_hello(site, local).now(local)
    )
    .is_ok());
}

#[test]
fn the_key_list_must_be_signed_by_the_release_key_this_computer_trusts() {
    let dir = Dir::new("setup");
    let state = dir.0.join("state");
    let direct = Direct::new(HOST);
    let refused = direct
        .setup(&setup_params(&release_key(), &key_list()), &state, now())
        .unwrap_err();
    assert!(refused.contains("trusts no release key"), "{refused}");

    pin_release_key(&dir);
    let answer = direct
        .setup(&setup_params(&release_key(), &key_list()), &state, now())
        .unwrap();
    assert_eq!(answer["listening"], json!(false));

    let other = SigningKey::from_bytes(&[9u8; 32]);
    assert!(direct
        .setup(&setup_params(&other, &key_list()), &state, now())
        .unwrap_err()
        .contains("does not trust"));
    let mut tampered = setup_params(&release_key(), &key_list());
    tampered["manifest"] = json!(key_list()
        .to_string()
        .replace("nervi-console-keys", "nervi-console-keyz"));
    assert!(direct
        .setup(&tampered, &state, now())
        .unwrap_err()
        .contains("not signed"));
    let release_manifest =
        json!({"arch": "x86_64", "version": "9.9.9", "sha256": "0".repeat(64), "size": 1});
    assert!(direct
        .setup(
            &setup_params(&release_key(), &release_manifest),
            &state,
            now()
        )
        .is_err());
}

/// A pretend computer: a serial socket for lab1/r1, the session's consoles, a direct listener with the site's keys, and what goes to the hub.
struct Computer {
    _dir: Dir,
    qemu: UnixListener,
    direct: Arc<Direct>,
    jobs: mpsc::Sender<ConsoleJob>,
    to_hub: mpsc::Receiver<Frame>,
    port: u16,
}

async fn computer(name: &str, tls: Option<Arc<rustls::ServerConfig>>, attached: bool) -> Computer {
    let dir = Dir::new(name);
    pin_release_key(&dir);
    let qemu = UnixListener::bind(dir.0.join("run/lab1/r1.serial")).unwrap();
    let direct = Direct::new(HOST);
    direct
        .setup(
            &setup_params(&release_key(), &key_list()),
            &dir.0.join("state"),
            now(),
        )
        .unwrap();
    let (hub_tx, to_hub) = mpsc::channel(256);
    let (jobs, running) = consoles(dir.0.join("run"), hub_tx, Some(direct.clone()));
    tokio::spawn(running);
    if attached {
        direct.attach(jobs.clone());
    }
    let port = match tls {
        Some(config) => direct
            .listen("127.0.0.1".parse().unwrap(), 0, "localhost", config)
            .await
            .unwrap(),
        None => {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(direct::serve(
                listener,
                None,
                direct::router(direct.clone()),
            ));
            port
        }
    };
    Computer {
        _dir: dir,
        qemu,
        direct,
        jobs,
        to_hub,
        port,
    }
}

fn request(
    scheme: &str,
    port: u16,
    token: &str,
) -> tokio_tungstenite::tungstenite::handshake::client::Request {
    let mut request = format!("{scheme}://localhost:{port}/nervi/console")
        .into_client_request()
        .unwrap();
    let headers = request.headers_mut();
    headers.insert("origin", ORIGIN.parse().unwrap());
    headers.insert(
        "sec-websocket-protocol",
        format!("nervi.v1, ticket.{token}").parse().unwrap(),
    );
    request
}

type Browser = tokio_tungstenite::WebSocketStream<TcpStream>;

async fn browser(port: u16, token: &str) -> Browser {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (ws, response) = tokio_tungstenite::client_async(request("ws", port, token), tcp)
        .await
        .unwrap();
    assert_eq!(response.headers()["sec-websocket-protocol"], "nervi.v1");
    ws
}

async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), f)
        .await
        .expect("within 5 s")
}

async fn text_until<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>, needle: &str) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut got = Vec::new();
    loop {
        match within(ws.next()).await.unwrap().unwrap() {
            Message::Binary(b) => got.extend_from_slice(&b),
            Message::Close(f) => panic!("closed: {f:?}"),
            _ => {}
        }
        if String::from_utf8_lossy(&got).contains(needle) {
            return String::from_utf8_lossy(&got).into_owned();
        }
    }
}

async fn closed_with<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>) -> (u16, String)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        if let Message::Close(Some(frame)) = within(ws.next()).await.unwrap().unwrap() {
            return (u16::from(frame.code), frame.reason.to_string());
        }
    }
}

async fn hub_text_until(rx: &mut mpsc::Receiver<Frame>, channel: u32, needle: &str) {
    let mut got = Vec::new();
    while !String::from_utf8_lossy(&got).contains(needle) {
        let frame = within(rx.recv()).await.unwrap();
        assert!(
            !direct::owns(frame.channel),
            "a direct viewer's frame went to the hub"
        );
        if frame.channel == channel && frame.kind == FrameType::Data {
            got.extend(frame.payload);
        }
    }
}

#[tokio::test]
async fn a_direct_viewer_shares_the_console_with_one_through_the_hub() {
    let mut pc = computer("share", None, true).await;
    let open = json!({"kind": "serial", "lab": "lab1", "node": "r1"})
        .to_string()
        .into_bytes();
    pc.jobs.send(ConsoleJob::Open(1, open)).await.unwrap();
    let (mut qemu, _) = within(pc.qemu.accept()).await.unwrap();
    qemu.write_all(b"Router> ").await.unwrap();
    hub_text_until(&mut pc.to_hub, 1, "Router> ").await;

    // the direct viewer joins late: it gets the scrollback, over the same one connection to QEMU
    let mut ws = browser(pc.port, &sign(&console_key(), payload(now(), "share"))).await;
    assert!(text_until(&mut ws, "Router> ").await.contains("Router> "));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), pc.qemu.accept())
            .await
            .is_err()
    );

    // what it types reaches the machine; what the machine prints reaches both viewers
    ws.send(Message::Binary(b"show version\r".to_vec().into()))
        .await
        .unwrap();
    let mut typed = vec![0u8; 13];
    within(qemu.read_exact(&mut typed)).await.unwrap();
    assert_eq!(typed, b"show version\r");
    qemu.write_all(b"Junos 23.2").await.unwrap();
    assert!(text_until(&mut ws, "Junos 23.2").await.contains("Junos"));
    hub_text_until(&mut pc.to_hub, 1, "Junos 23.2").await;

    // the session ends: the direct viewer is told why
    pc.direct.detach();
    assert_eq!(
        closed_with(&mut ws).await,
        (
            4000,
            "the computer's connection to the site ended".to_string()
        )
    );
}

#[tokio::test]
async fn a_used_ticket_and_a_computer_not_connected_are_refused_before_the_upgrade() {
    let pc = computer("refuse", None, true).await;
    let token = sign(&console_key(), payload(now(), "once"));
    let _first = browser(pc.port, &token).await;
    assert_eq!(refused_with(pc.port, &token).await, 403);
    let mut wrong = payload(now(), "wrong");
    wrong["aud"] = json!(5);
    assert_eq!(
        refused_with(pc.port, &sign(&console_key(), wrong)).await,
        403
    );

    let offline = computer("offline", None, false).await;
    assert_eq!(
        refused_with(offline.port, &sign(&console_key(), payload(now(), "off"))).await,
        503
    );
}

/// The HTTP status of an upgrade the agent refused.
async fn refused_with(port: u16, token: &str) -> u16 {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    match tokio_tungstenite::client_async(request("ws", port, token), tcp).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => response.status().as_u16(),
        other => panic!("not refused: {:?}", other.map(|_| ())),
    }
}

#[tokio::test]
async fn the_site_can_end_a_persons_direct_consoles() {
    let pc = computer("kick", None, true).await;
    let mut ws = browser(pc.port, &sign(&console_key(), payload(now(), "kick"))).await;
    let (_qemu, _) = within(pc.qemu.accept()).await.unwrap();
    assert_eq!(
        pc.direct.kick(&json!({"user": 10})).unwrap(),
        json!({"ended": 0})
    );
    assert_eq!(
        pc.direct.kick(&json!({"user": 9, "lab": "lab1"})).unwrap(),
        json!({"ended": 1})
    );
    assert_eq!(
        closed_with(&mut ws).await,
        (4000, "access to this console was withdrawn".to_string())
    );
    assert!(pc.direct.kick(&json!({})).is_err());
}

#[tokio::test]
async fn over_tls() {
    let tls = direct::tls_config(
        include_bytes!("fixtures/direct/cert.pem"),
        include_bytes!("fixtures/direct/key.pem"),
    )
    .unwrap();
    let pc = computer("tls", Some(tls), true).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            include_bytes!("fixtures/direct/cert.der").to_vec(),
        ))
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", pc.port)).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let token = sign(&console_key(), payload(now(), "tls"));
    let (mut ws, _) = tokio_tungstenite::client_async(request("wss", pc.port, &token), tls)
        .await
        .unwrap();
    let (mut qemu, _) = within(pc.qemu.accept()).await.unwrap();
    qemu.write_all(b"login: ").await.unwrap();
    assert!(text_until(&mut ws, "login: ").await.contains("login"));
}

#[tokio::test]
async fn a_client_that_never_finishes_its_request_is_dropped() {
    let pc = computer("slow", None, true).await;
    let mut tcp = TcpStream::connect(("127.0.0.1", pc.port)).await.unwrap();
    tcp.write_all(b"GET /nervi/console HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(15), tcp.read(&mut buf)).await;
    assert!(read.is_ok(), "the agent kept a half-sent request open");
}

#[tokio::test]
async fn a_plain_request_is_told_it_is_not_a_websocket() {
    let pc = computer("plain", None, true).await;
    let mut tcp = TcpStream::connect(("127.0.0.1", pc.port)).await.unwrap();
    tcp.write_all(b"GET /nervi/console HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    within(tcp.read_to_string(&mut answer)).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
}

/// A pretend certificate authority, standing in for Let's Encrypt: signs a request for the name it asks for.
struct Authority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl Authority {
    fn new(name: &str) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap();
        Authority {
            pem: cert.pem(),
            issuer: rcgen::Issuer::new(params, key),
        }
    }

    /// The chain the site would send: the computer's certificate, then the authority's.
    fn sign(&self, csr: &str) -> String {
        let request = rcgen::CertificateSigningRequestParams::from_pem(csr).unwrap();
        format!(
            "{}{}",
            request.signed_by(&self.issuer).unwrap().pem(),
            self.pem
        )
    }

    fn trust(&self) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        let der = rustls::pki_types::CertificateDer::from_pem_slice(self.pem.as_bytes()).unwrap();
        roots.add(der).unwrap();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    }
}

const NAME: &str = "h4-k2x9.direct.example.net";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A console over TLS to 127.0.0.1:port, checking the certificate is for NAME and signed by `authority`.
async fn tls_browser(
    authority: &Authority,
    port: u16,
    token: &str,
) -> Result<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>, String>
{
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(authority.trust())
        .connect(NAME.try_into().unwrap(), tcp)
        .await
        .map_err(|e| e.to_string())?;
    let mut request = format!("wss://{NAME}:{port}/nervi/console")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    request.headers_mut().insert(
        "sec-websocket-protocol",
        format!("nervi.v1, ticket.{token}").parse().unwrap(),
    );
    tokio_tungstenite::client_async(request, tls)
        .await
        .map(|(ws, _)| ws)
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn the_sites_certificate_for_the_computers_own_key_is_installed_renewed_and_kept() {
    use std::os::unix::fs::PermissionsExt;
    let pc = computer("cert", None, true).await;
    let state = pc._dir.0.join("state");
    let direct = pc.direct.clone();
    assert!(direct
        .request(&json!({"name": "Not A Name"}), &state)
        .is_err());

    // the request: a key made here (kept private), a request for the name, and the address the name should point to
    let asked = direct.request(&json!({"name": NAME}), &state).unwrap();
    let key_file = state.join("direct/key.pem");
    assert_eq!(
        fs::metadata(&key_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let key_before = fs::read(&key_file).unwrap();
    assert!(asked["csr"]
        .as_str()
        .unwrap()
        .contains("BEGIN CERTIFICATE REQUEST"));
    // the request names the computer and nothing else (Let's Encrypt refuses any other subject)
    let parsed =
        rcgen::CertificateSigningRequestParams::from_pem(asked["csr"].as_str().unwrap()).unwrap();
    let subject: Vec<String> = parsed
        .params
        .distinguished_name
        .iter()
        .map(|(kind, value)| format!("{kind:?}={value:?}"))
        .collect();
    assert_eq!(
        subject,
        vec![format!(
            "CommonName={:?}",
            rcgen::DnValue::Utf8String(NAME.to_string())
        )]
    );
    assert_eq!(
        parsed.params.subject_alt_names,
        vec![rcgen::SanType::DnsName(NAME.try_into().unwrap())]
    );

    assert!(asked["address"]
        .as_str()
        .unwrap()
        .parse::<std::net::IpAddr>()
        .is_ok());

    // a certificate for another key is refused
    let stranger = rcgen::KeyPair::generate().unwrap();
    let wrong_csr = rcgen::CertificateParams::new(vec![NAME.to_string()])
        .unwrap()
        .serialize_request(&stranger)
        .unwrap()
        .pem()
        .unwrap();
    let first = Authority::new("Pretend CA 1");
    let port = free_port();
    let install =
        |chain: String| json!({"name": NAME, "address": "127.0.0.1", "port": port, "chain": chain});
    assert!(direct
        .install(&install(first.sign(&wrong_csr)), &state)
        .await
        .is_err());

    let answer = direct
        .install(&install(first.sign(asked["csr"].as_str().unwrap())), &state)
        .await
        .unwrap();
    assert_eq!(
        (
            answer["listening"].clone(),
            answer["name"].clone(),
            answer["port"].clone()
        ),
        (json!(true), json!(NAME), json!(port))
    );
    let mut ws = tls_browser(&first, port, &sign(&console_key(), payload(now(), "c1")))
        .await
        .unwrap();
    let (mut qemu, _) = within(pc.qemu.accept()).await.unwrap();
    qemu.write_all(b"before ").await.unwrap();
    text_until(&mut ws, "before").await;

    // renewal: the same key, a new certificate (here from another authority); the open console stays, new ones get the new certificate
    let again = direct.request(&json!({"name": NAME}), &state).unwrap();
    assert_eq!(fs::read(&key_file).unwrap(), key_before);
    let second = Authority::new("Pretend CA 2");
    direct
        .install(
            &install(second.sign(again["csr"].as_str().unwrap())),
            &state,
        )
        .await
        .unwrap();
    qemu.write_all(b"after").await.unwrap();
    text_until(&mut ws, "after").await;
    assert!(
        tls_browser(&first, port, &sign(&console_key(), payload(now(), "c2")))
            .await
            .is_err()
    );
    tls_browser(&second, port, &sign(&console_key(), payload(now(), "c3")))
        .await
        .unwrap();

    // a restart: the agent listens again with what it kept
    direct.stop();
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    let restarted = Direct::new(HOST);
    restarted
        .setup(&setup_params(&release_key(), &key_list()), &state, now())
        .unwrap();
    let how = restarted.resume(&state).await.unwrap().unwrap();
    assert!(how.contains(NAME), "{how}");
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_ok());

    // switched off: no listener and nothing kept
    assert_eq!(
        restarted.disable(&state).unwrap()["listening"],
        json!(false)
    );
    assert!(!state.join("direct").exists());
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    assert_eq!(Direct::new(HOST).resume(&state).await.unwrap(), None);
}
