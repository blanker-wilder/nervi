//! Show path (`net_trace`): which of a lab's ports one ping to an address passes, in the order the computer saw it.
//!
//! Every device of every kind (VM, container, Cisco, Virtual PC) has its ports as interfaces on the computer, and every frame
//! crosses them. So one short `tcpdump` of ICMP and ARP on the computer shows the path whatever the devices run. A watched wire
//! (`Watch`) keeps ARP and the IPv4 scope the person picks: every packet, ICMP, TCP, UDP or ARP alone, with TCP/UDP also keeping
//! the ICMP errors a traceroute needs. Only the lines of this lab's own ports are returned: nothing of another lab or of the
//! computer's own network ever leaves. Beside the text it saves a short `.pcap` per cable (its bridge, or one of its ports on a
//! direct wire), so the same path can be opened in Wireshark. It lasts at most `MAX_SECONDS`, and one trace runs per lab at a time.
//!
//! `-v` prints each IP packet's own time-to-live, one lower at every router it has already crossed, and spreads it over two lines
//! (`LineParser`): a header with the interface, direction and ttl, then the packet's own summary. ARP stays on one line.
//!
//! The ping itself can be sent for a container (`from`). For any other device the person sends it from the device's console while
//! the trace watches.

use crate::net::{port_dev, Cable, Engine, LabNet};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use crate::vm::{domain_name, valid_name, LongRunner, Paths};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MIN_SECONDS: u32 = 3;
/// The hub waits 20 s for an answer that is not a long job; the trace ends well before that.
pub const MAX_SECONDS: u32 = 15;
const MAX_EVENTS: usize = 800;
/// After the first answer is seen while watching, how much longer to listen for its way back.
const AFTER_REPLY: Duration = Duration::from_millis(1500);
/// The packet files offered beside the path: one per cable, short and header-sized so a ZIP stays small.
const CAPTURE_PACKETS: &str = "1000";
const CAPTURE_SNAP: &str = "128";
/// The interfaces captured and returned (one per cable): a big lab may have more cables, so the cables touching the source come
/// first. A tagged trunk may be the one interface the evidence is about, so a file with an 802.1Q frame is kept before an untagged
/// one (see `choose_captures`).
const MAX_CAPTURES: usize = 12;
const MAX_CAPTURE_TOTAL: usize = 6 * 1024 * 1024;

#[derive(Debug, PartialEq, Serialize)]
pub struct Event {
    pub t: f64,
    /// The interface the frame crossed; the lab's own node and port replace it before it is sent.
    #[serde(skip)]
    pub dev: String,
    /// The frame left the device into the computer; otherwise the computer delivered it to the device.
    pub from_device: bool,
    pub what: &'static str,
    pub src: String,
    pub dst: String,
    pub id: Option<u32>,
    pub seq: Option<u32>,
    /// The packet's own time-to-live at this port, one lower at every router it has already crossed. ARP has none.
    pub ttl: Option<u8>,
    /// The protocol of the frame itself: ICMP, ARP, TCP or UDP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sport: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dport: Option<u16>,
    /// The TCP flag letters as tcpdump printed them (`S`, `S.`, `R.`, `.`, `P.` …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<String>,
    /// The length tcpdump printed for the packet, from the line's `length N`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    /// The TCP sequence and acknowledgment numbers, from `seq N` and `ack N`. A SYN carries only a sequence; these pair a SYN
    /// with its SYN-ACK and dedupe a retransmission seen on two cables.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_seq: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ack: Option<u32>,
}

/// What is listened for with ICMP: ARP (who nobody answers is why a ping never leaves), the echo requests to the address and their
/// replies, and the "unreachable" and "time exceeded" errors a router sends back.
pub fn filter(destination: Ipv4Addr) -> String {
    format!("arp or (icmp and (host {destination} or icmp[0] == 3 or icmp[0] == 11))")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Icmp,
    Tcp,
    Udp,
    /// No probe of its own: the wire is watched while the person runs `ping`/`traceroute` from a device, so there is no single
    /// destination and no single port (see [`CaptureScope`]).
    Watch,
}

impl Protocol {
    fn as_str(self) -> &'static str {
        match self {
            Self::Icmp => "icmp",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Watch => "watch",
        }
    }
}

/// What a watched wire captures: every IPv4 packet, or one protocol. ARP is kept beside an IP scope because a probe that never
/// left is usually an unanswered ARP. TCP and UDP also keep the ICMP errors `traceroute` relies on (time exceeded and destination
/// unreachable), or its hops would vanish from the capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureScope {
    All,
    Icmp,
    Tcp,
    Udp,
    Arp,
}

impl CaptureScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Icmp => "icmp",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Arp => "arp",
        }
    }

    /// The scope as a `tcpdump` filter; `ip` is IPv4 only.
    fn filter(self) -> &'static str {
        match self {
            Self::All => "arp or ip",
            Self::Icmp => "arp or icmp",
            Self::Tcp => "arp or tcp or (icmp and (icmp[0] == 3 or icmp[0] == 11))",
            Self::Udp => "arp or udp or (icmp and (icmp[0] == 3 or icmp[0] == 11))",
            Self::Arp => "arp",
        }
    }
}

const DEFAULT_SIZE: u16 = 64;
const MIN_SIZE: u16 = 28;
const MAX_SIZE: u16 = 1500;
const DEFAULT_COUNT: u32 = 3;
const MAX_COUNT: u32 = 20;

/// The trace's own settings, read and checked once before anything runs. `size` is the IP packet size; an ICMP payload is
/// `size - 28`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TraceParams {
    protocol: Protocol,
    /// The probed port; `None` for ICMP, which has none.
    port: Option<u16>,
    size: u16,
    count: u32,
    /// What a watched wire keeps; ignored by every protocol that sends its own probe.
    capture: CaptureScope,
}

fn trace_params(params: &Value) -> Result<TraceParams, String> {
    let protocol = match params
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("icmp")
    {
        "icmp" => Protocol::Icmp,
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "watch" => Protocol::Watch,
        other => {
            return Err(format!(
                "{other:?} is not a trace protocol; use icmp, tcp, udp or watch"
            ))
        }
    };
    let port = match protocol {
        Protocol::Icmp | Protocol::Watch => None,
        Protocol::Tcp | Protocol::Udp => {
            let default = if protocol == Protocol::Tcp { 443 } else { 33434 };
            match params.get("port") {
                None | Some(Value::Null) => Some(default),
                Some(value) => Some(
                    value
                        .as_u64()
                        .filter(|port| (1..=65535).contains(port))
                        .map(|port| port as u16)
                        .ok_or("the port must be a whole number from 1 to 65535")?,
                ),
            }
        }
    };
    let size = match params.get("size") {
        None | Some(Value::Null) => DEFAULT_SIZE,
        Some(value) => value
            .as_u64()
            .map(|size| size.clamp(u64::from(MIN_SIZE), u64::from(MAX_SIZE)) as u16)
            .ok_or("the size must be a whole number")?,
    };
    let count = match params.get("count") {
        None | Some(Value::Null) => DEFAULT_COUNT,
        Some(value) => value
            .as_u64()
            .map(|count| count.clamp(1, u64::from(MAX_COUNT)) as u32)
            .ok_or("the count must be a whole number")?,
    };
    let capture = match params.get("capture") {
        None | Some(Value::Null) => CaptureScope::All,
        Some(Value::String(name)) => match name.as_str() {
            "all" => CaptureScope::All,
            "icmp" => CaptureScope::Icmp,
            "tcp" => CaptureScope::Tcp,
            "udp" => CaptureScope::Udp,
            "arp" => CaptureScope::Arp,
            other => {
                return Err(format!(
                    "{other:?} is not a capture scope; use all, icmp, tcp, udp or arp"
                ))
            }
        },
        Some(other) => {
            return Err(format!(
                "{other} is not a capture scope; use all, icmp, tcp, udp or arp"
            ))
        }
    };
    Ok(TraceParams {
        protocol,
        port,
        size,
        count,
        capture,
    })
}

/// The capture filter for the chosen protocol: ICMP as before, TCP/UDP restricted to the probed port, and for UDP also the ICMP
/// errors a closed port sends back. A watch has no target and no port: its [`CaptureScope`] keeps ARP and the chosen protocol,
/// and TCP/UDP also keep the ICMP errors their traceroute relies on.
fn filter_for(params: TraceParams, destination: Ipv4Addr) -> String {
    match (params.protocol, params.port) {
        (Protocol::Icmp, _) => filter(destination),
        (Protocol::Watch, _) => params.capture.filter().to_string(),
        (Protocol::Tcp, Some(port)) => {
            format!("arp or (tcp and host {destination} and port {port})")
        }
        (Protocol::Udp, Some(port)) => format!(
            "arp or (udp and host {destination} and port {port}) or (icmp and host {destination} and (icmp[0] == 3 or icmp[0] == 11))"
        ),
        _ => filter(destination),
    }
}

fn number_after(text: &str, word: &str) -> Option<u32> {
    let rest = &text[text.find(word)? + word.len()..];
    rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

fn clean_address(word: &str) -> Option<String> {
    let word = word.trim_end_matches([':', ',']);
    word.parse::<Ipv4Addr>().ok().map(|a| a.to_string())
}

/// What a header line (the first of a packet, with the interface, direction and, for IP, the time-to-live) carries over to the detail
/// line that follows it, for `-v`'s two-line IP packets.
struct Pending {
    t: f64,
    dev: String,
    from_device: bool,
    ttl: Option<u8>,
    /// The IP protocol number from the header line (`proto UDP (17)`), so a detail line with a service name (`domain`, `bootpc`)
    /// is still read as UDP: tcpdump does not print "UDP, length" for a port it knows.
    proto: Option<u8>,
}

/// `tcpdump -i any -n -tt -v` (4.99) prints an IP packet as two lines — a header (`<time> <interface> <In|Out|B|M|P> IP (…, ttl N,
/// …)`) and, on the next line, its summary (`<src> > <dst>: ICMP …`; TCP and UDP carry `ip.port` instead of a bare address). An ARP
/// packet stays on one line, as before. An ICMP error (`unreachable`/`expired`) is followed by two more lines quoting the packet it
/// answers: whichever is pending is always cleared by the time those arrive, so they are read and dropped rather than mistaken for a
/// header. `probe_port` is the TCP/UDP port the trace itself probes, so the other port on the line is the client's own; `0` means a
/// watched wire, where every TCP segment and every UDP datagram is kept: a handshake is a probe and its answer, a reset a refusal,
/// any other segment a `frame`, and UDP's direction tells request from reply.
#[derive(Default)]
pub struct LineParser {
    pending: Option<Pending>,
    probe_port: u16,
}

impl LineParser {
    pub fn new(probe_port: u16) -> Self {
        Self {
            pending: None,
            probe_port,
        }
    }

    /// One line of the capture in. `Some` once a whole packet (header and, for IP, its detail line) has been read.
    pub fn feed(&mut self, line: &str) -> Option<Event> {
        if line.starts_with(|c: char| c.is_whitespace()) {
            let Pending { t, dev, from_device, ttl, proto } = self.pending.take()?;
            return Self::detail(line.trim_start(), t, dev, from_device, ttl, proto, self.probe_port);
        }
        // a header always starts a packet of its own: an unfinished previous one is not carried into this one
        self.pending = None;
        let mut words = line.splitn(2, ' ');
        let t: f64 = words.next()?.parse().ok()?;
        let mut rest = words.next()?.trim_start().splitn(2, ' ');
        let dev = rest.next()?.to_string();
        let mut rest = rest.next()?.trim_start().splitn(2, ' ');
        let direction = rest.next()?;
        if !matches!(direction, "In" | "Out" | "B" | "M" | "P") {
            return None;
        }
        // "Out" is what the computer sends to the device; every other direction arrived from it
        let from_device = direction != "Out";
        let packet = rest.next()?.trim_start();
        if packet.contains("ARP, ") {
            return Self::arp(packet, t, dev, from_device);
        }
        let ip_at = packet.find("IP (")?;
        let ip = &packet[ip_at..];
        let ttl = number_after(ip, "ttl ").map(|n| n as u8);
        let proto = if ip.contains("proto UDP (17)") { Some(17) }
            else if ip.contains("proto TCP (6)") { Some(6) }
            else if ip.contains("proto ICMP (1)") { Some(1) }
            else { None };
        self.pending = Some(Pending { t, dev, from_device, ttl, proto });
        None
    }

    fn arp(packet: &str, t: f64, dev: String, from_device: bool) -> Option<Event> {
        let arp = &packet[packet.find("ARP, ")? + 5..];
        let words: Vec<&str> = arp.split_whitespace().collect();
        // `-v` adds "Ethernet (len 6), IPv4 (len 4), " before "Request"/"Reply"; found wherever it lands either way
        let at = words.iter().position(|w| *w == "Request" || *w == "Reply")?;
        match &words[at..] {
            ["Request", "who-has", target, rest @ ..] => {
                let asker = rest.iter().position(|w| *w == "tell").and_then(|i| rest.get(i + 1));
                Some(Event {
                    t,
                    dev,
                    from_device,
                    what: "arp-request",
                    src: clean_address(asker?)?,
                    dst: clean_address(target)?,
                    id: None,
                    seq: None,
                    ttl: None,
                    proto: Some("arp"),
                    sport: None,
                    dport: None,
                    flags: None,
                    length: None,
                    tcp_seq: None,
                    tcp_ack: None,
                })
            }
            ["Reply", address, "is-at", ..] => Some(Event {
                t,
                dev,
                from_device,
                what: "arp-reply",
                src: clean_address(address)?,
                dst: String::new(),
                id: None,
                seq: None,
                ttl: None,
                proto: Some("arp"),
                sport: None,
                dport: None,
                flags: None,
                length: None,
                tcp_seq: None,
                tcp_ack: None,
            }),
            _ => None,
        }
    }

    /// The detail line of an IP packet: `<src> > <dst>: ICMP …` (no leading "IP", `-v` already said that on the header line).
    /// TCP and UDP print `ip.port` on each side; both ports are read so the client's own can be told from the probe's, and on a
    /// watched wire they are kept on the event itself.
    fn detail(
        line: &str,
        t: f64,
        dev: String,
        from_device: bool,
        ttl: Option<u8>,
        proto: Option<u8>,
        probe_port: u16,
    ) -> Option<Event> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (src, src_port) = endpoint(words.first()?)?;
        if words.get(1) != Some(&">") {
            return None;
        }
        let (dst, dst_port) = endpoint(words.get(2)?)?;
        if proto == Some(6) || line.contains("Flags [") {
            let flags = line
                .split_once("Flags [")?
                .1
                .split_once(']')?
                .0;
            let length = number_after(line, "length ");
            let tcp_seq = number_after(line, "seq ");
            let tcp_ack = number_after(line, "ack ");
            let what = if flags.contains('R') {
                "unreachable"
            } else if flags.contains('S') {
                if flags.contains('.') {
                    "reply"
                } else {
                    "request"
                }
            } else if probe_port == 0 {
                // a watched wire shows every segment: a bare ACK, a FIN or data is a frame of its own, not a probe
                "frame"
            } else {
                return None;
            };
            return Some(Event {
                t,
                dev,
                from_device,
                what,
                src,
                dst,
                id: None,
                // the client's own port tells a trace's probes apart; on a watch the 5-tuple and the TCP numbers do that
                seq: if probe_port == 0 {
                    None
                } else {
                    client_port(src_port, dst_port, probe_port)
                },
                ttl,
                proto: Some("tcp"),
                sport: src_port,
                dport: dst_port,
                flags: Some(flags.to_string()),
                length,
                tcp_seq,
                tcp_ack,
            });
        }
        if proto == Some(17) || line.contains("UDP, length") {
            let length = number_after(line, "length ");
            let (what, seq) = if probe_port == 0 {
                // any UDP port is kept: a DNS query and its answer as well as a traceroute probe and its reply
                (if from_device { "request" } else { "reply" }, None)
            } else if dst_port == Some(probe_port) {
                ("request", client_port(src_port, dst_port, probe_port))
            } else if src_port == Some(probe_port) {
                ("reply", client_port(src_port, dst_port, probe_port))
            } else {
                return None;
            };
            return Some(Event {
                t,
                dev,
                from_device,
                what,
                src,
                dst,
                id: None,
                seq,
                ttl,
                proto: Some("udp"),
                sport: src_port,
                dport: dst_port,
                flags: None,
                length,
                tcp_seq: None,
                tcp_ack: None,
            });
        }
        let what = if line.contains("ICMP echo request") {
            "request"
        } else if line.contains("ICMP echo reply") {
            "reply"
        } else if line.contains("unreachable") {
            "unreachable"
        } else if line.contains("time exceeded") {
            "expired"
        } else {
            return None;
        };
        // an error quotes the packet it answers; its numbers are not this line's own
        let own = matches!(what, "request" | "reply");
        Some(Event {
            t,
            dev,
            from_device,
            what,
            src,
            dst,
            id: own.then(|| number_after(line, ", id ")).flatten(),
            seq: own.then(|| number_after(line, ", seq ")).flatten(),
            ttl,
            proto: Some("icmp"),
            sport: None,
            dport: None,
            flags: None,
            length: None,
            tcp_seq: None,
            tcp_ack: None,
        })
    }
}

/// One side of a `-n` address: a bare IPv4 address for ICMP, `ip.port` for TCP and UDP. The port is `None` when the token has no
/// port, and `None` when the token is neither.
fn endpoint(word: &str) -> Option<(String, Option<u16>)> {
    let word = word.trim_end_matches(':');
    if let Ok(address) = word.parse::<Ipv4Addr>() {
        return Some((address.to_string(), None));
    }
    let (address, port) = word.rsplit_once('.')?;
    let address: Ipv4Addr = address.parse().ok()?;
    let port: u16 = port.parse().ok()?;
    Some((address.to_string(), Some(port)))
}

/// The client's ephemeral port on a TCP/UDP line: the side that is not the probe's own port.
fn client_port(src: Option<u16>, dst: Option<u16>, probe_port: u16) -> Option<u32> {
    [src, dst]
        .into_iter()
        .flatten()
        .find(|port| *port != probe_port)
        .map(u32::from)
}

fn busy() -> &'static Mutex<HashSet<String>> {
    static BUSY: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    BUSY.get_or_init(Mutex::default)
}

/// Held while a lab is being traced.
struct OneAtATime(String);

impl OneAtATime {
    fn take(lab: &str) -> Result<Self, String> {
        let mut set = busy().lock().unwrap_or_else(|e| e.into_inner());
        if !set.insert(lab.to_string()) {
            return Err("a path is already being traced in this lab; wait for it to finish".into());
        }
        Ok(Self(lab.to_string()))
    }
}

impl Drop for OneAtATime {
    fn drop(&mut self) {
        busy().lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

/// The lab's ports that exist on the computer now: interface name → (node, port).
fn lab_ports(engine: &Engine, lab: &str, sys: &Path) -> HashMap<String, (String, u32)> {
    let mut found = HashMap::new();
    for node in engine.nodes_of(lab) {
        let Some(info) = engine.node_info(lab, &node) else {
            continue;
        };
        for port in 0..info.count {
            let dev = port_dev(lab, &node, port);
            if sys.join(&dev).is_dir() {
                found.insert(dev, (node.clone(), port));
            }
        }
    }
    found
}

/// One packet file being written while the ping runs, on one interface of this lab.
struct Capture {
    iface: String,
    child: Child,
    file: PathBuf,
}

/// The interface that sees a port's frames: its cable bridge when it is on one (both ends then see every frame), else the port.
/// `nvparked` (where an unplugged VM port waits) is never chosen while the other end is usable.
fn capture_interface(dev: &str, master: Option<&str>) -> String {
    match master {
        Some(name) if !name.is_empty() && name != "nvparked" => name.to_string(),
        _ => dev.to_string(),
    }
}

/// The bridge or port a device's master link names, if the computer has one.
fn master_of(sys: &Path, dev: &str) -> Option<String> {
    fs::read_link(sys.join(dev).join("master"))
        .ok()
        .and_then(|target| target.file_name().map(|n| n.to_string_lossy().into_owned()))
}

/// One interface for one cable: the cable's bridge when either end is on one, else an end that is not parked, else any end. Either
/// end of a direct wire carries the same frames, so one is enough and the other slot can show another cable (and a trunk's tag).
fn cable_capture(devs: &[String], sys: &Path) -> Option<String> {
    let masters: Vec<Option<String>> = devs.iter().map(|dev| master_of(sys, dev)).collect();
    // both ends of a bridged cable name the same bridge; that is the one point every frame crosses
    if let Some(bridge) = masters.iter().flatten().find(|name| !name.is_empty() && *name != "nvparked") {
        return Some(bridge.clone());
    }
    devs.iter()
        .zip(&masters)
        .find(|(_, master)| !matches!(master.as_deref(), Some("nvparked")))
        .map(|(dev, _)| dev.clone())
        .or_else(|| devs.first().cloned())
}

/// Adds the one interface of a cable, if its ports exist and it is not already captured.
fn add_cable(
    chosen: &mut Vec<String>,
    seen: &mut HashSet<String>,
    cable: &Cable,
    ports: &HashMap<String, (String, u32)>,
    lab: &str,
    sys: &Path,
) {
    let devs: Vec<String> = cable
        .ends
        .iter()
        .map(|end| port_dev(lab, &end.node, end.port))
        .filter(|dev| ports.contains_key(dev))
        .collect();
    if let Some(iface) = cable_capture(&devs, sys) {
        push_capture(chosen, seen, &iface);
    }
}

/// Adds one interface to the captures if it is new and there is still room. `false` once the cap is reached.
fn push_capture(chosen: &mut Vec<String>, seen: &mut HashSet<String>, iface: &str) -> bool {
    if chosen.len() >= MAX_CAPTURES {
        return false;
    }
    if seen.insert(iface.to_string()) {
        chosen.push(iface.to_string());
    }
    true
}

/// The interfaces the lab's frames cross: one per cable, the cable's bridge when it has one, else one of its two ports. One per
/// cable (not per port) keeps a switch's many parked ports from filling the cap, so a trunk that tags its frames is captured; the
/// cables touching the source or any watched node and the cloud come first, then the rest in cable order. At most `MAX_CAPTURES` are
/// taken: a lab with more cables than that leaves out its last ones (a far zone's access links), never every slot to parked ports as
/// before.
fn capture_interfaces(
    ports: &HashMap<String, (String, u32)>,
    lab: &str,
    net: &LabNet,
    sys: &Path,
    source: Option<&str>,
    near_nodes: &[String],
) -> Vec<String> {
    let mut chosen = Vec::new();
    let mut seen = HashSet::new();
    // the source's own cable is the first the person expects to see, the watched nodes' next, then the cloud, which every way out of
    // the lab crosses; then the rest, in cable order, which does not change between traces
    let mut near: Vec<(u32, &Cable)> = Vec::new();
    let mut far: Vec<(u32, &Cable)> = Vec::new();
    let is_near = |node: &str| source == Some(node) || near_nodes.iter().any(|near| near == node);
    for (n, cable) in &net.cables {
        if cable.ends.iter().any(|end| is_near(&end.node)) {
            near.push((*n, cable));
        } else {
            far.push((*n, cable));
        }
    }
    near.sort_by_key(|(n, _)| *n);
    far.sort_by_key(|(n, _)| *n);
    for (_, cable) in near {
        add_cable(&mut chosen, &mut seen, cable, ports, lab, sys);
    }
    if let Some(cloud) = &net.cloud {
        let devs: Vec<String> = cloud
            .ports
            .iter()
            .map(|end| port_dev(lab, &end.node, end.port))
            .filter(|dev| ports.contains_key(dev))
            .collect();
        if let Some(iface) = cable_capture(&devs, sys) {
            push_capture(&mut chosen, &mut seen, &iface);
        }
    }
    for (_, cable) in far {
        add_cable(&mut chosen, &mut seen, cable, ports, lab, sys);
    }
    // a wiring file this tracer did not read (or none at all): every port, as before, without the parked ports crowding out the rest
    if chosen.is_empty() {
        let mut names: Vec<&String> = ports.keys().collect();
        names.sort();
        for dev in names {
            let iface = capture_interface(dev, master_of(sys, dev).as_deref());
            if !push_capture(&mut chosen, &mut seen, &iface) {
                break;
            }
        }
    }
    chosen
}

/// One `tcpdump -w` per interface, ready before anything is sent. A capture that will not start is skipped: the path is still shown.
fn start_captures(tcpdump: &Path, ifaces: &[String], filter: &str) -> Vec<Capture> {
    let stamp = std::process::id();
    let mut captures = Vec::new();
    for (i, iface) in ifaces.iter().enumerate() {
        let file = std::env::temp_dir().join(format!("nervi-path-{stamp}-{i}.pcap"));
        let child = Command::new(tcpdump)
            .args(["-i", iface, "-n", "-tt", "-v", "-s", CAPTURE_SNAP, "-c", CAPTURE_PACKETS, "-U", "-w"])
            .arg(&file)
            .arg(filter)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn();
        if let Ok(child) = child {
            captures.push(Capture { iface: iface.clone(), child, file });
        }
    }
    // nothing is sent before every file says it is listening, or the first frames would be missed
    let (tx, rx) = mpsc::channel::<()>();
    for capture in &mut captures {
        let Some(stderr) = capture.child.stderr.take() else {
            continue;
        };
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut lines = BufReader::new(stderr);
            let mut line = String::new();
            while lines.read_line(&mut line).is_ok_and(|n| n > 0) {
                if line.contains("listening on") {
                    let _ = tx.send(());
                    break;
                }
                line.clear();
            }
            // drain the rest, so tcpdump never waits on its own words
            let mut rest = Vec::new();
            let _ = lines.read_to_end(&mut rest);
        });
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    for _ in 0..captures.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if rx.recv_timeout(left).is_err() {
            break;
        }
    }
    captures
}

/// The captures stopped and read: `[{ interface, pcap }]`, base64 for Rails to zip. Nothing over the total cap is sent.
fn stop_captures(mut captures: Vec<Capture>) -> Vec<Value> {
    let mut files = Vec::new();
    for mut capture in captures.drain(..) {
        let _ = capture.child.kill();
        let _ = capture.child.wait();
        let bytes = fs::read(&capture.file).unwrap_or_default();
        let _ = fs::remove_file(&capture.file);
        files.push((capture.iface, bytes));
    }
    choose_captures(files)
}

/// EVALUATION D8: a capture on a device's own port also says which one (`node`, `port`), so the page can name "R1 eth1" instead of the
/// host's interface name. A capture on a cable's bridge belongs to no single port and is left as it is.
fn label_captures(mut captures: Vec<Value>, ports: &HashMap<String, (String, u32)>) -> Vec<Value> {
    for capture in captures.iter_mut() {
        let found = capture["interface"].as_str().and_then(|iface| ports.get(iface)).cloned();
        if let (Some((node, port)), Some(map)) = (found, capture.as_object_mut()) {
            map.insert("node".into(), json!(node));
            map.insert("port".into(), json!(port));
        }
    }
    captures
}

/// The captures kept, tagged ones first: a file with an 802.1Q frame is the evidence a tagged trunk is asked about, so it is never
/// the one a small cap leaves out. Empty files (a 24-byte header and nothing else) and anything over the total cap are left out.
fn choose_captures(files: Vec<(String, Vec<u8>)>) -> Vec<Value> {
    let mut tagged = Vec::new();
    let mut plain = Vec::new();
    for (iface, bytes) in files {
        if bytes.len() <= 24 {
            continue;
        }
        if pcap_has_vlan(&bytes) {
            tagged.push((iface, bytes));
        } else {
            plain.push((iface, bytes));
        }
    }
    let mut out = Vec::new();
    let mut total = 0;
    for (iface, bytes) in tagged.into_iter().chain(plain) {
        if out.len() >= MAX_CAPTURES {
            break;
        }
        if total + bytes.len() > MAX_CAPTURE_TOTAL {
            continue;
        }
        total += bytes.len();
        out.push(json!({"interface": iface, "pcap": BASE64.encode(&bytes)}));
    }
    out
}

/// Whether a classic `.pcap` file from an Ethernet interface holds at least one frame with an 802.1Q (or QinQ) tag at offset 12.
/// A file for another link type (a Linux cooked capture) has no Ethernet header to read the tag from and answers `false`.
fn pcap_has_vlan(bytes: &[u8]) -> bool {
    if bytes.len() < 24 {
        return false;
    }
    let little = match &bytes[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => return false,
    };
    let u32_at = |at: usize| -> u32 {
        let word = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
        if little {
            u32::from_le_bytes(word)
        } else {
            u32::from_be_bytes(word)
        }
    };
    // Ethernet (1) is the only link type with the tag in the frame; a cooked capture has no such header.
    if u32_at(20) != 1 {
        return false;
    }
    let mut offset = 24;
    while offset + 16 <= bytes.len() {
        let captured = u32_at(offset + 8) as usize;
        offset += 16;
        if captured == 0 || offset + captured > bytes.len() {
            break;
        }
        let frame = &bytes[offset..offset + captured];
        if frame.len() >= 14 {
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            if matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
                return true;
            }
        }
        offset += captured;
    }
    false
}

/// The command a Virtual PC's own shell understands for an ICMP ping: its count is the second word, not `-c`. Kept for the tests
/// that pin the old console text; the trace builds its own count-carrying command.
#[cfg(test)]
fn vpc_ping(address: Ipv4Addr) -> String {
    format!("ping {address} 3\n")
}

/// The Virtual PC's own commands for the chosen protocol. ICMP keeps the count as its second word; TCP carries both `nc` forms,
/// the second one for a BusyBox `nc` without `-z`; UDP sends one datagram. The address and port are already parsed values.
fn vpc_commands(params: TraceParams, destination: Ipv4Addr) -> Vec<String> {
    match (params.protocol, params.port) {
        (Protocol::Icmp, _) => vec![format!("ping {destination} {}\n", params.count)],
        (Protocol::Tcp, Some(port)) => vec![
            format!("wget -q -O /dev/null -T 2 http://{destination}:{port}/\n"),
            format!("nc -z -w 2 {destination} {port}\n"),
            format!("nc -w 2 {destination} {port}\n"),
            format!("curl -s -o /dev/null --max-time 2 http://{destination}:{port}/\n"),
        ],
        (Protocol::Udp, Some(port)) => vec![format!("nc -u -w 1 {destination} {port}\n")],
        _ => Vec::new(),
    }
}

/// The toolbar/name of a ping summary, printed by iputils, BusyBox and inetutils alike.
fn ping_summary(text: &str) -> bool {
    text.contains("packets transmitted") || text.contains("packet transmitted")
}

/// A shell or `nc` that did not accept one of the fixed options the command carries.
fn unsupported_option(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    ["invalid option", "unrecognized option", "bad option"]
        .iter()
        .any(|word| text.contains(word))
}

/// The Virtual PC's shell is back at its prompt (no exact prompt is promised, so a closed line is enough).
fn prompt_seen(text: &str) -> bool {
    text.lines()
        .last()
        .map(str::trim_end)
        .is_some_and(|last| last.ends_with(['#', '$', '>']))
}

/// Sends the ping from a Virtual PC by typing it into the PC's own console (its serial socket), the same thing the person would type, and
/// reads until its summary. The frames then cross the lab's cables like any other device's, so the same trace sees them. Kept for the
/// test that pins the old console behaviour; the trace sends through [`send_from_vpc_for`].
#[cfg(test)]
fn send_from_vpc(serial: &Path, address: Ipv4Addr) -> Result<(bool, String), String> {
    let command = vpc_ping(address);
    send_vpc_commands(serial, &[command.as_str()], true)
}

/// Sends the commands for the chosen protocol from a Virtual PC. A TCP line tries `nc -z` first and falls back to plain `nc` when the
/// console's BusyBox says the option does not exist; nothing is required to succeed, because the frames are the evidence.
fn send_from_vpc_for(
    serial: &Path,
    params: TraceParams,
    destination: Ipv4Addr,
) -> Result<(bool, String, bool), String> {
    let commands = vpc_commands(params, destination);
    let refs: Vec<&str> = commands.iter().map(String::as_str).collect();
    let want_summary = params.protocol == Protocol::Icmp;
    let (ok, out) = send_vpc_commands(serial, &refs, want_summary)?;
    Ok((ok, out, false))
}

fn send_vpc_commands(
    serial: &Path,
    commands: &[&str],
    want_summary: bool,
) -> Result<(bool, String), String> {
    let mut stream = UnixStream::connect(serial)
        .map_err(|e| format!("the Virtual PC is not running, or its console is not open: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .map_err(|e| format!("could not wait for the Virtual PC's answer: {e}"))?;
    let mut out = String::new();
    let mut ok = false;
    for command in commands {
        let piece = vpc_exchange(&mut stream, command, want_summary)?;
        let refused = unsupported_option(&piece);
        out.push_str(&piece);
        if want_summary {
            ok = ping_summary(&piece);
            if ok {
                break;
            }
        } else if !refused {
            ok = true;
            break;
        }
    }
    Ok((ok, tail(&out)))
}

/// Writes one command and reads until its summary, an option error, the prompt or 8 s, as the old ping did.
fn vpc_exchange(stream: &mut UnixStream, command: &str, want_summary: bool) -> Result<String, String> {
    stream
        .write_all(command.as_bytes())
        .map_err(|e| format!("could not send the command to the Virtual PC: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut out = Vec::new();
    let mut chunk = [0u8; 2048];
    while Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&out);
                if (want_summary && ping_summary(&text))
                    || unsupported_option(&text)
                    || (!want_summary && prompt_seen(&text))
                {
                    break;
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
            Err(e) => return Err(format!("the Virtual PC's console stopped answering: {e}")),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// One `lxc-attach` into the container, with a fixed argument list and its own 8 s limit.
fn attach(name: &str, command: &[&str]) -> Result<(bool, String), String> {
    let mut args = vec!["-n", name, "--"];
    args.extend_from_slice(command);
    let runner = LongRunner;
    crate::lxc::run_limited(
        &runner,
        &crate::lxc::dir(),
        "lxc-attach",
        &args,
        None,
        Duration::from_secs(8),
    )
}

/// Sends the probe from inside a container, the way the person would at its shell: ping, a shell `/dev/tcp` connect, or a UDP
/// datagram. Every value is either a parsed IPv4 address or a `u16`, and every command is fixed.
fn send_from_container(
    name: &str,
    params: TraceParams,
    destination: Ipv4Addr,
) -> Result<(bool, String, bool), String> {
    match (params.protocol, params.port) {
        (Protocol::Icmp, _) => send_icmp_from_container(name, params, destination),
        (Protocol::Tcp, Some(port)) => {
            let script = tcp_script(destination, port);
            let (ok, out) = attach(name, &["sh", "-c", script.as_str()])?;
            Ok((ok, out, false))
        }
        (Protocol::Udp, Some(port)) => {
            let script = udp_script(destination, port);
            let (ok, out) = attach(name, &["sh", "-c", script.as_str()])?;
            Ok((ok, out, false))
        }
        _ => Err("the probe has no port".into()),
    }
}

/// The fixed `ping` argument list for a container: the payload is `size - 28`, and `-M do` (DF) is added only for the first try.
fn icmp_ping_argv(params: TraceParams, destination: Ipv4Addr, df: bool) -> Vec<String> {
    let mut args = vec![
        "ping".to_string(),
        "-n".to_string(),
        "-c".to_string(),
        params.count.to_string(),
        "-W".to_string(),
        "1".to_string(),
        "-s".to_string(),
        (params.size - MIN_SIZE).to_string(),
        // 20 probes still fit the trace window: ping allows 0.2 s without root.
        "-i".to_string(),
        if params.count >= 10 { "0.2" } else if params.count >= 5 { "0.5" } else { "1" }.to_string(),
    ];
    if df {
        args.push("-M".into());
        args.push("do".into());
    }
    args.push(destination.to_string());
    args
}

/// ICMP from a container: the payload is `size - 28` (28 bytes of IPv4 and ICMP headers), and `-M do` asks for DF. When the
/// container's `ping` does not know `-M` (or the run failed without a summary) one plain retry is made, and only a summary from
/// the DF run says `df` was used.
fn send_icmp_from_container(
    name: &str,
    params: TraceParams,
    destination: Ipv4Addr,
) -> Result<(bool, String, bool), String> {
    let with_df = icmp_ping_argv(params, destination, true);
    let refs: Vec<&str> = with_df.iter().map(String::as_str).collect();
    let (ok, out) = attach(name, &refs)?;
    if ping_summary(&out) {
        return Ok((ok, out, true));
    }
    if unsupported_option(&out) || !ok {
        let without_df = icmp_ping_argv(params, destination, false);
        let refs: Vec<&str> = without_df.iter().map(String::as_str).collect();
        let (ok, out) = attach(name, &refs)?;
        return Ok((ok, out, false));
    }
    Ok((ok, out, false))
}

/// A TCP SYN into the destination, from a container: a shell `/dev/tcp` connect, then `nc -z`, then `curl`; the first that
/// connects exits 0. The address and port are parsed values, so the script is fixed.
fn tcp_script(destination: Ipv4Addr, port: u16) -> String {
    format!(
        "bash -c 'timeout 2 bash -c \"</dev/tcp/{destination}/{port}\"' >/dev/null 2>&1 && exit 0\n\
         nc -z -w 2 {destination} {port} >/dev/null 2>&1 && exit 0\n\
         curl -s -o /dev/null --max-time 2 http://{destination}:{port}/ >/dev/null 2>&1 && exit 0\n\
         exit 1"
    )
}

/// One UDP datagram from a container, with the shell's `/dev/udp` or `nc`.
fn udp_script(destination: Ipv4Addr, port: u16) -> String {
    format!(
        "bash -c 'echo -n x > /dev/udp/{destination}/{port}' >/dev/null 2>&1 && exit 0\n\
         nc -u -w 1 {destination} {port} </dev/null >/dev/null 2>&1 && exit 0\n\
         exit 1"
    )
}

/// At most this many nodes can be pointed at in one trace; their cables are watched first.
const MAX_NEAR_NODES: usize = 32;

/// The nodes the person pointed at (`nodes`): each is a node of the lab, so a watched cable is captured even when it is far down the
/// cable order. Empty when none was given.
fn trace_nodes(params: &Value) -> Result<Vec<String>, String> {
    match params.get("nodes") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(value) => {
            let list = value
                .as_array()
                .ok_or("the nodes must be a list of node names")?;
            if list.len() > MAX_NEAR_NODES {
                return Err(format!("at most {MAX_NEAR_NODES} nodes can be watched"));
            }
            list.iter()
                .map(|node| match node.as_str() {
                    Some(name) if valid_name(name) => Ok(name.to_string()),
                    _ => Err("that is not a node name".to_string()),
                })
                .collect()
        }
    }
}

/// A path is traced to one machine's address, except while watching a wire: there the person's own tool chooses the target, so
/// `0.0.0.0` (and the broadcast and multicast ranges) means "no single target" rather than a mistake.
fn check_destination(protocol: Protocol, destination: Ipv4Addr) -> Result<(), String> {
    if protocol != Protocol::Watch
        && (destination.is_unspecified() || destination.is_broadcast() || destination.is_multicast())
    {
        return Err("a path is traced to one machine's address".into());
    }
    Ok(())
}

/// Whether a reply ends the trace before its last second: a ping the person sends from a device's console answers once, and the
/// way back is all that is left to see, so the trace stops shortly after. A watch keeps its whole window, because the person is still
/// typing the next `ping`/`traceroute` and the frames of that command must be caught too.
fn reply_ends_trace(protocol: Protocol) -> bool {
    protocol != Protocol::Watch
}

/// The JSON one event is sent as: the lab's own node and port in place of the interface, and every field of the frame. The newer
/// fields are left out when absent, so a consumer that knows only the old keys sees no change.
fn event_json(event: &Event, node: &str, port: u32) -> Value {
    let mut value = serde_json::to_value(event).unwrap_or_else(|_| json!({}));
    if let Value::Object(map) = &mut value {
        map.insert("node".into(), json!(node));
        map.insert("port".into(), json!(port));
    }
    value
}

fn trace(params: &Value) -> Result<Value, String> {
    let lab = params["lab"].as_str().unwrap_or("");
    if !valid_name(lab) {
        return Err("that is not a lab name".into());
    }
    // the protocol first: a watch has no single target, so the destination check below does not apply to it
    let settings = trace_params(params)?;
    let destination: Ipv4Addr = params["destination"]
        .as_str()
        .and_then(|a| a.parse().ok())
        .ok_or("the destination is not an IPv4 address")?;
    check_destination(settings.protocol, destination)?;
    let from = match params["from"].as_str() {
        Some(node) if !valid_name(node) => return Err("that is not a node name".into()),
        other => other.map(String::from),
    };
    let nodes = trace_nodes(params)?;
    let seconds = params["seconds"]
        .as_u64()
        .map_or(10, |s| s as u32)
        .clamp(MIN_SECONDS, MAX_SECONDS);
    let capture_filter = filter_for(settings, destination);
    let _only = OneAtATime::take(lab)?;
    let runner = LongRunner;
    let engine = Engine {
        runner: &runner,
        paths: Paths::from_env(),
        lxc_dir: crate::lxc::dir(),
    };
    let ports = lab_ports(&engine, lab, Path::new("/sys/class/net"));
    if ports.is_empty() {
        return Err("no device of this lab is running".into());
    }
    if let Some(node) = &from {
        let kind = engine.node_info(lab, node).map(|i| i.kind);
        match kind.as_deref() {
            Some("ct") => {}
            Some("vpc") if crate::vpc::is_running(lab, node) => {}
            Some("vpc") => return Err("start the Virtual PC first, then show the path".into()),
            _ => {
                return Err("the probe can be sent for a container or a Virtual PC only; send it from the device's console and watch"
                    .into())
            }
        }
    }

    let tcpdump = crate::doctor::locate("tcpdump").ok_or("tcpdump is not installed on this computer")?;
    let mut child = Command::new(&tcpdump)
        .args(["-i", "any", "-n", "-l", "-tt", "-v", "-s", "128"])
        .arg(&capture_filter)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("tcpdump could not start: {e}"))?;

    // nothing is sent before tcpdump says it is listening, or the first frames would be missed
    let stderr = child.stderr.take().ok_or("tcpdump has no output")?;
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    std::thread::spawn(move || {
        let mut said = Vec::new();
        let mut lines = BufReader::new(stderr);
        let mut line = String::new();
        while lines.read_line(&mut line).is_ok_and(|n| n > 0) {
            if line.contains("listening on") {
                let _ = ready_tx.send(Ok(()));
                let mut rest = Vec::new();
                let _ = lines.read_to_end(&mut rest);
                return;
            }
            said.push(line.trim().to_string());
            line.clear();
        }
        let _ = ready_tx.send(Err(said.join(" ")));
    });
    let stdout = child.stdout.take().ok_or("tcpdump has no output")?;
    let (line_tx, line_rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line_tx.send(line).is_err() {
                break;
            }
        }
    });
    match ready_rx.recv_timeout(Duration::from_secs(4)) {
        Ok(Ok(())) => {}
        other => {
            let _ = child.kill();
            let _ = child.wait();
            let why = match other {
                Ok(Err(said)) => said.chars().take(200).collect(),
                _ => "it did not start listening".to_string(),
            };
            return Err(format!("tcpdump could not capture: {why}"));
        }
    }

    // the packet files start now, before the probe, so the first frames are in them too
    let net = engine.load(lab);
    let ifaces = capture_interfaces(&ports, lab, &net, Path::new("/sys/class/net"), from.as_deref(), &nodes);
    let captures = start_captures(&tcpdump, &ifaces, &capture_filter);

    let sender = from.map(|node| {
        let kind = engine.node_info(lab, &node).map(|i| i.kind).unwrap_or_default();
        if kind == "vpc" {
            let serial = engine.paths.run.join(lab).join(format!("{node}.serial"));
            return std::thread::spawn(move || send_from_vpc_for(&serial, settings, destination));
        }
        let name = domain_name(lab, &node);
        std::thread::spawn(move || send_from_container(&name, settings, destination))
    });
    let sending = sender.is_some();

    let started = Instant::now();
    let mut stop_at = started + Duration::from_secs(u64::from(seconds));
    let mut sender = sender;
    let mut sent = Value::Null;
    let mut send_failed = false;
    let mut df = false;
    let mut events: Vec<Value> = Vec::new();
    // a watch has no port of its own: 0 tells the parser to keep every TCP segment and UDP datagram
    let mut parser = LineParser::new(settings.port.unwrap_or(0));
    while Instant::now() < stop_at && events.len() < MAX_EVENTS {
        if sender.as_ref().is_some_and(|s| s.is_finished()) {
            if let Some(handle) = sender.take() {
                sent = match handle.join() {
                    Ok(Ok((ok, out, used_df))) => {
                        df = used_df;
                        json!({"ok": ok, "out": tail(&out)})
                    }
                    Ok(Err(e)) => {
                        send_failed = true;
                        json!({"ok": false, "out": tail(&e)})
                    }
                    Err(_) => {
                        send_failed = true;
                        json!({"ok": false, "out": "the probe did not run"})
                    }
                };
            }
            // The last frames are still on their way to tcpdump's output. When the send itself failed (EVALUATION I4) the person
            // may still ping from the device's console, so the whole window stays open instead of ending at once.
            if !send_failed {
                stop_at = stop_at.min(Instant::now() + Duration::from_millis(700));
            }
        }
        let Ok(line) = line_rx.recv_timeout(Duration::from_millis(100)) else {
            continue;
        };
        let Some(event) = parser.feed(&line) else {
            continue;
        };
        let Some((node, port)) = ports.get(&event.dev) else {
            continue; // not a port of this lab: never returned
        };
        if !sending && reply_ends_trace(settings.protocol) && event.what == "reply" {
            stop_at = stop_at.min(Instant::now() + AFTER_REPLY);
        }
        events.push(event_json(&event, node, *port));
    }
    let _ = child.kill();
    let _ = child.wait();
    let captures = label_captures(stop_captures(captures), &ports);
    Ok(json!({"lab": lab, "destination": destination.to_string(), "protocol": settings.protocol.as_str(),
              "port": settings.port, "size": settings.size, "count": settings.count, "capture": settings.capture.as_str(),
              "df": df, "events": events, "sent": sent, "captures": captures,
              "watched_ms": started.elapsed().as_millis() as u64}))
}

/// The last lines of the ping's own words, without LXC's notes about its control group.
fn tail(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with("lxc-attach: ") && !l.trim().is_empty())
        .collect();
    let from = lines.len().saturating_sub(6);
    lines[from..].join("\n").chars().take(600).collect()
}

pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if method != "net_trace" {
        return None;
    }
    let params = params.clone();
    Some(
        tokio::task::spawn_blocking(move || trace(&params))
            .await
            .unwrap_or_else(|e| Err(e.to_string())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds every line through one parser (an IP packet's header and detail lines must share it) and keeps whatever came out.
    fn feed_all(lines: &[&str]) -> Vec<Event> {
        feed_with(0, lines)
    }

    fn feed_with(probe_port: u16, lines: &[&str]) -> Vec<Event> {
        let mut parser = LineParser::new(probe_port);
        lines.iter().filter_map(|l| parser.feed(l)).collect()
    }

    const TCP_SYN_HEADER: &str = "1795690000.5 nvtx In  IP (tos 0x0, ttl 63, id 1, offset 0, flags [DF], proto TCP (6), length 60)";
    const TCP_SYN: &str = "    10.0.0.1.43122 > 10.0.0.2.443: Flags [S], cksum 0x1234, seq 12345, win 64240, length 0";
    const TCP_SYN_ACK_HEADER: &str = "1795690000.6 nvtx In  IP (tos 0x0, ttl 64, id 2, offset 0, flags [DF], proto TCP (6), length 60)";
    const TCP_SYN_ACK: &str = "    10.0.0.2.443 > 10.0.0.1.43122: Flags [S.], cksum 0x5678, seq 999, ack 12346, win 65160, length 0";

    #[test]
    fn an_echo_request_leaving_a_device_is_read_from_its_header_and_detail_lines() {
        let events = feed_all(&[
            "1795690000.123456 nvtabc123p0 In  IP (tos 0x0, ttl 63, id 1, offset 0, flags [DF], proto ICMP (1), length 84)",
            "    10.10.1.10 > 10.10.2.10: ICMP echo request, id 7, seq 2, length 64",
        ]);
        let [e] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!((e.dev.as_str(), e.from_device, e.what), ("nvtabc123p0", true, "request"));
        assert_eq!((e.src.as_str(), e.dst.as_str(), e.id, e.seq, e.ttl), ("10.10.1.10", "10.10.2.10", Some(7), Some(2), Some(63)));
        assert_eq!((e.proto, e.sport, e.dport, e.flags.as_deref(), e.length),
                   (Some("icmp"), None, None, None, None));
    }

    #[test]
    fn a_frame_for_another_mac_or_a_broadcast_also_came_from_the_device() {
        for direction in ["P", "B", "M"] {
            let line = format!(
                "1.5 nvtx {direction}   ARP, Ethernet (len 6), IPv4 (len 4), Request who-has 10.0.0.1 tell 10.0.0.2, length 28"
            );
            let e = LineParser::default().feed(&line).unwrap();
            assert!(e.from_device);
            assert_eq!((e.what, e.src.as_str(), e.dst.as_str(), e.ttl), ("arp-request", "10.0.0.2", "10.0.0.1", None));
            assert_eq!((e.proto, e.sport, e.dport), (Some("arp"), None, None));
        }
        let events = feed_all(&[
            "1.6 nvtx Out IP (tos 0x0, ttl 64, id 2, offset 0, flags [none], proto ICMP (1), length 84)",
            "    10.0.0.1 > 10.0.0.2: ICMP echo reply, id 1, seq 1, length 64",
        ]);
        assert!(!events[0].from_device);
    }

    #[test]
    fn a_routers_error_has_no_numbers_of_its_own_and_the_packet_it_quotes_is_not_a_second_event() {
        // `-v` follows an error with two more lines quoting the packet it answers; only one event comes out of all four
        let events = feed_all(&[
            "2.0 nvtx In  IP (tos 0xc0, ttl 64, id 3, offset 0, flags [none], proto ICMP (1), length 92)",
            "    10.10.1.1 > 10.10.1.10: ICMP net 10.9.9.9 unreachable, length 92",
            "\tIP (tos 0x0, ttl 1, id 4, offset 0, flags [DF], proto ICMP (1), length 84)",
            "    10.10.1.10 > 10.9.9.9: ICMP echo request, id 9, seq 1, length 64",
        ]);
        let [e] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!((e.what, e.id, e.seq, e.ttl), ("unreachable", None, None, Some(64)));
    }

    #[test]
    fn anything_else_is_not_an_event() {
        for line in ["", "listening on any", "1.0 eth0 In IP6 fe80::1 > ff02::1: ICMP6, router advertisement",
                     "1.0 nvtx In  IP 10.0.0.1.22 > 10.0.0.2.5000: Flags [S]", "x nvtx In IP 1.1.1.1 > 2.2.2.2: ICMP echo request"] {
            assert_eq!(LineParser::default().feed(line), None, "{line}");
        }
    }

    #[test]
    fn the_filter_holds_only_the_parsed_address() {
        assert_eq!(filter("10.1.2.3".parse().unwrap()), "arp or (icmp and (host 10.1.2.3 or icmp[0] == 3 or icmp[0] == 11))");
    }

    #[test]
    fn a_capture_is_taken_on_the_cable_bridge_but_never_on_nvparked() {
        assert_eq!(capture_interface("nvtabc123p0", Some("nvl42l1")), "nvl42l1");
        assert_eq!(capture_interface("nvtabc123p0", None), "nvtabc123p0");
        assert_eq!(capture_interface("nvtvm1p0", Some("nvparked")), "nvtvm1p0");
        assert_eq!(capture_interface("nvtvm1p0", Some("")), "nvtvm1p0");
    }

    /// A temporary `/sys/class/net` with the given devices; `master` is a symlink as the kernel makes it (its target need not exist).
    fn fake_sys(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nervi-capture-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_port(sys: &Path, dev: &str, master: Option<&str>) {
        fs::create_dir_all(sys.join(dev)).unwrap();
        if let Some(master) = master {
            let _ = std::os::unix::fs::symlink(Path::new("/sys/class/net").join(master), sys.join(dev).join("master"));
        }
    }

    fn end(node: &str, port: u32) -> crate::net::End {
        crate::net::End { node: node.to_string(), port }
    }

    fn cable(mode: &str, a: (&str, u32), b: (&str, u32)) -> Cable {
        Cable { mode: mode.into(), up: true, ends: vec![end(a.0, a.1), end(b.0, b.1)], impair: Default::default() }
    }

    #[test]
    fn one_capture_per_cable_prefers_its_bridge_and_skips_a_parked_end() {
        let sys = fake_sys("cables");
        let lab = "lt1";
        let (a, b, c, d, e, f) = (
            port_dev(lab, "a", 0), port_dev(lab, "b", 0), port_dev(lab, "c", 0),
            port_dev(lab, "d", 0), port_dev(lab, "e", 0), port_dev(lab, "f", 0),
        );
        fake_port(&sys, &a, Some("nvl42l1"));
        fake_port(&sys, &b, Some("nvl42l1"));
        fake_port(&sys, &c, None);
        fake_port(&sys, &d, None);
        fake_port(&sys, &e, Some("nvparked"));
        fake_port(&sys, &f, None);
        let ports: HashMap<String, (String, u32)> = [&a, &b, &c, &d, &e, &f]
            .into_iter()
            .map(|dev| (dev.clone(), (String::new(), 0)))
            .collect();
        let net = LabNet {
            cables: [
                (1, cable("bridge", ("a", 0), ("b", 0))),
                (2, cable("direct", ("c", 0), ("d", 0))),
                (3, cable("direct", ("e", 0), ("f", 0))),
            ]
            .into_iter()
            .collect(),
            cloud: None,
            mgmt: None,
        };
        // one interface per cable: the bridge once, then one end of each direct wire, never nvparked
        assert_eq!(capture_interfaces(&ports, lab, &net, &sys, None, &[]), vec!["nvl42l1".to_string(), c, f]);
        let _ = fs::remove_dir_all(&sys);
    }

    #[test]
    fn the_source_cable_is_started_first_and_the_start_cap_holds() {
        let sys = fake_sys("cap");
        let lab = "lt1";
        let nodes: Vec<String> = (0..50).map(|i| format!("n{i}")).collect();
        let mut ports = HashMap::new();
        for node in &nodes {
            let dev = port_dev(lab, node, 0);
            fake_port(&sys, &dev, None);
            ports.insert(dev, (String::new(), 0));
        }
        let gateway = port_dev(lab, "gw", 0);
        fake_port(&sys, &gateway, Some(&crate::net::cloud_bridge(lab)));
        ports.insert(gateway, (String::new(), 0));
        let cables: std::collections::BTreeMap<u32, Cable> = (0..25)
            .map(|i| (i, cable("direct", (nodes[(i * 2) as usize].as_str(), 0), (nodes[(i * 2 + 1) as usize].as_str(), 0))))
            .collect();
        let cloud = crate::net::Cloud { index: 5, ports: vec![end("gw", 0)], internet: true };
        let net = LabNet { cables, cloud: Some(cloud), mgmt: None };
        let chosen = capture_interfaces(&ports, lab, &net, &sys, Some(&nodes[48]), &[]);
        assert_eq!(chosen.len(), MAX_CAPTURES);
        assert_eq!(chosen[0], port_dev(lab, &nodes[48], 0)); // cable 24, the source's own
        assert_eq!(chosen[1], crate::net::cloud_bridge(lab)); // then the way out of the lab
        let _ = fs::remove_dir_all(&sys);
    }

    #[test]
    fn a_watched_nodes_cable_is_captured_before_the_cloud() {
        let sys = fake_sys("near");
        let lab = "lt1";
        let nodes: Vec<String> = (0..20).map(|i| format!("n{i}")).collect();
        let mut ports = HashMap::new();
        for node in &nodes {
            let dev = port_dev(lab, node, 0);
            fake_port(&sys, &dev, None);
            ports.insert(dev, (String::new(), 0));
        }
        let gateway = port_dev(lab, "gw", 0);
        fake_port(&sys, &gateway, Some(&crate::net::cloud_bridge(lab)));
        ports.insert(gateway, (String::new(), 0));
        // cables 0..10, each between two nodes; the cloud hangs off nothing in particular
        let cables: std::collections::BTreeMap<u32, Cable> = (0..10)
            .map(|i| (i, cable("direct", (nodes[(i * 2) as usize].as_str(), 0), (nodes[(i * 2 + 1) as usize].as_str(), 0))))
            .collect();
        let cloud = crate::net::Cloud { index: 5, ports: vec![end("gw", 0)], internet: true };
        let net = LabNet { cables, cloud: Some(cloud), mgmt: None };
        // node n17 is on cable 8 only; two watched nodes are enough to pull both of their cables forward, in cable order
        let chosen = capture_interfaces(&ports, lab, &net, &sys, None, &["n17".to_string(), "n4".to_string()]);
        // a direct wire's first usable end is the one captured, so cable 2 shows n4 and cable 8 shows n16
        assert_eq!(
            &chosen[..3],
            [port_dev(lab, "n4", 0), port_dev(lab, "n16", 0), crate::net::cloud_bridge(lab)]
        );
        assert_eq!(chosen[3], port_dev(lab, "n0", 0)); // then the rest from cable 0 on
        let _ = fs::remove_dir_all(&sys);
    }

    #[test]
    fn a_lab_with_no_wiring_file_still_captures_its_ports() {
        let sys = fake_sys("plain");
        let ports: HashMap<String, (String, u32)> = ["nvtb0", "nvta0"]
            .into_iter()
            .map(|dev| (dev.to_string(), (String::new(), 0)))
            .collect();
        fake_port(&sys, "nvta0", None);
        fake_port(&sys, "nvtb0", Some("nvl7l1"));
        assert_eq!(
            capture_interfaces(&ports, "lt1", &LabNet::default(), &sys, None, &[]),
            vec!["nvta0".to_string(), "nvl7l1".to_string()]
        );
        let _ = fs::remove_dir_all(&sys);
    }

    fn ethernet_frame(ethertype: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(&[0u8; 32]);
        frame
    }

    fn vlan_frame(vlan: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&vlan.to_be_bytes());
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&[0u8; 32]);
        frame
    }

    /// The bytes `tcpdump -w` writes on an Ethernet interface: a classic pcap, little endian, one record per frame.
    fn little_pcap(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&65_535u32.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes());
        for frame in frames {
            file.extend_from_slice(&1u32.to_le_bytes());
            file.extend_from_slice(&0u32.to_le_bytes());
            file.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            file.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            file.extend_from_slice(frame);
        }
        file
    }

    #[test]
    fn a_pcap_with_an_8021q_frame_is_recognised() {
        assert!(pcap_has_vlan(&little_pcap(&[ethernet_frame(0x0800), vlan_frame(10)])));
        assert!(!pcap_has_vlan(&little_pcap(&[ethernet_frame(0x0800)])));
        assert!(!pcap_has_vlan(&[]));
        assert!(!pcap_has_vlan(b"not a pcap"));
    }

    #[test]
    fn a_tagged_capture_is_kept_before_untagged_ones_at_the_cap() {
        let plain: Vec<(String, Vec<u8>)> = (0..12)
            .map(|i| (format!("nvp{i}"), little_pcap(&[ethernet_frame(0x0800)])))
            .collect();
        let mut files = plain;
        files.push(("nvl42l1".into(), little_pcap(&[vlan_frame(10)])));
        let chosen = choose_captures(files);
        assert_eq!(chosen.len(), MAX_CAPTURES);
        assert_eq!(chosen[0]["interface"], "nvl42l1");
    }

    #[test]
    fn a_tcp_syn_is_a_request_and_its_answer_a_reply_with_the_client_port() {
        let events = feed_with(443, &[TCP_SYN_HEADER, TCP_SYN]);
        let [syn] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!((syn.what, syn.src.as_str(), syn.dst.as_str(), syn.seq, syn.id, syn.ttl),
                   ("request", "10.0.0.1", "10.0.0.2", Some(43122), None, Some(63)));

        let events = feed_with(443, &[TCP_SYN_HEADER, TCP_SYN, TCP_SYN_ACK_HEADER, TCP_SYN_ACK]);
        let [syn, ack] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!(syn.what, "request");
        assert_eq!((ack.what, ack.src.as_str(), ack.dst.as_str(), ack.seq, ack.ttl),
                   ("reply", "10.0.0.2", "10.0.0.1", Some(43122), Some(64)));
    }

    #[test]
    fn a_tcp_reset_is_an_unreachable_and_a_bare_ack_is_ignored() {
        let reset = feed_with(443, &[
            TCP_SYN_ACK_HEADER,
            "    10.0.0.2.443 > 10.0.0.1.43122: Flags [R.], cksum 0x9abc, seq 0, ack 12346, win 0, length 0",
        ]);
        let [e] = reset.as_slice() else { panic!("{reset:?}") };
        assert_eq!((e.what, e.seq, e.id), ("unreachable", Some(43122), None));

        let ack = feed_with(443, &[
            TCP_SYN_HEADER,
            "    10.0.0.1.43122 > 10.0.0.2.443: Flags [.], cksum 0x1111, ack 1000, win 64240, length 0",
        ]);
        assert!(ack.is_empty(), "{ack:?}");
    }

    #[test]
    fn udp_datagrams_use_the_probe_port_to_tell_request_from_reply() {
        let request = feed_with(33434, &[
            "3.0 nvtx In  IP (tos 0x0, ttl 63, id 5, offset 0, flags [DF], proto UDP (17), length 64)",
            "    10.0.0.1.43122 > 10.0.0.2.33434: UDP, length 36",
        ]);
        let [e] = request.as_slice() else { panic!("{request:?}") };
        assert_eq!((e.what, e.src.as_str(), e.dst.as_str(), e.seq, e.id, e.ttl),
                   ("request", "10.0.0.1", "10.0.0.2", Some(43122), None, Some(63)));

        let reply = feed_with(33434, &[
            "3.1 nvtx In  IP (tos 0x0, ttl 64, id 6, offset 0, flags [none], proto UDP (17), length 64)",
            "    10.0.0.2.33434 > 10.0.0.1.43122: UDP, length 36",
        ]);
        let [e] = reply.as_slice() else { panic!("{reply:?}") };
        assert_eq!((e.what, e.seq), ("reply", Some(43122)));
    }

    #[test]
    fn an_icmp_port_unreachable_quoting_a_udp_datagram_is_one_event() {
        let events = feed_with(33434, &[
            "4.0 nvtx In  IP (tos 0xc0, ttl 64, id 7, offset 0, flags [none], proto ICMP (1), length 148)",
            "    10.0.0.2 > 10.0.0.1: ICMP 10.0.0.1 udp port 33434 unreachable, length 128",
            "\tIP (tos 0x0, ttl 63, id 8, offset 0, flags [DF], proto UDP (17), length 100)",
            "    10.0.0.1.43122 > 10.0.0.2.33434: UDP, length 72",
        ]);
        let [e] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!((e.what, e.id, e.seq, e.ttl), ("unreachable", None, None, Some(64)));
    }

    #[test]
    fn the_filter_follows_the_protocol_and_the_one_port() {
        let icmp = TraceParams { protocol: Protocol::Icmp, port: None, size: 64, count: 3, capture: CaptureScope::All };
        assert_eq!(filter_for(icmp, "10.1.2.3".parse().unwrap()), filter("10.1.2.3".parse().unwrap()));
        let tcp = TraceParams { protocol: Protocol::Tcp, port: Some(443), size: 64, count: 3, capture: CaptureScope::All };
        assert_eq!(filter_for(tcp, "10.1.2.3".parse().unwrap()),
                   "arp or (tcp and host 10.1.2.3 and port 443)");
        let udp = TraceParams { protocol: Protocol::Udp, port: Some(33434), size: 64, count: 3, capture: CaptureScope::All };
        assert_eq!(filter_for(udp, "10.1.2.3".parse().unwrap()),
                   "arp or (udp and host 10.1.2.3 and port 33434) or (icmp and host 10.1.2.3 and (icmp[0] == 3 or icmp[0] == 11))");
    }

    #[test]
    fn the_watched_nodes_are_names_and_at_most_thirty_two() {
        assert_eq!(trace_nodes(&json!({})).unwrap(), Vec::<String>::new());
        assert_eq!(trace_nodes(&json!({"nodes": ["a", "b2"]})).unwrap(), ["a".to_string(), "b2".to_string()]);
        assert_eq!(trace_nodes(&json!({"nodes": []})).unwrap(), Vec::<String>::new());
        assert_eq!(trace_nodes(&json!({"nodes": ["bad name"]})).unwrap_err(), "that is not a node name");
        assert_eq!(trace_nodes(&json!({"nodes": ["a", 3]})).unwrap_err(), "that is not a node name");
        assert!(trace_nodes(&json!({"nodes": "a"})).is_err());
        let many: Vec<String> = (0..33).map(|i| format!("n{i}")).collect();
        assert!(trace_nodes(&json!({"nodes": many})).is_err());
        let most: Vec<String> = (0..32).map(|i| format!("n{i}")).collect();
        assert_eq!(trace_nodes(&json!({"nodes": most})).unwrap().len(), 32);
    }

    #[test]
    fn the_capture_scope_chooses_the_watch_filter_and_only_applies_to_a_watch() {
        // no host: the person's own ping/traceroute chooses the target, so the filter keeps the wire, not one address
        let destination = "0.0.0.0".parse().unwrap();
        for (scope, expected) in [
            (CaptureScope::All, "arp or ip"),
            (CaptureScope::Icmp, "arp or icmp"),
            (CaptureScope::Tcp, "arp or tcp or (icmp and (icmp[0] == 3 or icmp[0] == 11))"),
            (CaptureScope::Udp, "arp or udp or (icmp and (icmp[0] == 3 or icmp[0] == 11))"),
            (CaptureScope::Arp, "arp"),
        ] {
            let watch = TraceParams { protocol: Protocol::Watch, port: None, size: 64, count: 3, capture: scope };
            assert_eq!(filter_for(watch, destination), expected, "{scope:?}");
        }
        // a trace that sends its own probe keeps its own filter, whatever the scope says
        let trace = TraceParams { protocol: Protocol::Tcp, port: Some(443), size: 64, count: 3, capture: CaptureScope::Arp };
        assert_eq!(filter_for(trace, "10.1.2.3".parse().unwrap()),
                   "arp or (tcp and host 10.1.2.3 and port 443)");
    }

    #[test]
    fn the_capture_scope_is_parsed_and_an_unknown_one_is_refused() {
        for (name, scope) in [
            ("all", CaptureScope::All),
            ("icmp", CaptureScope::Icmp),
            ("tcp", CaptureScope::Tcp),
            ("udp", CaptureScope::Udp),
            ("arp", CaptureScope::Arp),
        ] {
            let params = trace_params(&json!({"protocol": "watch", "capture": name})).unwrap();
            assert_eq!((params.capture, params.capture.as_str()), (scope, name));
        }
        // the default is the broad one
        assert_eq!(trace_params(&json!({"protocol": "watch"})).unwrap().capture, CaptureScope::All);
        assert_eq!(trace_params(&json!({"protocol": "watch", "capture": null})).unwrap().capture, CaptureScope::All);
        // a name outside the five is refused, and the message names them
        let err = trace_params(&json!({"protocol": "watch", "capture": "gre"})).unwrap_err();
        assert!(err.contains("all, icmp, tcp, udp or arp"), "{err}");
        assert!(trace_params(&json!({"protocol": "watch", "capture": 3})).is_err());
    }

    #[test]
    fn the_watch_protocol_is_parsed_and_has_no_port() {
        let watch = trace_params(&json!({"protocol": "watch"})).unwrap();
        assert_eq!((watch.protocol, watch.port, watch.protocol.as_str()), (Protocol::Watch, None, "watch"));
        // a port offered with a watch is not used, as for ICMP
        let with_port = trace_params(&json!({"protocol": "watch", "port": 33434})).unwrap();
        assert_eq!(with_port.port, None);
    }

    #[test]
    fn an_unspecified_destination_is_allowed_only_for_a_watch() {
        let unspecified: Ipv4Addr = "0.0.0.0".parse().unwrap();
        assert!(check_destination(Protocol::Watch, unspecified).is_ok());
        assert_eq!(check_destination(Protocol::Icmp, unspecified).unwrap_err(),
                   "a path is traced to one machine's address");
        assert!(check_destination(Protocol::Watch, "255.255.255.255".parse().unwrap()).is_ok());
        assert!(check_destination(Protocol::Watch, "224.0.0.1".parse().unwrap()).is_ok());
        for protocol in [Protocol::Icmp, Protocol::Tcp, Protocol::Udp] {
            assert!(check_destination(protocol, unspecified).is_err(), "{protocol:?}");
            assert!(check_destination(protocol, "255.255.255.255".parse().unwrap()).is_err());
            assert!(check_destination(protocol, "224.0.0.1".parse().unwrap()).is_err());
            assert!(check_destination(protocol, "10.1.2.3".parse().unwrap()).is_ok());
        }
    }

    #[test]
    fn a_watched_dns_query_and_its_answer_are_kept_at_port_53() {
        // probe_port 0 is the watch: any UDP port is kept, and the direction the frame crossed tells query from answer
        let events = feed_all(&[
            "5.0 nvtx In  IP (tos 0x0, ttl 63, id 5, offset 0, flags [DF], proto UDP (17), length 60)",
            "    10.0.0.1.53000 > 10.0.0.53.53: UDP, length 32",
            "5.1 nvtx Out IP (tos 0x0, ttl 64, id 6, offset 0, flags [none], proto UDP (17), length 76)",
            "    10.0.0.53.53 > 10.0.0.1.53000: UDP, length 48",
        ]);
        let [query, answer] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!(
            (query.what, query.proto, query.sport, query.dport, query.length, query.seq),
            ("request", Some("udp"), Some(53000), Some(53), Some(32), None)
        );
        assert_eq!(
            (answer.what, answer.proto, answer.sport, answer.dport, answer.length),
            ("reply", Some("udp"), Some(53), Some(53000), Some(48))
        );
        // UDP carries no TCP numbers
        assert!(event_json(query, "n1", 0).get("tcp_seq").is_none());
    }

    #[test]
    fn a_watched_udp_line_with_a_service_name_is_still_a_udp_event() {
        // tcpdump prints `domain` instead of "UDP, length" for port 53; the header's `proto UDP (17)` is what identifies it.
        let events = feed_all(&[
            "6.0 nvtx In  IP (tos 0x0, ttl 63, id 7, offset 0, flags [DF], proto UDP (17), length 31)",
            "    10.0.0.1.34212 > 10.0.0.2.5353: domain [length 3 < 12] (invalid)",
        ]);
        let [datagram] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!((datagram.what, datagram.proto, datagram.sport, datagram.dport), ("request", Some("udp"), Some(34212), Some(5353)));
        assert_eq!(datagram.length, Some(3), "the bracketed length is the payload");
    }

    #[test]
    fn a_watched_tcp_syn_and_its_answer_are_a_request_and_a_reply_with_ports_and_numbers() {
        let events = feed_all(&[
            "1795690000.7 nvtx In  IP (tos 0x0, ttl 63, id 11, offset 0, flags [DF], proto TCP (6), length 60)",
            "    10.0.0.1.40000 > 10.0.0.2.80: Flags [S], cksum 0x1111, seq 100, win 64240, length 0",
            "1795690000.8 nvtx In  IP (tos 0x0, ttl 64, id 12, offset 0, flags [DF], proto TCP (6), length 60)",
            "    10.0.0.2.80 > 10.0.0.1.40000: Flags [S.], cksum 0x2222, seq 900, ack 101, win 65160, length 0",
        ]);
        let [syn, syn_ack] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!(
            (syn.what, syn.proto, syn.sport, syn.dport, syn.flags.as_deref(), syn.tcp_seq, syn.tcp_ack, syn.seq, syn.id),
            ("request", Some("tcp"), Some(40000), Some(80), Some("S"), Some(100), None, None, None)
        );
        assert_eq!(
            (syn_ack.what, syn_ack.sport, syn_ack.dport, syn_ack.flags.as_deref(), syn_ack.tcp_seq, syn_ack.tcp_ack),
            ("reply", Some(80), Some(40000), Some("S."), Some(900), Some(101))
        );
        // the push carries both numbers so the site can pair the two; an absent number is left out, not sent as null
        let json = event_json(syn, "n1", 0);
        assert_eq!(json["tcp_seq"].as_u64(), Some(100));
        assert!(json.get("tcp_ack").is_none(), "{json}");
        assert_eq!(json["node"], "n1");
        // the old keys are still there (as null when they have no value), so an older consumer sees the same shape
        assert!(json.get("seq").is_some_and(Value::is_null));
        assert_eq!(json["proto"], "tcp");
        assert_eq!(event_json(syn_ack, "n1", 0)["tcp_ack"].as_u64(), Some(101));
    }

    #[test]
    fn a_watched_tcp_reset_is_an_unreachable() {
        let events = feed_all(&[
            "1795690000.9 nvtx In  IP (tos 0x0, ttl 64, id 13, offset 0, flags [DF], proto TCP (6), length 40)",
            "    10.0.0.2.80 > 10.0.0.1.40000: Flags [R.], cksum 0x3333, seq 0, ack 101, win 0, length 0",
        ]);
        let [e] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!((e.what, e.proto, e.flags.as_deref(), e.tcp_ack),
                   ("unreachable", Some("tcp"), Some("R."), Some(101)));
    }

    #[test]
    fn a_watched_tcp_ack_or_data_is_a_frame_not_a_probe() {
        let events = feed_all(&[
            "1795690000.10 nvtx In  IP (tos 0x0, ttl 64, id 14, offset 0, flags [DF], proto TCP (6), length 40)",
            "    10.0.0.1.40000 > 10.0.0.2.80: Flags [.], cksum 0x4444, ack 901, win 64240, length 0",
            "1795690000.11 nvtx In  IP (tos 0x0, ttl 64, id 15, offset 0, flags [DF], proto TCP (6), length 140)",
            "    10.0.0.1.40000 > 10.0.0.2.80: Flags [P.], cksum 0x5555, seq 101:201, ack 901, win 64240, length 100",
        ]);
        let [ack, data] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!((ack.what, ack.flags.as_deref(), ack.tcp_seq, ack.tcp_ack, ack.length),
                   ("frame", Some("."), None, Some(901), Some(0)));
        assert_eq!((data.what, data.flags.as_deref(), data.tcp_seq, data.tcp_ack, data.length),
                   ("frame", Some("P."), Some(101), Some(901), Some(100)));
        // the old `seq` field stays None: the TCP numbers are the pair, not the client's port
        assert_eq!((ack.seq, data.seq), (None, None));
    }

    #[test]
    fn a_reply_ends_a_console_ping_but_never_a_watch() {
        // Show path with no sender: the ping the person types answers once, and only the way back is still to come
        for protocol in [Protocol::Icmp, Protocol::Tcp, Protocol::Udp] {
            assert!(reply_ends_trace(protocol), "{protocol:?}");
        }
        // a watch keeps its whole window, however many replies cross it, because the person is still typing there
        assert!(!reply_ends_trace(Protocol::Watch));
    }

    #[test]
    fn the_trace_params_have_their_defaults_and_are_held_to_their_ranges() {
        let plain = trace_params(&json!({"lab": "lt1", "destination": "10.0.0.2"})).unwrap();
        assert_eq!(plain, TraceParams { protocol: Protocol::Icmp, port: None, size: 64, count: 3, capture: CaptureScope::All });

        let tcp = trace_params(&json!({"protocol": "tcp"})).unwrap();
        assert_eq!((tcp.protocol, tcp.port), (Protocol::Tcp, Some(443)));
        let udp = trace_params(&json!({"protocol": "udp"})).unwrap();
        assert_eq!((udp.protocol, udp.port), (Protocol::Udp, Some(33434)));

        let set = trace_params(&json!({"protocol": "tcp", "port": 8443, "size": 2000, "count": 99})).unwrap();
        assert_eq!((set.port, set.size, set.count), (Some(8443), 1500, 20));
        let small = trace_params(&json!({"protocol": "udp", "size": 1, "count": 0})).unwrap();
        assert_eq!((small.size, small.count), (28, 1));
        // ICMP ignores a port
        let icmp_port = trace_params(&json!({"protocol": "icmp", "port": 7})).unwrap();
        assert_eq!(icmp_port.port, None);
        // the ICMP payload is size - 28
        assert_eq!(icmp_port.size - MIN_SIZE, 36);

        for bad in [json!({"protocol": "gre"}), json!({"protocol": "tcp", "port": 0}),
                    json!({"protocol": "udp", "port": 65536}), json!({"protocol": "tcp", "port": "https"}),
                    json!({"size": "big"}), json!({"count": "many"})] {
            assert!(trace_params(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_protocol_commands_are_fixed_and_validated() {
        assert!(tcp_script("10.0.0.2".parse().unwrap(), 443).contains("</dev/tcp/10.0.0.2/443"));
        assert!(tcp_script("10.0.0.2".parse().unwrap(), 443).contains("nc -z -w 2 10.0.0.2 443"));
        assert!(udp_script("10.0.0.2".parse().unwrap(), 33434).contains("/dev/udp/10.0.0.2/33434"));
        let params = TraceParams { protocol: Protocol::Udp, port: Some(33434), size: 64, count: 3, capture: CaptureScope::All };
        assert_eq!(vpc_commands(params, "10.0.0.2".parse().unwrap()), vec!["nc -u -w 1 10.0.0.2 33434\n"]);
        let params = TraceParams { protocol: Protocol::Tcp, port: Some(443), size: 64, count: 3, capture: CaptureScope::All };
        assert_eq!(vpc_commands(params, "10.0.0.2".parse().unwrap()),
                   vec!["wget -q -O /dev/null -T 2 http://10.0.0.2:443/\n", "nc -z -w 2 10.0.0.2 443\n",
                        "nc -w 2 10.0.0.2 443\n", "curl -s -o /dev/null --max-time 2 http://10.0.0.2:443/\n"]);

        let params = TraceParams { protocol: Protocol::Icmp, port: None, size: 84, count: 5, capture: CaptureScope::All };
        let with_df = icmp_ping_argv(params, "10.0.0.2".parse().unwrap(), true);
        assert_eq!(with_df, ["ping", "-n", "-c", "5", "-W", "1", "-s", "56", "-i", "0.5", "-M", "do", "10.0.0.2"]);
        let plain = icmp_ping_argv(params, "10.0.0.2".parse().unwrap(), false);
        assert_eq!(plain, ["ping", "-n", "-c", "5", "-W", "1", "-s", "56", "-i", "0.5", "10.0.0.2"]);
    }

    #[test]
    fn a_busybox_tcp_nc_without_z_falls_back_to_plain_nc() {
        use std::io::Write as _;
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("nervi-vpc-tcp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pc3.serial");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let reader = BufReader::new(stream.try_clone().unwrap());
            let mut lines = reader.lines();
            let first = lines.next().unwrap().unwrap();
            stream.write_all(b"nc: invalid option -- 'z'\r\n# ").unwrap();
            let second = lines.next().unwrap().unwrap();
            stream.write_all(b"\r\n# ").unwrap();
            (first, second)
        });
        let params = TraceParams { protocol: Protocol::Tcp, port: Some(443), size: 64, count: 3, capture: CaptureScope::All };
        let (ok, out, df) = send_from_vpc_for(&path, params, "10.0.0.9".parse().unwrap()).unwrap();
        assert!(ok, "{out}");
        assert!(!df);
        assert_eq!(server.join().unwrap(), ("wget -q -O /dev/null -T 2 http://10.0.0.9:443/".into(), "nc -z -w 2 10.0.0.9 443".into()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_virtual_pc_is_pinged_through_its_own_console() {
        use std::io::Write as _;
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("nervi-vpc-serial-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pc2.serial");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap()).read_line(&mut line).unwrap();
            stream
                .write_all(b"ping 10.0.0.9\r\n3 packets transmitted, 3 packets received, 0% packet loss\r\n")
                .unwrap();
            line
        });
        let (ok, out) = send_from_vpc(&path, "10.0.0.9".parse().unwrap()).unwrap();
        assert!(ok);
        assert!(out.contains("0% packet loss"), "{out}");
        assert_eq!(server.join().unwrap().trim(), "ping 10.0.0.9 3");
        assert_eq!(vpc_ping("10.0.0.9".parse().unwrap()), "ping 10.0.0.9 3\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_trace_at_a_time_in_a_lab() {
        let first = OneAtATime::take("lt1").unwrap();
        assert!(OneAtATime::take("lt1").is_err());
        assert!(OneAtATime::take("lt2").is_ok());
        drop(first);
        assert!(OneAtATime::take("lt1").is_ok());
    }
}

#[cfg(test)]
mod label_tests {
    use super::*;

    #[test]
    fn a_capture_on_a_devices_port_names_the_device_and_port() {
        let mut ports = HashMap::new();
        ports.insert("nvtn1ern9p1".to_string(), ("n1".to_string(), 1u32));
        let out = label_captures(vec![json!({"interface": "nvtn1ern9p1", "pcap": "x"}), json!({"interface": "nvbr7", "pcap": "y"})], &ports);
        assert_eq!((out[0]["node"].as_str(), out[0]["port"].as_u64()), (Some("n1"), Some(1)));
        assert!(out[1].get("node").is_none(), "a bridge belongs to no single port");
    }
}
