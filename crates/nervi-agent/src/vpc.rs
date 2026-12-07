//! Virtual PCs (the "vpc" node kind): small processes that answer ARP and ping on one tap, like GNS3's Virtual PC.
//!
//! A virtual PC is not a container and not a machine: it has one port, `eth0`, with an IPv4 address, a prefix, an optional gateway, an
//! optional VLAN tag, an optional DNS server and a hostname. The tap is made (or reused) with the name every other port uses
//! (`net::port_dev(lab, node, 0)`), so the lab's wiring plugs it in like any other port. The process reads raw Ethernet frames from the
//! tap and answers ARP requests for its address and ICMP echo requests.
//!
//! **The command shell.** While a virtual PC runs it listens on `<run>/<lab>/<node>.serial`, the unix socket the browser terminal
//! connects to for `kind: "serial"`. Every viewer is one client of one shared session: what one types is echoed to all of them and what
//! the shell prints goes to all of them, as GNS3's VPCS does. The session is a single non-blocking `poll` loop over the tap, the socket
//! and the clients, so a slow terminal never stalls the tap. The commands cover IPv4 (`ip`, `dhcp`, `ping`, `trace`, `arp`, settings,
//! `save`/`load`); IPv6 settings are recognised and answered with a clear "not supported by this agent yet".
//!
//! **Lifecycle.** `vpc_apply` keeps the settings in `<node>/vpc.json` and makes the tap; `vpc_power on` starts a thread for the node and
//! binds the serial socket, `vpc_power off`/`shutdown` stops it and removes the socket, `vpc_power reboot` restarts it, and `vpc_delete`
//! stops it and removes its folder and tap. One thread runs for each `(lab, node)`, kept in the map below, and an apply that finds the
//! same settings while it runs changes nothing.
//!
//! **Limitation (first version).** The process is a thread of the agent, not a separate program, so a restart of the agent ends every
//! virtual PC. The settings and the tap stay (the tap is persistent), so `vpc_list` still shows the node, with `state` "stopped"; the site
//! powers it on again. IPv6 packet handling is not implemented: the `ipv6` commands say so instead of pretending.

use crate::net::port_dev;
use crate::vm::{mac_for, valid_name, Paths};
use crate::workloads::run_program;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;

use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

const COMMAND_LIMIT: Duration = Duration::from_secs(30);
/// How long the loop waits for the tap or a terminal before it looks at the stop flag and the shell's timers again.
const POLL_MS: libc::c_int = 200;
/// The same wait while a command (ping, trace, DHCP, DNS) is running.
const BUSY_MS: libc::c_int = 50;
/// The largest Ethernet frame a tap can give (IPv4's maximum packet plus the header and the VLAN tag).
const FRAME_MAX: usize = 65_535;
/// How many terminal clients one virtual PC serves at once.
const MAX_CLIENTS: usize = 64;
/// How much output may wait for one client before it is taken for dead.
const CLIENT_BACKLOG: usize = 1024 * 1024;
/// How many ARP entries are kept (the oldest goes when the table is full).
const ARP_MAX: usize = 256;
/// How long an ARP entry is used for a send without asking again.
const ARP_TTL: Duration = Duration::from_secs(120);

const PING_INTERVAL: Duration = Duration::from_secs(1);
const PING_TIMEOUT: Duration = Duration::from_secs(1);
const ARP_TIMEOUT: Duration = Duration::from_secs(1);
const TRACE_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const DHCP_TIMEOUT: Duration = Duration::from_secs(1);
const DHCP_TRIES: u32 = 4;
const PING_PAYLOAD: usize = 56;
const TRACE_PAYLOAD: usize = 32;
const MAX_HOPS: u8 = 30;

pub const ARP_ETHERTYPE: u16 = 0x0806;
pub const IPV4_ETHERTYPE: u16 = 0x0800;
/// The 802.1Q tag's EtherType; a tagged frame carries it where an untagged frame has its own EtherType.
pub const VLAN_TPID: u16 = 0x8100;
/// The tag's usable VLAN id (0 is a priority tag, 4095 is reserved).
pub const VLAN_MIN: u16 = 1;
pub const VLAN_MAX: u16 = 4094;

/// What a virtual PC is: one port, one address, an optional tag, an optional DNS server and a hostname.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Config {
    pub lab: String,
    pub node: String,
    pub ip: Ipv4Addr,
    /// The prefix length, 0 to 32.
    pub prefix: u8,
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    /// The 802.1Q VLAN id, when the port is tagged.
    #[serde(default)]
    pub vlan: Option<u16>,
    /// The DNS server a name lookup asks (set by `ip dns` or DHCP).
    #[serde(default)]
    pub dns: Option<Ipv4Addr>,
    /// The name in the prompt; the node name when it is not set.
    #[serde(default)]
    pub hostname: Option<String>,
    pub mac: String,
}

impl Config {
    /// The settings as the site and `vpc_list` see them. The `vpc` object is what the side panel syncs back after a CLI change; the
    /// top-level fields stay for older callers.
    fn answer(&self, state: &str, changed: bool) -> Value {
        json!({
            "lab": self.lab,
            "node": self.node,
            "changed": changed,
            "state": state,
            "port": port_dev(&self.lab, &self.node, 0),
            "ip": self.ip,
            "prefix": self.prefix,
            "gateway": self.gateway,
            "vlan": self.vlan,
            "dns": self.dns,
            "hostname": self.hostname,
            "mac": self.mac,
            "vpc": {
                "ip": self.ip,
                "prefix": self.prefix,
                "gateway": self.gateway,
                "vlan": self.vlan,
                "dns": self.dns,
                "hostname": self.hostname,
            },
        })
    }

    /// Checks settings read back from `vpc.json` (the request path has its own checks in `parse_spec`).
    fn validate(&self) -> Result<(), String> {
        if !valid_name(&self.lab) || !valid_name(&self.node) {
            return Err("a lab or node name is not allowed".into());
        }
        check_host(&self.ip, "the address")?;
        if self.prefix > 32 {
            return Err("the prefix must be 0 to 32".into());
        }
        if let Some(gateway) = self.gateway {
            check_host(&gateway, "the gateway")?;
            if gateway == self.ip {
                return Err("the gateway cannot be the virtual PC's own address".into());
            }
        }
        if let Some(dns) = self.dns {
            check_host(&dns, "the DNS server")?;
        }
        if let Some(hostname) = &self.hostname {
            parse_hostname(hostname)?;
        }
        if let Some(vlan) = self.vlan {
            if !(VLAN_MIN..=VLAN_MAX).contains(&vlan) {
                return Err(format!(
                    "the VLAN must be {VLAN_MIN} to {VLAN_MAX}, or left out"
                ));
            }
        }
        parse_mac(&self.mac)?;
        Ok(())
    }
}

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is missing"))
}

/// An address a virtual PC may have: not the unspecified, multicast or broadcast address.
fn check_host(ip: &Ipv4Addr, what: &str) -> Result<(), String> {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(format!("{what} is not a usable host address"));
    }
    Ok(())
}

/// A prompt name: one DNS-style label (letters, digits, `-`, `.` and `_`), up to 63 characters.
fn parse_hostname(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("the hostname cannot be empty".into());
    }
    if name.len() > 63 {
        return Err("the hostname must be 63 characters or fewer".into());
    }
    if name.starts_with('-') || name.ends_with('-') || name.starts_with('.') || name.ends_with('.')
    {
        return Err("the hostname cannot start or end with a dash or a dot".into());
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return Err("the hostname may use letters, digits, dots, dashes and underscores".into());
    }
    Ok(name.to_string())
}

/// The prefix a netmask stands for, when its bits are ones and then zeros (`255.255.255.0` is 24).
fn mask_prefix(bits: u32) -> Option<u8> {
    let ones = bits.count_ones();
    let contiguous = if ones == 0 {
        bits == 0
    } else {
        bits == u32::MAX << (32 - ones)
    };
    contiguous.then_some(ones as u8)
}

/// The netmask of a prefix length.
fn mask_for(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

/// Whether `ip` is in the subnet `addr/prefix`.
fn in_subnet(ip: Ipv4Addr, addr: Ipv4Addr, prefix: u8) -> bool {
    let mask = mask_for(prefix);
    u32::from(ip) & mask == u32::from(addr) & mask
}

fn prefix_from_mask(mask: Ipv4Addr) -> Option<u8> {
    mask_prefix(u32::from(mask))
}

/// A prefix length, as a number (`24`) or as a netmask (`255.255.255.0`).
fn parse_prefix(value: &Value) -> Result<u8, String> {
    if let Some(n) = value.as_u64() {
        return u8::try_from(n)
            .ok()
            .filter(|n| *n <= 32)
            .ok_or_else(|| "the prefix must be 0 to 32".to_string());
    }
    if let Some(s) = value.as_str() {
        let s = s.trim();
        if let Ok(n) = s.parse::<u8>() {
            if n <= 32 {
                return Ok(n);
            }
            return Err("the prefix must be 0 to 32".into());
        }
        if let Ok(mask) = s.parse::<Ipv4Addr>() {
            if let Some(prefix) = prefix_from_mask(mask) {
                return Ok(prefix);
            }
            return Err("the mask must be ones and then zeros, such as 255.255.255.0".into());
        }
    }
    Err("the prefix must be 0 to 32, or a netmask such as 255.255.255.0".into())
}

fn prefix_from_text(text: &str) -> Result<u8, String> {
    parse_prefix(&Value::String(text.to_string()))
}

fn parse_vlan(value: Option<&Value>) -> Result<Option<u16>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let n = value
                .as_u64()
                .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
                .ok_or_else(|| "the VLAN must be a number".to_string())?;
            let n = u16::try_from(n)
                .map_err(|_| format!("the VLAN must be {VLAN_MIN} to {VLAN_MAX}"))?;
            if !(VLAN_MIN..=VLAN_MAX).contains(&n) {
                return Err(format!(
                    "the VLAN must be {VLAN_MIN} to {VLAN_MAX}, or left out"
                ));
            }
            Ok(Some(n))
        }
    }
}

/// Six colon-separated hexadecimal octets. A MAC with the multicast bit set (which includes the broadcast address) cannot be a port's.
pub fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = text.split(':').collect();
    let well_formed = parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    if !well_formed {
        return Err("the MAC must look like 52:54:00:12:34:56".into());
    }
    let mut out = [0u8; 6];
    for (slot, part) in out.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16)
            .map_err(|_| "the MAC must look like 52:54:00:12:34:56".to_string())?;
    }
    if out.iter().all(|b| *b == 0) {
        return Err("the MAC cannot be all zeros".into());
    }
    if out[0] & 1 != 0 {
        return Err("the MAC cannot be a multicast or broadcast address".into());
    }
    Ok(out)
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The request parameters as settings, checked: `vpc_apply { lab, node, ip, prefix, gateway?, vlan?, mac?, dns?, hostname? }`.
pub fn parse_spec(params: &Value) -> Result<Config, String> {
    let lab = text(params, "lab")?;
    let node = text(params, "node")?;
    if !valid_name(lab) || !valid_name(node) {
        return Err("a lab or node name is not allowed".into());
    }
    let ip: Ipv4Addr = text(params, "ip")?
        .trim()
        .parse()
        .map_err(|_| "the address must be an IPv4 address, such as 10.0.0.2".to_string())?;
    check_host(&ip, "the address")?;
    let prefix = parse_prefix(params.get("prefix").ok_or("prefix is missing")?)?;
    let gateway = match params.get("gateway") {
        None | Some(Value::Null) => None,
        Some(_) => {
            let gateway: Ipv4Addr = text(params, "gateway")?
                .trim()
                .parse()
                .map_err(|_| "the gateway must be an IPv4 address".to_string())?;
            check_host(&gateway, "the gateway")?;
            if gateway == ip {
                return Err("the gateway cannot be the virtual PC's own address".into());
            }
            Some(gateway)
        }
    };
    let dns = match params.get("dns") {
        None | Some(Value::Null) => None,
        Some(_) => {
            let dns: Ipv4Addr = text(params, "dns")?
                .trim()
                .parse()
                .map_err(|_| "the DNS server must be an IPv4 address".to_string())?;
            check_host(&dns, "the DNS server")?;
            Some(dns)
        }
    };
    let hostname = match params.get("hostname") {
        None | Some(Value::Null) => None,
        Some(_) => Some(parse_hostname(text(params, "hostname")?)?),
    };
    let vlan = parse_vlan(params.get("vlan"))?;
    let mac = match params.get("mac") {
        None | Some(Value::Null) => {
            format_mac(parse_mac(&mac_for(lab, node, 0)).unwrap_or([0x52, 0x54, 0, 0, 0, 1]))
        }
        Some(_) => {
            let mac = parse_mac(text(params, "mac")?.trim())?;
            format_mac(mac)
        }
    };
    let config = Config {
        lab: lab.to_string(),
        node: node.to_string(),
        ip,
        prefix,
        gateway,
        vlan,
        dns,
        hostname,
        mac,
    };
    config.validate()?;
    Ok(config)
}

// ---- Ethernet, VLAN, ARP, ICMP, UDP, DNS and DHCP (pure functions, so they are tested without a tap) ----

/// A frame read from the tap, with its 802.1Q tag taken off and set aside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub vlan: Option<u16>,
    pub ethertype: u16,
    pub payload: &'a [u8],
}

/// A frame with an optional 802.1Q tag. With `vlan` the tag goes between the addresses and the EtherType.
pub fn build_frame(
    dst: [u8; 6],
    src: [u8; 6],
    ethertype: u16,
    payload: &[u8],
    vlan: Option<u16>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 18);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    if let Some(id) = vlan {
        out.extend_from_slice(&VLAN_TPID.to_be_bytes());
        // priority and drop-eligible bits stay zero; only the VLAN id is used
        out.extend_from_slice(&(id & 0x0fff).to_be_bytes());
    }
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn parse_frame(bytes: &[u8]) -> Option<Frame<'_>> {
    if bytes.len() < 14 {
        return None;
    }
    let mut dst = [0u8; 6];
    let mut src = [0u8; 6];
    dst.copy_from_slice(&bytes[0..6]);
    src.copy_from_slice(&bytes[6..12]);
    let mut ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
    let mut vlan = None;
    let mut offset = 14;
    if ethertype == VLAN_TPID {
        if bytes.len() < 18 {
            return None;
        }
        let tci = u16::from_be_bytes([bytes[14], bytes[15]]);
        vlan = Some(tci & 0x0fff);
        ethertype = u16::from_be_bytes([bytes[16], bytes[17]]);
        offset = 18;
    }
    Some(Frame {
        dst,
        src,
        vlan,
        ethertype,
        payload: &bytes[offset..],
    })
}

/// A port takes untagged frames when it has no tag, and only frames with its own tag when it has one.
pub fn accepts_vlan(configured: Option<u16>, frame: Option<u16>) -> bool {
    configured == frame
}

/// The one's complement checksum RFC 1071 gives: a correct header (checksum included) sums to zero.
pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in bytes.chunks(2) {
        let word = match pair {
            [a, b] => u16::from_be_bytes([*a, *b]),
            [a] => u16::from(*a) << 8,
            _ => 0,
        };
        sum += u32::from(word);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The fields of an ARP packet for IPv4 over Ethernet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

pub fn parse_arp(payload: &[u8]) -> Option<ArpPacket> {
    if payload.len() < 28 {
        return None;
    }
    let hardware = u16::from_be_bytes([payload[0], payload[1]]);
    let protocol = u16::from_be_bytes([payload[2], payload[3]]);
    if hardware != 1 || protocol != IPV4_ETHERTYPE || payload[4] != 6 || payload[5] != 4 {
        return None;
    }
    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&payload[8..14]);
    let mut target_mac = [0u8; 6];
    target_mac.copy_from_slice(&payload[18..24]);
    Some(ArpPacket {
        operation: u16::from_be_bytes([payload[6], payload[7]]),
        sender_mac,
        sender_ip: Ipv4Addr::new(payload[14], payload[15], payload[16], payload[17]),
        target_mac,
        target_ip: Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]),
    })
}

fn arp_packet(
    config: &Config,
    operation: u16,
    target_mac: [u8; 6],
    target_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut arp = vec![0u8; 28];
    arp[0..2].copy_from_slice(&1u16.to_be_bytes());
    arp[2..4].copy_from_slice(&IPV4_ETHERTYPE.to_be_bytes());
    arp[4] = 6;
    arp[5] = 4;
    arp[6..8].copy_from_slice(&operation.to_be_bytes());
    arp[8..14].copy_from_slice(&config.mac_bytes());
    arp[14..18].copy_from_slice(&config.ip.octets());
    arp[18..24].copy_from_slice(&target_mac);
    arp[24..28].copy_from_slice(&target_ip.octets());
    arp
}

/// A broadcast ARP request for `target`.
fn arp_request_frame(config: &Config, target: Ipv4Addr) -> Vec<u8> {
    build_frame(
        [0xff; 6],
        config.mac_bytes(),
        ARP_ETHERTYPE,
        &arp_packet(config, 1, [0u8; 6], target),
        config.vlan,
    )
}

/// An ARP request for this virtual PC's address becomes a reply to the requester.
pub fn arp_reply(config: &Config, frame: &Frame<'_>) -> Option<Vec<u8>> {
    if frame.ethertype != ARP_ETHERTYPE || !accepts_vlan(config.vlan, frame.vlan) {
        return None;
    }
    let arp = parse_arp(frame.payload)?;
    if arp.operation != 1 || arp.target_ip != config.ip {
        return None;
    }
    Some(build_frame(
        arp.sender_mac,
        config.mac_bytes(),
        ARP_ETHERTYPE,
        &arp_packet(config, 2, arp.sender_mac, arp.sender_ip),
        config.vlan,
    ))
}

/// An IPv4 packet's fields that this module needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Packet<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    pub ttl: u8,
    pub payload: &'a [u8],
}

pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4Packet<'_>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total < ihl {
        return None;
    }
    // an ICMP error carries only the first eight bytes of the packet it quotes, so a capture may be shorter than the header says
    let end = total.min(packet.len());
    Some(Ipv4Packet {
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        protocol: packet[9],
        ttl: packet[8],
        payload: &packet[ihl..end],
    })
}

/// Builds an IPv4 packet with a zero identification and no fragment flags.
fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8; 20];
    header[0] = 0x45;
    header[1] = 0;
    let length = u16::try_from(20 + payload.len()).unwrap_or(u16::MAX);
    header[2..4].copy_from_slice(&length.to_be_bytes());
    header[8] = ttl;
    header[9] = protocol;
    header[12..16].copy_from_slice(&src.octets());
    header[16..20].copy_from_slice(&dst.octets());
    let sum = checksum(&header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    header.extend_from_slice(payload);
    header
}

/// An ICMP message: type, code and what follows the first four bytes.
pub fn parse_icmp(payload: &[u8]) -> Option<(u8, u8, &[u8])> {
    if payload.len() < 8 {
        return None;
    }
    Some((payload[0], payload[1], &payload[4..]))
}

/// Builds an ICMP echo request frame with `size` bytes of payload.
fn echo_request_frame(
    config: &Config,
    dst_mac: [u8; 6],
    dst: Ipv4Addr,
    ttl: u8,
    id: u16,
    seq: u16,
    size: usize,
) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + size);
    icmp.extend_from_slice(&[8, 0, 0, 0]);
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend((0..size).map(|i| i as u8));
    let sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let packet = ipv4_packet(config.ip, dst, 1, ttl, &icmp);
    build_frame(
        dst_mac,
        config.mac_bytes(),
        IPV4_ETHERTYPE,
        &packet,
        config.vlan,
    )
}

/// An IPv4 ICMP echo request for this virtual PC becomes an echo reply: the payload comes back, the checksum is made again.
pub fn icmp_echo_reply(config: &Config, frame: &Frame<'_>) -> Option<Vec<u8>> {
    if frame.ethertype != IPV4_ETHERTYPE || !accepts_vlan(config.vlan, frame.vlan) {
        return None;
    }
    let packet = frame.payload;
    if packet.len() < 20 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if packet[0] >> 4 != 4 || ihl < 20 || packet.len() < ihl + 8 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total < ihl + 8 || total > packet.len() {
        return None;
    }
    if packet[9] != 1 {
        return None;
    }
    // a fragment is not an echo request of its own (MF set or a non-zero offset)
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if destination != config.ip {
        return None;
    }
    let mut request = packet[ihl..total].to_vec();
    if request[0] != 8 || request[1] != 0 {
        return None;
    }
    request[0] = 0;
    request[2] = 0;
    request[3] = 0;
    let icmp_sum = checksum(&request);
    request[2..4].copy_from_slice(&icmp_sum.to_be_bytes());

    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let mut header = vec![0u8; 20];
    header[0] = 0x45;
    header[1] = packet[1];
    let length = u16::try_from(20 + request.len()).ok()?;
    header[2..4].copy_from_slice(&length.to_be_bytes());
    header[4..6].copy_from_slice(&packet[4..6]);
    header[8] = 64;
    header[9] = 1;
    header[12..16].copy_from_slice(&config.ip.octets());
    header[16..20].copy_from_slice(&source.octets());
    let ip_sum = checksum(&header);
    header[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    header.extend_from_slice(&request);
    Some(build_frame(
        frame.src,
        config.mac_bytes(),
        IPV4_ETHERTYPE,
        &header,
        config.vlan,
    ))
}

/// A UDP datagram's ports and payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpPacket<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub fn parse_udp(packet: &[u8]) -> Option<UdpPacket<'_>> {
    if packet.len() < 8 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if length < 8 || length > packet.len() {
        return None;
    }
    Some(UdpPacket {
        src_port: u16::from_be_bytes([packet[0], packet[1]]),
        dst_port: u16::from_be_bytes([packet[2], packet[3]]),
        payload: &packet[8..length],
    })
}

/// Builds an Ethernet frame carrying a UDP datagram (the checksum is left zero, which IPv4 allows).
fn udp_frame(
    config: &Config,
    dst_mac: [u8; 6],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut udp = vec![0u8; 8];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    let length = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    udp[4..6].copy_from_slice(&length.to_be_bytes());
    udp.extend_from_slice(payload);
    let packet = ipv4_packet(src, dst, 17, 64, &udp);
    build_frame(
        dst_mac,
        config.mac_bytes(),
        IPV4_ETHERTYPE,
        &packet,
        config.vlan,
    )
}

/// A DNS question for an A record.
pub fn dns_query(name: &str, id: u16) -> Option<Vec<u8>> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut query = vec![0u8; 12];
    query[0..2].copy_from_slice(&id.to_be_bytes());
    query[2] = 0x01; // recursion desired
    query[5] = 1; // one question
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&1u16.to_be_bytes()); // A
    query.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(query)
}

fn skip_dns_name(data: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *data.get(offset)? as usize;
        if length == 0 {
            return Some(offset + 1);
        }
        if length & 0xc0 == 0xc0 {
            return Some(offset + 2);
        }
        offset += 1 + length;
        if offset > data.len() {
            return None;
        }
    }
}

/// The A records in a DNS response.
pub fn parse_dns_a(data: &[u8]) -> Option<Vec<Ipv4Addr>> {
    if data.len() < 12 {
        return None;
    }
    let questions = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let answers = usize::from(u16::from_be_bytes([data[6], data[7]]));
    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_dns_name(data, offset)?;
        offset += 4;
        if offset > data.len() {
            return None;
        }
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        offset = skip_dns_name(data, offset)?;
        if offset + 10 > data.len() {
            return None;
        }
        let kind = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let class = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        let length = usize::from(u16::from_be_bytes([data[offset + 8], data[offset + 9]]));
        offset += 10;
        if offset + length > data.len() {
            return None;
        }
        if kind == 1 && class == 1 && length == 4 {
            out.push(Ipv4Addr::new(
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ));
        }
        offset += length;
    }
    Some(out)
}

/// The DHCP options this module uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhcpOptions {
    pub message_type: Option<u8>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub requested: Option<Ipv4Addr>,
}

fn option_ip(value: &[u8]) -> Option<Ipv4Addr> {
    (value.len() >= 4).then(|| Ipv4Addr::new(value[0], value[1], value[2], value[3]))
}

pub fn parse_dhcp_options(data: &[u8]) -> DhcpOptions {
    let mut out = DhcpOptions::default();
    let mut at = 0;
    while at < data.len() {
        let code = data[at];
        at += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            break;
        }
        let Some(&length) = data.get(at) else { break };
        at += 1;
        let length = usize::from(length);
        let Some(value) = data.get(at..at + length) else {
            break;
        };
        at += length;
        match code {
            1 => out.subnet_mask = option_ip(value),
            3 => out.router = option_ip(value),
            6 => out.dns = option_ip(value),
            50 => out.requested = option_ip(value),
            53 => out.message_type = value.first().copied(),
            54 => out.server_id = option_ip(value),
            _ => {}
        }
    }
    out
}

/// A DHCP message (BOOTP with the usual magic cookie).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpMessage {
    pub xid: u32,
    pub yiaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub options: DhcpOptions,
}

pub fn parse_dhcp(payload: &[u8]) -> Option<DhcpMessage> {
    if payload.len() < 240 || payload[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&payload[28..34]);
    Some(DhcpMessage {
        xid: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        yiaddr: Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]),
        chaddr,
        options: parse_dhcp_options(&payload[240..]),
    })
}

/// A BOOTP/DHCP payload asking for a lease.
fn dhcp_payload(
    config: &Config,
    xid: u32,
    message_type: u8,
    requested: Option<Ipv4Addr>,
    server: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut payload = vec![0u8; 240];
    payload[0] = 1; // boot request
    payload[1] = 1; // Ethernet
    payload[2] = 6; // MAC length
    payload[4..8].copy_from_slice(&xid.to_be_bytes());
    payload[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast reply
    payload[28..34].copy_from_slice(&config.mac_bytes());
    payload[236..240].copy_from_slice(&[99, 130, 83, 99]);
    let mut options = vec![53, 1, message_type, 55, 3, 1, 3, 6];
    if let Some(hostname) = &config.hostname {
        if hostname.len() <= 63 {
            options.push(12);
            options.push(hostname.len() as u8);
            options.extend_from_slice(hostname.as_bytes());
        }
    }
    if let Some(requested) = requested {
        options.extend_from_slice(&[50, 4]);
        options.extend_from_slice(&requested.octets());
    }
    if let Some(server) = server {
        options.extend_from_slice(&[54, 4]);
        options.extend_from_slice(&server.octets());
    }
    options.push(255);
    payload.extend_from_slice(&options);
    payload
}

fn dhcp_frame(
    config: &Config,
    xid: u32,
    message_type: u8,
    requested: Option<Ipv4Addr>,
    server: Option<Ipv4Addr>,
) -> Vec<u8> {
    let payload = dhcp_payload(config, xid, message_type, requested, server);
    udp_frame(
        config,
        [0xff; 6],
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        68,
        67,
        &payload,
    )
}

impl Config {
    fn mac_bytes(&self) -> [u8; 6] {
        // validated in parse_spec/validate, so this cannot fail in practice
        parse_mac(&self.mac).unwrap_or([0x52, 0x54, 0, 0, 0, 1])
    }

    fn hostname(&self) -> String {
        self.hostname.clone().unwrap_or_else(|| self.node.clone())
    }
}

// ---- the tap ----

/// `struct ifreq` from `<net/if.h>`: 16 bytes of name and the union that follows. The union is spelled out because libc's Linux build
/// does not export the struct; the size matters, since the kernel copies a whole `ifreq` for `TUNSETIFF`.
#[repr(C)]
#[derive(Clone, Copy)]
struct IfMap {
    mem_start: libc::c_ulong,
    mem_end: libc::c_ulong,
    base_addr: libc::c_ushort,
    irq: u8,
    dma: u8,
    port: u8,
}

#[repr(C)]
union Ifru {
    flags: libc::c_short,
    addr: libc::sockaddr,
    map: IfMap,
}

#[repr(C)]
struct IfReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    ifru: Ifru,
}

fn last_error(what: &str) -> String {
    format!("{what}: {}", io::Error::last_os_error())
}

/// Opens `/dev/net/tun` and attaches it to the tap `name`, making the tap when it does not exist. `persist` keeps the tap after this
/// handle is closed, which is what `vpc_apply` needs (the process attaches to it later, when the node is powered on).
fn open_tap(name: &str, persist: bool) -> Result<fs::File, String> {
    if name.len() >= libc::IFNAMSIZ {
        return Err("the tap name is too long".into());
    }
    // SAFETY: a NUL-terminated path with no interior NUL; nothing is retained from the pointer.
    let path = std::ffi::CString::new("/dev/net/tun").map_err(|e| e.to_string())?;
    // SAFETY: open takes a valid C string and plain flags; the returned descriptor is checked before use.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(last_error("could not open /dev/net/tun"));
    }
    if let Err(why) = attach_tap(fd, name, persist) {
        // SAFETY: the descriptor is ours and not used after this point.
        unsafe {
            libc::close(fd);
        }
        return Err(why);
    }
    // SAFETY: the descriptor is valid and owned by the File from here on.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

fn attach_tap(fd: libc::c_int, name: &str, persist: bool) -> Result<(), String> {
    // SAFETY: ifreq is plain data and zero is a valid value for it.
    let mut request: IfReq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    // writing a union field is safe; only reading one is unsafe
    request.ifru.flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: TUNSETIFF reads one ifreq from the pointer, which is valid for the call; the descriptor is open.
    if unsafe { libc::ioctl(fd, libc::TUNSETIFF, &request) } < 0 {
        return Err(last_error("could not attach the tap"));
    }
    if persist {
        let one: libc::c_int = 1;
        // SAFETY: TUNSETPERSIST reads one int from the pointer, valid for the call.
        if unsafe { libc::ioctl(fd, libc::TUNSETPERSIST, &one) } < 0 {
            return Err(last_error("could not keep the tap after it is closed"));
        }
    }
    Ok(())
}

/// Makes the tap (or attaches to the one already there) and brings the link up.
fn ensure_tap(name: &str) -> Result<(), String> {
    let tap = open_tap(name, true)?;
    drop(tap);
    run_program("ip", &["link", "set", "dev", name, "up"], COMMAND_LIMIT)
        .map(|_| ())
        .map_err(|e| format!("could not bring {name} up: {e}"))
}

/// Writes one frame to the non-blocking tap. A frame the tap cannot take now is dropped rather than stalling the loop.
fn write_tap(tap: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
    let mut left = bytes;
    while !left.is_empty() {
        match tap.write(left) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "the tap took no frame",
                ))
            }
            Ok(n) => left = &left[n..],
            Err(why) if why.kind() == io::ErrorKind::Interrupted => continue,
            Err(why) => return Err(why),
        }
    }
    Ok(())
}

// ---- settings files ----

/// Writes `vpc.json` and the marker the wiring reads, atomically.
fn save_config(dir: &Path, config: &Config) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
    let tmp = dir.join("vpc.json.new");
    fs::write(&tmp, text).map_err(|e| e.to_string())?;
    fs::rename(&tmp, dir.join("vpc.json")).map_err(|e| e.to_string())?;
    let marker = json!({
        "kind": "vpc",
        "lab": config.lab,
        "node": config.node,
        "nics": {"count": 1, "mode": "ports_at_boot", "model": "tap"},
    });
    fs::write(dir.join("node.json"), marker.to_string()).map_err(|e| e.to_string())
}

/// A settings file name must be one plain name inside the node's folder.
fn check_file_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 200
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err("the file must be a plain name inside the node folder".into());
    }
    Ok(())
}

// ---- the shell ----

/// The counters `show stats` prints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx: u64,
    pub tx: u64,
    pub arp: u64,
    pub icmp: u64,
    pub dropped: u64,
}

/// One learned address in the ARP cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub at: Instant,
}

/// The format of a ping summary: packets sent and received, loss, and the round-trip times when there are any.
pub fn ping_summary(sent: u32, received: u32, rtts: &[f64]) -> String {
    let loss = if sent == 0 {
        0
    } else {
        ((sent.saturating_sub(received)) as f64 * 100.0 / sent as f64).round() as u32
    };
    let mut out =
        format!("{sent} packets transmitted, {received} packets received, {loss}% packet loss");
    if let (Some(min), Some(max)) = (
        rtts.iter().copied().reduce(f64::min),
        rtts.iter().copied().reduce(f64::max),
    ) {
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        out.push_str(&format!(
            "\r\nrtt min/avg/max = {min:.1}/{avg:.1}/{max:.1} ms"
        ));
    }
    out
}

fn format_option(ip: Option<Ipv4Addr>) -> String {
    ip.map_or_else(|| "none".to_string(), |ip| ip.to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Escape {
    None,
    Started,
    Csi,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PingState {
    Arp {
        asked: bool,
        until: Instant,
    },
    Wait {
        seq: u16,
        sent_at: Instant,
        until: Instant,
    },
    Gap {
        until: Instant,
    },
}

struct PingJob {
    target: Ipv4Addr,
    next_hop: Ipv4Addr,
    count: u32,
    sent: u32,
    received: u32,
    seq: u16,
    id: u16,
    rtts: Vec<f64>,
    state: PingState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TraceState {
    Arp {
        asked: bool,
        until: Instant,
    },
    Wait {
        ttl: u8,
        sent_at: Instant,
        until: Instant,
    },
    Gap {
        until: Instant,
    },
}

struct TraceJob {
    target: Ipv4Addr,
    next_hop: Ipv4Addr,
    id: u16,
    ttl: u8,
    state: TraceState,
    done: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LookupAfter {
    Ping { count: u32 },
    Trace,
}

/// What starts once a name has been resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Follow {
    Ping { target: Ipv4Addr, count: u32 },
    Trace { target: Ipv4Addr },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LookupState {
    Arp { asked: bool, until: Instant },
    Wait { until: Instant },
}

struct LookupJob {
    name: String,
    dns: Ipv4Addr,
    next_hop: Ipv4Addr,
    id: u16,
    port: u16,
    after: LookupAfter,
    tries: u32,
    state: LookupState,
    done: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Offer {
    ip: Ipv4Addr,
    server: Option<Ipv4Addr>,
    mask: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    dns: Option<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DhcpState {
    Discover { until: Instant },
    Request { until: Instant },
}

struct DhcpJob {
    xid: u32,
    state: DhcpState,
    tries: u32,
    done: bool,
}

enum Job {
    Ping(PingJob),
    Trace(TraceJob),
    Lookup(LookupJob),
    Dhcp(DhcpJob),
}

/// One shared virtual PC session: the settings, the line editor, the ARP cache, the counters and at most one network command.
struct Shell {
    config: Config,
    dir: PathBuf,
    output: Vec<u8>,
    outbox: Vec<Vec<u8>>,
    line: String,
    history: Vec<String>,
    history_at: Option<usize>,
    saved_line: String,
    escape: Escape,
    last_cr: bool,
    current: u64,
    close_client: Option<u64>,
    arp: Vec<ArpEntry>,
    stats: Stats,
    ident: u16,
    job: Option<Job>,
    next: Option<Follow>,
    pending_offer: Option<Offer>,
}

impl Shell {
    fn new(config: Config, dir: PathBuf) -> Self {
        Self {
            config,
            dir,
            output: Vec::new(),
            outbox: Vec::new(),
            line: String::new(),
            history: Vec::new(),
            history_at: None,
            saved_line: String::new(),
            escape: Escape::None,
            last_cr: false,
            current: 0,
            close_client: None,
            arp: Vec::new(),
            stats: Stats::default(),
            ident: std::process::id() as u16,
            job: None,
            next: None,
            pending_offer: None,
        }
    }

    fn prompt_text(&self) -> String {
        format!("{}> ", self.config.hostname())
    }

    fn line(&mut self, text: &str) {
        self.output.extend_from_slice(text.as_bytes());
        self.output.extend_from_slice(b"\r\n");
    }

    fn prompt(&mut self) {
        let prompt = self.prompt_text();
        self.output.extend_from_slice(prompt.as_bytes());
    }

    fn redraw(&mut self) {
        let text = self.prompt_text() + &self.line;
        self.output.extend_from_slice(b"\r\x1b[2K");
        self.output.extend_from_slice(text.as_bytes());
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    pub fn take_packets(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbox)
    }

    /// What a viewer that joins now sees: the prompt and the line being typed.
    pub fn intro(&self) -> Vec<u8> {
        format!("{}{}", self.prompt_text(), self.line).into_bytes()
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn take_close(&mut self) -> Option<u64> {
        self.close_client.take()
    }

    /// Feeds bytes a viewer typed. The session is shared, so the echo is part of the output every viewer gets.
    pub fn input(&mut self, client: u64, bytes: &[u8], now: Instant) {
        self.current = client;
        for &byte in bytes {
            if self.close_client.is_some() {
                break;
            }
            if self.job.is_some() {
                if byte == 0x03 {
                    self.cancel_job();
                }
                continue;
            }
            self.key(byte, now);
        }
    }

    fn key(&mut self, byte: u8, now: Instant) {
        match self.escape {
            Escape::Started => {
                if byte == b'[' || byte == b'O' {
                    self.escape = Escape::Csi;
                } else {
                    self.escape = Escape::None;
                }
                return;
            }
            Escape::Csi => {
                if (0x40..=0x7e).contains(&byte) {
                    match byte {
                        b'A' => self.history_previous(),
                        b'B' => self.history_next(),
                        _ => {}
                    }
                    self.escape = Escape::None;
                }
                return;
            }
            Escape::None => {}
        }
        if byte == 0x1b {
            self.escape = Escape::Started;
            self.last_cr = false;
            return;
        }
        if byte == 0x03 {
            self.output.extend_from_slice(b"^C\r\n");
            self.line.clear();
            self.history_at = None;
            self.prompt();
            return;
        }
        if byte == b'\r' {
            self.last_cr = true;
            self.enter(now);
            return;
        }
        if byte == b'\n' {
            if self.last_cr {
                self.last_cr = false;
                return;
            }
            self.enter(now);
            return;
        }
        self.last_cr = false;
        if byte == 0x08 || byte == 0x7f {
            if self.line.pop().is_some() {
                self.output.extend_from_slice(b"\x08 \x08");
            }
            return;
        }
        if (0x20..=0x7e).contains(&byte) {
            self.line.push(byte as char);
            self.history_at = None;
            self.output.push(byte);
        }
    }

    fn enter(&mut self, now: Instant) {
        self.output.extend_from_slice(b"\r\n");
        let command = self.line.trim().to_string();
        self.line.clear();
        self.history_at = None;
        if !command.is_empty() {
            self.history.push(command.clone());
            self.execute(&command, now);
        }
        if self.close_client.is_none() && self.job.is_none() && self.next.is_none() {
            self.prompt();
        }
    }

    fn history_previous(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let at = match self.history_at {
            Some(at) => at,
            None => {
                self.saved_line = self.line.clone();
                self.history.len()
            }
        };
        if at == 0 {
            return;
        }
        self.history_at = Some(at - 1);
        self.line = self.history[at - 1].clone();
        self.redraw();
    }

    fn history_next(&mut self) {
        let Some(at) = self.history_at else { return };
        if at + 1 < self.history.len() {
            self.history_at = Some(at + 1);
            self.line = self.history[at + 1].clone();
        } else {
            self.history_at = None;
            self.line = self.saved_line.clone();
        }
        self.redraw();
    }

    fn cancel_job(&mut self) {
        self.job = None;
        self.next = None;
        self.output.extend_from_slice(b"^C\r\n");
        self.prompt();
    }

    fn execute(&mut self, command: &str, now: Instant) {
        let tokens: Vec<&str> = command.split_whitespace().collect();
        let Some(&verb) = tokens.first() else {
            return;
        };
        match verb {
            "help" | "?" => self.help(),
            "ip" => self.ip_command(&tokens[1..], now),
            "ipv6" => self.line("IPv6 is not supported by this agent yet."),
            "hostname" => self.hostname_command(tokens.get(1).copied()),
            "show" => self.show(tokens.get(1).copied()),
            "set" => self.show_ip(),
            "arp" => self.show_arp(),
            "clear" => {
                if tokens.get(1) == Some(&"arp") {
                    self.arp.clear();
                    self.line("ARP cache cleared.");
                } else {
                    self.unknown();
                }
            }
            "rarp" => self.line("RARP table is empty."),
            "ping" => self.ping_command(&tokens[1..], now),
            "trace" => self.trace_command(&tokens[1..], now),
            "save" => self.save(tokens.get(1).copied()),
            "load" => self.load(tokens.get(1).copied()),
            "history" => self.show_history(),
            "echo" => {
                let text = tokens[1..].join(" ");
                self.line(&text);
            }
            "version" => self.line(&format!("Nervi VPCS {}", env!("CARGO_PKG_VERSION"))),
            "dhcp" => self.start_dhcp(now),
            "quit" | "exit" => self.close_client = Some(self.current),
            _ => self.unknown(),
        }
    }

    fn unknown(&mut self) {
        self.line("Unknown command. Type help.");
    }

    fn help(&mut self) {
        for line in [
            "Commands:",
            "  ip <address>[/<prefix>] [gateway]   set the address",
            "  ip dhcp | dhcp                      ask for a lease",
            "  ip dns [<server>]                   set or show the DNS server",
            "  ipv6 ...                            not supported by this agent yet",
            "  hostname <name>                     set the prompt name",
            "  show ip | show ipv6 | set           show the settings",
            "  arp | arp -a | show arp             show the ARP cache",
            "  clear arp                           empty the ARP cache",
            "  rarp                                show the RARP table",
            "  show mac | show stats | show        show the interface and counters",
            "  ping <ip|name> [count]              ping, 1 to 100 times",
            "  trace <ip|name>                     trace the route",
            "  save [file] | load [file]           write or read a settings file",
            "  history                             show earlier commands",
            "  echo <text>                         print text",
            "  version                             show the version",
            "  quit | exit                         close this terminal",
        ] {
            self.line(line);
        }
    }

    fn hostname_command(&mut self, name: Option<&str>) {
        let Some(name) = name else {
            let hostname = self.config.hostname();
            self.line(&format!("Hostname {hostname}"));
            return;
        };
        match parse_hostname(name) {
            Ok(name) => {
                self.config.hostname = Some(name.clone());
                if self.persist() {
                    self.line(&format!("Hostname {name}"));
                }
            }
            Err(why) => self.line(&format!("Error: {why}")),
        }
    }

    fn ip_command(&mut self, args: &[&str], now: Instant) {
        match args.first().copied() {
            None => self.show_ip(),
            Some("dhcp") => self.start_dhcp(now),
            Some("dns") => match args.get(1).copied() {
                Some(server) => match server.parse::<Ipv4Addr>() {
                    Ok(server) if check_host(&server, "the DNS server").is_ok() => {
                        self.config.dns = Some(server);
                        if self.persist() {
                            self.line(&format!("DNS {server}"));
                        }
                    }
                    Ok(_) => self.line("Error: the DNS server is not a usable host address."),
                    Err(_) => self.line("Error: the DNS server must be an IPv4 address."),
                },
                None => self.line(&format!("DNS {}", format_option(self.config.dns))),
            },
            Some(address) => self.set_ip(address, args.get(1).copied()),
        }
    }

    fn set_ip(&mut self, address: &str, gateway: Option<&str>) {
        let (host, prefix) = match address.split_once('/') {
            Some((host, prefix)) => (host, Some(prefix)),
            None => (address, None),
        };
        let ip: Ipv4Addr = match host.parse() {
            Ok(ip) => ip,
            Err(_) => {
                self.line("Error: the address must be an IPv4 address, such as 192.168.1.10.");
                return;
            }
        };
        if let Err(why) = check_host(&ip, "the address") {
            self.line(&format!("Error: {why}."));
            return;
        }
        let prefix = match prefix {
            Some(prefix) => match prefix_from_text(prefix) {
                Ok(prefix) => prefix,
                Err(why) => {
                    self.line(&format!("Error: {why}."));
                    return;
                }
            },
            None => self.config.prefix,
        };
        let gateway = match gateway {
            Some(gateway) => match gateway.parse::<Ipv4Addr>() {
                Ok(gateway) if gateway == ip => {
                    self.line("Error: the gateway cannot be the virtual PC's own address.");
                    return;
                }
                Ok(gateway) => match check_host(&gateway, "the gateway") {
                    Ok(()) => Some(gateway),
                    Err(why) => {
                        self.line(&format!("Error: {why}."));
                        return;
                    }
                },
                Err(_) => {
                    self.line("Error: the gateway must be an IPv4 address.");
                    return;
                }
            },
            None => self.config.gateway.filter(|gateway| *gateway != ip),
        };
        self.config.ip = ip;
        self.config.prefix = prefix;
        self.config.gateway = gateway;
        if self.persist() {
            self.line(&format!(
                "IP {ip}/{prefix} gateway {}",
                format_option(gateway)
            ));
        }
    }

    fn persist(&mut self) -> bool {
        match save_config(&self.dir, &self.config) {
            Ok(()) => true,
            Err(why) => {
                self.line(&format!("Error: the settings could not be saved: {why}"));
                false
            }
        }
    }

    fn show(&mut self, what: Option<&str>) {
        match what {
            None => {
                self.show_ip();
                self.line("");
                self.show_stats();
            }
            Some("ip") => self.show_ip(),
            Some("ipv6") => self.line("IPv6 is not supported by this agent yet."),
            Some("arp") => self.show_arp(),
            Some("mac") => self.show_mac(),
            Some("stats") => self.show_stats(),
            _ => self.unknown(),
        }
    }

    fn show_ip(&mut self) {
        let config = self.config.clone();
        self.line(&format!("IP {}/{}", config.ip, config.prefix));
        self.line(&format!("Gateway {}", format_option(config.gateway)));
        self.line(&format!("DNS {}", format_option(config.dns)));
        self.line(&format!("Hostname {}", config.hostname()));
        let vlan = config
            .vlan
            .map_or_else(|| "none".to_string(), |vlan| vlan.to_string());
        self.line(&format!("VLAN {vlan}"));
        self.line(&format!("MAC {}", config.mac));
    }

    fn show_mac(&mut self) {
        let vlan = self
            .config
            .vlan
            .map_or_else(|| "none".to_string(), |vlan| vlan.to_string());
        self.line("Port  MAC                VLAN");
        self.line(&format!("eth0  {}  {vlan}", self.config.mac));
    }

    fn show_arp(&mut self) {
        if self.arp.is_empty() {
            self.line("ARP cache is empty.");
            return;
        }
        let now = Instant::now();
        let mut entries = self.arp.clone();
        entries.sort_by_key(|entry| entry.ip);
        self.line("Address          MAC                Age");
        for entry in entries {
            let age = now.saturating_duration_since(entry.at).as_secs();
            self.line(&format!(
                "{:<16} {:<18} {}s",
                entry.ip.to_string(),
                format_mac(entry.mac),
                age
            ));
        }
    }

    fn show_stats(&mut self) {
        self.line(&format!("RX frames {}", self.stats.rx));
        self.line(&format!("TX frames {}", self.stats.tx));
        self.line(&format!("ARP {}", self.stats.arp));
        self.line(&format!("ICMP {}", self.stats.icmp));
        self.line(&format!("Dropped {}", self.stats.dropped));
    }

    fn show_history(&mut self) {
        let lines: Vec<String> = self
            .history
            .iter()
            .enumerate()
            .map(|(index, command)| format!("{:4}  {command}", index + 1))
            .collect();
        for line in lines {
            self.line(&line);
        }
    }

    fn save(&mut self, name: Option<&str>) {
        let name = name.unwrap_or("vpc.json");
        if let Err(why) = check_file_name(name) {
            self.line(&format!("Error: {why}."));
            return;
        }
        if name == "vpc.json" {
            if self.persist() {
                self.line("Saved vpc.json.");
            }
            return;
        }
        let text = match serde_json::to_string_pretty(&self.config) {
            Ok(text) => text,
            Err(why) => {
                self.line(&format!("Error: {why}"));
                return;
            }
        };
        match fs::create_dir_all(&self.dir).and_then(|()| fs::write(self.dir.join(name), text)) {
            Ok(()) => self.line(&format!("Saved {name}.")),
            Err(why) => self.line(&format!("Error: {why}")),
        }
    }

    fn load(&mut self, name: Option<&str>) {
        let name = name.unwrap_or("vpc.json");
        if let Err(why) = check_file_name(name) {
            self.line(&format!("Error: {why}."));
            return;
        }
        let text = match fs::read_to_string(self.dir.join(name)) {
            Ok(text) => text,
            Err(why) => {
                self.line(&format!("Error: {name} could not be read: {why}"));
                return;
            }
        };
        let loaded: Config = match serde_json::from_str(&text) {
            Ok(config) => config,
            Err(why) => {
                self.line(&format!("Error: {name} is not valid: {why}"));
                return;
            }
        };
        if let Err(why) = loaded.validate() {
            self.line(&format!("Error: {name} is not valid: {why}"));
            return;
        }
        if loaded.lab != self.config.lab
            || loaded.node != self.config.node
            || loaded.mac != self.config.mac
        {
            self.line("Error: the file is for another virtual PC.");
            return;
        }
        self.config = loaded;
        if self.persist() {
            self.line(&format!("Loaded {name}."));
        }
    }

    fn next_ident(&mut self) -> u16 {
        self.ident = self.ident.wrapping_add(1);
        self.ident
    }

    fn next_hop(&self, target: Ipv4Addr) -> Result<Ipv4Addr, String> {
        if in_subnet(target, self.config.ip, self.config.prefix) {
            Ok(target)
        } else if let Some(gateway) = self.config.gateway {
            Ok(gateway)
        } else {
            Err("no route to host: no gateway is set".into())
        }
    }

    fn arp_lookup(&self, ip: Ipv4Addr, now: Instant) -> Option<[u8; 6]> {
        self.arp
            .iter()
            .rev()
            .find(|entry| entry.ip == ip && now.saturating_duration_since(entry.at) < ARP_TTL)
            .map(|entry| entry.mac)
    }

    fn learn_arp(&mut self, ip: Ipv4Addr, mac: [u8; 6], now: Instant) {
        if ip.is_unspecified() || ip.is_multicast() || mac == [0u8; 6] {
            return;
        }
        if let Some(entry) = self.arp.iter_mut().find(|entry| entry.ip == ip) {
            entry.mac = mac;
            entry.at = now;
            return;
        }
        if self.arp.len() >= ARP_MAX {
            if let Some((oldest, _)) = self
                .arp
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.at)
            {
                self.arp.remove(oldest);
            }
        }
        self.arp.push(ArpEntry { ip, mac, at: now });
    }

    fn ping_command(&mut self, args: &[&str], now: Instant) {
        let Some(target) = args.first().copied() else {
            self.line("Usage: ping <ip|hostname> [count]");
            return;
        };
        let count = match args.get(1).copied() {
            None => 5,
            Some(count) => match count.parse::<u32>() {
                Ok(count) if (1..=100).contains(&count) => count,
                _ => {
                    self.line("Error: the count must be a number from 1 to 100.");
                    return;
                }
            },
        };
        self.start_ping_target(target, count, now);
    }

    fn start_ping_target(&mut self, target: &str, count: u32, now: Instant) {
        if let Ok(ip) = target.parse::<Ipv4Addr>() {
            self.begin_ping(ip, count, now);
        } else if target.bytes().any(|b| b.is_ascii_alphabetic())
            && target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            self.begin_lookup(target, LookupAfter::Ping { count }, now);
        } else {
            self.line("Error: that is neither an IPv4 address nor a hostname.");
        }
    }

    fn begin_ping(&mut self, target: Ipv4Addr, count: u32, now: Instant) {
        if target == self.config.ip {
            for seq in 1..=count {
                self.line(&format!(
                    "84 bytes from {target}: icmp_seq={seq} ttl=64 time=0.0 ms"
                ));
            }
            let rtts = vec![0.0; count as usize];
            let summary = ping_summary(count, count, &rtts);
            self.line(&summary);
            return;
        }
        let next_hop = match self.next_hop(target) {
            Ok(next_hop) => next_hop,
            Err(why) => {
                self.line(&format!("Error: {why}."));
                return;
            }
        };
        let id = self.next_ident();
        self.job = Some(Job::Ping(PingJob {
            target,
            next_hop,
            count,
            sent: 0,
            received: 0,
            seq: 1,
            id,
            rtts: Vec::new(),
            state: PingState::Arp {
                asked: false,
                until: now,
            },
        }));
        self.tick(now);
    }

    fn trace_command(&mut self, args: &[&str], now: Instant) {
        let Some(target) = args.first().copied() else {
            self.line("Usage: trace <ip|hostname>");
            return;
        };
        if let Ok(ip) = target.parse::<Ipv4Addr>() {
            self.begin_trace(ip, now);
        } else if target.bytes().any(|b| b.is_ascii_alphabetic())
            && target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            self.begin_lookup(target, LookupAfter::Trace, now);
        } else {
            self.line("Error: that is neither an IPv4 address nor a hostname.");
        }
    }

    fn begin_trace(&mut self, target: Ipv4Addr, now: Instant) {
        if target == self.config.ip {
            self.line(&format!("1  {target}  0.0 ms"));
            return;
        }
        let next_hop = match self.next_hop(target) {
            Ok(next_hop) => next_hop,
            Err(why) => {
                self.line(&format!("Error: {why}."));
                return;
            }
        };
        let id = self.next_ident();
        self.job = Some(Job::Trace(TraceJob {
            target,
            next_hop,
            id,
            ttl: 1,
            state: TraceState::Arp {
                asked: false,
                until: now,
            },
            done: false,
        }));
        self.tick(now);
    }

    fn begin_lookup(&mut self, name: &str, after: LookupAfter, now: Instant) {
        if dns_query(name, 1).is_none() {
            self.line("Error: that is not a valid hostname.");
            return;
        }
        let Some(dns) = self.config.dns else {
            self.line("Error: no DNS server is set (ip dns <server>).");
            return;
        };
        let next_hop = match self.next_hop(dns) {
            Ok(next_hop) => next_hop,
            Err(why) => {
                self.line(&format!("Error: {why}."));
                return;
            }
        };
        let id = self.next_ident();
        let port = 40000 + (id % 20000);
        self.line(&format!("Resolving {name}..."));
        self.job = Some(Job::Lookup(LookupJob {
            name: name.to_string(),
            dns,
            next_hop,
            id,
            port,
            after,
            tries: 0,
            state: LookupState::Arp {
                asked: false,
                until: now,
            },
            done: false,
        }));
        self.tick(now);
    }

    fn start_dhcp(&mut self, now: Instant) {
        self.pending_offer = None;
        let id = u32::from(self.next_ident());
        let xid = id
            .wrapping_mul(2_654_435_761)
            .wrapping_add(now.elapsed().as_secs() as u32);
        self.line("DHCP: discovering...");
        self.outbox
            .push(dhcp_frame(&self.config, xid, 1, None, None));
        self.job = Some(Job::Dhcp(DhcpJob {
            xid,
            state: DhcpState::Discover {
                until: now + DHCP_TIMEOUT,
            },
            tries: 1,
            done: false,
        }));
    }

    fn ping_frame(&mut self, job: &mut PingJob, frame: &Frame<'_>, now: Instant) {
        if frame.ethertype != IPV4_ETHERTYPE || !accepts_vlan(self.config.vlan, frame.vlan) {
            return;
        }
        let Some(packet) = parse_ipv4(frame.payload) else {
            return;
        };
        if packet.protocol != 1 || packet.dst != self.config.ip {
            return;
        }
        let Some((kind, code, rest)) = parse_icmp(packet.payload) else {
            return;
        };
        if kind != 0 || code != 0 || rest.len() < 4 {
            return;
        }
        let id = u16::from_be_bytes([rest[0], rest[1]]);
        let seq = u16::from_be_bytes([rest[2], rest[3]]);
        if id != job.id {
            return;
        }
        let PingState::Wait {
            seq: waiting,
            sent_at,
            ..
        } = job.state
        else {
            return;
        };
        if waiting != seq {
            return;
        }
        let rtt = now.saturating_duration_since(sent_at).as_secs_f64() * 1000.0;
        job.received += 1;
        job.rtts.push(rtt);
        self.line(&format!(
            "{} bytes from {}: icmp_seq={} ttl={} time={:.1} ms",
            20 + packet.payload.len(),
            packet.src,
            seq,
            packet.ttl,
            rtt
        ));
        job.state = PingState::Gap {
            until: now + PING_INTERVAL,
        };
    }

    fn ping_step(&mut self, mut job: PingJob, now: Instant) -> Option<PingJob> {
        loop {
            match job.state {
                PingState::Arp { asked, until } => {
                    if let Some(mac) = self.arp_lookup(job.next_hop, now) {
                        let seq = job.seq;
                        self.outbox.push(echo_request_frame(
                            &self.config,
                            mac,
                            job.target,
                            64,
                            job.id,
                            seq,
                            PING_PAYLOAD,
                        ));
                        job.seq = job.seq.wrapping_add(1);
                        job.sent += 1;
                        job.state = PingState::Wait {
                            seq,
                            sent_at: now,
                            until: now + PING_TIMEOUT,
                        };
                        return Some(job);
                    }
                    if !asked {
                        self.outbox
                            .push(arp_request_frame(&self.config, job.next_hop));
                        job.state = PingState::Arp {
                            asked: true,
                            until: now + ARP_TIMEOUT,
                        };
                        return Some(job);
                    }
                    if now < until {
                        return Some(job);
                    }
                    self.line(&format!("Request timeout for icmp_seq={}", job.seq));
                    job.seq = job.seq.wrapping_add(1);
                    job.sent += 1;
                    if job.sent >= job.count {
                        self.finish_ping(&job);
                        return None;
                    }
                    job.state = PingState::Arp {
                        asked: false,
                        until: now,
                    };
                }
                PingState::Wait { seq, until, .. } => {
                    if now < until {
                        return Some(job);
                    }
                    self.line(&format!("Request timeout for icmp_seq={seq}"));
                    if job.sent >= job.count {
                        self.finish_ping(&job);
                        return None;
                    }
                    job.state = PingState::Arp {
                        asked: false,
                        until: now,
                    };
                }
                PingState::Gap { until } => {
                    if job.sent >= job.count {
                        self.finish_ping(&job);
                        return None;
                    }
                    if now < until {
                        return Some(job);
                    }
                    job.state = PingState::Arp {
                        asked: false,
                        until: now,
                    };
                }
            }
        }
    }

    fn finish_ping(&mut self, job: &PingJob) {
        let summary = ping_summary(job.sent, job.received, &job.rtts);
        self.line(&summary);
    }

    fn trace_frame(&mut self, job: &mut TraceJob, frame: &Frame<'_>, now: Instant) {
        if frame.ethertype != IPV4_ETHERTYPE || !accepts_vlan(self.config.vlan, frame.vlan) {
            return;
        }
        let Some(packet) = parse_ipv4(frame.payload) else {
            return;
        };
        if packet.protocol != 1 || packet.dst != self.config.ip {
            return;
        }
        let Some((kind, _, rest)) = parse_icmp(packet.payload) else {
            return;
        };
        let TraceState::Wait { ttl, sent_at, .. } = job.state else {
            return;
        };
        if kind == 0 {
            if rest.len() < 4 {
                return;
            }
            let id = u16::from_be_bytes([rest[0], rest[1]]);
            let seq = u16::from_be_bytes([rest[2], rest[3]]);
            if id == job.id && seq == u16::from(ttl) {
                let rtt = now.saturating_duration_since(sent_at).as_secs_f64() * 1000.0;
                self.line(&format!("{ttl}  {}  {rtt:.1} ms", packet.src));
                job.done = true;
            }
            return;
        }
        if kind != 11 || rest.len() < 4 {
            return;
        }
        let Some(inner) = parse_ipv4(&rest[4..]) else {
            return;
        };
        if inner.protocol != 1 {
            return;
        }
        let Some((inner_kind, _, inner_rest)) = parse_icmp(inner.payload) else {
            return;
        };
        if inner_kind != 8 || inner_rest.len() < 4 {
            return;
        }
        let id = u16::from_be_bytes([inner_rest[0], inner_rest[1]]);
        let seq = u16::from_be_bytes([inner_rest[2], inner_rest[3]]);
        if id != job.id || seq != u16::from(ttl) {
            return;
        }
        let rtt = now.saturating_duration_since(sent_at).as_secs_f64() * 1000.0;
        self.line(&format!("{ttl}  {}  {rtt:.1} ms", packet.src));
        job.ttl = ttl.saturating_add(1);
        job.state = TraceState::Gap { until: now };
    }

    fn trace_step(&mut self, mut job: TraceJob, now: Instant) -> Option<TraceJob> {
        if job.done || job.ttl > MAX_HOPS {
            return None;
        }
        loop {
            match job.state {
                TraceState::Arp { asked, until } => {
                    if let Some(mac) = self.arp_lookup(job.next_hop, now) {
                        self.outbox.push(echo_request_frame(
                            &self.config,
                            mac,
                            job.target,
                            job.ttl,
                            job.id,
                            u16::from(job.ttl),
                            TRACE_PAYLOAD,
                        ));
                        job.state = TraceState::Wait {
                            ttl: job.ttl,
                            sent_at: now,
                            until: now + TRACE_TIMEOUT,
                        };
                        return Some(job);
                    }
                    if !asked {
                        self.outbox
                            .push(arp_request_frame(&self.config, job.next_hop));
                        job.state = TraceState::Arp {
                            asked: true,
                            until: now + ARP_TIMEOUT,
                        };
                        return Some(job);
                    }
                    if now < until {
                        return Some(job);
                    }
                    self.line(&format!("{}  *", job.ttl));
                    job.ttl = job.ttl.saturating_add(1);
                    if job.ttl > MAX_HOPS {
                        return None;
                    }
                    job.state = TraceState::Arp {
                        asked: false,
                        until: now,
                    };
                }
                TraceState::Wait { ttl, until, .. } => {
                    if now < until {
                        return Some(job);
                    }
                    self.line(&format!("{ttl}  *"));
                    job.ttl = ttl.saturating_add(1);
                    if job.ttl > MAX_HOPS {
                        return None;
                    }
                    job.state = TraceState::Gap { until: now };
                }
                TraceState::Gap { until } => {
                    if now < until {
                        return Some(job);
                    }
                    if job.ttl > MAX_HOPS {
                        return None;
                    }
                    job.state = TraceState::Arp {
                        asked: false,
                        until: now,
                    };
                }
            }
        }
    }

    fn lookup_query(&mut self, job: &LookupJob, now: Instant) {
        let Some(query) = dns_query(&job.name, job.id) else {
            return;
        };
        if let Some(mac) = self.arp_lookup(job.next_hop, now) {
            self.outbox.push(udp_frame(
                &self.config,
                mac,
                self.config.ip,
                job.dns,
                job.port,
                53,
                &query,
            ));
        }
    }

    fn lookup_frame(&mut self, job: &mut LookupJob, frame: &Frame<'_>, _now: Instant) {
        if frame.ethertype != IPV4_ETHERTYPE || !accepts_vlan(self.config.vlan, frame.vlan) {
            return;
        }
        let Some(packet) = parse_ipv4(frame.payload) else {
            return;
        };
        if packet.protocol != 17 || packet.dst != self.config.ip || packet.src != job.dns {
            return;
        }
        let Some(udp) = parse_udp(packet.payload) else {
            return;
        };
        if udp.src_port != 53 || udp.dst_port != job.port || udp.payload.len() < 12 {
            return;
        }
        if u16::from_be_bytes([udp.payload[0], udp.payload[1]]) != job.id
            || udp.payload[2] & 0x80 == 0
        {
            return;
        }
        let Some(answers) = parse_dns_a(udp.payload) else {
            return;
        };
        let Some(answer) = answers.first().copied() else {
            self.line(&format!("DNS: no address for {}.", job.name));
            job.done = true;
            return;
        };
        self.line(&format!("{} is {answer}", job.name));
        self.next = Some(match job.after {
            LookupAfter::Ping { count } => Follow::Ping {
                target: answer,
                count,
            },
            LookupAfter::Trace => Follow::Trace { target: answer },
        });
        job.done = true;
    }

    fn lookup_step(&mut self, mut job: LookupJob, now: Instant) -> Option<LookupJob> {
        if job.done {
            return None;
        }
        match job.state {
            LookupState::Arp { asked, until } => {
                if self.arp_lookup(job.next_hop, now).is_some() {
                    self.lookup_query(&job, now);
                    job.tries = 1;
                    job.state = LookupState::Wait {
                        until: now + DNS_TIMEOUT,
                    };
                    return Some(job);
                }
                if !asked {
                    self.outbox
                        .push(arp_request_frame(&self.config, job.next_hop));
                    job.state = LookupState::Arp {
                        asked: true,
                        until: now + ARP_TIMEOUT,
                    };
                    return Some(job);
                }
                if now < until {
                    return Some(job);
                }
                self.line(&format!("DNS: no answer from {}.", job.dns));
                None
            }
            LookupState::Wait { until } => {
                if now < until {
                    return Some(job);
                }
                if job.tries < 3 {
                    job.tries += 1;
                    self.lookup_query(&job, now);
                    job.state = LookupState::Wait {
                        until: now + DNS_TIMEOUT,
                    };
                    return Some(job);
                }
                self.line(&format!("DNS: no answer from {}.", job.dns));
                None
            }
        }
    }

    fn dhcp_frame(&mut self, job: &mut DhcpJob, frame: &Frame<'_>, now: Instant) {
        if frame.ethertype != IPV4_ETHERTYPE || !accepts_vlan(self.config.vlan, frame.vlan) {
            return;
        }
        let Some(packet) = parse_ipv4(frame.payload) else {
            return;
        };
        if packet.protocol != 17 {
            return;
        }
        let Some(udp) = parse_udp(packet.payload) else {
            return;
        };
        if udp.src_port != 67 || udp.dst_port != 68 {
            return;
        }
        let Some(message) = parse_dhcp(udp.payload) else {
            return;
        };
        if message.xid != job.xid
            || (message.chaddr != [0u8; 6] && message.chaddr != self.config.mac_bytes())
        {
            return;
        }
        let Some(kind) = message.options.message_type else {
            return;
        };
        match (job.state, kind) {
            (DhcpState::Discover { .. }, 2) => {
                let offer = Offer {
                    ip: message.yiaddr,
                    server: message.options.server_id,
                    mask: message.options.subnet_mask,
                    gateway: message.options.router,
                    dns: message.options.dns,
                };
                if check_host(&offer.ip, "the offered address").is_err() {
                    return;
                }
                self.outbox.push(dhcp_frame(
                    &self.config,
                    job.xid,
                    3,
                    Some(offer.ip),
                    offer.server,
                ));
                self.pending_offer = Some(offer);
                job.state = DhcpState::Request {
                    until: now + DHCP_TIMEOUT,
                };
                job.tries = 1;
            }
            (DhcpState::Request { .. }, 5) => {
                let offer = self.pending_offer.unwrap_or(Offer {
                    ip: message.yiaddr,
                    server: message.options.server_id,
                    mask: message.options.subnet_mask,
                    gateway: message.options.router,
                    dns: message.options.dns,
                });
                self.apply_dhcp(offer);
                job.done = true;
            }
            (DhcpState::Request { .. }, 6) => {
                self.line("DHCP: the server refused the lease.");
                job.done = true;
            }
            _ => {}
        }
    }

    fn apply_dhcp(&mut self, offer: Offer) {
        let prefix = offer
            .mask
            .and_then(prefix_from_mask)
            .unwrap_or(self.config.prefix);
        let gateway = offer
            .gateway
            .filter(|gateway| *gateway != offer.ip && check_host(gateway, "the gateway").is_ok());
        let dns = offer
            .dns
            .filter(|dns| check_host(dns, "the DNS server").is_ok());
        self.config.ip = offer.ip;
        self.config.prefix = prefix;
        self.config.gateway = gateway;
        self.config.dns = dns;
        if self.persist() {
            self.line(&format!(
                "DHCP {}/{} gateway {} dns {}",
                offer.ip,
                prefix,
                format_option(gateway),
                format_option(dns)
            ));
        }
    }

    fn dhcp_step(&mut self, mut job: DhcpJob, now: Instant) -> Option<DhcpJob> {
        if job.done {
            return None;
        }
        match job.state {
            DhcpState::Discover { until } => {
                if now < until {
                    return Some(job);
                }
                if job.tries >= DHCP_TRIES {
                    self.line("DHCP: no server answered.");
                    return None;
                }
                job.tries += 1;
                self.outbox
                    .push(dhcp_frame(&self.config, job.xid, 1, None, None));
                job.state = DhcpState::Discover {
                    until: now + DHCP_TIMEOUT,
                };
                Some(job)
            }
            DhcpState::Request { until } => {
                if now < until {
                    return Some(job);
                }
                if job.tries >= DHCP_TRIES {
                    self.line("DHCP: no server answered.");
                    return None;
                }
                job.tries += 1;
                let offer = self.pending_offer.unwrap_or(Offer {
                    ip: self.config.ip,
                    server: None,
                    mask: None,
                    gateway: None,
                    dns: None,
                });
                self.outbox.push(dhcp_frame(
                    &self.config,
                    job.xid,
                    3,
                    Some(offer.ip),
                    offer.server,
                ));
                job.state = DhcpState::Request {
                    until: now + DHCP_TIMEOUT,
                };
                Some(job)
            }
        }
    }

    /// Advances the running command (and starts one a DNS answer prepared) until it must wait.
    pub fn tick(&mut self, now: Instant) {
        loop {
            if let Some(job) = self.job.take() {
                let next = match job {
                    Job::Ping(job) => self.ping_step(job, now).map(Job::Ping),
                    Job::Trace(job) => self.trace_step(job, now).map(Job::Trace),
                    Job::Lookup(job) => self.lookup_step(job, now).map(Job::Lookup),
                    Job::Dhcp(job) => self.dhcp_step(job, now).map(Job::Dhcp),
                };
                if let Some(job) = next {
                    self.job = Some(job);
                    return;
                }
                if self.next.is_some() {
                    continue;
                }
                self.prompt();
                return;
            }
            let Some(next) = self.next.take() else {
                return;
            };
            match next {
                Follow::Ping { target, count } => self.begin_ping(target, count, now),
                Follow::Trace { target } => self.begin_trace(target, now),
            }
            if self.job.is_some() {
                return;
            }
            if self.next.is_none() {
                self.prompt();
                return;
            }
        }
    }

    /// Handles one frame from the tap: counters, the ARP cache, and the reply a running command waits for.
    pub fn on_frame(&mut self, frame: &Frame<'_>, now: Instant) {
        self.stats.rx += 1;
        if !accepts_vlan(self.config.vlan, frame.vlan) {
            self.stats.dropped += 1;
            return;
        }
        match frame.ethertype {
            ARP_ETHERTYPE => {
                self.stats.arp += 1;
                if let Some(arp) = parse_arp(frame.payload) {
                    self.learn_arp(arp.sender_ip, arp.sender_mac, now);
                }
            }
            IPV4_ETHERTYPE => {
                if let Some(packet) = parse_ipv4(frame.payload) {
                    if packet.protocol == 1 {
                        self.stats.icmp += 1;
                    }
                }
            }
            _ => {}
        }
        let Some(mut job) = self.job.take() else {
            return;
        };
        let done = match &mut job {
            Job::Ping(ping) => {
                self.ping_frame(ping, frame, now);
                false
            }
            Job::Trace(trace) => {
                self.trace_frame(trace, frame, now);
                trace.done
            }
            Job::Lookup(lookup) => {
                self.lookup_frame(lookup, frame, now);
                lookup.done
            }
            Job::Dhcp(dhcp) => {
                self.dhcp_frame(dhcp, frame, now);
                dhcp.done
            }
        };
        if done {
            if self.next.is_none() {
                self.prompt();
            }
        } else {
            self.job = Some(job);
        }
    }
}

// ---- one virtual PC's process ----

/// One terminal client of the shared session, with the bytes it has not taken yet.
struct Client {
    id: u64,
    stream: UnixStream,
    pending: Vec<u8>,
    dead: bool,
}

impl Client {
    fn send(&mut self, bytes: &[u8]) {
        if self.pending.len() + bytes.len() > CLIENT_BACKLOG {
            self.dead = true;
            self.pending.clear();
            return;
        }
        self.pending.extend_from_slice(bytes);
    }

    fn flush(&mut self) -> bool {
        while !self.dead && !self.pending.is_empty() {
            match self.stream.write(&self.pending) {
                Ok(0) => self.dead = true,
                Ok(n) => {
                    self.pending.drain(..n);
                }
                Err(why) if why.kind() == io::ErrorKind::WouldBlock => return true,
                Err(why) if why.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => self.dead = true,
            }
        }
        !self.dead
    }
}

fn broadcast(clients: &mut [Client], bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    for client in clients {
        client.send(bytes);
    }
}

/// Removes the socket when the process ends, however it ends.
struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Binds `<run>/<lab>/<node>.serial`: makes the lab's folder, replaces a stale socket and keeps the file private.
fn bind_serial(path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("could not make the lab's run folder: {e}"))?;
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(why) if why.kind() == io::ErrorKind::NotFound => {}
        Err(why) => return Err(format!("could not replace the old serial socket: {why}")),
    }
    let listener =
        UnixListener::bind(path).map_err(|e| format!("could not bind the serial socket: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("could not set the serial socket non-blocking: {e}"))?;
    if let Err(why) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = fs::remove_file(path);
        return Err(format!("could not keep the serial socket private: {why}"));
    }
    Ok(listener)
}

/// The poll loop: the tap, the serial socket and every terminal client, all non-blocking, plus the shell's timers.
fn serve(
    mut tap: fs::File,
    listener: UnixListener,
    config: Config,
    dir: PathBuf,
    socket: PathBuf,
    stop: Arc<AtomicBool>,
) {
    let _guard = SocketGuard(socket);
    let tap_fd = tap.as_raw_fd();
    let listener_fd = listener.as_raw_fd();
    let mut shell = Shell::new(config, dir);
    let mut clients: Vec<Client> = Vec::new();
    let mut next_id: u64 = 1;
    let mut buffer = vec![0u8; FRAME_MAX];

    while !stop.load(Ordering::Relaxed) {
        let mut fds: Vec<libc::pollfd> = Vec::with_capacity(2 + clients.len());
        fds.push(libc::pollfd {
            fd: tap_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        fds.push(libc::pollfd {
            fd: listener_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        for client in &clients {
            let events = libc::POLLIN
                | if client.pending.is_empty() {
                    0
                } else {
                    libc::POLLOUT
                };
            fds.push(libc::pollfd {
                fd: client.stream.as_raw_fd(),
                events,
                revents: 0,
            });
        }
        let timeout = if shell.busy() { BUSY_MS } else { POLL_MS };
        // SAFETY: poll reads one entry per file descriptor in the slice and writes revents into it; nothing is retained.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if ready < 0 {
            let why = io::Error::last_os_error();
            if why.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            shell.tick(Instant::now());
            let output = shell.take_output();
            broadcast(&mut clients, &output);
            send_packets(&mut tap, &mut shell);
            clients.retain_mut(Client::flush);
            continue;
        }

        if fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            loop {
                match tap.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        let now = Instant::now();
                        let Some(frame) = parse_frame(&buffer[..n]) else {
                            shell.stats.dropped += 1;
                            continue;
                        };
                        shell.on_frame(&frame, now);
                        let reply = match frame.ethertype {
                            ARP_ETHERTYPE => arp_reply(&shell.config, &frame),
                            IPV4_ETHERTYPE => icmp_echo_reply(&shell.config, &frame),
                            _ => None,
                        };
                        if let Some(bytes) = reply {
                            if write_tap(&mut tap, &bytes).is_ok() {
                                shell.stats.tx += 1;
                            }
                        }
                    }
                    Err(why) if why.kind() == io::ErrorKind::WouldBlock => break,
                    Err(why) if why.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        if fds[1].revents & libc::POLLIN != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if clients.len() >= MAX_CLIENTS {
                            let _ = stream.shutdown(std::net::Shutdown::Both);
                            continue;
                        }
                        if stream.set_nonblocking(true).is_err() {
                            continue;
                        }
                        let mut client = Client {
                            id: next_id,
                            stream,
                            pending: Vec::new(),
                            dead: false,
                        };
                        next_id = next_id.wrapping_add(1);
                        client.send(&shell.intro());
                        clients.push(client);
                    }
                    Err(why) if why.kind() == io::ErrorKind::WouldBlock => break,
                    Err(why) if why.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        let polled = fds.len().saturating_sub(2);
        for index in (0..polled.min(clients.len())).rev() {
            let revents = fds[2 + index].revents;
            if revents == 0 {
                continue;
            }
            if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                clients.remove(index);
                continue;
            }
            if revents & libc::POLLIN != 0 {
                let id = clients[index].id;
                let mut closed = false;
                loop {
                    let mut typed = [0u8; 4096];
                    match clients[index].stream.read(&mut typed) {
                        Ok(0) => {
                            closed = true;
                            break;
                        }
                        Ok(n) => {
                            shell.input(id, &typed[..n], Instant::now());
                        }
                        Err(why) if why.kind() == io::ErrorKind::WouldBlock => break,
                        Err(why) if why.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            closed = true;
                            break;
                        }
                    }
                }
                if closed {
                    clients.remove(index);
                }
            }
        }

        if let Some(id) = shell.take_close() {
            clients.retain(|client| client.id != id);
        }

        shell.tick(Instant::now());
        let output = shell.take_output();
        broadcast(&mut clients, &output);
        send_packets(&mut tap, &mut shell);
        clients.retain_mut(Client::flush);
    }
}

fn send_packets(tap: &mut fs::File, shell: &mut Shell) {
    for packet in shell.take_packets() {
        if write_tap(tap, &packet).is_ok() {
            shell.stats.tx += 1;
        }
    }
}

// ---- the running map and the requests ----

/// One running virtual PC. The thread is a thread of the agent (see the module note); the handle is joined when it is stopped.
struct Running {
    stop: Arc<AtomicBool>,
    handle: std::thread::JoinHandle<()>,
}

type Key = (String, String);

fn running() -> MutexGuard<'static, HashMap<Key, Running>> {
    static RUNNING: OnceLock<Mutex<HashMap<Key, Running>>> = OnceLock::new();
    RUNNING
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Serialises the lifecycle requests (apply, power, delete) so two of them cannot make or attach to one node's tap at the same time.
fn operations() -> MutexGuard<'static, ()> {
    static OPS: OnceLock<Mutex<()>> = OnceLock::new();
    OPS.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn key(lab: &str, node: &str) -> Key {
    (lab.to_string(), node.to_string())
}

/// Whether a virtual PC's process is running (for `vpc_list` and for the wiring's "is this port up?").
pub fn is_running(lab: &str, node: &str) -> bool {
    let mut map = running();
    match map.get(&key(lab, node)) {
        Some(process) if process.handle.is_finished() => {
            map.remove(&key(lab, node));
            false
        }
        Some(_) => true,
        None => false,
    }
}

fn stop_process(lab: &str, node: &str, socket: &Path) {
    let process = running().remove(&key(lab, node));
    if let Some(process) = process {
        process.stop.store(true, Ordering::Relaxed);
        let _ = process.handle.join();
    }
    let _ = fs::remove_file(socket);
}

/// A virtual PC is a thread of the agent, so it ends when the agent restarts (an update does). While one is meant to be running, its
/// folder holds this mark with the boot it was started in: the next start of the agent brings it back, a reboot of the computer does
/// not (nothing else of the lab comes back by itself then).
const RUNNING_MARK: &str = "running";

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|t| t.trim().to_string())
        .unwrap_or_default()
}

fn meant_to_run(dir: &Path, boot: &str) -> bool {
    !boot.is_empty() && fs::read_to_string(dir.join(RUNNING_MARK)).is_ok_and(|t| t.trim() == boot)
}

/// Starts again every virtual PC that was running when the agent stopped.
pub fn restore_after_restart() {
    let engine = Engine {
        paths: Paths::from_env(),
    };
    for (lab, node) in engine.restore(&boot_id()) {
        eprintln!("nervi-agent: virtual PC {node} of lab {lab} is running again");
    }
}

fn state_of(lab: &str, node: &str) -> &'static str {
    if is_running(lab, node) {
        "running"
    } else {
        "stopped"
    }
}

pub struct Engine {
    pub paths: Paths,
}

impl Engine {
    fn dir(&self, lab: &str, node: &str) -> PathBuf {
        self.paths.node_dir(lab, node)
    }

    fn socket(&self, lab: &str, node: &str) -> PathBuf {
        self.paths.run.join(lab).join(format!("{node}.serial"))
    }

    fn load(&self, lab: &str, node: &str) -> Result<Config, String> {
        let text = fs::read_to_string(self.dir(lab, node).join("vpc.json"))
            .map_err(|_| "this virtual PC is not made yet".to_string())?;
        let config: Config =
            serde_json::from_str(&text).map_err(|e| format!("vpc.json is not valid: {e}"))?;
        config.validate()?;
        Ok(config)
    }

    fn save(&self, config: &Config) -> Result<(), String> {
        save_config(&self.dir(&config.lab, &config.node), config)
    }

    fn spawn(&self, config: &Config) -> Result<(), String> {
        let dev = port_dev(&config.lab, &config.node, 0);
        let tap = open_tap(&dev, false)?;
        let socket = self.socket(&config.lab, &config.node);
        let listener = bind_serial(&socket)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_config = config.clone();
        let dir = self.dir(&config.lab, &config.node);
        let name = format!("vpc-{}-{}", config.lab, config.node);
        let socket_for_thread = socket.clone();
        let handle = match std::thread::Builder::new().name(name).spawn(move || {
            serve(
                tap,
                listener,
                thread_config,
                dir,
                socket_for_thread,
                thread_stop,
            )
        }) {
            Ok(handle) => handle,
            Err(why) => {
                let _ = fs::remove_file(&socket);
                return Err(format!("could not start the virtual PC: {why}"));
            }
        };
        running().insert(key(&config.lab, &config.node), Running { stop, handle });
        let _ = fs::write(
            self.dir(&config.lab, &config.node).join(RUNNING_MARK),
            boot_id(),
        );
        crate::net::node_started(&config.lab);
        Ok(())
    }

    fn start(&self, lab: &str, node: &str) -> Result<(), String> {
        let config = self.load(lab, node)?;
        ensure_tap(&port_dev(lab, node, 0))?;
        self.spawn(&config)
    }

    pub fn apply(&self, params: &Value) -> Result<Value, String> {
        let _ops = operations();
        let mut config = parse_spec(params)?;
        // a caller that does not send these keeps the CLI's values instead of clearing them
        if let Ok(previous) = self.load(&config.lab, &config.node) {
            if params.get("dns").is_none() {
                config.dns = previous.dns;
            }
            if params.get("hostname").is_none() {
                config.hostname = previous.hostname;
            }
        }
        let dir = self.dir(&config.lab, &config.node);
        if crate::vm::node_kind(&dir).is_some_and(|kind| kind != "vpc") {
            return Err("there is already a different kind of node with this name".into());
        }
        let was_running = is_running(&config.lab, &config.node);
        let changed = self.load(&config.lab, &config.node).ok().as_ref() != Some(&config);
        if was_running && changed {
            // the settings cannot change under a process that holds the tap: stop, save, make the tap, start again
            stop_process(
                &config.lab,
                &config.node,
                &self.socket(&config.lab, &config.node),
            );
        }
        self.save(&config)?;
        if !was_running || changed {
            ensure_tap(&port_dev(&config.lab, &config.node, 0))?;
        }
        if was_running && changed {
            self.start(&config.lab, &config.node)?;
        }
        Ok(config.answer(state_of(&config.lab, &config.node), changed))
    }

    pub fn power(&self, lab: &str, node: &str, action: &str) -> Result<Value, String> {
        let _ops = operations();
        if !valid_name(lab) || !valid_name(node) {
            return Err("a lab or node name is not allowed".into());
        }
        let running = is_running(lab, node);
        if matches!(action, "off" | "shutdown") {
            let _ = fs::remove_file(self.dir(lab, node).join(RUNNING_MARK));
        }
        match (action, running) {
            ("on", false) => self.start(lab, node)?,
            ("on", true) => {}
            ("off" | "shutdown", false) => {
                // a process that died without cleaning up leaves a socket behind
                let _ = fs::remove_file(self.socket(lab, node));
            }
            ("off" | "shutdown", true) => {
                stop_process(lab, node, &self.socket(lab, node));
            }
            ("reboot", _) => {
                if running {
                    stop_process(lab, node, &self.socket(lab, node));
                }
                self.start(lab, node)?;
            }
            _ => return Err("the action must be on, shutdown, off or reboot".into()),
        }
        Ok(json!({"lab": lab, "node": node, "state": state_of(lab, node)}))
    }

    pub fn delete(&self, lab: &str, node: &str) -> Result<Value, String> {
        let _ops = operations();
        if !valid_name(lab) || !valid_name(node) {
            return Err("a lab or node name is not allowed".into());
        }
        let dir = self.dir(lab, node);
        let ours = fs::read_to_string(dir.join("node.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .is_some_and(|v| v["kind"].as_str() == Some("vpc"));
        if !ours {
            return Ok(json!({"removed": false}));
        }
        stop_process(lab, node, &self.socket(lab, node));
        // the tap is persistent; delete it so the port does not outlive the node
        let dev = port_dev(lab, node, 0);
        let _ = run_program("ip", &["link", "delete", "dev", &dev], COMMAND_LIMIT);
        fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(json!({"removed": true}))
    }

    fn all(&self, only_lab: Option<&str>) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for lab in fs::read_dir(&self.paths.labs)
            .into_iter()
            .flatten()
            .flatten()
        {
            let lab_name = lab.file_name().to_string_lossy().to_string();
            if only_lab.is_some_and(|only| only != lab_name) {
                continue;
            }
            for node in fs::read_dir(lab.path()).into_iter().flatten().flatten() {
                let vpc = fs::read_to_string(node.path().join("node.json"))
                    .ok()
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .is_some_and(|v| v["kind"].as_str() == Some("vpc"));
                if vpc {
                    out.push((
                        lab_name.clone(),
                        node.file_name().to_string_lossy().to_string(),
                    ));
                }
            }
        }
        out.sort();
        out
    }

    /// The virtual PCs marked as running in this boot and not running now, started. Returns the ones that came up.
    fn restore(&self, boot: &str) -> Vec<(String, String)> {
        let _ops = operations();
        self.all(None)
            .into_iter()
            .filter(|(lab, node)| meant_to_run(&self.dir(lab, node), boot) && !is_running(lab, node))
            .filter(|(lab, node)| match self.start(lab, node) {
                Ok(()) => true,
                Err(why) => {
                    eprintln!("nervi-agent: virtual PC {node} of lab {lab} could not start again: {why}");
                    false
                }
            })
            .collect()
    }

    pub fn list(&self, only_lab: Option<&str>) -> Result<Value, String> {
        if let Some(lab) = only_lab {
            if !valid_name(lab) {
                return Err("that is not a lab name".into());
            }
        }
        let nodes: Vec<Value> = self
            .all(only_lab)
            .into_iter()
            .filter_map(|(lab, node)| {
                let config = self.load(&lab, &node).ok()?;
                Some(config.answer(state_of(&lab, &node), false))
            })
            .collect();
        Ok(json!({"nodes": nodes}))
    }
}

/// The virtual PC requests. Returns None for a method that is not one of them.
pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if !method.starts_with("vpc_") {
        return None;
    }
    let method = method.to_string();
    let params = params.clone();
    let work = move || -> Result<Value, String> {
        let engine = Engine {
            paths: Paths::from_env(),
        };
        match method.as_str() {
            "vpc_apply" => engine.apply(&params),
            "vpc_power" => engine.power(
                text(&params, "lab")?,
                text(&params, "node")?,
                text(&params, "action")?,
            ),
            "vpc_delete" => engine.delete(text(&params, "lab")?, text(&params, "node")?),
            "vpc_list" => engine.list(params.get("lab").and_then(Value::as_str)),
            other => Err(format!("unknown method {other}")),
        }
    };
    Some(
        tokio::task::spawn_blocking(work)
            .await
            .unwrap_or_else(|e| Err(e.to_string())),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_virtual_pc_comes_back_only_after_a_restart_of_the_agent_in_the_same_boot() {
        let dir = std::env::temp_dir().join(format!("nervi-vpc-mark-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!super::meant_to_run(&dir, "boot-a"), "never started");
        std::fs::write(dir.join(super::RUNNING_MARK), "boot-a").unwrap();
        assert!(super::meant_to_run(&dir, "boot-a"));
        assert!(!super::meant_to_run(&dir, "boot-b"), "the computer was restarted");
        assert!(!super::meant_to_run(&dir, ""), "an unknown boot restores nothing");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    use super::*;
    use serde_json::json;

    const PC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const OTHER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x09];

    fn config(vlan: Option<u16>) -> Config {
        Config {
            lab: "lab".into(),
            node: "pc1".into(),
            ip: "10.0.0.2".parse().unwrap(),
            prefix: 24,
            gateway: Some("10.0.0.1".parse().unwrap()),
            vlan,
            dns: None,
            hostname: None,
            mac: format_mac(PC_MAC),
        }
    }

    fn temp_shell(name: &str) -> (Shell, PathBuf) {
        let dir = std::env::temp_dir().join(format!("nervi-vpc-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        (Shell::new(config(None), dir.clone()), dir)
    }

    fn run(shell: &mut Shell, command: &str) -> String {
        shell.input(1, command.as_bytes(), Instant::now());
        String::from_utf8(shell.take_output()).unwrap()
    }

    #[test]
    fn a_spec_is_checked_and_both_prefix_forms_are_taken() {
        let cfg = parse_spec(&json!({
            "lab": "lab", "node": "pc1", "ip": "10.0.0.2", "prefix": 24,
            "gateway": "10.0.0.1", "vlan": 10, "dns": "8.8.8.8", "hostname": "pc-one",
        }))
        .unwrap();
        assert_eq!(cfg.ip, "10.0.0.2".parse::<Ipv4Addr>().unwrap());
        assert_eq!(cfg.prefix, 24);
        assert_eq!(cfg.vlan, Some(10));
        assert_eq!(cfg.dns, Some("8.8.8.8".parse::<Ipv4Addr>().unwrap()));
        assert_eq!(cfg.hostname.as_deref(), Some("pc-one"));
        assert_eq!(
            cfg.mac,
            format_mac(parse_mac(&mac_for("lab", "pc1", 0)).unwrap())
        );

        let mask = parse_spec(&json!({
            "lab": "lab", "node": "pc1", "ip": "10.0.0.2", "prefix": "255.255.255.0",
        }))
        .unwrap();
        assert_eq!(mask.prefix, 24);
        assert_eq!(mask.gateway, None);
        assert_eq!(mask.vlan, None);
        assert_eq!(mask.dns, None);
        assert_eq!(mask.hostname, None);

        let given = parse_spec(&json!({
            "lab": "lab", "node": "pc1", "ip": "10.0.0.2", "prefix": 24,
            "mac": "02:00:00:00:00:02",
        }))
        .unwrap();
        assert_eq!(given.mac, "02:00:00:00:00:02");
    }

    #[test]
    fn bad_settings_are_refused() {
        let base = json!({"lab": "lab", "node": "pc1", "ip": "10.0.0.2", "prefix": 24});
        let with = |key: &str, value: Value| {
            let mut value_obj = base.clone();
            value_obj[key] = value;
            parse_spec(&value_obj)
        };
        assert!(with("ip", json!("300.0.0.1")).is_err());
        assert!(with("ip", json!("0.0.0.0")).is_err());
        assert!(with("ip", json!("224.0.0.1")).is_err());
        assert!(with("prefix", json!(33)).is_err());
        assert!(with("prefix", json!("255.0.255.0")).is_err());
        assert!(with("prefix", json!("nonsense")).is_err());
        assert!(with("vlan", json!(0)).is_err());
        assert!(with("vlan", json!(4095)).is_err());
        assert!(with("vlan", json!("x")).is_err());
        assert!(with("gateway", json!("nope")).is_err());
        assert!(with("gateway", json!("10.0.0.2")).is_err());
        assert!(with("dns", json!("nope")).is_err());
        assert!(with("dns", json!("0.0.0.0")).is_err());
        assert!(with("hostname", json!("two words")).is_err());
        assert!(with("hostname", json!("")).is_err());
        assert!(with("mac", json!("01:00:00:00:00:02")).is_err());
        assert!(with("mac", json!("02:00:00:00:00")).is_err());
        assert!(with("mac", json!("00:00:00:00:00:00")).is_err());
        assert!(with("node", json!("Bad Name")).is_err());
    }

    #[test]
    fn the_answer_carries_the_vpc_object_and_the_old_fields() {
        let cfg = parse_spec(&json!({
            "lab": "lab", "node": "pc1", "ip": "10.0.0.2", "prefix": 24,
            "gateway": "10.0.0.1", "vlan": 10, "dns": "8.8.8.8", "hostname": "pc-one",
        }))
        .unwrap();
        let answer = cfg.answer("running", true);
        assert_eq!(answer["ip"], "10.0.0.2");
        assert_eq!(answer["vpc"]["ip"], "10.0.0.2");
        assert_eq!(answer["vpc"]["prefix"], 24);
        assert_eq!(answer["vpc"]["gateway"], "10.0.0.1");
        assert_eq!(answer["vpc"]["vlan"], 10);
        assert_eq!(answer["vpc"]["dns"], "8.8.8.8");
        assert_eq!(answer["vpc"]["hostname"], "pc-one");
    }

    #[test]
    fn the_ip_command_parses_both_prefix_forms_and_saves_at_once() {
        let (mut shell, dir) = temp_shell("ip");
        let out = run(&mut shell, "ip 192.168.1.10/24 192.168.1.1\r");
        assert!(out.contains("IP 192.168.1.10/24 gateway 192.168.1.1"));
        assert_eq!(shell.config.ip, "192.168.1.10".parse::<Ipv4Addr>().unwrap());
        assert_eq!(shell.config.prefix, 24);
        assert_eq!(
            shell.config.gateway,
            Some("192.168.1.1".parse::<Ipv4Addr>().unwrap())
        );

        let saved: Config =
            serde_json::from_str(&fs::read_to_string(dir.join("vpc.json")).unwrap()).unwrap();
        assert_eq!(saved.ip, "192.168.1.10".parse::<Ipv4Addr>().unwrap());
        assert_eq!(saved.prefix, 24);
        assert_eq!(
            saved.gateway,
            Some("192.168.1.1".parse::<Ipv4Addr>().unwrap())
        );

        run(&mut shell, "ip 192.168.1.10/255.255.255.0\r");
        assert_eq!(shell.config.prefix, 24);
        assert_eq!(
            shell.config.gateway,
            Some("192.168.1.1".parse::<Ipv4Addr>().unwrap())
        );

        let before = shell.config.clone();
        let out = run(&mut shell, "ip 192.168.1.10/33\r");
        assert!(out.contains("Error:"));
        assert_eq!(shell.config, before);
    }

    #[test]
    fn show_ip_prints_the_settings() {
        let (mut shell, _dir) = temp_shell("show-ip");
        run(&mut shell, "ip 192.168.1.10/24 192.168.1.1\r");
        run(&mut shell, "ip dns 8.8.8.8\r");
        let out = run(&mut shell, "show ip\r");
        assert!(out.contains("IP 192.168.1.10/24"));
        assert!(out.contains("Gateway 192.168.1.1"));
        assert!(out.contains("DNS 8.8.8.8"));
        assert!(out.contains("Hostname pc1"));
        assert!(out.contains("VLAN none"));
    }

    #[test]
    fn the_hostname_command_changes_the_prompt_and_is_saved() {
        let (mut shell, dir) = temp_shell("hostname");
        let out = run(&mut shell, "hostname Core-R1\r");
        assert!(out.contains("Hostname Core-R1"));
        assert!(out.ends_with("Core-R1> "));
        assert_eq!(shell.config.hostname.as_deref(), Some("Core-R1"));
        let saved: Config =
            serde_json::from_str(&fs::read_to_string(dir.join("vpc.json")).unwrap()).unwrap();
        assert_eq!(saved.hostname.as_deref(), Some("Core-R1"));
        let out = run(&mut shell, "show ip\r");
        assert!(out.contains("Hostname Core-R1"));
        assert!(out.ends_with("Core-R1> "));
    }

    #[test]
    fn help_lists_the_commands() {
        let (mut shell, _dir) = temp_shell("help");
        let out = run(&mut shell, "help\r");
        assert!(out.contains("ip <address>"));
        assert!(out.contains("ping <ip|name> [count]"));
        assert!(out.contains("trace <ip|name>"));
        assert!(out.contains("quit | exit"));
    }

    #[test]
    fn history_is_numbered_and_keeps_the_commands() {
        let (mut shell, _dir) = temp_shell("history");
        run(&mut shell, "echo hi\r");
        let out = run(&mut shell, "history\r");
        assert!(out.contains("1  echo hi"), "{out}");
        assert!(out.contains("2  history"), "{out}");
    }

    #[test]
    fn file_names_cannot_leave_the_node_folder() {
        assert!(check_file_name("vpc.json").is_ok());
        assert!(check_file_name("lab2.json").is_ok());
        assert!(check_file_name("../vpc.json").is_err());
        assert!(check_file_name("a/b.json").is_err());
        assert!(check_file_name("a\\b.json").is_err());
        assert!(check_file_name("..").is_err());
        assert!(check_file_name("").is_err());

        let (mut shell, _dir) = temp_shell("files");
        let out = run(&mut shell, "save ../escape.json\r");
        assert!(out.contains("plain name"));
        let out = run(&mut shell, "load a/b.json\r");
        assert!(out.contains("plain name"));
    }

    #[test]
    fn a_named_save_can_be_loaded_back() {
        let (mut shell, _dir) = temp_shell("save-load");
        run(&mut shell, "ip 192.168.5.10/24 192.168.5.1\r");
        run(&mut shell, "hostname saved-pc\r");
        let out = run(&mut shell, "save backup.json\r");
        assert!(out.contains("Saved backup.json"));
        run(&mut shell, "ip 192.168.9.10/24\r");
        assert_eq!(shell.config.ip, "192.168.9.10".parse::<Ipv4Addr>().unwrap());
        let out = run(&mut shell, "load backup.json\r");
        assert!(out.contains("Loaded backup.json"));
        assert_eq!(shell.config.ip, "192.168.5.10".parse::<Ipv4Addr>().unwrap());
        assert_eq!(shell.config.hostname.as_deref(), Some("saved-pc"));
    }

    #[test]
    fn a_tag_is_added_and_taken_off_again() {
        let tagged = build_frame([0xff; 6], OTHER_MAC, ARP_ETHERTYPE, &[0xaa, 0xbb], Some(10));
        assert_eq!(tagged.len(), 18 + 2);
        assert_eq!(&tagged[12..14], &VLAN_TPID.to_be_bytes());
        let frame = parse_frame(&tagged).unwrap();
        assert_eq!(frame.vlan, Some(10));
        assert_eq!(frame.ethertype, ARP_ETHERTYPE);
        assert_eq!(frame.payload, &[0xaa, 0xbb]);
        assert_eq!(frame.src, OTHER_MAC);

        let plain = build_frame([0xff; 6], OTHER_MAC, IPV4_ETHERTYPE, &[1, 2], None);
        assert_eq!(plain.len(), 14 + 2);
        let frame = parse_frame(&plain).unwrap();
        assert_eq!(frame.vlan, None);
        assert_eq!(frame.ethertype, IPV4_ETHERTYPE);

        assert!(parse_frame(&tagged[..17]).is_none());
        assert!(parse_frame(&tagged[..13]).is_none());
    }

    #[test]
    fn a_port_takes_only_its_own_tag() {
        assert!(accepts_vlan(None, None));
        assert!(!accepts_vlan(None, Some(10)));
        assert!(accepts_vlan(Some(10), Some(10)));
        assert!(!accepts_vlan(Some(10), Some(20)));
        assert!(!accepts_vlan(Some(10), None));
    }

    fn arp_request(sender: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
        let mut arp = vec![0u8; 28];
        arp[0..2].copy_from_slice(&1u16.to_be_bytes());
        arp[2..4].copy_from_slice(&IPV4_ETHERTYPE.to_be_bytes());
        arp[4] = 6;
        arp[5] = 4;
        arp[6..8].copy_from_slice(&1u16.to_be_bytes());
        arp[8..14].copy_from_slice(&sender);
        arp[14..18].copy_from_slice(&sender_ip.octets());
        arp[24..28].copy_from_slice(&target_ip.octets());
        arp
    }

    #[test]
    fn arp_requests_and_replies_are_parsed() {
        let sender: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let target: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let request = arp_request(OTHER_MAC, sender, target);
        let parsed = parse_arp(&request).unwrap();
        assert_eq!(parsed.operation, 1);
        assert_eq!(parsed.sender_mac, OTHER_MAC);
        assert_eq!(parsed.sender_ip, sender);
        assert_eq!(parsed.target_mac, [0u8; 6]);
        assert_eq!(parsed.target_ip, target);

        let cfg = config(None);
        let bytes = build_frame([0xff; 6], OTHER_MAC, ARP_ETHERTYPE, &request, None);
        let reply = arp_reply(&cfg, &parse_frame(&bytes).unwrap()).unwrap();
        let reply = parse_arp(parse_frame(&reply).unwrap().payload).unwrap();
        assert_eq!(reply.operation, 2);
        assert_eq!(reply.sender_mac, PC_MAC);
        assert_eq!(reply.sender_ip, target);
        assert_eq!(reply.target_mac, OTHER_MAC);
        assert_eq!(reply.target_ip, sender);
    }

    #[test]
    fn an_arp_request_for_our_address_is_answered() {
        let cfg = config(Some(42));
        let sender: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let request = arp_request(OTHER_MAC, sender, "10.0.0.2".parse::<Ipv4Addr>().unwrap());
        let bytes = build_frame([0xff; 6], OTHER_MAC, ARP_ETHERTYPE, &request, Some(42));
        let frame = parse_frame(&bytes).unwrap();
        let reply = arp_reply(&cfg, &frame).unwrap();
        let reply = parse_frame(&reply).unwrap();
        assert_eq!(reply.vlan, Some(42));
        assert_eq!(reply.ethertype, ARP_ETHERTYPE);
        assert_eq!(reply.dst, OTHER_MAC);
        assert_eq!(reply.src, PC_MAC);
        assert_eq!(u16::from_be_bytes([reply.payload[6], reply.payload[7]]), 2);
        assert_eq!(&reply.payload[8..14], &PC_MAC);
        assert_eq!(&reply.payload[14..18], &cfg.ip.octets());
        assert_eq!(&reply.payload[18..24], &OTHER_MAC);
        assert_eq!(&reply.payload[24..28], &sender.octets());

        // another address is not ours, and a frame with another tag is not ours either
        let other = arp_request(OTHER_MAC, sender, "10.0.0.3".parse().unwrap());
        let bytes = build_frame([0xff; 6], OTHER_MAC, ARP_ETHERTYPE, &other, Some(42));
        assert!(arp_reply(&cfg, &parse_frame(&bytes).unwrap()).is_none());
        let wrong_tag = build_frame([0xff; 6], OTHER_MAC, ARP_ETHERTYPE, &request, Some(7));
        assert!(arp_reply(&cfg, &parse_frame(&wrong_tag).unwrap()).is_none());
    }

    fn echo_request(sender: [u8; 6], from: Ipv4Addr, to: Ipv4Addr) -> (Vec<u8>, Vec<u8>) {
        let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        icmp.extend_from_slice(b"hello");
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut header = vec![0u8; 20];
        header[0] = 0x45;
        let length = u16::try_from(20 + icmp.len()).unwrap();
        header[2..4].copy_from_slice(&length.to_be_bytes());
        header[8] = 64;
        header[9] = 1;
        header[12..16].copy_from_slice(&from.octets());
        header[16..20].copy_from_slice(&to.octets());
        let sum = checksum(&header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        header.extend_from_slice(&icmp);
        let bytes = build_frame(PC_MAC, sender, IPV4_ETHERTYPE, &header, None);
        (bytes, icmp)
    }

    #[test]
    fn a_correct_checksum_sums_to_zero_and_a_wrong_one_does_not() {
        let mut header = vec![
            0x45, 0, 0, 0x3c, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 2, 10, 0, 0, 5,
        ];
        let sum = checksum(&header);
        assert_ne!(sum, 0);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(checksum(&header), 0);
        header[12] ^= 0xff;
        assert_ne!(checksum(&header), 0);
    }

    #[test]
    fn an_icmp_echo_request_is_parsed() {
        let sender: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let cfg = config(None);
        let (bytes, _) = echo_request(OTHER_MAC, sender, cfg.ip);
        let frame = parse_frame(&bytes).unwrap();
        let packet = parse_ipv4(frame.payload).unwrap();
        assert_eq!(packet.protocol, 1);
        assert_eq!(packet.src, sender);
        assert_eq!(packet.dst, cfg.ip);
        assert_eq!(packet.ttl, 64);
        let (kind, code, rest) = parse_icmp(packet.payload).unwrap();
        assert_eq!((kind, code), (8, 0));
        assert_eq!(u16::from_be_bytes([rest[0], rest[1]]), 0x1234);
        assert_eq!(u16::from_be_bytes([rest[2], rest[3]]), 1);
    }

    #[test]
    fn an_echo_request_gets_an_echo_reply() {
        let cfg = config(None);
        let sender: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let (bytes, icmp) = echo_request(OTHER_MAC, sender, cfg.ip);
        let frame = parse_frame(&bytes).unwrap();
        let reply = icmp_echo_reply(&cfg, &frame).unwrap();
        let reply = parse_frame(&reply).unwrap();
        assert_eq!(reply.dst, OTHER_MAC);
        assert_eq!(reply.src, PC_MAC);
        assert_eq!(reply.vlan, None);
        assert_eq!(reply.ethertype, IPV4_ETHERTYPE);
        let packet = reply.payload;
        assert_eq!(&packet[12..16], &cfg.ip.octets());
        assert_eq!(&packet[16..20], &sender.octets());
        assert_eq!(packet[9], 1);
        assert_eq!(checksum(&packet[..20]), 0);
        let answer = &packet[20..];
        assert_eq!(answer[0], 0);
        assert_eq!(answer[1], 0);
        assert_eq!(&answer[4..8], &icmp[4..8]);
        assert_eq!(&answer[8..], b"hello");
        assert_eq!(checksum(answer), 0);

        // a request for another address, and one that is not an echo, are ignored
        let (other, _) = echo_request(OTHER_MAC, sender, "10.0.0.3".parse().unwrap());
        assert!(icmp_echo_reply(&cfg, &parse_frame(&other).unwrap()).is_none());
        let (bytes, _) = echo_request(OTHER_MAC, sender, cfg.ip);
        let mut not_echo = bytes.clone();
        let start = 14 + 20;
        not_echo[start] = 3;
        assert!(icmp_echo_reply(&cfg, &parse_frame(&not_echo).unwrap()).is_none());
    }

    #[test]
    fn a_tagged_echo_reply_keeps_the_tag() {
        let cfg = config(Some(7));
        let sender: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let (_, icmp) = echo_request(OTHER_MAC, sender, cfg.ip);
        let mut header = vec![0u8; 20];
        header[0] = 0x45;
        header[2..4].copy_from_slice(&u16::try_from(20 + icmp.len()).unwrap().to_be_bytes());
        header[9] = 1;
        header[12..16].copy_from_slice(&sender.octets());
        header[16..20].copy_from_slice(&cfg.ip.octets());
        let sum = checksum(&header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        header.extend_from_slice(&icmp);
        let bytes = build_frame(PC_MAC, OTHER_MAC, IPV4_ETHERTYPE, &header, Some(7));
        let reply = icmp_echo_reply(&cfg, &parse_frame(&bytes).unwrap()).unwrap();
        assert_eq!(parse_frame(&reply).unwrap().vlan, Some(7));
    }

    #[test]
    fn a_ping_summary_counts_the_loss_and_the_times() {
        let summary = ping_summary(5, 3, &[0.4, 0.9, 0.6]);
        assert!(summary.contains("5 packets transmitted, 3 packets received, 40% packet loss"));
        assert!(summary.contains("rtt min/avg/max = 0.4/0.6/0.9 ms"));
        let none = ping_summary(5, 0, &[]);
        assert!(none.contains("5 packets transmitted, 0 packets received, 100% packet loss"));
        assert!(!none.contains("rtt"));
    }

    #[test]
    fn dhcp_options_are_read() {
        let mut message = vec![0u8; 240];
        message[0] = 2; // boot reply
        message[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        message[16..20].copy_from_slice(&[192, 168, 1, 10]);
        message[28..34].copy_from_slice(&PC_MAC);
        message[236..240].copy_from_slice(&[99, 130, 83, 99]);
        message.extend_from_slice(&[
            53, 1, 5, // DHCPACK
            1, 4, 255, 255, 255, 0, // subnet mask
            3, 4, 192, 168, 1, 1, // router
            6, 4, 8, 8, 8, 8, // DNS
            54, 4, 192, 168, 1, 1, // server id
            255,
        ]);
        let parsed = parse_dhcp(&message).unwrap();
        assert_eq!(parsed.xid, 0x1234_5678);
        assert_eq!(parsed.yiaddr, "192.168.1.10".parse::<Ipv4Addr>().unwrap());
        assert_eq!(parsed.chaddr, PC_MAC);
        assert_eq!(parsed.options.message_type, Some(5));
        assert_eq!(
            parsed.options.subnet_mask,
            Some("255.255.255.0".parse::<Ipv4Addr>().unwrap())
        );
        assert_eq!(
            parsed.options.router,
            Some("192.168.1.1".parse::<Ipv4Addr>().unwrap())
        );
        assert_eq!(
            parsed.options.dns,
            Some("8.8.8.8".parse::<Ipv4Addr>().unwrap())
        );
        assert_eq!(
            parsed.options.server_id,
            Some("192.168.1.1".parse::<Ipv4Addr>().unwrap())
        );
        assert_eq!(
            prefix_from_mask(parsed.options.subnet_mask.unwrap()),
            Some(24)
        );
    }

    #[test]
    fn a_dhcp_discover_parses_back_as_a_discover() {
        let cfg = config(None);
        let payload = dhcp_payload(&cfg, 7, 1, None, None);
        let parsed = parse_dhcp(&payload).unwrap();
        assert_eq!(parsed.xid, 7);
        assert_eq!(parsed.options.message_type, Some(1));
        assert_eq!(parsed.chaddr, PC_MAC);
    }

    #[test]
    fn a_quoted_packet_may_be_shorter_than_its_header_says() {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&60u16.to_be_bytes());
        packet[9] = 1;
        let parsed = parse_ipv4(&packet).unwrap();
        assert_eq!(parsed.protocol, 1);
        assert_eq!(parsed.payload.len(), 8);
    }

    #[test]
    fn a_dns_query_is_well_formed() {
        let query = dns_query("router.lab", 0x42).unwrap();
        assert_eq!(u16::from_be_bytes([query[0], query[1]]), 0x42);
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
        assert!(query.windows(6).any(|w| w == b"router"));
        assert!(dns_query("../bad", 1).is_none());
        assert!(dns_query("", 1).is_none());
    }

    #[test]
    fn a_ping_for_our_own_address_answers_locally() {
        let (mut shell, _dir) = temp_shell("ping-self");
        let out = run(&mut shell, "ping 10.0.0.2 2\r");
        assert!(out.contains("84 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=0.0 ms"));
        assert!(out.contains("2 packets transmitted, 2 packets received, 0% packet loss"));
        assert!(!shell.busy());
    }

    #[test]
    fn a_ping_over_the_tap_learns_arp_and_counts_the_reply() {
        const GW_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let (mut shell, _dir) = temp_shell("ping-wire");
        let now = Instant::now();
        shell.input(1, b"ping 10.0.0.1 1\r", now);
        let packet = shell.take_packets();
        assert_eq!(packet.len(), 1);
        let arp = parse_frame(&packet[0]).unwrap();
        assert_eq!(arp.ethertype, ARP_ETHERTYPE);
        assert_eq!(arp.dst, [0xff; 6]);
        assert_eq!(
            parse_arp(arp.payload).unwrap().target_ip,
            "10.0.0.1".parse::<Ipv4Addr>().unwrap()
        );

        let gateway: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let mut reply = arp_request(GW_MAC, gateway, config(None).ip);
        reply[6..8].copy_from_slice(&2u16.to_be_bytes());
        let reply = build_frame(PC_MAC, GW_MAC, ARP_ETHERTYPE, &reply, None);
        shell.on_frame(&parse_frame(&reply).unwrap(), now);
        shell.tick(now);
        let packet = shell.take_packets();
        assert_eq!(packet.len(), 1);
        let request = parse_frame(&packet[0]).unwrap();
        let request = parse_ipv4(request.payload).unwrap();
        let (kind, _, rest) = parse_icmp(request.payload).unwrap();
        assert_eq!(kind, 8);
        let seq = u16::from_be_bytes([rest[2], rest[3]]);
        let mut icmp = request.payload.to_vec();
        icmp[0] = 0;
        icmp[2] = 0;
        icmp[3] = 0;
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let answer = ipv4_packet(request.dst, request.src, 1, 64, &icmp);
        let answer = build_frame(PC_MAC, GW_MAC, IPV4_ETHERTYPE, &answer, None);
        shell.on_frame(&parse_frame(&answer).unwrap(), now);
        shell.tick(now);
        let out = String::from_utf8(shell.take_output()).unwrap();
        assert!(out.contains("84 bytes from 10.0.0.1: icmp_seq="), "{out}");
        assert!(out.contains("ttl=64"), "{out}");
        assert!(
            out.contains("1 packets transmitted, 1 packets received, 0% packet loss"),
            "{out}"
        );
        assert_eq!(seq, 1);
        assert!(!shell.busy());
        assert_eq!(shell.arp.len(), 1);
    }

    #[test]
    fn ipv6_commands_say_that_it_is_not_supported() {
        let (mut shell, _dir) = temp_shell("ipv6");
        for command in [
            "ipv6 2001:db8::1/64",
            "ipv6 dhcp",
            "ipv6 dns 2001:4860:4860::8888",
        ] {
            let out = run(&mut shell, &format!("{command}\r"));
            assert!(
                out.contains("IPv6 is not supported by this agent yet"),
                "{out}"
            );
        }
    }
    #[test]
    #[ignore = "needs /dev/net/tun and CAP_NET_ADMIN; run it on a lab computer"]
    fn a_real_virtual_pc_answers_its_shell() {
        use std::io::{Read, Write};
        let root = std::env::temp_dir().join(format!("nervi-vpc-smoke-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = Paths {
            labs: root.join("labs"),
            run: root.join("run"),
            images: root.join("images"),
        };
        for dir in [&paths.labs, &paths.run, &paths.images] {
            fs::create_dir_all(dir).unwrap();
        }
        let engine = Engine { paths };
        let params = json!({
            "lab": "vpcsmoke", "node": "pc1", "ip": "10.99.99.2", "prefix": 24,
            "gateway": "10.99.99.1", "hostname": "smoke"
        });
        engine.apply(&params).unwrap();
        engine.power("vpcsmoke", "pc1", "on").unwrap();
        let socket = engine.socket("vpcsmoke", "pc1");
        let mut client = loop {
            match UnixStream::connect(&socket) {
                Ok(stream) => break stream,
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        let _ = client.read(&mut buf).unwrap();
        client.write_all(b"show ip\r").unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let n = client.read(&mut buf).unwrap();
        seen.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&seen);
        assert!(text.contains("smoke>"), "{text}");
        assert!(text.contains("IP 10.99.99.2/24"), "{text}");
        engine.delete("vpcsmoke", "pc1").unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}
