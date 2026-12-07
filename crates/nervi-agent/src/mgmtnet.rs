//! The per-lab management network (PROMPT §4.5 and the owner's dungeon checks): one bridge per lab, `nervi-<lab>-mgmt`, with the host at
//! `10.250.<index>.1/24`, a dnsmasq that hands out one reserved address per member and resolves the site's host to the host, a TCP relay
//! from the host's address to the site, and a firewall that lets nothing else in or out.
//!
//! The security fence is the kernel's port isolation (`bridge link set … isolated on`): a guest may talk to the host on the bridge and to
//! nothing else on it. nftables cannot do that part, because a bridge forwards frames below netfilter. The members are recorded in the
//! lab's own wiring file (`net.json`, through `net::LabNet::mgmt`), so a lab has one file that names everything it owns.
//!
//! A virtual machine's management NIC is the port named in `vm_apply`'s spec (`mgmt_port`), defined on this bridge with the deterministic
//! MAC `mac_for(lab, node, port)`; the tap is pinned by `net::port_dev`. A container gets the same veth plus
//! `lxc.net.<port>.ipv4.address`, so it needs no DHCP client. A VM gets its reserved address from this dnsmasq.
//!
//! The relay is a plain TCP forward to the site's host and port: TLS is not touched, so a certificate the site presents arrives exactly as
//! the browser would have received it. It is bound to the management address only, never to `0.0.0.0`.

use crate::net::{self, Engine};
use crate::vm::{mac_for, valid_name, Paths};
use crate::workloads::Runner;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

/// The management networks are `10.250.<index>.0/24`, as the clouds are `10.200.<index>.0/24`.
pub const MAX_MGMT_INDEX: u32 = 250;
/// The reserved addresses of the members: `.10` to `.250`, as the cloud's DHCP range.
const HOST_MIN: u32 = 10;
const HOST_MAX: u32 = 250;
/// How many connections the relay carries at once. More are closed at once, never queued.
pub const MAX_RELAY_CONNECTIONS: usize = 64;
/// The longest a member address may be looked up or a relay probe may wait.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// The hub's long request limit is 120 s and the site waits 130 s: everything here has to fit, with room to spare for the last step's own
/// 20 s (an SSH check started at the end of the budget can still take that long).
const TEST_BUDGET: Duration = Duration::from_secs(95);
/// One SSH check of `mgmt_test` (a device that has not answered in this long is not going to).
const SSH_TIMEOUT_SECONDS: u64 = 15;
/// The TLS handshake through the relay is a probe, not a download.
const TLS_TIMEOUT: Duration = Duration::from_secs(5);
/// The kernel's limit for a network device name (`IFNAMSIZ` is 16, the last byte being the terminator).
const NAME_MAX: usize = 15;

/// One device port on the management network, with the address reserved for it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Member {
    pub node: String,
    pub port: u32,
    /// `10.250.<index>.<n>`, stable for as long as the member is one
    pub address: String,
}

/// The site's relay: where the host's management address forwards connections.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Relay {
    pub host: String,
    pub port: u16,
}

/// The lab's management network, kept in its `net.json`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Mgmt {
    pub index: u32,
    pub members: Vec<Member>,
    pub relay: Relay,
}

impl Mgmt {
    pub fn has(&self, node: &str, port: u32) -> bool {
        self.members
            .iter()
            .any(|m| m.node == node && m.port == port)
    }

    pub fn address_of(&self, node: &str, port: u32) -> Option<&str> {
        self.members
            .iter()
            .find(|m| m.node == node && m.port == port)
            .map(|m| m.address.as_str())
    }

    /// The host's own address on the bridge, without the prefix.
    pub fn address(&self) -> String {
        format!("10.250.{}.1", self.index)
    }

    /// The host's address as `ip addr add` takes it.
    pub fn cidr(&self) -> String {
        format!("{}/24", self.address())
    }
}

impl Relay {
    /// A target may be a host name or an IPv4 address; nothing else is accepted, so it can never be read as a dnsmasq or `ip` argument.
    pub fn check(&self) -> Result<(), String> {
        if self.port == 0 {
            return Err("the relay port goes from 1 to 65535".into());
        }
        if !valid_host(&self.host) {
            return Err("the relay host is not a host name or an address".into());
        }
        Ok(())
    }

    /// Where a connection is forwarded, when the target is allowed at all. Nothing else is ever dialled.
    pub fn destination(&self) -> Option<(String, u16)> {
        self.check().ok().map(|()| (self.host.clone(), self.port))
    }

    /// The allowlist: only the site's own host and port may be reached through this relay.
    pub fn allows(&self, host: &str, port: u16) -> bool {
        self.check().is_ok() && self.host.eq_ignore_ascii_case(host) && self.port == port
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && !host.starts_with('.')
        && !host.ends_with('-')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// The management bridge of a lab. The owner's name is `nervi-<lab>-mgmt`, but the kernel allows 15 characters and a lab's agent name
/// grows with its database id (`l1000` is five), so a longer name falls back to a short, stable one. The answer and `net_list` carry
/// whichever name is used, and nothing else guesses it.
pub fn bridge_name(lab: &str) -> String {
    let long = format!("nervi-{lab}-mgmt");
    if long.len() <= NAME_MAX {
        long
    } else {
        format!("nervim-{}", net::lab_tag(lab))
    }
}

/// Whether a bridge name is one of this module's (`nervi-<lab>-mgmt`, or its short form).
pub fn is_mgmt_bridge(name: &str) -> bool {
    (name.starts_with("nervi-") && name.ends_with("-mgmt"))
        || (name.starts_with("nervim-") && name.len() == 11)
}

/// 1 to 250: index 0 would be the network address of `10.250.0.0/24`.
pub fn check_index(index: u32) -> Result<(), String> {
    if (1..=MAX_MGMT_INDEX).contains(&index) {
        Ok(())
    } else {
        Err(format!(
            "the management network number goes from 1 to {MAX_MGMT_INDEX}"
        ))
    }
}

fn index_octet(index: u32) -> Result<u8, String> {
    check_index(index)?;
    u8::try_from(index).map_err(|_| "that management network number does not fit".to_string())
}

/// The members the network should have: those already on it keep their address, and each new one gets the lowest free address from `.10`
/// to `.250`. Old members that were not asked for are dropped, and their addresses become free again.
pub fn allocate(
    index: u32,
    existing: &[Member],
    wanted: &[(String, u32)],
) -> Result<Vec<Member>, String> {
    check_index(index)?;
    let mut out: Vec<Member> = Vec::new();
    for (node, port) in wanted {
        if let Some(kept) = existing.iter().find(|m| m.node == *node && m.port == *port) {
            if !out.iter().any(|m| m.node == *node && m.port == *port) {
                out.push(kept.clone());
            }
        }
    }
    let mut used: BTreeSet<u32> = out.iter().filter_map(|m| host_of(&m.address)).collect();
    for (node, port) in wanted {
        if out.iter().any(|m| m.node == *node && m.port == *port) {
            continue;
        }
        let host = (HOST_MIN..=HOST_MAX)
            .find(|h| !used.contains(h))
            .ok_or_else(|| {
                format!(
                    "the management network is full: {} reserved addresses at most",
                    HOST_MAX - HOST_MIN + 1
                )
            })?;
        used.insert(host);
        out.push(Member {
            node: node.clone(),
            port: *port,
            address: format!("10.250.{index}.{host}"),
        });
    }
    Ok(out)
}

fn host_of(address: &str) -> Option<u32> {
    let last = address.rsplit('.').next()?;
    last.parse()
        .ok()
        .filter(|h| (HOST_MIN..=HOST_MAX).contains(h))
}

/// The dnsmasq command line for one management bridge: no upstream resolver, one address per member, the site's host name pointed at
/// the host, and **no router option** (`--dhcp-option=3` with no value sends an empty one), so a guest never gets a second default route.
pub fn dnsmasq_args(mgmt: &Mgmt, lab: &str, bridge: &str, dir: &Path, exclude: &[String]) -> Vec<String> {
    let i = mgmt.index;
    let host = mgmt.address();
    let mut args: Vec<String> = vec![
        "--conf-file=".into(),
        "--no-resolv".into(),
        format!("--interface={bridge}"),
        "--bind-interfaces".into(),
        "--except-interface=lo".into(),
        format!("--listen-address={host}"),
        format!("--dhcp-range=10.250.{i}.{HOST_MIN},10.250.{i}.{HOST_MAX},255.255.255.0,12h"),
        "--dhcp-option=3".into(),
        format!("--dhcp-option=option:dns-server,{host}"),
    ];
    // dnsmasq also binds the IPv6 link-local address of every interface, whatever --interface says, so a second dnsmasq on the same
    // computer (another lab's cloud, say) makes this one fail with "Address already in use" on that link-local. Exclude the others.
    for name in exclude {
        args.push(format!("--except-interface={name}"));
    }
    for member in &mgmt.members {
        args.push(format!(
            "--dhcp-host={},{}",
            mac_for(lab, &member.node, member.port),
            member.address
        ));
    }
    args.push(format!("--address=/{}/{}", mgmt.relay.host, host));
    args.push(format!(
        "--dhcp-leasefile={}",
        dir.join("mgmt.dnsmasq.leases").display()
    ));
    args.push(format!(
        "--pid-file={}",
        dir.join("mgmt.dnsmasq.pid").display()
    ));
    args.push("--no-hosts".into());
    args
}

/// Every interface except the management bridge and loopback: dnsmasq's link-local sockets on those are what another dnsmasq holds.
fn other_interfaces(bridge: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .filter(|name| name != "lo" && name != bridge)
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

// ---- the host side ----

/// The management bridge and the host's address on it, made if they are not there (the address is added even to a bridge that exists).
pub fn ensure_bridge(runner: &dyn Runner, bridge: &str, cidr: &str) -> Result<(), String> {
    if runner.run("ip", &["link", "show", bridge]).is_err() {
        runner
            .run(
                "ip",
                &[
                    "link",
                    "add",
                    "name",
                    bridge,
                    "type",
                    "bridge",
                    "stp_state",
                    "0",
                ],
            )
            .map_err(|e| format!("could not make the management bridge {bridge}: {e}"))?;
    }
    let have = runner
        .run("ip", &["-o", "addr", "show", "dev", bridge])
        .unwrap_or_default();
    if !have.contains(cidr) {
        runner
            .run("ip", &["addr", "add", cidr, "dev", bridge])
            .map_err(|e| format!("the management address {cidr} was refused: {e}"))?;
    }
    runner
        .run("ip", &["link", "set", bridge, "up"])
        .map(|_| ())
        .map_err(|e| format!("the management bridge {bridge} could not be brought up: {e}"))
}

/// The port isolation fence on one device.
pub fn isolate(runner: &dyn Runner, dev: &str) -> Result<(), String> {
    runner
        .run("bridge", &["link", "set", "dev", dev, "isolated", "on"])
        .map(|_| ())
        .map_err(|e| format!("bridge: {e}"))
}

fn dnsmasq_pid(pid_file: &Path, bridge: &str) -> Option<i32> {
    let pid: i32 = fs::read_to_string(pid_file).ok()?.trim().parse().ok()?;
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let text = String::from_utf8_lossy(&cmdline);
    // a pid reused by another dnsmasq (or another lab's) is not this lab's server
    (text.contains("dnsmasq") && text.contains(&format!("--interface={bridge}"))).then_some(pid)
}

fn dnsmasq_alive(pid_file: &Path, bridge: &str) -> bool {
    dnsmasq_pid(pid_file, bridge).is_some()
}

fn stop_dnsmasq(dir: &Path, pid_file: &Path, bridge: &str) {
    if let Some(pid) = dnsmasq_pid(pid_file, bridge) {
        // SAFETY: plain kill(2) of a process whose command line was just checked to be this lab's dnsmasq.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    for name in [
        "mgmt.dnsmasq.pid",
        "mgmt.dnsmasq.args",
        "mgmt.dnsmasq.leases",
    ] {
        let _ = fs::remove_file(dir.join(name));
    }
}

fn ensure_dnsmasq(engine: &Engine, lab: &str, mgmt: &Mgmt, bridge: &str) -> Result<(), String> {
    let dir = engine.paths.run.join(lab);
    fs::create_dir_all(&dir).map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
    let args = dnsmasq_args(mgmt, lab, bridge, &dir, &other_interfaces(bridge));
    let args_file = dir.join("mgmt.dnsmasq.args");
    let leases = dir.join("mgmt.dnsmasq.leases");
    let pid_file = dir.join("mgmt.dnsmasq.pid");
    let same = fs::read_to_string(&args_file).is_ok_and(|t| t == args.join("\n"));
    if same && leases.exists() && dnsmasq_alive(&pid_file, bridge) {
        return Ok(());
    }
    stop_dnsmasq(&dir, &pid_file, bridge);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    engine
        .runner
        .run("dnsmasq", &refs)
        .map_err(|e| format!("dnsmasq: {e}"))?;
    fs::write(&args_file, args.join("\n"))
        .map_err(|e| format!("cannot write {}: {e}", args_file.display()))
}

/// The bridge, the host's address, the DHCP/DNS server and the relay: everything a port needs before it is plugged in.
pub fn prepare(engine: &Engine, lab: &str, mgmt: &Mgmt) -> Result<Vec<String>, String> {
    let bridge = bridge_name(lab);
    ensure_bridge(engine.runner, &bridge, &mgmt.cidr())?;
    ensure_dnsmasq(engine, lab, mgmt, &bridge)?;
    let mut warnings = Vec::new();
    if let Some(warning) = ensure_relay(lab, mgmt, false)? {
        warnings.push(warning);
    }
    Ok(warnings)
}

/// The fence again for every member whose device is on the computer (a sync of a lab that was already running, not only a fresh start).
pub fn enforce(engine: &Engine, lab: &str, mgmt: &Mgmt) -> Vec<String> {
    let mut warnings = Vec::new();
    for member in &mgmt.members {
        let Some(info) = engine.node_info(lab, &member.node) else {
            continue;
        };
        if !engine.running(&info, lab, &member.node) {
            continue;
        }
        let dev = net::port_dev(lab, &member.node, member.port);
        if let Err(e) = isolate(engine.runner, &dev) {
            warnings.push(format!(
                "{} port {}: the management port is not isolated: {e}",
                member.node, member.port
            ));
        }
    }
    warnings
}

/// Everything a management network leaves on the computer goes: the relay, the DHCP server and the bridge. Safe to call when there is
/// nothing, and it needs no wiring file (a lab that was deleted still has its relay running in this process).
pub fn teardown(engine: &Engine, lab: &str) {
    stop_relay(lab);
    let dir = engine.paths.run.join(lab);
    let bridge = bridge_name(lab);
    stop_dnsmasq(&dir, &dir.join("mgmt.dnsmasq.pid"), &bridge);
    if engine.ip(&["link", "show", &bridge]).is_ok() {
        let _ = engine.ip(&["link", "del", &bridge]);
    }
}

/// Management bridges and relays of labs that no longer have a management network (a wiring file that went away, a lab deleted while the
/// agent was down). Returns the bridges it removed.
pub fn sweep(engine: &Engine) -> Vec<String> {
    let kept: Vec<String> = engine
        .labs()
        .into_iter()
        .filter(|lab| engine.load(lab).mgmt.is_some())
        .collect();
    let wanted: Vec<String> = kept.iter().map(|lab| bridge_name(lab)).collect();
    for lab in running_relays().keys().cloned().collect::<Vec<_>>() {
        if !kept.contains(&lab) {
            stop_relay(&lab);
        }
    }
    let mut removed = Vec::new();
    for name in bridge_names(engine) {
        if !is_mgmt_bridge(&name) || wanted.contains(&name) {
            continue;
        }
        if engine.ip(&["link", "del", &name]).is_ok() {
            removed.push(name);
        }
    }
    removed
}

fn bridge_names(engine: &Engine) -> Vec<String> {
    engine
        .ip(&["-o", "link", "show", "type", "bridge"])
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .map(|name| name.trim_end_matches(':').to_string())
        .collect()
}

// ---- what a node is given at apply time ----

/// The management port of one node, as `vm_apply` / `ct_apply` need it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nic {
    pub port: u32,
    pub bridge: String,
    /// this member's reserved address, without the prefix (`10.250.<index>.<n>`)
    pub address: String,
    /// the host's address on the bridge, with the prefix (`10.250.<index>.1/24`)
    pub host: String,
}

impl Nic {
    /// The host's address without the prefix, as a DNS server is named.
    pub fn host_address(&self) -> &str {
        self.host.split('/').next().unwrap_or(&self.host)
    }
}

/// The NIC a node gets when the site names a management port. `None` when the lab has no management network (the field is then simply
/// ignored, as the playground path asks) or the site names no port. A port named but not a member is refused: the site must call
/// `net_mgmt` with it first, or the node would boot without its reserved address.
pub fn nic_for(
    paths: &Paths,
    lab: &str,
    node: &str,
    port: Option<u32>,
) -> Result<Option<Nic>, String> {
    let Some(port) = port else {
        return Ok(None);
    };
    let wiring = net::load_net(&paths.labs, lab);
    let Some(mgmt) = wiring.mgmt else {
        return Ok(None);
    };
    let Some(address) = mgmt.address_of(node, port) else {
        return Err(format!(
            "port {port} of {node} is not a member of the lab's management network; call net_mgmt with it first"
        ));
    };
    Ok(Some(Nic {
        port,
        bridge: bridge_name(lab),
        address: address.to_string(),
        host: mgmt.cidr(),
    }))
}

/// A port number that may be in a spec (`null` and absence both mean none).
pub fn option_port(value: &Value, key: &str) -> Result<Option<u32>, String> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| format!("{key} must be a port number")),
    }
}

// ---- the relay ----

struct RelayTask {
    target: Relay,
    addr: SocketAddrV4,
    task: tokio::task::JoinHandle<()>,
}

fn relays() -> &'static Mutex<HashMap<String, RelayTask>> {
    static RELAYS: std::sync::OnceLock<Mutex<HashMap<String, RelayTask>>> =
        std::sync::OnceLock::new();
    RELAYS.get_or_init(Default::default)
}

fn running_relays() -> std::sync::MutexGuard<'static, HashMap<String, RelayTask>> {
    relays().lock().unwrap_or_else(|e| e.into_inner())
}

/// Keeps one relay for the lab listening on the management address. A relay that is already up is left alone unless `restart`: a changed
/// target is never applied behind the site's back, it waits for the next `net_mgmt` (which restarts it).
fn ensure_relay(lab: &str, mgmt: &Mgmt, restart: bool) -> Result<Option<String>, String> {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        // not inside the agent's runtime (a unit test): there is no listener to keep
        return Ok(None);
    };
    let addr = SocketAddrV4::new(
        Ipv4Addr::new(10, 250, index_octet(mgmt.index)?, 1),
        mgmt.relay.port,
    );
    let old = {
        let mut running = running_relays();
        match running.remove(lab) {
            Some(task) if !task.task.is_finished() && !restart => {
                let warning = if task.target == mgmt.relay && task.addr == addr {
                    None
                } else {
                    Some(format!(
                        "the relay of {lab} is still on {} and only net_mgmt may move it to {addr}",
                        task.addr
                    ))
                };
                running.insert(lab.to_string(), task);
                return Ok(warning);
            }
            old => old,
        }
    };
    if let Some(task) = old {
        task.task.abort();
        // wait for the old listener to close, so the new one can take the same address at once
        let _ = handle.block_on(task.task);
    }
    let listener = handle
        .block_on(TcpListener::bind(addr))
        .map_err(|e| format!("the relay could not listen on {addr}: {e}"))?;
    let target = mgmt.relay.clone();
    let task = handle.spawn(serve(listener, target.clone()));
    running_relays().insert(lab.to_string(), RelayTask { target, addr, task });
    Ok(None)
}

fn stop_relay(lab: &str) {
    if let Some(task) = running_relays().remove(lab) {
        task.task.abort();
    }
}

fn relay_listening(lab: &str) -> bool {
    running_relays()
        .get(lab)
        .is_some_and(|task| !task.task.is_finished())
}

/// The relay: accept a connection, dial the site, copy bytes both ways until both sides are done. Nothing is parsed, so TLS survives.
async fn serve(listener: TcpListener, target: Relay) {
    let Some((host, port)) = target.destination() else {
        return;
    };
    let limit = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_RELAY_CONNECTIONS));
    // the set is dropped with this task, so a relay that is stopped also closes its open connections
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let Ok((mut client, _)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            // all 64 are in use: this one is closed at once
            continue;
        };
        let host = host.clone();
        connections.spawn(async move {
            let _permit = permit;
            let upstream = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect((host.as_str(), port)),
            )
            .await;
            if let Ok(Ok(mut upstream)) = upstream {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });
        while connections.try_join_next().is_some() {}
    }
}

// ---- what the site asks ----

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is missing"))
}

fn number(params: &Value, key: &str) -> Result<u32, String> {
    params
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{key} is missing"))
}

fn members_of(params: &Value) -> Result<Vec<(String, u32)>, String> {
    let ends: Vec<net::End> =
        serde_json::from_value(params.get("members").cloned().unwrap_or(Value::Null))
            .map_err(|_| "members must be a list of {node, port}".to_string())?;
    Ok(ends.into_iter().map(|e| (e.node, e.port)).collect())
}

fn check_members(
    engine: &Engine,
    lab: &str,
    wiring: &net::LabNet,
    wanted: &[(String, u32)],
) -> Result<(), String> {
    let mut seen: Vec<&str> = Vec::new();
    for (node, port) in wanted {
        if !valid_name(node) {
            return Err(format!("{node} is not a node name"));
        }
        if *port >= net::MAX_PORTS {
            return Err(format!("a node has at most {} ports", net::MAX_PORTS));
        }
        if seen.contains(&node.as_str()) {
            return Err(format!("node {node} can have one management port"));
        }
        seen.push(node);
        if let Some(info) = engine.node_info(lab, node) {
            if *port >= info.count {
                return Err(format!(
                    "node {node} has {} ports, so there is no port {port}",
                    info.count
                ));
            }
        }
        let end = net::End {
            node: node.clone(),
            port: *port,
        };
        if let Some(other) = Engine::used_by(wiring, &end, None) {
            return Err(format!(
                "port {port} of {node} is already plugged into {other}; a management port cannot share it"
            ));
        }
    }
    Ok(())
}

fn members_json(lab: &str, mgmt: &Mgmt) -> Vec<Value> {
    mgmt.members
        .iter()
        .map(|member| {
            json!({
                "node": member.node, "port": member.port,
                "mac": mac_for(lab, &member.node, member.port),
                "address": member.address,
            })
        })
        .collect()
}

fn relay_json(mgmt: &Mgmt, listening: bool) -> Value {
    json!({
        "host": mgmt.relay.host, "port": mgmt.relay.port,
        "address": format!("{}:{}", mgmt.address(), mgmt.relay.port),
        "listening": listening,
    })
}

fn member_isolation(sys: &Path, lab: &str, member: &Member) -> Option<bool> {
    fs::read_to_string(
        sys.join(net::port_dev(lab, &member.node, member.port))
            .join("brport")
            .join("isolated"),
    )
    .ok()
    .map(|text| text.trim() == "1")
}

/// Whether every member whose device is on the computer has its fence on. A member that is off has no device to isolate.
pub fn all_isolated(sys: &Path, lab: &str, mgmt: &Mgmt) -> bool {
    mgmt.members
        .iter()
        .all(|member| member_isolation(sys, lab, member).unwrap_or(true))
}

/// What `net_list` says about a lab's management network (null when it has none).
pub fn describe(lab: &str, mgmt: Option<&Mgmt>, sys: &Path) -> Value {
    let Some(mgmt) = mgmt else {
        return Value::Null;
    };
    let members: Vec<Value> = mgmt
        .members
        .iter()
        .map(|member| {
            json!({
                "node": member.node, "port": member.port,
                "mac": mac_for(lab, &member.node, member.port),
                "address": member.address,
                // the marking the site uses to refuse a cable on this port
                "mgmt": true,
            })
        })
        .collect();
    json!({
        "bridge": bridge_name(lab),
        "address": mgmt.cidr(),
        "index": mgmt.index,
        "relay": relay_json(mgmt, relay_listening(lab)),
        "members": members,
        "isolated": all_isolated(sys, lab, mgmt),
    })
}

/// `net_mgmt`: make (or re-make) the lab's management network. Idempotent: the same call twice changes nothing on the computer.
pub fn request_mgmt(engine: &Engine, params: &Value) -> Result<Value, String> {
    let _guard = net::lock();
    let lab = text(params, "lab")?;
    if !valid_name(lab) {
        return Err("that is not a lab name".into());
    }
    let index = number(params, "index")?;
    check_index(index)?;
    let relay: Relay = serde_json::from_value(params.get("relay").cloned().unwrap_or(Value::Null))
        .map_err(|_| "relay must be {host, port}".to_string())?;
    relay.check()?;
    let wanted = members_of(params)?;
    let mut wiring = engine.load(lab);
    for other in engine.labs().into_iter().filter(|other| other != lab) {
        if net::load_net(&engine.paths.labs, &other)
            .mgmt
            .is_some_and(|m| m.index == index)
        {
            return Err(format!(
                "10.250.{index}.0/24 is already the management network of lab {other}"
            ));
        }
    }
    check_members(engine, lab, &wiring, &wanted)?;
    let existing = wiring
        .mgmt
        .as_ref()
        .map(|m| m.members.clone())
        .unwrap_or_default();
    let previous_index = wiring.mgmt.as_ref().map(|m| m.index);
    let members = allocate(index, &existing, &wanted)?;
    let mgmt = Mgmt {
        index,
        members,
        relay,
    };
    wiring.mgmt = Some(mgmt.clone());
    engine.save(lab, &wiring)?;
    // the bridge and its address first (the relay binds to that address), then the whole wiring: DHCP, DNS, ports, the fence, the firewall
    let bridge = bridge_name(lab);
    if let Some(old) = previous_index.filter(|old| *old != index) {
        // a lab whose number changed must not keep the old address on its bridge
        let _ = engine.ip(&["addr", "del", &format!("10.250.{old}.1/24"), "dev", &bridge]);
    }
    ensure_bridge(engine.runner, &bridge, &mgmt.cidr())?;
    let _ = ensure_relay(lab, &mgmt, true)?;
    let answer = engine.sync_lab(lab)?;
    let mut warnings: Vec<Value> = answer["warnings"].as_array().cloned().unwrap_or_default();
    if warnings.is_empty() && !all_isolated(Path::new("/sys/class/net"), lab, &mgmt) {
        warnings.push(json!(
            "a management port is not isolated: guest-to-guest traffic on the management bridge is not fenced"
        ));
    }
    Ok(json!({
        "lab": lab,
        "bridge": bridge,
        "address": mgmt.cidr(),
        "index": index,
        "members": members_json(lab, &mgmt),
        "relay": relay_json(&mgmt, relay_listening(lab)),
        "isolated": all_isolated(Path::new("/sys/class/net"), lab, &mgmt),
        "warnings": warnings,
    }))
}

/// `net_mgmt_delete`: take the lab's management network away entirely.
pub fn request_delete(engine: &Engine, params: &Value) -> Result<Value, String> {
    let _guard = net::lock();
    let lab = text(params, "lab")?;
    if !valid_name(lab) {
        return Err("that is not a lab name".into());
    }
    let mut wiring = engine.load(lab);
    let removed = wiring.mgmt.take().is_some();
    if removed {
        engine.save(lab, &wiring)?;
    }
    // the ports go back to where their cables say (or to the parked bridge), then the bridge, the server, the relay and the rules go
    engine.sync_lab(lab)?;
    if engine.load(lab).mgmt.is_none() {
        teardown(engine, lab);
    }
    Ok(json!({"lab": lab, "removed": removed}))
}

// ---- mgmt_test ----

fn step(name: impl Into<String>, check: impl FnOnce() -> Result<String, String>) -> Value {
    let name = name.into();
    match check() {
        Ok(detail) => json!({"name": name, "ok": true, "detail": detail}),
        Err(detail) => json!({"name": name, "ok": false, "detail": detail}),
    }
}

/// The host-side steps of `mgmt_test`: the bridge, every member's fence, the DHCP/DNS settings, the DNS answer, the relay's TCP port and
/// (on 443) a TLS handshake. Each step catches its own failure, so the list always reaches the end.
pub fn host_steps(
    engine: &Engine,
    lab: &str,
    mgmt: Option<&Mgmt>,
    sys: &Path,
    timeout: Duration,
) -> Vec<Value> {
    let Some(mgmt) = mgmt else {
        return vec![step("the lab has a management network", || {
            Err(format!("lab {lab} has no management network"))
        })];
    };
    let bridge = bridge_name(lab);
    let mut steps = vec![step(format!("the bridge {bridge} is up"), || {
        let out = engine
            .ip(&["-o", "link", "show", &bridge])
            .map_err(|e| format!("the bridge is not there: {e}"))?;
        if out.contains("UP") {
            Ok(format!("{bridge} carries the host's address"))
        } else {
            Err(format!("{bridge} is down"))
        }
    })];
    for member in &mgmt.members {
        steps.push(step(
            format!("{} port {} is isolated", member.node, member.port),
            || match member_isolation(sys, lab, member) {
                Some(true) => Ok("isolated on".into()),
                Some(false) => Err("the kernel says this port is not isolated".into()),
                None => Err("its device is not on this computer (is the node off?)".into()),
            },
        ));
    }
    steps.push(step("the DHCP and DNS settings are in place", || {
        dnsmasq_state(engine, lab, mgmt, &bridge)
    }));
    let address = match index_octet(mgmt.index) {
        Ok(octet) => Ipv4Addr::new(10, 250, octet, 1),
        Err(why) => {
            steps.push(step("the management address is valid", || Err(why)));
            return steps;
        }
    };
    steps.push(step(
        format!("DNS answers {} with {}", mgmt.relay.host, address),
        || {
            let found = dns_a(address, &mgmt.relay.host, timeout)?;
            if found == address {
                Ok(found.to_string())
            } else {
                Err(format!("{found} instead of {address}"))
            }
        },
    ));
    let relay_addr = SocketAddr::from((address, mgmt.relay.port));
    steps.push(step(
        format!("the relay accepts a connection on {relay_addr}"),
        || tcp_probe(relay_addr, timeout),
    ));
    if mgmt.relay.port == 443 {
        steps.push(step(
            format!(
                "a TLS handshake through the relay reaches {}",
                mgmt.relay.host
            ),
            || tls_probe(engine.runner, relay_addr, &mgmt.relay.host),
        ));
    }
    steps
}

fn dnsmasq_state(engine: &Engine, lab: &str, mgmt: &Mgmt, bridge: &str) -> Result<String, String> {
    let dir = engine.paths.run.join(lab);
    let args_file = dir.join("mgmt.dnsmasq.args");
    let text =
        fs::read_to_string(&args_file).map_err(|e| format!("{}: {e}", args_file.display()))?;
    let i = mgmt.index;
    let mut needed = vec![
        format!("--dhcp-range=10.250.{i}.{HOST_MIN},10.250.{i}.{HOST_MAX},255.255.255.0,12h"),
        "--dhcp-option=3".into(),
        format!("--address=/{}/{}", mgmt.relay.host, mgmt.address()),
        "--no-resolv".into(),
    ];
    for member in &mgmt.members {
        needed.push(format!(
            "--dhcp-host={},{}",
            mac_for(lab, &member.node, member.port),
            member.address
        ));
    }
    for line in &needed {
        if !text.lines().any(|l| l == line) {
            return Err(format!("{line} is missing"));
        }
    }
    if text
        .lines()
        .any(|l| l.starts_with("--dhcp-option=option:router"))
        || text.lines().any(|l| l == "--dhcp-option=3,")
    {
        return Err("a router option is set; a guest would get a second default route".into());
    }
    if !dnsmasq_alive(&dir.join("mgmt.dnsmasq.pid"), bridge) {
        return Err("the DHCP server is not running".into());
    }
    Ok(format!("{} members by DHCP and DNS", mgmt.members.len()))
}

fn tcp_probe(addr: SocketAddr, timeout: Duration) -> Result<String, String> {
    TcpStream::connect_timeout(&addr, timeout)
        .map(|stream| {
            drop(stream);
            format!("connected to {addr}")
        })
        .map_err(|e| format!("no connection to {addr}: {e}"))
}

/// A handshake through the relay, with the computer's own `openssl` (the agent has no TLS code of its own, and adding one would mean a new
/// crate). The certificate is not verified here: the question is whether the site answers through the relay at all.
fn tls_probe(runner: &dyn Runner, addr: SocketAddr, host: &str) -> Result<String, String> {
    if !runner.installed("openssl") {
        return Err(
            "openssl is not installed on this computer, so only the TCP step could be checked"
                .into(),
        );
    }
    let (ran, out) = runner
        .run_limited(
            "openssl",
            &[
                "s_client",
                "-connect",
                &addr.to_string(),
                "-servername",
                host,
            ],
            None,
            TLS_TIMEOUT,
        )
        .map_err(|e| format!("the handshake failed: {e}"))?;
    if ran
        && (out.contains("CONNECTION ESTABLISHED")
            || (out.contains("New, ") && out.contains("Cipher is")))
    {
        Ok(format!("the site answered a TLS handshake as {host}"))
    } else {
        Err("the site did not answer with a TLS handshake in five seconds".into())
    }
}

fn ssh_step_name(entry: &Value) -> String {
    match (
        entry.get("node").and_then(Value::as_str),
        entry.get("host").and_then(Value::as_str),
    ) {
        (Some(node), Some(host)) => format!("SSH to {node} at {host}"),
        _ => "SSH to a device".to_string(),
    }
}

/// One SSH check, with the same `mgmt_exec` path the site's management checks use: the password never reaches a command line.
async fn ssh_step(entry: &Value) -> Value {
    let name = ssh_step_name(entry);
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("show version");
    let params = json!({
        "host": entry.get("host").cloned().unwrap_or(Value::Null),
        "port": entry.get("port").cloned().unwrap_or(Value::Null),
        "username": entry.get("username").cloned().unwrap_or(Value::Null),
        "password": entry.get("password").cloned().unwrap_or(Value::Null),
        "command": command,
        "timeout": SSH_TIMEOUT_SECONDS,
    });
    let answer = match tokio::time::timeout(
        Duration::from_secs(SSH_TIMEOUT_SECONDS + 5),
        crate::mgmt::handle("mgmt_exec", &params),
    )
    .await
    {
        Ok(answer) => answer,
        Err(_) => {
            return json!({"name": name, "ok": false, "detail": "the device did not answer in time"})
        }
    };
    match answer {
        Some(Ok(answer)) => {
            let ok = answer["ok"].as_bool().unwrap_or(false);
            let out = answer["out"].as_str().unwrap_or("").trim().to_string();
            let detail: String = out.chars().take(300).collect();
            json!({
                "name": name, "ok": ok,
                "detail": if detail.is_empty() { "the device answered".to_string() } else { detail },
            })
        }
        Some(Err(why)) => json!({"name": name, "ok": false, "detail": why}),
        None => {
            json!({"name": name, "ok": false, "detail": "the SSH check is not available in this agent"})
        }
    }
}

/// `mgmt_test {lab, ssh: [{node, host, port, username, password}]}`: every check, each with its own answer, inside the hub's 120 s.
async fn test(params: &Value) -> Result<Value, String> {
    let lab = text(params, "lab")?.to_string();
    if !valid_name(&lab) {
        return Err("that is not a lab name".into());
    }
    let ssh = params
        .get("ssh")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let started = Instant::now();
    let for_host = lab.clone();
    let on_host = tokio::task::spawn_blocking(move || {
        let runner = crate::vm::LongRunner;
        let engine = Engine {
            runner: &runner,
            paths: Paths::from_env(),
            lxc_dir: crate::lxc::dir(),
        };
        let wiring = engine.load(&for_host);
        host_steps(
            &engine,
            &for_host,
            wiring.mgmt.as_ref(),
            Path::new("/sys/class/net"),
            PROBE_TIMEOUT,
        )
    });
    let mut steps = match tokio::time::timeout(TEST_BUDGET, on_host).await {
        Ok(Ok(steps)) => steps,
        Ok(Err(e)) => vec![too_long("the checks on this computer", &e.to_string())],
        Err(_) => vec![too_long(
            "the checks on this computer",
            "the test took too long",
        )],
    };
    for entry in &ssh {
        if started.elapsed() >= TEST_BUDGET {
            steps.push(too_long(&ssh_step_name(entry), "the test took too long"));
            continue;
        }
        steps.push(ssh_step(entry).await);
    }
    Ok(json!({"lab": lab, "steps": steps}))
}

/// A step that was not run because the sequence ran out of time.
fn too_long(name: &str, detail: &str) -> Value {
    json!({"name": name, "ok": false, "detail": detail})
}

/// The requests of this module. `None` for anything else, so the session sends it on.
pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    let method = method.to_string();
    let params = params.clone();
    match method.as_str() {
        "net_mgmt" | "net_mgmt_delete" => {
            let work = move || -> Result<Value, String> {
                let runner = crate::vm::LongRunner;
                let engine = Engine {
                    runner: &runner,
                    paths: Paths::from_env(),
                    lxc_dir: crate::lxc::dir(),
                };
                if method == "net_mgmt" {
                    request_mgmt(&engine, &params)
                } else {
                    request_delete(&engine, &params)
                }
            };
            Some(
                tokio::task::spawn_blocking(work)
                    .await
                    .unwrap_or_else(|e| Err(e.to_string())),
            )
        }
        "mgmt_test" => Some(test(&params).await),
        _ => None,
    }
}

// ---- DNS, with no crate: one A query and its answer ----

/// A DNS query for one IPv4 address (standard query, recursion asked for).
pub fn build_query(name: &str, id: u16) -> Result<Vec<u8>, String> {
    let name = name.trim_end_matches('.');
    if name.is_empty()
        || name.len() > 253
        || name.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("that is not a host name".into());
    }
    let mut query = Vec::with_capacity(32 + name.len());
    query.extend(id.to_be_bytes());
    query.extend([0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("that is not a host name".into());
        }
        query.push(label.len() as u8);
        query.extend(label.as_bytes());
    }
    query.push(0);
    query.extend([0x00, 0x01, 0x00, 0x01]);
    Ok(query)
}

/// The first IPv4 address of a DNS answer to `id`.
pub fn read_a_response(bytes: &[u8], id: u16) -> Result<Ipv4Addr, String> {
    if bytes.len() < 12 {
        return Err("the DNS answer is too short".into());
    }
    if u16::from_be_bytes([bytes[0], bytes[1]]) != id {
        return Err("the DNS answer is for another query".into());
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    if flags & 0x8000 == 0 {
        return Err("the DNS answer is not a response".into());
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(format!("DNS said no (code {rcode})"));
    }
    let questions = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let answers = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(bytes, at)? + 4;
        if at > bytes.len() {
            return Err("the DNS question is cut short".into());
        }
    }
    for _ in 0..answers {
        at = skip_name(bytes, at)?;
        if at + 10 > bytes.len() {
            return Err("the DNS answer is cut short".into());
        }
        let kind = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        let len = u16::from_be_bytes([bytes[at + 8], bytes[at + 9]]) as usize;
        at += 10;
        if at + len > bytes.len() {
            return Err("the DNS answer is cut short".into());
        }
        if kind == 1 && len == 4 {
            return Ok(Ipv4Addr::new(
                bytes[at],
                bytes[at + 1],
                bytes[at + 2],
                bytes[at + 3],
            ));
        }
        at += len;
    }
    Err("the DNS answer has no address".into())
}

fn skip_name(bytes: &[u8], mut at: usize) -> Result<usize, String> {
    loop {
        let Some(&len) = bytes.get(at) else {
            return Err("the DNS name is cut short".into());
        };
        if len == 0 {
            return Ok(at + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Ok(at + 2);
        }
        at += 1 + len as usize;
    }
}

/// Ask a DNS server for the address of `name`, with this computer's own socket.
pub fn dns_a(server: Ipv4Addr, name: &str, timeout: Duration) -> Result<Ipv4Addr, String> {
    let id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.subsec_millis() as u16 | 1);
    let query = build_query(name, id)?;
    let socket =
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|e| format!("a DNS socket: {e}"))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("a DNS socket: {e}"))?;
    socket
        .send_to(&query, (server, 53))
        .map_err(|e| format!("the DNS query to {server} did not leave: {e}"))?;
    let mut buffer = [0u8; 1500];
    let (read, _) = socket
        .recv_from(&mut buffer)
        .map_err(|e| format!("no DNS answer from {server}: {e}"))?;
    read_a_response(&buffer[..read], id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    // ---- a pretend computer ----

    #[derive(Default)]
    struct Fake {
        bridges: Mutex<BTreeSet<String>>,
        states: Mutex<HashMap<String, String>>,
        log: Mutex<Vec<Vec<String>>>,
        refuse_isolation: AtomicBool,
    }

    impl Fake {
        fn commands(&self, program: &str) -> Vec<String> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c[0] == program)
                .map(|c| c[1..].join(" "))
                .collect()
        }

        fn ran(&self, program: &str, text: &str) -> bool {
            self.commands(program).iter().any(|c| c.contains(text))
        }

        fn clear(&self) {
            self.log.lock().unwrap().clear();
        }
    }

    impl Runner for Fake {
        fn installed(&self, _: &str) -> bool {
            true
        }

        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            let mut entry = vec![program.to_string()];
            entry.extend(args.iter().map(|a| a.to_string()));
            self.log.lock().unwrap().push(entry);
            // every `lxc-*` command starts with `-P <folder>`, which this pretend computer does not need
            let args: &[&str] = match args {
                ["-P", _, rest @ ..] => rest,
                args => args,
            };
            match (program, args) {
                ("ip", ["link", "show", name]) => {
                    if self.bridges.lock().unwrap().contains(*name) {
                        Ok(format!(
                            "2: {name}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
                        ))
                    } else {
                        Err("does not exist".into())
                    }
                }
                ("ip", ["link", "add", "name", name, ..]) => {
                    self.bridges.lock().unwrap().insert(name.to_string());
                    Ok(String::new())
                }
                ("ip", ["link", "del", name]) => {
                    self.bridges.lock().unwrap().remove(*name);
                    Ok(String::new())
                }
                ("ip", ["-o", "link", "show", "type", "bridge"]) => Ok(self
                    .bridges
                    .lock()
                    .unwrap()
                    .iter()
                    .enumerate()
                    .map(|(i, b)| format!("{}: {b}: <BROADCAST,MULTICAST,UP> mtu 1500\n", i + 2))
                    .collect()),
                ("bridge", ["link", "set", "dev", _, "isolated", "on"]) => {
                    if self.refuse_isolation.load(Ordering::SeqCst) {
                        Err("RTNETLINK answers: Operation not supported".into())
                    } else {
                        Ok(String::new())
                    }
                }
                ("virsh", ["-c", "qemu:///system", "domstate", name]) => self
                    .states
                    .lock()
                    .unwrap()
                    .get(*name)
                    .cloned()
                    .ok_or_else(|| "no such domain".into()),
                ("lxc-info", ["-n", name, "-s", "-H"]) => self
                    .states
                    .lock()
                    .unwrap()
                    .get(*name)
                    .map(|s| s.to_uppercase())
                    .ok_or_else(|| "no such container".into()),
                _ => Ok(String::new()),
            }
        }
    }

    struct World {
        dir: PathBuf,
        fake: Fake,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    impl World {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("nervi-mgmt-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("labs")).unwrap();
            fs::create_dir_all(dir.join("run")).unwrap();
            World {
                dir,
                fake: Fake::default(),
            }
        }

        fn paths(&self) -> Paths {
            Paths {
                labs: self.dir.join("labs"),
                run: self.dir.join("run"),
                images: self.dir.join("images"),
            }
        }

        fn engine(&self) -> Engine<'_> {
            Engine {
                runner: &self.fake,
                paths: self.paths(),
                lxc_dir: self.dir.join("lxc"),
            }
        }

        fn node(&self, lab: &str, node: &str, kind: &str, ports: u32, running: bool) {
            let dir = self.paths().labs.join(lab).join(node);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("node.json"),
                json!({"kind": kind, "lab": lab, "node": node,
                    "nics": {"count": ports, "mode": "ports_at_boot", "model": "e1000"}})
                .to_string(),
            )
            .unwrap();
            self.fake.states.lock().unwrap().insert(
                format!("nervi-{lab}-{node}"),
                if running { "running" } else { "stopped" }.into(),
            );
        }

        /// The wiring file a previous `net_mgmt` would have left.
        fn wiring(&self, lab: &str, mgmt: Option<Mgmt>) {
            let dir = self.paths().labs.join(lab);
            fs::create_dir_all(&dir).unwrap();
            let net = net::LabNet {
                cables: Default::default(),
                cloud: None,
                mgmt,
            };
            fs::write(dir.join("net.json"), serde_json::to_string(&net).unwrap()).unwrap();
        }
    }

    fn mgmt_of(index: u32, members: &[(&str, u32, &str)]) -> Mgmt {
        Mgmt {
            index,
            members: members
                .iter()
                .map(|(node, port, address)| Member {
                    node: (*node).to_string(),
                    port: *port,
                    address: (*address).to_string(),
                })
                .collect(),
            relay: Relay {
                host: "site.example".into(),
                port: 443,
            },
        }
    }

    fn end(node: &str, port: u32) -> net::End {
        net::End {
            node: node.into(),
            port,
        }
    }

    // ---- pure rules ----

    #[test]
    fn an_index_outside_one_to_250_is_refused() {
        assert!(check_index(1).is_ok());
        assert!(check_index(250).is_ok());
        assert!(check_index(0).is_err(), "0 is the network address");
        assert!(check_index(251).is_err());
        assert!(check_index(10_000).is_err());
    }

    #[test]
    fn the_bridge_name_matches_the_contract_or_stays_inside_the_kernels_limit() {
        assert_eq!(bridge_name("l33"), "nervi-l33-mgmt");
        assert!(is_mgmt_bridge("nervi-l33-mgmt"));
        for lab in ["l1000", "a-very-long-lab-name-24c", "pg99999"] {
            let name = bridge_name(lab);
            assert!(name.len() <= NAME_MAX, "{lab}: {name}");
            assert!(is_mgmt_bridge(&name), "{lab}: {name}");
        }
        assert_ne!(bridge_name("l1000"), bridge_name("l1001"));
        assert!(!is_mgmt_bridge("nvabccl1"));
        assert!(!is_mgmt_bridge("virbr0"));
    }

    #[test]
    fn addresses_are_stable_collision_free_and_inside_the_range() {
        let wanted = vec![("r1".to_string(), 0), ("r2".to_string(), 0)];
        let first = allocate(7, &[], &wanted).unwrap();
        assert_eq!(first[0].address, "10.250.7.10");
        assert_eq!(first[1].address, "10.250.7.11");
        // the same members again: the same addresses, whatever the order
        let again = allocate(7, &first, &[wanted[1].clone(), wanted[0].clone()]).unwrap();
        assert_eq!(again[0].address, "10.250.7.11");
        assert_eq!(again[1].address, "10.250.7.10");
        // r1 left: its address is free again and the next member takes it
        let more = allocate(7, &first, &[wanted[1].clone(), ("r3".into(), 0)]).unwrap();
        assert_eq!(more[0].address, "10.250.7.11");
        assert_eq!(more[1].address, "10.250.7.10");
        // a full network, and one more does not fit
        let many: Vec<(String, u32)> = (HOST_MIN..=HOST_MAX)
            .map(|n| (format!("n{n}"), 0))
            .collect();
        let full = allocate(7, &[], &many).unwrap();
        assert_eq!(full.len(), many.len());
        assert!(full
            .iter()
            .all(|m| { host_of(&m.address).is_some_and(|h| (HOST_MIN..=HOST_MAX).contains(&h)) }));
        let mut one_more = many.clone();
        one_more.push(("one-more".into(), 0));
        assert!(
            allocate(7, &full, &one_more).is_err(),
            "{} members do not fit in {} addresses",
            one_more.len(),
            HOST_MAX - HOST_MIN + 1
        );
    }

    #[test]
    fn the_dnsmasq_command_has_no_router_option_and_one_address_per_member() {
        let mgmt = mgmt_of(5, &[("r1", 0, "10.250.5.10"), ("r2", 2, "10.250.5.11")]);
        let args = dnsmasq_args(
            &mgmt,
            "lab1",
            "nervi-lab1-mgmt",
            Path::new("/run/nervi/lab1"),
            &[ "nvparked".to_string(), "lxcbr0".to_string() ],
        );
        let text = args.join("\n");
        assert!(
            text.contains("--dhcp-range=10.250.5.10,10.250.5.250,255.255.255.0,12h"),
            "{text}"
        );
        assert!(text.contains("--dhcp-option=3"), "{text}");
        assert!(
            !text.contains("option:router"),
            "no router option at all: {text}"
        );
        assert!(
            !text.contains("--dhcp-option=3,"),
            "the router option carries no value: {text}"
        );
        assert!(
            text.contains("--no-resolv") && !text.contains("server="),
            "{text}"
        );
        assert!(text.contains("--listen-address=10.250.5.1"), "{text}");
        assert!(text.contains("--interface=nervi-lab1-mgmt"), "{text}");
        assert!(
            text.contains(&format!(
                "--dhcp-host={},10.250.5.10",
                mac_for("lab1", "r1", 0)
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "--dhcp-host={},10.250.5.11",
                mac_for("lab1", "r2", 2)
            )),
            "{text}"
        );
        assert!(
            text.contains("--address=/site.example/10.250.5.1"),
            "{text}"
        );
        assert!(text.contains("--bind-interfaces"), "{text}");
        assert!(text.contains("--except-interface=nvparked"), "{text}");
        assert!(text.contains("--except-interface=lxcbr0"), "{text}");
        assert!(!text.contains("--except-interface=nervi-lab1-mgmt"), "never exclude its own bridge: {text}");
    }

    #[test]
    fn the_management_firewall_lets_only_the_relay_in_and_nothing_across() {
        let rules =
            net::firewall_rules_with(&[], &[("nervi-l33-mgmt".into(), 5, 443)], Some("eno1"));
        let bridge = "nervi-l33-mgmt";
        assert!(
            rules.contains(&format!(
                "iifname \"{bridge}\" ip daddr 10.250.5.1 tcp dport 443 ct state new accept"
            )),
            "{rules}"
        );
        let established = rules
            .find(&format!(
                "iifname \"{bridge}\" ct state established,related accept"
            ))
            .expect("replies are let in");
        let drop = rules
            .find(&format!("iifname \"{bridge}\" drop"))
            .expect("everything else is dropped");
        assert!(established < drop, "{rules}");
        assert!(
            rules.contains(&format!("iifname \"{bridge}\" drop")),
            "{rules}"
        );
        assert!(
            rules.contains(&format!("oifname \"{bridge}\" drop")),
            "{rules}"
        );
        assert!(
            !rules.contains("masquerade"),
            "the management network has no NAT: {rules}"
        );
        assert!(
            !rules.contains("10.250.5.0/24"),
            "no forwarding out of it: {rules}"
        );
        assert!(!rules.contains("oifname \"eno1\" accept"), "{rules}");
        assert_eq!(
            rules.matches("table ").count(),
            3,
            "one table only: {rules}"
        );
    }

    #[test]
    fn the_member_addresses_and_macs_are_the_ones_a_guest_is_given() {
        let mgmt = mgmt_of(9, &[("r1", 3, "10.250.9.10")]);
        let members = members_json("lab1", &mgmt);
        assert_eq!(members[0]["mac"], mac_for("lab1", "r1", 3));
        assert_eq!(members[0]["address"], "10.250.9.10");
        assert_eq!(members[0]["port"], 3);
    }

    #[test]
    fn a_relay_is_only_allowed_to_the_site_it_was_given() {
        let relay = Relay {
            host: "site.example".into(),
            port: 443,
        };
        assert!(relay.allows("site.example", 443));
        assert!(
            relay.allows("SITE.Example", 443),
            "host names are not case sensitive"
        );
        assert!(!relay.allows("evil.example", 443));
        assert!(!relay.allows("site.example", 22));
        assert!(!relay.allows("10.0.0.1", 443));
        for bad in [
            Relay {
                host: String::new(),
                port: 443,
            },
            Relay {
                host: "site example".into(),
                port: 443,
            },
            Relay {
                host: "-site.example".into(),
                port: 443,
            },
            Relay {
                host: "site.example".into(),
                port: 0,
            },
        ] {
            assert!(bad.destination().is_none(), "{bad:?}");
        }
    }

    #[test]
    fn the_dns_query_and_its_answer_are_read_without_a_resolver() {
        let query = build_query("site.example", 7).unwrap();
        assert_eq!(&query[..2], &[0, 7]);
        assert!(query.ends_with(&[0, 0, 1, 0, 1]), "A, IN");
        // the question, then one A record pointing at 10.250.5.1
        let mut answer = vec![0, 7, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        answer.extend(&query[12..]);
        answer.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 250, 5, 1]);
        assert_eq!(
            read_a_response(&answer, 7).unwrap(),
            Ipv4Addr::new(10, 250, 5, 1)
        );
        // another query's answer, a refusal, and a cut-short packet are all errors, not addresses
        assert!(read_a_response(&answer, 8).is_err());
        let mut refused = answer.clone();
        refused[3] = 3; // NXDOMAIN
        assert!(read_a_response(&refused, 7).is_err());
        assert!(read_a_response(&answer[..answer.len() - 2], 7).is_err());
        assert!(build_query("bad name", 1).is_err());
        assert!(build_query("", 1).is_err());
    }

    // ---- the wiring on the computer ----

    #[test]
    fn a_management_network_puts_its_ports_on_its_bridge_and_isolates_them() {
        let w = World::new("sync");
        w.node("lab1", "r1", "ct", 2, true);
        w.wiring("lab1", Some(mgmt_of(3, &[("r1", 1, "10.250.3.10")])));
        let answer = w.engine().sync_lab("lab1").unwrap();
        let bridge = "nervi-lab1-mgmt";
        assert!(answer["bridges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == bridge));
        assert!(w.fake.ran(
            "ip",
            &format!("link add name {bridge} type bridge stp_state 0")
        ));
        assert!(w
            .fake
            .ran("ip", &format!("addr add 10.250.3.1/24 dev {bridge}")));
        let tap = net::port_dev("lab1", "r1", 1);
        assert!(
            w.fake
                .ran("ip", &format!("link set dev {tap} master {bridge}")),
            "{:?}",
            w.fake.commands("ip")
        );
        assert!(
            w.fake
                .ran("bridge", &format!("link set dev {tap} isolated on")),
            "{:?}",
            w.fake.commands("bridge")
        );
        // the other port is not on the management network: a container's belongs to no bridge when it is unplugged
        assert!(w.fake.ran(
            "ip",
            &format!("link set dev {} nomaster", net::port_dev("lab1", "r1", 0))
        ));
        // the DHCP server got the member and the site's name, and the rules drop everything else
        assert!(w.fake.ran("dnsmasq", "--address=/site.example/10.250.3.1"));
        assert!(w.fake.ran("nft", "-f"));
        let rules = fs::read_to_string(w.paths().run.join("nervi.nft")).unwrap();
        assert!(
            rules.contains("iifname \"nervi-lab1-mgmt\" drop"),
            "{rules}"
        );
        assert_eq!(answer["warnings"], json!([]));
    }

    #[test]
    fn a_computer_that_refuses_isolation_says_so_and_the_rest_goes_on() {
        let w = World::new("isolate-refused");
        w.node("lab1", "r1", "ct", 1, true);
        w.fake.refuse_isolation.store(true, Ordering::SeqCst);
        w.wiring("lab1", Some(mgmt_of(3, &[("r1", 0, "10.250.3.10")])));
        let answer = w.engine().sync_lab("lab1").unwrap();
        let warnings = answer["warnings"].to_string();
        assert!(warnings.contains("not isolated"), "{warnings}");
        // the port is still plugged: a refused fence never leaves a machine offline
        assert!(w.fake.ran(
            "ip",
            &format!(
                "link set dev {} master nervi-lab1-mgmt",
                net::port_dev("lab1", "r1", 0)
            )
        ));
    }

    #[test]
    fn a_cable_cannot_be_plugged_into_a_management_port_and_a_stale_one_is_named() {
        let w = World::new("cable");
        w.node("lab1", "r1", "ct", 2, true);
        w.node("lab1", "r2", "ct", 2, true);
        w.wiring("lab1", Some(mgmt_of(3, &[("r1", 1, "10.250.3.10")])));
        let why = w
            .engine()
            .cable("lab1", 1, &[end("r1", 1), end("r2", 0)], "bridge", true)
            .unwrap_err();
        assert!(why.contains("management port"), "{why}");
        let why = w
            .engine()
            .cloud("lab1", Some(4), &[end("r1", 1)])
            .unwrap_err();
        assert!(why.contains("management port"), "{why}");
        // a wiring file that still carries such a cable: the fence wins and the sync says why
        let mut wiring = net::LabNet {
            mgmt: Some(mgmt_of(3, &[("r1", 1, "10.250.3.10")])),
            ..Default::default()
        };
        wiring.cables.insert(
            4,
            net::Cable {
                mode: "bridge".into(),
                up: true,
                ends: vec![end("r1", 1), end("r2", 0)],
                impair: net::Impair::default(),
            },
        );
        fs::write(
            w.paths().labs.join("lab1").join("net.json"),
            serde_json::to_string(&wiring).unwrap(),
        )
        .unwrap();
        let answer = w.engine().sync_lab("lab1").unwrap();
        let warnings = answer["warnings"].to_string();
        assert!(
            warnings.contains("cable 4") && warnings.contains("management"),
            "{warnings}"
        );
        assert!(w.fake.ran(
            "ip",
            &format!(
                "link set dev {} master nervi-lab1-mgmt",
                net::port_dev("lab1", "r1", 1)
            )
        ));
    }

    #[test]
    fn taking_the_management_network_away_takes_its_bridge_and_server_with_it() {
        let w = World::new("teardown");
        w.node("lab1", "r1", "ct", 1, true);
        w.wiring("lab1", Some(mgmt_of(3, &[("r1", 0, "10.250.3.10")])));
        w.engine().sync_lab("lab1").unwrap();
        let bridge = "nervi-lab1-mgmt";
        assert!(w.fake.bridges.lock().unwrap().contains(bridge));
        let answer = request_delete(&w.engine(), &json!({"lab": "lab1"})).unwrap();
        assert_eq!(answer["removed"], true);
        assert!(!w.fake.bridges.lock().unwrap().contains(bridge));
        assert!(
            !w.paths().labs.join("lab1").join("net.json").is_file()
                || w.engine().load("lab1").mgmt.is_none()
        );
        // the port is off the bridge again (unplugged) and the rules are gone
        assert!(w.fake.ran(
            "ip",
            &format!("link set dev {} nomaster", net::port_dev("lab1", "r1", 0))
        ));
        // no lab has a management network any more, so the whole table goes
        assert!(w.fake.ran("nft", "delete table inet nervi"));
    }

    #[test]
    fn collecting_takes_away_a_management_bridge_of_a_lab_that_is_gone() {
        let w = World::new("sweep");
        w.node("lab1", "r1", "ct", 1, true);
        w.node("lab2", "r1", "ct", 1, true);
        w.wiring("lab1", Some(mgmt_of(3, &[("r1", 0, "10.250.3.10")])));
        w.wiring("lab2", Some(mgmt_of(4, &[("r1", 0, "10.250.4.10")])));
        w.engine().sync_lab("lab1").unwrap();
        w.engine().sync_lab("lab2").unwrap();
        // lab2 is gone, and a bridge of a lab nobody has any more stayed behind
        w.fake
            .bridges
            .lock()
            .unwrap()
            .insert("nervi-lab9-mgmt".into());
        let answer = w.engine().collect(&["lab1".to_string()]).unwrap();
        let removed = answer["removed"].to_string();
        assert!(removed.contains("nervi-lab9-mgmt"), "{removed}");
        assert!(w.fake.bridges.lock().unwrap().contains("nervi-lab1-mgmt"));
        assert!(!w.fake.bridges.lock().unwrap().contains("nervi-lab2-mgmt"));
        assert!(!w.fake.bridges.lock().unwrap().contains("nervi-lab9-mgmt"));
    }

    #[test]
    fn net_list_says_what_the_management_network_is() {
        let w = World::new("list");
        w.node("lab1", "r1", "ct", 1, true);
        w.wiring("lab1", Some(mgmt_of(3, &[("r1", 0, "10.250.3.10")])));
        let listed = w.engine().list("lab1");
        assert_eq!(listed["mgmt"]["bridge"], "nervi-lab1-mgmt");
        assert_eq!(listed["mgmt"]["address"], "10.250.3.1/24");
        assert_eq!(listed["mgmt"]["index"], 3);
        assert_eq!(listed["mgmt"]["members"][0]["node"], "r1");
        assert_eq!(
            listed["mgmt"]["members"][0]["mac"],
            mac_for("lab1", "r1", 0)
        );
        assert_eq!(listed["mgmt"]["members"][0]["address"], "10.250.3.10");
        assert_eq!(listed["mgmt"]["members"][0]["mgmt"], true);
        assert_eq!(listed["mgmt"]["relay"]["host"], "site.example");
        assert_eq!(
            listed["mgmt"]["isolated"], true,
            "no device is outside the fence"
        );
        // a lab without one says so plainly
        let w2 = World::new("list-none");
        assert_eq!(w2.engine().list("lab1")["mgmt"], Value::Null);
    }

    #[test]
    fn an_apply_names_the_management_nic_only_for_a_member_of_a_lab_that_has_one() {
        let w = World::new("nic");
        w.wiring("lab1", Some(mgmt_of(3, &[("r1", 1, "10.250.3.10")])));
        let nic = nic_for(&w.paths(), "lab1", "r1", Some(1)).unwrap().unwrap();
        assert_eq!(
            nic,
            Nic {
                port: 1,
                bridge: "nervi-lab1-mgmt".into(),
                address: "10.250.3.10".into(),
                host: "10.250.3.1/24".into(),
            }
        );
        assert!(nic_for(&w.paths(), "lab1", "r1", None).unwrap().is_none());
        let why = nic_for(&w.paths(), "lab1", "r1", Some(0)).unwrap_err();
        assert!(why.contains("not a member"), "{why}");
        // a lab without a management network ignores the field, as the playground path asks
        w.wiring("lab2", None);
        assert!(nic_for(&w.paths(), "lab2", "r1", Some(1))
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_management_test_walks_every_step_and_never_stops_at_a_failure() {
        let w = World::new("test");
        w.node("lab1", "r1", "ct", 1, true);
        let mgmt = mgmt_of(9, &[("r1", 0, "10.250.9.10")]);
        w.wiring("lab1", Some(mgmt.clone()));
        let steps = host_steps(
            &w.engine(),
            "lab1",
            Some(&mgmt),
            &w.dir.join("no-sys"),
            Duration::from_millis(20),
        );
        let names: Vec<&str> = steps.iter().filter_map(|s| s["name"].as_str()).collect();
        assert!(names.len() >= 5, "{names:?}");
        assert!(names.iter().any(|n| n.contains("is up")), "{names:?}");
        assert!(names.iter().any(|n| n.contains("is isolated")), "{names:?}");
        assert!(
            names.iter().any(|n| n.contains("DHCP and DNS")),
            "{names:?}"
        );
        assert!(names.iter().any(|n| n.contains("DNS answers")), "{names:?}");
        assert!(names.iter().any(|n| n.contains("relay")), "{names:?}");
        assert!(
            names.iter().any(|n| n.contains("TLS handshake")),
            "443 asks for the handshake: {names:?}"
        );
        // everything failed, and every step still has its own answer
        assert!(steps.iter().all(|s| s["ok"] == false), "{steps:?}");
        assert!(steps
            .iter()
            .all(|s| s["detail"].as_str().is_some_and(|d| !d.is_empty())));
        // a lab with no management network says that in one step
        let none = host_steps(
            &w.engine(),
            "lab2",
            None,
            &w.dir.join("no-sys"),
            Duration::from_millis(20),
        );
        assert_eq!(none.len(), 1);
        assert_eq!(none[0]["ok"], false);
    }

    #[test]
    fn the_isolation_of_a_port_is_read_from_the_computer() {
        let w = World::new("isolated-read");
        let mgmt = mgmt_of(3, &[("r1", 0, "10.250.3.10")]);
        let dev = w.dir.join("sys").join(net::port_dev("lab1", "r1", 0));
        fs::create_dir_all(dev.join("brport")).unwrap();
        fs::write(dev.join("brport").join("isolated"), "1\n").unwrap();
        assert!(all_isolated(&w.dir.join("sys"), "lab1", &mgmt));
        fs::write(dev.join("brport").join("isolated"), "0\n").unwrap();
        assert!(!all_isolated(&w.dir.join("sys"), "lab1", &mgmt));
        // a member whose device is not there is not counted against the network
        fs::remove_dir_all(&dev).unwrap();
        assert!(all_isolated(&w.dir.join("sys"), "lab1", &mgmt));
    }

    #[test]
    fn a_virtual_machine_gets_its_management_nic_on_the_bridge_with_its_link_up() {
        let w = World::new("vm-xml");
        let spec: crate::vm::Spec = serde_json::from_value(json!({
            "lab": "lab1", "node": "r1", "image": "x",
            "profile": {"ram_mb": 128, "vcpus": 1, "nic_count": 2, "nic_mode": "ports_at_boot"}
        }))
        .unwrap();
        let nic = Nic {
            port: 1,
            bridge: "nervi-lab1-mgmt".into(),
            address: "10.250.3.11".into(),
            host: "10.250.3.1/24".into(),
        };
        let xml =
            crate::vm::domain_xml_mgmt(&spec, &w.paths(), crate::vm::Accel::Kvm, None, Some(&nic));
        let managed = format!(
            "<interface type='bridge'><mac address='{}'/><source bridge='nervi-lab1-mgmt'/><target dev='{}'/>",
            mac_for("lab1", "r1", 1),
            net::port_dev("lab1", "r1", 1)
        );
        assert!(xml.contains(&managed), "{xml}");
        assert!(xml.contains("nervi-lab1-mgmt'/><target dev='nvt"), "{xml}");
        assert!(xml.contains("<link state='up'/>"), "{xml}");
        // the other port still waits, unplugged and down
        assert!(xml.contains("<source bridge='nvparked'/>"), "{xml}");
        assert!(xml.contains("<link state='down'/>"), "{xml}");
        // without a management port nothing changes
        let plain = crate::vm::domain_xml(&spec, &w.paths(), crate::vm::Accel::Kvm);
        assert!(!plain.contains("nervi-lab1-mgmt"), "{plain}");
        assert_eq!(plain.matches("<link state='down'/>").count(), 2);
    }

    #[test]
    fn a_container_gets_its_reserved_address_and_its_own_resolver() {
        let w = World::new("ct-config");
        let spec: crate::ct::Spec = serde_json::from_value(json!({
            "lab": "lab1", "node": "r1", "image": "a".repeat(64),
            "profile": {"ram_mb": 128, "vcpus": 1, "nic_count": 2}
        }))
        .unwrap();
        let nic = Nic {
            port: 1,
            bridge: "nervi-lab1-mgmt".into(),
            address: "10.250.3.11".into(),
            host: "10.250.3.1/24".into(),
        };
        let text = crate::ct::config_text_with(
            &spec,
            Path::new("/lower"),
            Path::new("/upper"),
            100_000,
            "x86_64",
            Some(&nic),
        )
        .unwrap();
        assert!(
            text.contains("lxc.net.1.ipv4.address = 10.250.3.11/24"),
            "{text}"
        );
        assert!(!text.contains("lxc.net.0.ipv4.address"), "{text}");
        // the resolver file, written into the container's own layer (an image's symlink cannot be a mount target)
        let path = crate::ct::write_container_resolv(&w.paths(), &spec, &nic, None).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "nameserver 10.250.3.1\n"
        );
        assert!(path.ends_with("upper/etc/resolv.conf"), "{}", path.display());
        // a container with no management port has neither
        let plain = crate::ct::config_text_with(
            &spec,
            Path::new("/lower"),
            Path::new("/upper"),
            100_000,
            "x86_64",
            None,
        )
        .unwrap();
        assert!(!plain.contains("ipv4.address"), "{plain}");
        assert!(!plain.contains("resolv.conf"), "{plain}");
    }

    #[test]
    fn one_more_card_is_the_management_nic_and_every_veth_starts_on_the_parked_bridge() {
        let w = World::new("extra-card");
        let vm: crate::vm::Spec = serde_json::from_value(json!({
            "lab": "lab1", "node": "r1", "image": "x",
            "profile": {"ram_mb": 128, "vcpus": 1, "nic_count": 1, "nic_mode": "ports_at_boot"}
        }))
        .unwrap();
        let nic = Nic {
            port: 1,
            bridge: "nervi-lab1-mgmt".into(),
            address: "10.250.3.12".into(),
            host: "10.250.3.1/24".into(),
        };
        let xml =
            crate::vm::domain_xml_mgmt(&vm, &w.paths(), crate::vm::Accel::Kvm, None, Some(&nic));
        assert_eq!(xml.matches("<interface type='bridge'>").count(), 2, "{xml}");
        assert!(
            xml.contains(&format!(
                "<source bridge='nervi-lab1-mgmt'/><target dev='{}'/>",
                net::port_dev("lab1", "r1", 1)
            )),
            "{xml}"
        );
        // the model's own port stays parked and down; only the extra card is on the management bridge
        assert_eq!(xml.matches("<source bridge='nvparked'/>").count(), 1, "{xml}");
        assert_eq!(xml.matches("<link state='down'/>").count(), 1, "{xml}");

        let ct: crate::ct::Spec = serde_json::from_value(json!({
            "lab": "lab1", "node": "r1", "image": "a".repeat(64),
            "profile": {"ram_mb": 128, "vcpus": 1, "nic_count": 1}
        }))
        .unwrap();
        let text = crate::ct::config_text_with(
            &ct,
            Path::new("/lower"),
            Path::new("/upper"),
            100_000,
            "x86_64",
            Some(&nic),
        )
        .unwrap();
        assert!(text.contains("lxc.net.1.type = veth"), "{text}");
        assert!(text.contains("lxc.net.1.link = nvparked"), "{text}");
        assert!(text.contains("lxc.net.1.ipv4.address = 10.250.3.12/24"), "{text}");
        assert!(text.contains("lxc.net.0.link = nvparked"), "{text}");
    }

    #[test]
    fn net_mgmt_saves_the_network_is_idempotent_and_says_no_to_a_taken_number() {
        let w = World::new("request");
        w.node("lab1", "r1", "ct", 2, true);
        w.node("lab2", "r1", "ct", 1, true);
        let ask = json!({
            "lab": "lab1", "index": 3,
            "members": [{"node": "r1", "port": 1}],
            "relay": {"host": "site.example", "port": 443}
        });
        let answer = request_mgmt(&w.engine(), &ask).unwrap();
        assert_eq!(answer["bridge"], "nervi-lab1-mgmt");
        assert_eq!(answer["address"], "10.250.3.1/24");
        assert_eq!(answer["index"], 3);
        assert_eq!(answer["members"][0]["address"], "10.250.3.10");
        assert_eq!(answer["members"][0]["mac"], mac_for("lab1", "r1", 1));
        assert_eq!(answer["relay"]["host"], "site.example");
        assert_eq!(answer["relay"]["listening"], false, "no runtime in a test");
        assert_eq!(w.engine().load("lab1").mgmt.unwrap().index, 3);
        // the same call again: the same addresses and the bridge is not made twice
        w.fake.clear();
        let again = request_mgmt(&w.engine(), &ask).unwrap();
        assert_eq!(again["members"], answer["members"]);
        assert!(!w.fake.ran("ip", "link add"), "{:?}", w.fake.commands("ip"));
        // another lab may not take 10.250.3.0/24
        let why = request_mgmt(
            &w.engine(),
            &json!({"lab": "lab2", "index": 3, "members": [],
                "relay": {"host": "site.example", "port": 443}}),
        )
        .unwrap_err();
        assert!(
            why.contains("already the management network of lab lab1"),
            "{why}"
        );
        // an index outside 1..250 is refused before anything is written
        let why = request_mgmt(
            &w.engine(),
            &json!({"lab": "lab2", "index": 0, "members": [],
                "relay": {"host": "site.example", "port": 443}}),
        )
        .unwrap_err();
        assert!(why.contains("goes from 1 to 250"), "{why}");
        // a port already on a cable cannot become a management port
        let w2 = World::new("request-cabled");
        w2.node("lab1", "r1", "ct", 2, true);
        w2.node("lab1", "r2", "ct", 2, true);
        w2.engine()
            .cable("lab1", 1, &[end("r1", 0), end("r2", 0)], "bridge", true)
            .unwrap();
        let why = request_mgmt(
            &w2.engine(),
            &json!({"lab": "lab1", "index": 5,
                "members": [{"node": "r1", "port": 0}],
                "relay": {"host": "site.example", "port": 443}}),
        )
        .unwrap_err();
        assert!(why.contains("already plugged into cable 1"), "{why}");
    }

    #[tokio::test]
    async fn the_relay_copies_bytes_both_ways_untouched() {
        // an upstream that answers every line with its own bytes, as a TLS server would (without parsing them)
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = upstream.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let (mut read, mut write) = socket.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        tokio::spawn(serve(
            listener,
            Relay {
                host: "127.0.0.1".into(),
                port: upstream_port,
            },
        ));
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut client = tokio::net::TcpStream::connect(relay_addr).await.unwrap();
        let sent = b"\x16\x03\x01 not parsed at all";
        client.write_all(sent).await.unwrap();
        let mut back = vec![0u8; sent.len()];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, sent);
    }

    #[test]
    fn an_unknown_method_is_not_this_module_s() {
        let answer = futures_lite_block(handle("net_cable", &json!({})));
        assert!(answer.is_none());
        let answer = futures_lite_block(handle("mgmt_exec", &json!({})));
        assert!(answer.is_none());
    }

    /// Run one small future to completion (the tests are not async).
    fn futures_lite_block<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }
}
