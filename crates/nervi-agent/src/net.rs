//! Networks (PROMPT.md 4.5): cables, the lab's cloud (internet) and isolation.
//!
//! A lab's wiring is kept in `<labs>/<lab>/net.json`: cables (two ports each) and one optional cloud (any number of ports). Everything on
//! the host is derived from it by `sync_lab`, which is idempotent: it makes the bridges, plugs every port of every running node where
//! the wiring says (and parks the rest), starts the cloud's dnsmasq and rewrites the firewall table. Starting a node syncs its lab, so a
//! node that was off when it was cabled gets its ports when it starts.
//!
//! Names (at most 15 characters): a cable's bridge is `nv<lab hash>l<n>`, a lab's cloud `nv<lab hash>c`, a node's port on the host
//! `nvt<node hash>p<port>`; the unplugged ports of VMs wait on `nvparked`, with their link down.
//!
//! A cable is either a `bridge` (a bridge per cable, ageing 0, STP off, jumbo MTU, link-local frames such as LLDP pass) or `direct`: the
//! two ports are joined with a `tc mirred` redirect, so every frame crosses, including STP, LACP and pause frames, which a Linux bridge
//! never forwards.

use crate::lxc;
use crate::mgmtnet;
use crate::vm::LongRunner;
use crate::vm::{mac_for, valid_name, Paths, PARKED_BRIDGE};
use crate::workloads::Runner;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MAX_PORTS: u32 = 32;
pub const MAX_CABLE: u32 = 999;
/// The lab clouds are `10.200.<index>.0/24`.
pub const MAX_CLOUD_INDEX: u32 = 250;
/// ML13: who can reach whom is measured over this many devices at most, one ICMP packet per pair, and one batch per lab at a time.
pub const MAX_REACH_DEVICES: usize = 12;
const REACH_ATTACH_LIMIT: Duration = Duration::from_secs(4);
const REACH_GUEST_WAIT: Duration = Duration::from_secs(3);
/// Pairs are pinged side by side, so a twelve-device grid does not wait one second after another.
const REACH_WORKERS: usize = 24;
const BRIDGE_MTU: &str = "9000";
/// Every link-local frame a Linux bridge may forward (LLDP, GARP, 802.1X, …); STP, pause and LACP can never be forwarded by it.
const GROUP_FWD_MASK: &str = "0xfff8";
/// Where the lab clouds may not send traffic: the host's own networks and every other private range, so a lab reaches the internet only.
const PRIVATE_RANGES: &str = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 224.0.0.0/4";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct End {
    pub node: String,
    pub port: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Cable {
    pub mode: String,
    #[serde(default = "yes")]
    pub up: bool,
    pub ends: Vec<End>,
    #[serde(default)]
    pub impair: Impair,
}

/// What a cable does to the frames that cross it (`tc netem`, on the computer's end of each of the two ports). Every direction gets it, so a
/// round trip takes twice the delay. Percentages are in hundredths (150 is 1.5 %). All zero means a perfect cable.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Impair {
    #[serde(default)]
    pub delay_ms: u32,
    #[serde(default)]
    pub jitter_ms: u32,
    #[serde(default)]
    pub loss_centi: u32,
    #[serde(default)]
    pub corrupt_centi: u32,
    #[serde(default)]
    pub duplicate_centi: u32,
    #[serde(default)]
    pub reorder_centi: u32,
    /// a bandwidth limit in kilobits a second; 0 is none
    #[serde(default)]
    pub rate_kbit: u32,
}

impl Impair {
    pub fn is_none(&self) -> bool {
        *self == Impair::default()
    }

    pub fn check(&self) -> Result<(), String> {
        if self.delay_ms > 60_000 || self.jitter_ms > 60_000 {
            return Err("a delay or jitter goes up to 60000 ms".into());
        }
        if self.jitter_ms > 0 && self.delay_ms == 0 {
            return Err("jitter needs a delay".into());
        }
        if self.reorder_centi > 0 && self.delay_ms == 0 {
            return Err(
                "reordering needs a delay (packets are reordered by being held back)".into(),
            );
        }
        for (name, value) in [
            ("loss", self.loss_centi),
            ("corruption", self.corrupt_centi),
            ("duplication", self.duplicate_centi),
            ("reordering", self.reorder_centi),
        ] {
            if value > 10_000 {
                return Err(format!("{name} goes up to 100 %"));
            }
        }
        if self.rate_kbit != 0 && !(8..=100_000_000).contains(&self.rate_kbit) {
            return Err("a bandwidth limit goes from 8 kbit/s to 100 Gbit/s (0 for none)".into());
        }
        Ok(())
    }

    /// The `tc qdisc ... root` arguments that do this (after `dev <name> root`).
    pub fn netem_args(&self) -> Vec<String> {
        let percent = |centi: u32| format!("{}.{:02}%", centi / 100, centi % 100);
        // a long queue, so a delay does not itself lose packets
        let mut args: Vec<String> = ["netem", "limit", "10000"].map(String::from).to_vec();
        if self.delay_ms > 0 {
            args.extend(["delay".into(), format!("{}ms", self.delay_ms)]);
            if self.jitter_ms > 0 {
                args.push(format!("{}ms", self.jitter_ms));
            }
        }
        for (word, value) in [
            ("loss", self.loss_centi),
            ("corrupt", self.corrupt_centi),
            ("duplicate", self.duplicate_centi),
            ("reorder", self.reorder_centi),
        ] {
            if value > 0 {
                args.extend([word.into(), percent(value)]);
            }
        }
        if self.rate_kbit > 0 {
            args.extend(["rate".into(), format!("{}kbit", self.rate_kbit)]);
        }
        args
    }
}

/// What was last set with `tc` on each port device, so that a lab that is synced again does not reset a running impairment.
fn impaired() -> &'static Mutex<std::collections::HashMap<String, String>> {
    static MAP: std::sync::OnceLock<Mutex<std::collections::HashMap<String, String>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(Default::default)
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Cloud {
    pub index: u32,
    pub ports: Vec<End>,
    /// Whether the cloud may reach the internet (the default for a wiring file made before this field existed).
    #[serde(default = "yes")]
    pub internet: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct LabNet {
    #[serde(default)]
    pub cables: BTreeMap<u32, Cable>,
    #[serde(default)]
    pub cloud: Option<Cloud>,
    /// The lab's management network (`mgmtnet.rs`): its index, its members and the site's relay. It lives here so that a lab has one
    /// wiring file, and so that garbage collection takes it away with the rest of the lab.
    #[serde(default)]
    pub mgmt: Option<mgmtnet::Mgmt>,
}

fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn base36(mut n: u64, width: usize) -> String {
    let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = vec![b'0'; width];
    for slot in out.iter_mut().rev() {
        *slot = digits[(n % 36) as usize];
        n /= 36;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Four characters that stand for a lab in device names.
pub fn lab_tag(lab: &str) -> String {
    base36(fnv(lab.as_bytes()), 4)
}

pub fn cable_bridge(lab: &str, n: u32) -> String {
    format!("nv{}l{n}", lab_tag(lab))
}

pub fn cloud_bridge(lab: &str) -> String {
    format!("nv{}c", lab_tag(lab))
}

/// A node's port on the host (the tap of a VM, the host end of a container's veth).
pub fn port_dev(lab: &str, node: &str, port: u32) -> String {
    format!(
        "nvt{}p{port}",
        base36(fnv(format!("{lab}/{node}").as_bytes()), 6)
    )
}

pub(crate) fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The wiring of one lab, read from `<labs>/<lab>/net.json` (empty when there is none). The management network code reads the same file.
pub fn load_net(labs: &Path, lab: &str) -> LabNet {
    fs::read_to_string(labs.join(lab).join("net.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// What `node.json` says about a node's ports.
#[derive(Clone, Debug)]
pub(crate) struct NodeInfo {
    pub(crate) kind: String,
    pub(crate) count: u32,
    mode: String,
    model: String,
}

/// Where a port is to be plugged.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Plug {
    Bridge { name: String, up: bool },
    Direct { peer: End, up: bool },
    None,
}

pub struct Engine<'a> {
    pub runner: &'a dyn Runner,
    pub paths: Paths,
    /// Where LXC keeps its containers on this computer (see `lxc`); every `lxc-*` command is given it as `-P`.
    pub lxc_dir: PathBuf,
}

impl Engine<'_> {
    fn net_file(&self, lab: &str) -> PathBuf {
        self.paths.labs.join(lab).join("net.json")
    }

    pub fn load(&self, lab: &str) -> LabNet {
        load_net(&self.paths.labs, lab)
    }

    pub(crate) fn save(&self, lab: &str, net: &LabNet) -> Result<(), String> {
        fs::create_dir_all(self.paths.labs.join(lab)).map_err(|e| e.to_string())?;
        let text = serde_json::to_string_pretty(net).map_err(|e| e.to_string())?;
        let tmp = self.paths.labs.join(lab).join("net.json.new");
        fs::write(&tmp, text).map_err(|e| e.to_string())?;
        fs::rename(&tmp, self.net_file(lab)).map_err(|e| e.to_string())
    }

    pub(crate) fn node_info(&self, lab: &str, node: &str) -> Option<NodeInfo> {
        let text = fs::read_to_string(self.paths.node_dir(lab, node).join("node.json")).ok()?;
        let v: Value = serde_json::from_str(&text).ok()?;
        let nics = &v["nics"];
        Some(NodeInfo {
            kind: v["kind"].as_str().unwrap_or("vm").to_string(),
            count: nics["count"].as_u64().unwrap_or(0) as u32,
            mode: nics["mode"].as_str().unwrap_or("ports_at_boot").to_string(),
            model: nics["model"].as_str().unwrap_or("e1000").to_string(),
        })
    }

    pub(crate) fn nodes_of(&self, lab: &str) -> Vec<String> {
        let mut nodes: Vec<String> = fs::read_dir(self.paths.labs.join(lab))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("node.json").is_file())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        nodes.sort();
        nodes
    }

    pub(crate) fn labs(&self) -> Vec<String> {
        let mut labs: Vec<String> = fs::read_dir(&self.paths.labs)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| valid_name(n))
            .collect();
        labs.sort();
        labs
    }

    fn virsh(&self, args: &[&str]) -> Result<String, String> {
        crate::vmbroker::virsh(self.runner, args)
    }

    pub(crate) fn running(&self, info: &NodeInfo, lab: &str, node: &str) -> bool {
        let name = format!("nervi-{lab}-{node}");
        if info.kind == "vpc" {
            crate::vpc::is_running(lab, node)
        } else if info.kind == "cisco" {
            crate::cisco::Engine {
                paths: self.paths.clone(),
            }
            .is_running(lab, node)
        } else if info.kind == "ct" {
            lxc::run(
                self.runner,
                &self.lxc_dir,
                "lxc-info",
                &["-n", &name, "-s", "-H"],
            )
            .is_ok_and(|s| s.trim() == "RUNNING")
        } else {
            self.virsh(&["domstate", &name])
                .is_ok_and(|s| s.trim() == "running")
        }
    }

    pub(crate) fn ip(&self, args: &[&str]) -> Result<String, String> {
        self.runner.run("ip", args)
    }

    fn ensure_bridge(&self, name: &str, cable: bool) -> Result<(), String> {
        if self.ip(&["link", "show", name]).is_ok() {
            return Ok(());
        }
        let mut args = vec![
            "link",
            "add",
            "name",
            name,
            "type",
            "bridge",
            "stp_state",
            "0",
        ];
        if cable {
            args.extend(["ageing_time", "0", "group_fwd_mask", GROUP_FWD_MASK]);
        }
        self.ip(&args)
            .map_err(|e| format!("could not make the bridge {name}: {e}"))?;
        if cable {
            let _ = self.ip(&["link", "set", name, "mtu", BRIDGE_MTU]);
        }
        self.ip(&["link", "set", name, "up"]).map(|_| ())
    }

    /// The names of the bridges Nervi made for this lab.
    fn bridges_of(&self, tag: &str) -> Vec<String> {
        self.ip(&["-o", "link", "show", "type", "bridge"])
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .map(|n| n.trim_end_matches(':').to_string())
            .filter(|n| n.starts_with(&format!("nv{tag}")) && n != PARKED_BRIDGE)
            .collect()
    }

    // ---- the wiring ----

    fn check_end(&self, lab: &str, end: &End) -> Result<(), String> {
        if !valid_name(&end.node) {
            return Err("that is not a node name".into());
        }
        if end.port >= MAX_PORTS {
            return Err(format!("a node has at most {MAX_PORTS} ports"));
        }
        if let Some(info) = self.node_info(lab, &end.node) {
            if end.port >= info.count {
                return Err(format!(
                    "node {} has {} ports, so there is no port {}",
                    end.node, info.count, end.port
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn used_by(net: &LabNet, end: &End, except_cable: Option<u32>) -> Option<String> {
        for (n, c) in &net.cables {
            if Some(*n) != except_cable && c.ends.contains(end) {
                return Some(format!("cable {n}"));
            }
        }
        if net.cloud.as_ref().is_some_and(|c| c.ports.contains(end)) {
            return Some("the cloud".into());
        }
        None
    }

    /// Sets (or changes) cable `n`: its two ends, its mode and whether its link is up.
    pub fn cable(
        &self,
        lab: &str,
        n: u32,
        ends: &[End],
        mode: &str,
        up: bool,
    ) -> Result<Value, String> {
        self.cable_with(lab, n, ends, mode, up, Impair::default())
    }

    /// `cable` with the cable's impairments (delay, loss, bandwidth…).
    pub fn cable_with(
        &self,
        lab: &str,
        n: u32,
        ends: &[End],
        mode: &str,
        up: bool,
        impair: Impair,
    ) -> Result<Value, String> {
        impair.check()?;
        let _guard = lock();
        if !valid_name(lab) {
            return Err("that is not a lab name".into());
        }
        if n == 0 || n > MAX_CABLE {
            return Err(format!("cable numbers go from 1 to {MAX_CABLE}"));
        }
        if !matches!(mode, "bridge" | "direct") {
            return Err("the cable mode must be bridge or direct".into());
        }
        if ends.len() != 2 || ends[0] == ends[1] {
            return Err("a cable joins two different ports".into());
        }
        let mut net = self.load(lab);
        for end in ends {
            self.check_end(lab, end)?;
            if let Some(m) = &net.mgmt {
                if m.has(&end.node, end.port) {
                    return Err(format!(
                        "port {} of {} is the management port; a cable cannot be plugged there",
                        end.port, end.node
                    ));
                }
            }
            if let Some(other) = Self::used_by(&net, end, Some(n)) {
                return Err(format!(
                    "port {} of {} is already plugged into {other}",
                    end.port, end.node
                ));
            }
        }
        net.cables.insert(
            n,
            Cable {
                mode: mode.into(),
                up,
                ends: ends.to_vec(),
                impair,
            },
        );
        self.save(lab, &net)?;
        self.sync_lab(lab)
    }

    pub fn uncable(&self, lab: &str, n: u32) -> Result<Value, String> {
        let _guard = lock();
        let mut net = self.load(lab);
        if net.cables.remove(&n).is_none() {
            return Err("there is no such cable".into());
        }
        self.save(lab, &net)?;
        self.sync_lab(lab)
    }

    /// Sets the lab's cloud: `ports` are plugged into it (empty ports and `index` None remove it).
    pub fn cloud(&self, lab: &str, index: Option<u32>, ports: &[End]) -> Result<Value, String> {
        self.cloud_with_internet(lab, index, ports, true)
    }

    /// The cloud with the internet switch: false keeps DHCP, DNS and published ports but gives the cloud no way out.
    pub fn cloud_with_internet(
        &self,
        lab: &str,
        index: Option<u32>,
        ports: &[End],
        internet: bool,
    ) -> Result<Value, String> {
        let _guard = lock();
        if !valid_name(lab) {
            return Err("that is not a lab name".into());
        }
        let mut net = self.load(lab);
        match index {
            None => net.cloud = None,
            Some(index) => {
                if index == 0 || index > MAX_CLOUD_INDEX {
                    return Err(format!("the cloud number goes from 1 to {MAX_CLOUD_INDEX}"));
                }
                for other in self.labs().into_iter().filter(|l| l != lab) {
                    if self.load(&other).cloud.is_some_and(|c| c.index == index) {
                        return Err(format!(
                            "10.200.{index}.0/24 is already the cloud of lab {other}"
                        ));
                    }
                }
                for end in ports {
                    self.check_end(lab, end)?;
                    if let Some(m) = &net.mgmt {
                        if m.has(&end.node, end.port) {
                            return Err(format!(
                                "port {} of {} is the management port; the cloud cannot use it",
                                end.port, end.node
                            ));
                        }
                    }
                    if let Some(other) = Self::used_by(&net, end, None) {
                        if other != "the cloud" {
                            return Err(format!(
                                "port {} of {} is already plugged into {other}",
                                end.port, end.node
                            ));
                        }
                    }
                }
                net.cloud = Some(Cloud {
                    index,
                    ports: ports.to_vec(),
                    internet,
                });
            }
        }
        self.save(lab, &net)?;
        self.sync_lab(lab)
    }

    fn plug_of(&self, lab: &str, net: &LabNet, node: &str, port: u32) -> Plug {
        // The management network comes first: a port of it is never a cable (a cable there is refused) and always reaches the host's
        // management bridge, even if an old wiring file still says otherwise.
        if net
            .mgmt
            .as_ref()
            .is_some_and(|m| m.has(node, port))
        {
            return Plug::Bridge {
                name: mgmtnet::bridge_name(lab),
                up: true,
            };
        }
        let me = End {
            node: node.into(),
            port,
        };
        for (n, c) in &net.cables {
            if let Some(i) = c.ends.iter().position(|e| *e == me) {
                return if c.mode == "direct" {
                    Plug::Direct {
                        peer: c.ends[1 - i].clone(),
                        up: c.up,
                    }
                } else {
                    Plug::Bridge {
                        name: cable_bridge(lab, *n),
                        up: c.up,
                    }
                };
            }
        }
        if net.cloud.as_ref().is_some_and(|c| c.ports.contains(&me)) {
            return Plug::Bridge {
                name: cloud_bridge(lab),
                up: true,
            };
        }
        Plug::None
    }

    /// Makes the host match the wiring of one lab. Returns what it did and what it could not do.
    pub fn sync_lab(&self, lab: &str) -> Result<Value, String> {
        let net = self.load(lab);
        let tag = lab_tag(lab);
        let mut warnings: Vec<String> = Vec::new();
        for other in self.labs().into_iter().filter(|l| l != lab) {
            if lab_tag(&other) == tag {
                return Err(format!(
                    "the names of the labs {lab} and {other} are too alike for their devices; rename one"
                ));
            }
        }

        let mut wanted: Vec<String> = net
            .cables
            .iter()
            .filter(|(_, c)| c.mode == "bridge")
            .map(|(n, _)| cable_bridge(lab, *n))
            .collect();
        if net.cloud.is_some() {
            wanted.push(cloud_bridge(lab));
        }
        if net.mgmt.is_some() {
            wanted.push(mgmtnet::bridge_name(lab));
        }
        for name in &wanted {
            // the management bridge is made by `mgmtnet::prepare` (it carries the host's address)
            if mgmtnet::is_mgmt_bridge(name) {
                continue;
            }
            self.ensure_bridge(name, !name.ends_with('c'))?;
        }
        if let Some(cloud) = &net.cloud {
            if let Err(e) = self.cloud_services(lab, cloud) {
                warnings.push(format!("the lab's internet: {e}"));
            }
            if let Some(warning) = self.ufw_warning(&cloud_bridge(lab)) {
                warnings.push(warning);
            }
        } else {
            self.stop_dnsmasq(lab);
        }
        // The management network's bridge, address, DHCP/DNS and relay exist before any port is plugged, so a node that starts can be
        // attached and isolated in the same pass.
        if let Some(mgmt) = &net.mgmt {
            match mgmtnet::prepare(self, lab, mgmt) {
                Ok(mut found) => warnings.append(&mut found),
                Err(e) => warnings.push(format!("the management network: {e}")),
            }
            // a wiring file from before the management network may still carry a cable on one of its ports: the fence wins, and the
            // person is told which cable to take away rather than left with a cable that does nothing
            for (n, c) in &net.cables {
                for end in &c.ends {
                    if mgmt.has(&end.node, end.port) {
                        warnings.push(format!(
                            "cable {n} is on port {} of {}, which is its management port; the cable is ignored (uncable it)",
                            end.port, end.node
                        ));
                    }
                }
            }
        }

        let mut ports = Vec::new();
        for node in self.nodes_of(lab) {
            let Some(info) = self.node_info(lab, &node) else {
                continue;
            };
            if info.count == 0 || !self.running(&info, lab, &node) {
                continue;
            }
            for port in 0..info.count {
                let plug = self.plug_of(lab, &net, &node, port);
                let dev = port_dev(lab, &node, port);
                match self.plug_port(lab, &node, port, &info, &plug) {
                    Ok(()) => {}
                    Err(e) => warnings.push(format!("{node} port {port}: {e}")),
                }
                if let Err(e) = self.set_netem(&dev, &Self::impair_of(&net, &node, port)) {
                    warnings.push(format!("{node} port {port}: the link quality: {e}"));
                }
                ports.push(
                    json!({"node": node, "port": port, "dev": dev, "plugged": match &plug {
                        Plug::Bridge { name, .. } => json!(name),
                        Plug::Direct { peer, .. } => json!(format!("{}:{}", peer.node, peer.port)),
                        Plug::None => Value::Null,
                    }}),
                );
            }
        }

        // bridges of cables that are gone (their ports were moved off them above)
        for old in self.bridges_of(&tag) {
            if !wanted.contains(&old) {
                let _ = self.ip(&["link", "del", &old]);
            }
        }
        // the management fence again, for every port that was already on the bridge (a synced computer, not only a fresh start)
        match &net.mgmt {
            Some(mgmt) => {
                let mut found = mgmtnet::enforce(self, lab, mgmt);
                warnings.append(&mut found);
            }
            None => mgmtnet::teardown(self, lab),
        }
        if let Err(e) = self.sync_firewall() {
            warnings.push(format!("the firewall: {e}"));
        }
        Ok(json!({"lab": lab, "bridges": wanted, "ports": ports, "warnings": warnings}))
    }

    /// What the cable at this port does to frames (nothing for a port with no cable or one cabled to the cloud).
    fn impair_of(net: &LabNet, node: &str, port: u32) -> Impair {
        let me = End {
            node: node.into(),
            port,
        };
        net.cables
            .values()
            .find(|c| c.ends.contains(&me))
            .map(|c| c.impair.clone())
            .unwrap_or_default()
    }

    /// Makes the port's device carry exactly this impairment (or none), only touching it when it differs from what is there.
    fn set_netem(&self, dev: &str, impair: &Impair) -> Result<(), String> {
        let have = self
            .runner
            .run("tc", &["qdisc", "show", "dev", dev])
            .unwrap_or_default();
        let has_netem = have.contains("netem");
        if impair.is_none() {
            if has_netem {
                let _ = self.runner.run("tc", &["qdisc", "del", "dev", dev, "root"]);
            }
            impaired().lock().unwrap().remove(dev);
            return Ok(());
        }
        let args = impair.netem_args();
        let want = args.join(" ");
        if has_netem && impaired().lock().unwrap().get(dev) == Some(&want) {
            return Ok(());
        }
        let mut full: Vec<&str> = vec!["qdisc", "replace", "dev", dev, "root"];
        full.extend(args.iter().map(String::as_str));
        match self.runner.run("tc", &full) {
            Ok(_) => {
                impaired().lock().unwrap().insert(dev.into(), want);
                Ok(())
            }
            Err(e) if e.contains("unknown") || e.contains("not found") || e.contains("No such file") => Err(
                "this computer has no netem module; on Ubuntu: sudo apt install linux-modules-extra-$(uname -r) && sudo modprobe sch_netem"
                    .into(),
            ),
            Err(e) => Err(format!("tc: {e}")),
        }
    }

    fn set_link(&self, dev: &str, up: bool) {
        let _ = self.ip(&["link", "set", dev, if up { "up" } else { "down" }]);
    }

    fn drop_direct(&self, dev: &str) {
        let _ = self
            .runner
            .run("tc", &["qdisc", "del", "dev", dev, "ingress"]);
    }

    fn plug_port(
        &self,
        lab: &str,
        node: &str,
        port: u32,
        info: &NodeInfo,
        plug: &Plug,
    ) -> Result<(), String> {
        let dev = port_dev(lab, node, port);
        let name = format!("nervi-{lab}-{node}");
        let mac = mac_for(lab, node, port);
        let hotplug_vm = info.kind != "ct" && info.mode == "hotplug";
        if hotplug_vm {
            let attached = self
                .virsh(&["domiflist", &name])
                .is_ok_and(|t| t.lines().any(|l| l.contains(&dev)));
            match plug {
                Plug::None => {
                    if attached {
                        self.virsh(&[
                            "detach-interface",
                            &name,
                            "bridge",
                            "--mac",
                            &mac,
                            "--live",
                        ])?;
                    }
                    return Ok(());
                }
                _ if !attached => {
                    // a direct cable's ports start on the parked bridge and are joined below
                    let source = match plug {
                        Plug::Bridge { name, .. } => name.as_str(),
                        _ => PARKED_BRIDGE,
                    };
                    self.virsh(&[
                        "attach-interface",
                        &name,
                        "bridge",
                        source,
                        "--target",
                        &dev,
                        "--mac",
                        &mac,
                        "--model",
                        &info.model,
                        "--live",
                    ])?;
                }
                _ => {}
            }
        }
        match plug {
            Plug::Bridge { name: bridge, up } => {
                self.drop_direct(&dev);
                let management = *bridge == mgmtnet::bridge_name(lab);
                self.ip(&["link", "set", "dev", &dev, "master", bridge])?;
                if !management {
                    let _ = self.ip(&["link", "set", "dev", &dev, "mtu", BRIDGE_MTU]);
                }
                self.link_state(&name, &dev, info, *up);
                // A container does not ask for an address by itself (nothing in it runs a DHCP client); the lab cloud's DHCP is useless
                // without that. A virtual machine's own system does it.
                if info.kind == "ct" && *up && *bridge == cloud_bridge(lab) {
                    self.ask_dhcp(lab, &name, port)?;
                }
                // The management network's fence: this port may talk to the host and to nothing else on the bridge (`mgmt_isolated`).
                if management {
                    mgmtnet::isolate(self.runner, &dev)
                        .map_err(|e| format!("the port could not be isolated: {e}"))?;
                }
            }
            Plug::Direct { peer, up } => {
                let peer_dev = port_dev(lab, &peer.node, peer.port);
                let peer_running = self
                    .node_info(lab, &peer.node)
                    .is_some_and(|i| self.running(&i, lab, &peer.node));
                let _ = self.ip(&["link", "set", "dev", &dev, "nomaster"]);
                if peer_running {
                    self.wire_to(&dev, &peer_dev)?;
                } else {
                    // a redirect left from an earlier cable would send frames into a port that is not on the other end any more
                    self.drop_direct(&dev);
                }
                self.link_state(&name, &dev, info, *up);
            }
            Plug::None => {
                self.drop_direct(&dev);
                if info.kind == "ct" || info.kind == "cisco" || info.kind == "vpc" {
                    let _ = self.ip(&["link", "set", "dev", &dev, "nomaster"]);
                } else {
                    self.ensure_bridge(PARKED_BRIDGE, false)?;
                    self.ip(&["link", "set", "dev", &dev, "master", PARKED_BRIDGE])?;
                }
                self.link_state(&name, &dev, info, false);
            }
        }
        Ok(())
    }

    /// The link of a port, as the machine sees it: libvirt sets a VM's, the device itself for a container.
    fn link_state(&self, name: &str, dev: &str, info: &NodeInfo, up: bool) {
        let word = if up { "up" } else { "down" };
        if info.kind == "ct" || info.kind == "cisco" || info.kind == "vpc" {
            self.set_link(dev, up);
        } else {
            let _ = self.virsh(&["domif-setlink", name, dev, word]);
            if up {
                self.set_link(dev, true);
            }
        }
    }

    /// Everything arriving on `from` leaves on `to` (and the other way when `to` is wired to `from`).
    fn wire_to(&self, from: &str, to: &str) -> Result<(), String> {
        let wired = self
            .runner
            .run("tc", &["filter", "show", "dev", from, "ingress"])
            .is_ok_and(|t| t.contains(&format!("to device {to}")));
        if wired {
            return Ok(());
        }
        self.drop_direct(from);
        self.runner
            .run("tc", &["qdisc", "add", "dev", from, "ingress"])
            .map_err(|e| format!("tc: {e}"))?;
        self.runner
            .run(
                "tc",
                &[
                    "filter", "add", "dev", from, "parent", "ffff:", "protocol", "all", "prio",
                    "1", "u32", "match", "u32", "0", "0", "action", "mirred", "egress", "redirect",
                    "dev", to,
                ],
            )
            .map(|_| ())
            .map_err(|e| format!("tc: {e}"))
    }

    // ---- the lab's cloud ----

    fn run_lab_dir(&self, lab: &str) -> PathBuf {
        self.paths.run.join(lab)
    }

    fn cloud_services(&self, lab: &str, cloud: &Cloud) -> Result<(), String> {
        let bridge = cloud_bridge(lab);
        let i = cloud.index;
        let gateway = format!("10.200.{i}.1");
        let have = self
            .ip(&["-o", "addr", "show", "dev", &bridge])
            .unwrap_or_default();
        if !have.contains(&format!("{gateway}/24")) {
            self.ip(&["addr", "add", &format!("{gateway}/24"), "dev", &bridge])
                .map_err(|e| format!("address: {e}"))?;
        }
        let _ = self.runner.run("sysctl", &["-w", "net.ipv4.ip_forward=1"]);
        let dir = self.run_lab_dir(lab);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let leases = dir.join("dnsmasq.leases");
        let pid_file = dir.join("dnsmasq.pid");
        let args: Vec<String> = vec![
            "--conf-file=".into(),
            format!("--interface={bridge}"),
            "--bind-interfaces".into(),
            "--except-interface=lo".into(),
            // Another lab's dnsmasq can still hold a stale IPv6 link-local on the parked bridge (its interface index was reused);
            // excluding nvparked and LXC's own bridge keeps this cloud's server starting. Neither is ever a lab cloud.
            "--except-interface=nvparked".into(),
            "--except-interface=lxcbr0".into(),
            format!("--listen-address={gateway}"),
            format!("--dhcp-range=10.200.{i}.10,10.200.{i}.250,255.255.255.0,12h"),
            format!("--dhcp-option=option:router,{gateway}"),
            format!("--dhcp-option=option:dns-server,{gateway}"),
            format!("--dhcp-leasefile={}", leases.display()),
            format!("--pid-file={}", pid_file.display()),
            "--no-hosts".into(),
        ];
        let args_file = dir.join("dnsmasq.args");
        let same = fs::read_to_string(&args_file).is_ok_and(|t| t == args.join("\n"));
        // a running dnsmasq with the right arguments is kept, but a lease file that went away (it is removed when a sync stops the service)
        // means the containers' addresses can no longer be found: it is started again so the file is there.
        if same && leases.exists() && self.dnsmasq_alive(lab) {
            return Ok(());
        }
        self.stop_dnsmasq(lab);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.runner
            .run("dnsmasq", &refs)
            .map_err(|e| format!("dnsmasq: {e}"))?;
        fs::write(&args_file, args.join("\n")).map_err(|e| e.to_string())
    }

    fn dnsmasq_pid(&self, lab: &str) -> Option<i32> {
        let pid: i32 = fs::read_to_string(self.run_lab_dir(lab).join("dnsmasq.pid"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let text = String::from_utf8_lossy(&cmdline);
        // the same process name on the computer's other lab (or a pid reused by another dnsmasq) is not this lab's DHCP server
        (text.contains("dnsmasq") && text.contains(&format!("--interface={}", cloud_bridge(lab))))
            .then_some(pid)
    }

    fn dnsmasq_alive(&self, lab: &str) -> bool {
        self.dnsmasq_pid(lab).is_some()
    }

    fn stop_dnsmasq(&self, lab: &str) {
        if let Some(pid) = self.dnsmasq_pid(lab) {
            // SAFETY: plain kill(2) of a process whose command line was just checked to be dnsmasq.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        let dir = self.run_lab_dir(lab);
        for f in ["dnsmasq.pid", "dnsmasq.args", "dnsmasq.leases"] {
            let _ = fs::remove_file(dir.join(f));
        }
    }

    /// Gives the container an address on its port `eth<port>`: its own DHCP client when it has one (`udhcpc`, then `dhclient`), otherwise a
    /// fixed address in the cloud's subnet with the gateway as its route and DNS. A minimal Ubuntu image with neither client used to come
    /// up with no address and no internet; the fixed fallback makes it reachable. The fallback address is derived from the container and
    /// port (10.200.<index>.100-249); two such containers hashing to one address in a lab is a known limit.
    fn ask_dhcp(&self, lab: &str, container: &str, port: u32) -> Result<(), String> {
        let dev = format!("eth{port}");
        let has_address = lxc::run(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &[
                "-n", container, "--", "ip", "-4", "-o", "addr", "show", "dev", &dev,
            ],
        )
        .is_ok_and(|t| t.contains("inet "));
        if has_address {
            return Ok(());
        }
        if lxc::run(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &["-n", container, "--", "udhcpc", "-b", "-i", &dev],
        )
        .is_ok()
        {
            return Ok(());
        }
        if lxc::run(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &["-n", container, "--", "dhclient", "-1", "-4", &dev],
        )
        .is_ok()
        {
            return Ok(());
        }

        let index = self.load(lab).cloud.map(|c| c.index).unwrap_or(1);
        let host = 100 + (fnv(format!("{container}:{port}").as_bytes()) % 150);
        let gateway = format!("10.200.{index}.1");
        let address = format!("10.200.{index}.{host}");
        let script = format!(
            "ip addr add {address}/24 dev {dev} 2>/dev/null || true; ip route replace default via {gateway} dev {dev}; rm -f /etc/resolv.conf; echo nameserver {gateway} > /etc/resolv.conf"
        );
        lxc::run(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &["-n", container, "--", "sh", "-c", &script],
        )
        .map(|_| ())
        .map_err(|e| {
            format!(
                "the container has no DHCP client and its fixed address {address} could not be set: {e}"
            )
        })
    }

    /// `ufw`, when it is switched on, drops what reaches the computer or crosses it unless told otherwise, whatever Nervi's own table says
    /// (a packet one firewall accepts can still be dropped by the next). Returns the commands that let the lab cloud through.
    fn ufw_warning(&self, bridge: &str) -> Option<String> {
        let status = self.runner.run("ufw", &["status"]).ok()?;
        if !status.trim_start().starts_with("Status: active") {
            return None;
        }
        Some(format!(
            "ufw is on and blocks this lab's internet (DHCP, DNS and the way out). Run: sudo ufw allow in on {bridge} && sudo ufw route allow in on {bridge}"
        ))
    }

    /// The firewall table `inet nervi`, written from every lab's cloud and management network. Other tables are never touched.
    pub fn sync_firewall(&self) -> Result<(), String> {
        let clouds: Vec<(String, u32, bool)> = self
            .labs()
            .into_iter()
            .filter_map(|l| {
                self.load(&l)
                    .cloud
                    .map(|c| (cloud_bridge(&l), c.index, c.internet))
            })
            .collect();
        let mgmts: Vec<(String, u32, u16)> = self
            .labs()
            .into_iter()
            .filter_map(|l| {
                self.load(&l)
                    .mgmt
                    .map(|m| (mgmtnet::bridge_name(&l), m.index, m.relay.port))
            })
            .collect();
        if clouds.is_empty() && mgmts.is_empty() {
            let _ = self
                .runner
                .run("nft", &["delete", "table", "inet", "nervi"]);
            return Ok(());
        }
        let uplink = self.ip(&["route", "show", "default"]).ok().and_then(|t| {
            t.lines().next().and_then(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.iter()
                    .position(|w| *w == "dev")
                    .and_then(|i| f.get(i + 1))
                    .map(|s| s.to_string())
            })
        });
        // EVALUATION D2: the fixed private list misses a LAN on public addresses (a VPS, an office); drop the computer's own connected subnets too
        let connected = self.ip(&["-4", "route", "show"]).map(|t| connected_subnets(&t)).unwrap_or_default();
        let text = firewall_rules_full(&clouds, &mgmts, uplink.as_deref(), &connected);
        fs::create_dir_all(&self.paths.run).map_err(|e| e.to_string())?;
        let file = self.paths.run.join("nervi.nft");
        fs::write(&file, text).map_err(|e| e.to_string())?;
        self.runner
            .run("nft", &["-f", &file.to_string_lossy()])
            .map(|_| ())
            .map_err(|e| format!("nft: {e}"))
    }

    // ---- removing ----

    /// Takes every cable and the cloud of a lab away and forgets its wiring.
    pub fn delete_lab(&self, lab: &str) -> Result<Value, String> {
        let _guard = lock();
        if !valid_name(lab) {
            return Err("that is not a lab name".into());
        }
        let existed = self.net_file(lab).is_file();
        // the relay is a task of this process, not a file: stop it even when the wiring file has already gone
        mgmtnet::teardown(self, lab);
        self.save_empty_and_sync(lab)?;
        let _ = fs::remove_file(self.net_file(lab));
        // folders that held only the wiring go with it (a lab with nodes keeps its folder)
        let _ = fs::remove_dir(self.run_lab_dir(lab));
        let _ = fs::remove_dir(self.paths.labs.join(lab));
        let _ = self.sync_firewall();
        Ok(json!({"removed": existed}))
    }

    fn save_empty_and_sync(&self, lab: &str) -> Result<(), String> {
        if !self.net_file(lab).is_file() && self.bridges_of(&lab_tag(lab)).is_empty() {
            return Ok(());
        }
        self.save(lab, &LabNet::default())?;
        self.sync_lab(lab).map(|_| ())
    }

    /// After a restart or a long absence: every lab in `keep` is synced; wiring of other labs and bridges nobody owns are removed.
    pub fn collect(&self, keep: &[String]) -> Result<Value, String> {
        let _guard = lock();
        let mut removed = Vec::new();
        for lab in self.labs() {
            if keep.contains(&lab) {
                let _ = self.sync_lab(&lab);
            } else {
                // a relay and a management bridge do not wait for a wiring file: stop them either way
                mgmtnet::teardown(self, &lab);
                if self.net_file(&lab).is_file() {
                    self.save_empty_and_sync(&lab)?;
                    let _ = fs::remove_file(self.net_file(&lab));
                    removed.push(lab);
                }
            }
        }
        // bridges named like Nervi's that no lab on this computer claims
        let tags: Vec<String> = self.labs().iter().map(|l| lab_tag(l)).collect();
        for name in self.bridges_of("") {
            if mgmtnet::is_mgmt_bridge(&name) {
                continue;
            }
            let tag = name.get(2..6).unwrap_or("");
            if !tags.iter().any(|t| t == tag) {
                let _ = self.ip(&["link", "del", &name]);
                removed.push(name);
            }
        }
        removed.extend(mgmtnet::sweep(self));
        let _ = self.sync_firewall();
        Ok(json!({"removed": removed}))
    }

    /// The traffic counters of the ports of a lab's running devices, read from `root` (`/sys/class/net`): for each port that exists on the
    /// computer, its packets and bytes in both directions and whether it has a carrier. The page compares two readings to see traffic.
    pub fn stats_in(&self, lab: &str, root: &Path) -> Value {
        let read = |dev: &str, file: &str| -> u64 {
            fs::read_to_string(root.join(dev).join(file))
                .ok()
                .and_then(|t| t.trim().parse().ok())
                .unwrap_or(0)
        };
        let mut ports = Vec::new();
        for node in self.nodes_of(lab) {
            let Some(info) = self.node_info(lab, &node) else {
                continue;
            };
            for port in 0..info.count {
                let dev = port_dev(lab, &node, port);
                if !root.join(&dev).is_dir() {
                    continue;
                }
                ports.push(json!({
                    "node": node, "port": port,
                    "rx_packets": read(&dev, "statistics/rx_packets"), "tx_packets": read(&dev, "statistics/tx_packets"),
                    "rx_bytes": read(&dev, "statistics/rx_bytes"), "tx_bytes": read(&dev, "statistics/tx_bytes"),
                    "carrier": read(&dev, "carrier") == 1,
                }));
            }
        }
        json!({"lab": lab, "ports": ports})
    }

    /// What is wired: the lab's state and the devices it expects.
    pub fn list(&self, lab: &str) -> Value {
        let net = self.load(lab);
        let mgmt = mgmtnet::describe(lab, net.mgmt.as_ref(), Path::new("/sys/class/net"));
        json!({"lab": lab, "cables": net.cables, "cloud": net.cloud,
               "bridges": self.bridges_of(&lab_tag(lab)), "mgmt": mgmt})
    }
}

/// The nftables text for the lab clouds `(bridge, index, internet)`. A cloud with internet may only go out through `uplink`; one without
/// it gets no forward or NAT rule, so it keeps DHCP, DNS and the published ports but cannot reach the internet. Lab traffic may not reach
/// the host's other networks, other labs, or any service of the host except DNS and DHCP on its own cloud bridge.
pub fn firewall_rules(clouds: &[(String, u32, bool)], uplink: Option<&str>) -> String {
    firewall_rules_with(clouds, &[], uplink)
}

/// The same table with the labs' management networks `(bridge, index, relay port)`. A management bridge has no way out and no NAT: its
/// ports reach the site's relay on the host and nothing else (the tree in `mgmtnet.rs`). Guest-to-guest traffic never crosses this table (a
/// bridge forwards frames below netfilter), so port isolation is the fence; this keeps a guest away from the rest of the computer.
pub fn firewall_rules_with(
    clouds: &[(String, u32, bool)],
    mgmts: &[(String, u32, u16)],
    uplink: Option<&str>,
) -> String {
    firewall_rules_full(clouds, mgmts, uplink, &[])
}

/// The subnets this computer is directly attached to (`scope link` routes of `ip -4 route show`), other than Nervi's own bridges and the
/// lab address spaces: a lab must not reach the computer's real LAN, whatever addresses it uses. A `/32` is not a network and is skipped.
pub fn connected_subnets(route_text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for line in route_text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(net) = f.first().copied() else { continue };
        let Some((addr, bits)) = net.split_once('/') else { continue };
        let valid = addr.parse::<std::net::Ipv4Addr>().is_ok() && bits.parse::<u8>().is_ok_and(|b| (1..=31).contains(&b));
        let device = f.iter().position(|w| *w == "dev").and_then(|i| f.get(i + 1)).copied().unwrap_or("");
        let ours = device.starts_with("nv") || device.starts_with("nervi") || addr.starts_with("10.200.") || addr.starts_with("10.250.");
        if valid && f.contains(&"scope") && f.windows(2).any(|w| w == ["scope", "link"]) && !ours && !found.iter().any(|x| x == net) {
            found.push(net.to_string());
        }
        if found.len() >= 16 {
            break;
        }
    }
    found
}

/// `firewall_rules_with` plus extra destinations a lab cloud may not reach (see `connected_subnets`).
pub fn firewall_rules_full(
    clouds: &[(String, u32, bool)],
    mgmts: &[(String, u32, u16)],
    uplink: Option<&str>,
    blocked: &[String],
) -> String {
    let ranges = if blocked.is_empty() { PRIVATE_RANGES.to_string() } else { format!("{PRIVATE_RANGES}, {}", blocked.join(", ")) };
    let mut input = String::new();
    let mut forward = String::new();
    let mut nat = String::new();
    for (bridge, index, internet) in clouds {
        input.push_str(&format!(
            "    iifname \"{bridge}\" ct state established,related accept\n    iifname \"{bridge}\" udp dport 67 accept\n    iifname \"{bridge}\" ip daddr 10.200.{index}.1 udp dport 53 accept\n    iifname \"{bridge}\" ip daddr 10.200.{index}.1 tcp dport 53 accept\n    iifname \"{bridge}\" ip daddr 10.200.{index}.1 icmp type echo-request accept\n    iifname \"{bridge}\" drop\n"
        ));
        forward.push_str(&format!(
            "    iifname \"{bridge}\" ip daddr {{ {ranges} }} drop\n"
        ));
        if *internet {
            if let Some(up) = uplink {
                forward.push_str(&format!(
                    "    iifname \"{bridge}\" oifname \"{up}\" accept\n"
                ));
                nat.push_str(&format!(
                    "    ip saddr 10.200.{index}.0/24 oifname \"{up}\" masquerade\n"
                ));
            }
        }
        forward.push_str(&format!(
            "    oifname \"{bridge}\" ct state established,related accept\n    iifname \"{bridge}\" drop\n    oifname \"{bridge}\" drop\n"
        ));
    }
    for (bridge, index, relay) in mgmts {
        // DHCP and DNS are what gives a virtual machine its reserved address (the contract asks for DHCP); the router option is never sent,
        // so the management port never becomes a second default route. Everything else on the computer is dropped.
        input.push_str(&format!(
            "    iifname \"{bridge}\" ct state established,related accept\n    iifname \"{bridge}\" udp dport 67 accept\n    iifname \"{bridge}\" ip daddr 10.250.{index}.1 udp dport 53 accept\n    iifname \"{bridge}\" ip daddr 10.250.{index}.1 tcp dport 53 accept\n    iifname \"{bridge}\" ip daddr 10.250.{index}.1 tcp dport {relay} ct state new accept\n    iifname \"{bridge}\" drop\n"
        ));
        forward.push_str(&format!(
            "    iifname \"{bridge}\" drop\n    oifname \"{bridge}\" drop\n"
        ));
    }
    format!(
        "add table inet nervi\ndelete table inet nervi\ntable inet nervi {{\n  chain input {{\n    type filter hook input priority -10; policy accept;\n{input}  }}\n  chain forward {{\n    type filter hook forward priority -10; policy accept;\n{forward}  }}\n  chain postrouting {{\n    type nat hook postrouting priority 100; policy accept;\n{nat}  }}\n}}\n"
    )
}

// ---- the requests ----

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is missing"))
}

fn ends(params: &Value, key: &str) -> Result<Vec<End>, String> {
    serde_json::from_value(params.get(key).cloned().unwrap_or(Value::Null))
        .map_err(|_| format!("{key} must be a list of {{node, port}}"))
}

fn number(params: &Value, key: &str) -> Result<u32, String> {
    params
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{key} is missing"))
}

/// Syncs a lab's wiring after one of its nodes started; errors are for the log, not for the start.
pub fn node_started(lab: &str) {
    let runner = LongRunner;
    let engine = Engine {
        runner: &runner,
        paths: Paths::from_env(),
        lxc_dir: lxc::dir(),
    };
    let _guard = lock();
    // Even a lab with no wiring is synced: a container's ports come up on the shared parked bridge, and one that bridges its own
    // ports would loop through it, so every port the wiring does not use is taken off that bridge as soon as a node starts.
    if let Err(e) = engine.sync_lab(lab) {
        eprintln!("nervi-agent: could not plug the ports of lab {lab}: {e}");
    }
}

/// Repairs the networks of every lab already on this computer after the agent starts: a reboot, an upgrade, or a crash that took the
/// helper processes with it. The wiring is read from each lab's `net.json` and applied again (it is idempotent): bridges that went away are
/// made, every running port is plugged back in, each lab's dnsmasq is started again when it is gone or its lease file is missing, forwarding
/// is switched on, and the firewall table is written again. It never starts or stops a machine and never deletes a lab.
///
/// This is what makes an upgrade safe for computers that were already running a lab: before this, the new agent could connect but leave a
/// running lab without DHCP (new containers could not pull an address) until the site sent another wiring command.
pub fn reconcile_after_start() {
    let runner = LongRunner;
    let engine = Engine {
        runner: &runner,
        paths: Paths::from_env(),
        lxc_dir: lxc::dir(),
    };
    let _guard = lock();
    let answer = engine.reconcile();
    let repaired = answer["repaired"].as_u64().unwrap_or(0);
    let failed = answer["failed"].as_u64().unwrap_or(0);
    if repaired > 0 || failed > 0 {
        eprintln!(
            "nervi-agent: networks repaired after start: {repaired} lab(s), {failed} still broken"
        );
    }
}

impl Engine<'_> {
    /// Repairs every lab already on this computer: the work of `reconcile_after_start`, with the runner and paths this engine has (the
    /// tests use this with pretend commands). Nothing is started or stopped; only bridges, ports, dnsmasq, forwarding and the firewall.
    pub fn reconcile(&self) -> Value {
        let mut repaired = 0;
        let mut failed = 0;
        for lab in self.labs() {
            let net = self.load(&lab);
            // a lab with no wiring is synced too: its running containers' unused ports must leave the parked bridge (a container
            // that bridges its own ports would otherwise loop through it)
            if net.cloud.is_some() {
                let _ = self.runner.run("sysctl", &["-w", "net.ipv4.ip_forward=1"]);
            }
            match self.sync_lab(&lab) {
                Ok(_) => repaired += 1,
                Err(e) => {
                    failed += 1;
                    eprintln!("nervi-agent: the network of lab {lab} was not repaired: {e}");
                }
            }
        }
        if let Err(e) = self.sync_firewall() {
            eprintln!("nervi-agent: the lab firewall was not written again: {e}");
        }
        json!({ "repaired": repaired, "failed": failed })
    }
}

// ---- ML13: who can reach whom ----

/// One device in a reachability grid: the lab's own node name and the address its devices are asked at.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ReachDevice {
    pub node: String,
    pub address: String,
}

/// The devices of one `ping_matrix` request, checked before any command runs: at most [`MAX_REACH_DEVICES`], each a plain node
/// name and a unicast IPv4 address, and no node twice.
pub fn reach_devices(params: &Value) -> Result<Vec<ReachDevice>, String> {
    let list = params
        .get("devices")
        .and_then(Value::as_array)
        .ok_or("devices is missing")?;
    if list.is_empty() {
        return Err("give at least one device".into());
    }
    if list.len() > MAX_REACH_DEVICES {
        return Err(format!(
            "at most {MAX_REACH_DEVICES} devices can be checked at a time"
        ));
    }
    let mut seen = HashSet::new();
    let mut devices = Vec::with_capacity(list.len());
    for raw in list {
        let node = raw
            .get("node")
            .and_then(Value::as_str)
            .ok_or("a device has no node")?;
        if !valid_name(node) {
            return Err("that is not a node name".into());
        }
        if !seen.insert(node.to_string()) {
            return Err("a device is listed twice".into());
        }
        let address = raw
            .get("address")
            .and_then(Value::as_str)
            .ok_or("a device has no address")?;
        let address: Ipv4Addr = address
            .parse()
            .map_err(|_| "that is not an IPv4 address")?;
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_broadcast()
            || address.is_multicast()
        {
            return Err("that is not an address a device can answer at".into());
        }
        devices.push(ReachDevice {
            node: node.to_string(),
            address: address.to_string(),
        });
    }
    Ok(devices)
}

fn reaching() -> &'static Mutex<HashSet<String>> {
    static REACHING: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    REACHING.get_or_init(Mutex::default)
}

/// One batch per lab: a second tab asking while the first is checking gets a clear reason instead of a second set of pings.
struct ReachTurn {
    lab: String,
}

impl Drop for ReachTurn {
    fn drop(&mut self) {
        if let Ok(mut labs) = reaching().lock() {
            labs.remove(&self.lab);
        }
    }
}

fn take_reach_turn(lab: &str) -> Result<ReachTurn, String> {
    let mut labs = reaching()
        .lock()
        .map_err(|_| "reachability is busy".to_string())?;
    if !labs.insert(lab.to_string()) {
        return Err("the computer is already checking who can reach whom in this lab".into());
    }
    Ok(ReachTurn {
        lab: lab.to_string(),
    })
}

/// How a device can send its one ICMP packet: from inside a container, through a virtual machine's guest agent, or not at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReachSource {
    Container,
    Guest,
    None,
}

fn reach_source(info: &NodeInfo, lab: &str, node: &str) -> (ReachSource, Option<String>) {
    match info.kind.as_str() {
        "ct" => (ReachSource::Container, None),
        "vm" => {
            let status = crate::guestchan::status(lab, node);
            if status["online"] == true {
                (ReachSource::Guest, None)
            } else {
                (
                    ReachSource::None,
                    Some(format!(
                        "The guest agent of {node} is not connected; its reachability is unknown."
                    )),
                )
            }
        }
        _ => (
            ReachSource::None,
            Some(format!(
                "Only containers and virtual machines with a guest agent can send a ping from {node}."
            )),
        ),
    }
}

/// The round trip `ping` printed, in milliseconds (`time=0.123 ms`, BusyBox's `time=0.123 ms`).
pub fn reach_rtt(out: &str) -> Option<f64> {
    let rest = out.split("time=").nth(1)?;
    let number: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    number.parse().ok()
}

/// The ping summary said an answer came back (iputils, BusyBox and inetutils all print it).
fn reach_replied(out: &str) -> bool {
    out.contains("1 received")
        || out.contains("1 packets received")
        || out.contains("1 packet received")
        || out.lines().any(|line| line.contains("bytes from"))
}

fn reach_output_failed(out: &str) -> bool {
    let lower = out.to_ascii_lowercase();
    lower.contains("not found")
        || lower.contains("no such file")
        || lower.contains("operation not permitted")
}

fn container_reach(
    runner: &LongRunner,
    lxc_dir: &Path,
    lab: &str,
    node: &str,
    address: &str,
) -> Result<(bool, String), String> {
    let name = format!("nervi-{lab}-{node}");
    let args = [
        "-n",
        name.as_str(),
        "--",
        "ping",
        "-n",
        "-c",
        "1",
        "-W",
        "1",
        address,
    ];
    let (ok, out) = crate::lxc::run_limited(
        runner,
        lxc_dir,
        "lxc-attach",
        &args,
        None,
        REACH_ATTACH_LIMIT,
    )?;
    if !ok && reach_output_failed(&out) {
        return Err(format!(
            "The computer could not run a ping inside {node}: {}",
            out.lines().last().unwrap_or("").trim()
        ));
    }
    Ok((ok || reach_replied(&out), out))
}

fn guest_reach(lab: &str, node: &str, address: &str) -> Result<(bool, String), String> {
    let answer = crate::guestchan::probe(
        crate::guestchan::Probe {
            lab,
            node,
            kind: "icmp",
            target: address,
            port: None,
            count: 1,
            size: 64,
        },
        REACH_GUEST_WAIT,
    )?;
    Ok((
        answer["ok"].as_bool().unwrap_or(false),
        answer["out"].as_str().unwrap_or("").to_string(),
    ))
}

fn reach_cell(from: &str, to: &str, state: &str, rtt: Option<f64>, note: Option<String>) -> Value {
    json!({
        "from": from,
        "to": to,
        "state": state,
        "rtt_ms": rtt,
        "note": note,
    })
}

/// Pings every ordered pair among `devices`, one packet each, from the devices that can send one. A stopped device, or one with
/// no way to send (a VM without a guest agent, a Virtual PC, a Cisco device), is named in its cells instead of guessed at.
fn ping_matrix(
    runner: &LongRunner,
    paths: &Paths,
    lxc_dir: &Path,
    lab: &str,
    devices: &[ReachDevice],
) -> Result<Value, String> {
    let _turn = take_reach_turn(lab)?;
    let started = Instant::now();
    let engine = Engine {
        runner,
        paths: paths.clone(),
        lxc_dir: lxc_dir.to_path_buf(),
    };
    let mut infos = Vec::with_capacity(devices.len());
    for device in devices {
        let info = engine
            .node_info(lab, &device.node)
            .ok_or_else(|| format!("{} is not a node of this lab", device.node))?;
        infos.push(info);
    }
    let running: Vec<bool> = devices
        .iter()
        .zip(&infos)
        .map(|(device, info)| engine.running(info, lab, &device.node))
        .collect();
    let mut sources = Vec::with_capacity(devices.len());
    let mut source_notes = Vec::with_capacity(devices.len());
    for ((device, info), is_running) in devices.iter().zip(&infos).zip(&running) {
        let (source, note) = if *is_running {
            reach_source(info, lab, &device.node)
        } else {
            (
                ReachSource::None,
                Some(format!("{} is stopped.", device.node)),
            )
        };
        sources.push(source);
        source_notes.push(note);
    }

    let mut cells: Vec<Option<Value>> = Vec::with_capacity(devices.len() * devices.len());
    let mut jobs: Vec<(usize, usize, usize, ReachSource)> = Vec::new();
    for i in 0..devices.len() {
        for j in 0..devices.len() {
            let index = i * devices.len() + j;
            if i == j {
                cells.push(None);
                continue;
            }
            if !running[i] || !running[j] {
                cells.push(Some(reach_cell(
                    &devices[i].node,
                    &devices[j].node,
                    "stopped",
                    None,
                    None,
                )));
            } else if sources[i] == ReachSource::None {
                cells.push(Some(reach_cell(
                    &devices[i].node,
                    &devices[j].node,
                    "unknown",
                    None,
                    source_notes[i].clone(),
                )));
            } else {
                cells.push(Some(Value::Null));
                jobs.push((i, j, index, sources[i]));
            }
        }
    }

    let answers: Vec<Mutex<Option<Value>>> = jobs.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..jobs.len().min(REACH_WORKERS) {
            scope.spawn(|| loop {
                let job = next.fetch_add(1, Ordering::Relaxed);
                if job >= jobs.len() {
                    break;
                }
                let (from, to, _, source) = jobs[job];
                let answer = match source {
                    ReachSource::Container => container_reach(
                        runner,
                        lxc_dir,
                        lab,
                        &devices[from].node,
                        &devices[to].address,
                    ),
                    ReachSource::Guest => {
                        guest_reach(lab, &devices[from].node, &devices[to].address)
                    }
                    ReachSource::None => unreachable!("a source with no probe is not queued"),
                };
                let cell = match answer {
                    Ok((replied, out)) => reach_cell(
                        &devices[from].node,
                        &devices[to].node,
                        if replied { "reachable" } else { "unreachable" },
                        reach_rtt(&out),
                        None,
                    ),
                    Err(why) => reach_cell(
                        &devices[from].node,
                        &devices[to].node,
                        "unknown",
                        None,
                        Some(why),
                    ),
                };
                if let Ok(mut slot) = answers[job].lock() {
                    *slot = Some(cell);
                }
            });
        }
    });
    for (job, slot) in answers.into_iter().enumerate() {
        let value = slot.into_inner().unwrap_or_default();
        let index = jobs[job].2;
        cells[index] = Some(value.unwrap_or_else(|| {
            reach_cell(
                &devices[jobs[job].0].node,
                &devices[jobs[job].1].node,
                "unknown",
                None,
                Some("The computer did not answer for this pair.".into()),
            )
        }));
    }

    Ok(json!({
        "lab": lab,
        "max": MAX_REACH_DEVICES,
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "sources": devices.iter().enumerate().map(|(index, device)| json!({
            "node": device.node,
            "can_send": sources[index] != ReachSource::None,
            "note": source_notes[index],
        })).collect::<Vec<_>>(),
        "results": cells.into_iter().flatten().collect::<Vec<_>>(),
    }))
}

pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if method != "ping_matrix" && !method.starts_with("net_") {
        return None;
    }
    let method = method.to_string();
    let params = params.clone();
    let work = move || -> Result<Value, String> {
        let runner = LongRunner;
        let engine = Engine {
            runner: &runner,
            paths: Paths::from_env(),
            lxc_dir: lxc::dir(),
        };
        match method.as_str() {
            "ping_matrix" => {
                let lab = text(&params, "lab")?;
                if !valid_name(lab) {
                    return Err("that is not a lab name".into());
                }
                ping_matrix(
                    &runner,
                    &engine.paths,
                    &engine.lxc_dir,
                    lab,
                    &reach_devices(&params)?,
                )
            }
            "net_cable" => {
                let impair = match params.get("impair") {
                    None | Some(Value::Null) => Impair::default(),
                    Some(v) => serde_json::from_value::<Impair>(v.clone())
                        .map_err(|e| format!("the link quality is not understood: {e}"))?,
                };
                engine.cable_with(
                    text(&params, "lab")?,
                    number(&params, "cable")?,
                    &ends(&params, "ends")?,
                    params
                        .get("mode")
                        .and_then(Value::as_str)
                        .unwrap_or("bridge"),
                    params.get("up").and_then(Value::as_bool).unwrap_or(true),
                    impair,
                )
            }
            "net_uncable" => engine.uncable(text(&params, "lab")?, number(&params, "cable")?),
            "net_cloud" => {
                let index = match params.get("index") {
                    None | Some(Value::Null) => None,
                    Some(_) => Some(number(&params, "index")?),
                };
                let ports = if index.is_some() {
                    ends(&params, "ports")?
                } else {
                    Vec::new()
                };
                let internet = params
                    .get("internet")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                engine.cloud_with_internet(text(&params, "lab")?, index, &ports, internet)
            }
            "net_sync" => {
                let _guard = lock();
                engine.sync_lab(text(&params, "lab")?)
            }
            "net_list" => Ok(engine.list(text(&params, "lab")?)),
            "net_stats" => {
                let lab = text(&params, "lab")?;
                if !valid_name(lab) {
                    return Err("that is not a lab name".into());
                }
                Ok(engine.stats_in(lab, Path::new("/sys/class/net")))
            }
            "net_delete" => engine.delete_lab(text(&params, "lab")?),
            "net_gc" => {
                let keep: Vec<String> = params
                    .get("keep")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|k| k.as_str().map(String::from))
                            .collect()
                    })
                    .ok_or("keep is missing")?;
                engine.collect(&keep)
            }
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
mod connected_subnet_tests {
    use super::*;

    const ROUTES: &str = "default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.50 metric 100\n\
        192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.50 metric 100\n\
        10.200.3.0/24 dev nvc3 proto kernel scope link src 10.200.3.1\n\
        172.18.0.0/16 dev nv-park proto kernel scope link src 172.18.0.1\n\
        203.0.113.64/28 dev eth1 proto kernel scope link src 203.0.113.70\n\
        192.0.2.1 dev eth0 scope link\n";

    #[test]
    fn the_computers_own_lan_is_found_and_nervis_bridges_are_not() {
        assert_eq!(connected_subnets(ROUTES), vec!["192.0.2.0/24", "203.0.113.64/28"]);
    }

    #[test]
    fn a_lab_cloud_may_not_reach_the_computers_lan_on_public_addresses() {
        let text = firewall_rules_full(&[("nvc3".into(), 3, true)], &[], Some("eth0"), &connected_subnets(ROUTES));
        assert!(text.contains("192.0.2.0/24"), "{text}");
        assert!(text.contains("oifname \"eth0\" accept"), "the way out stays: {text}");
        assert!(!firewall_rules_with(&[("nvc3".into(), 3, true)], &[], Some("eth0")).contains("192.0.2.0/24"));
    }
}

#[cfg(test)]
mod reach_tests {
    use super::*;

    fn devices(count: usize) -> Value {
        json!({
            "devices": (1..=count).map(|n| json!({
                "node": format!("n{n}"),
                "address": format!("10.0.0.{n}"),
            })).collect::<Vec<_>>()
        })
    }

    #[test]
    fn twelve_devices_are_allowed_and_the_thirteenth_is_refused() {
        let twelve = reach_devices(&devices(12)).unwrap();
        assert_eq!(twelve.len(), 12);
        assert_eq!(twelve[11].node, "n12");
        let refused = reach_devices(&devices(13)).unwrap_err();
        assert!(refused.contains("at most 12"), "{refused}");
    }

    #[test]
    fn a_device_needs_a_plain_node_name_and_a_unicast_ipv4_address() {
        for raw in [
            json!({ "devices": [] }),
            json!({ "devices": [ { "node": "N1", "address": "10.0.0.1" } ] }),
            json!({ "devices": [ { "node": "n1", "address": "10.0.0.999" } ] }),
            json!({ "devices": [ { "node": "n1", "address": "127.0.0.1" } ] }),
            json!({ "devices": [ { "node": "n1", "address": "224.0.0.1" } ] }),
            json!({ "devices": [ { "node": "n1", "address": "10.0.0.1" }, { "node": "n1", "address": "10.0.0.2" } ] }),
            json!({ "devices": [ { "node": "n1" } ] }),
        ] {
            assert!(reach_devices(&raw).is_err(), "accepted {raw}");
        }
    }

    #[test]
    fn a_ping_time_is_read_from_the_three_ping_flavours() {
        assert_eq!(reach_rtt("64 bytes from 10.0.0.2: seq=0 ttl=64 time=0.123 ms"), Some(0.123));
        assert_eq!(reach_rtt("64 bytes from 10.0.0.2: icmp_seq=1 ttl=64 time=2.50 ms"), Some(2.5));
        assert_eq!(reach_rtt("no answer"), None);
        assert!(reach_replied("1 packets transmitted, 1 received, 0% packet loss"));
        assert!(!reach_replied("1 packets transmitted, 0 received, 100% packet loss"));
    }

    #[test]
    fn only_one_batch_runs_for_a_lab_at_a_time() {
        let first = take_reach_turn("lreachtest1").unwrap();
        assert!(take_reach_turn("lreachtest1").is_err());
        let other = take_reach_turn("lreachtest2").unwrap();
        drop(first);
        assert!(take_reach_turn("lreachtest1").is_ok());
        drop(other);
    }
}
