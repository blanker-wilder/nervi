//! The network engine against a pretend `ip`, `tc`, `virsh`, `lxc-info`, `dnsmasq` and `nft`: which commands run for a cable, a cloud, a
//! node that is off, a direct wire, and what is left behind when a lab is deleted.

use nervi_agent::net::*;
use nervi_agent::vm::Paths;
use nervi_agent::workloads::Runner;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Fake {
    bridges: Mutex<BTreeSet<String>>,
    /// domain or container name -> "running" / "stopped"
    states: Mutex<HashMap<String, String>>,
    /// devices a hotplug VM has attached
    attached: Mutex<BTreeSet<String>>,
    wired: Mutex<HashMap<String, String>>,
    log: Mutex<Vec<Vec<String>>>,
    uplink: Mutex<Option<String>>,
    /// containers (by name) that already have an address on eth0
    addressed: Mutex<BTreeSet<String>>,
    /// containers (by name) that have no DHCP client in them
    no_client: Mutex<BTreeSet<String>>,
    /// what `ufw status` says; None means ufw is not installed
    ufw: Mutex<Option<String>>,
    /// the netem settings on each device (its `tc qdisc ... root` arguments)
    netem: Mutex<HashMap<String, String>>,
    /// a computer whose kernel has no netem
    no_netem: Mutex<bool>,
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

/// The arguments without the `-P <folder>` every LXC command starts with, which the fake answers on.
fn without_path<'a, 'b>(args: &'a [&'b str]) -> &'a [&'b str] {
    if args.first() == Some(&"-P") && args.len() >= 2 {
        &args[2..]
    } else {
        args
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
        let args = without_path(args);
        match (program, args) {
            ("ip", ["link", "show", name]) => {
                if self.bridges.lock().unwrap().contains(*name) {
                    Ok(String::new())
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
            ("ip", ["route", "show", "default"]) => Ok(match &*self.uplink.lock().unwrap() {
                Some(dev) => format!("default via 192.168.1.1 dev {dev} metric 100\n"),
                None => String::new(),
            }),
            ("ip", ["-o", "addr", "show", "dev", _]) => Ok(String::new()),
            ("lxc-attach", ["-n", name, "--", "ip", "-4", "-o", "addr", "show", "dev", _]) => {
                Ok(if self.addressed.lock().unwrap().contains(*name) {
                    "2: eth0    inet 10.200.1.20/24 scope global eth0\n".to_string()
                } else {
                    String::new()
                })
            }
            ("lxc-attach", ["-n", name, "--", "udhcpc", ..]) => {
                if self.no_client.lock().unwrap().contains(*name) {
                    return Err("exec: \"udhcpc\": not found".into());
                }
                self.addressed.lock().unwrap().insert(name.to_string());
                Ok(String::new())
            }
            ("lxc-attach", ["-n", name, "--", "dhclient", ..]) => {
                if self.no_client.lock().unwrap().contains(*name) {
                    return Err("exec: \"dhclient\": not found".into());
                }
                self.addressed.lock().unwrap().insert(name.to_string());
                Ok(String::new())
            }
            ("lxc-attach", ["-n", name, "--", "sh", "-c", script]) => {
                if self.no_client.lock().unwrap().contains(*name) {
                    self.addressed.lock().unwrap().insert(name.to_string());
                    assert!(script.contains("ip addr add"), "{script}");
                }
                Ok(String::new())
            }
            ("ufw", ["status"]) => self
                .ufw
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| "ufw is not installed".to_string()),
            ("virsh", ["-c", "qemu:///system", "domstate", name]) => self
                .states
                .lock()
                .unwrap()
                .get(*name)
                .cloned()
                .ok_or_else(|| "no such domain".into()),
            ("virsh", ["-c", "qemu:///system", "domiflist", _]) => Ok(self
                .attached
                .lock()
                .unwrap()
                .iter()
                .map(|d| format!(" {d} bridge x e1000 52:54:00:00:00:00\n"))
                .collect()),
            (
                "virsh",
                ["-c", "qemu:///system", "attach-interface", _, "bridge", _, "--target", dev, ..],
            ) => {
                self.attached.lock().unwrap().insert(dev.to_string());
                Ok(String::new())
            }
            (
                "virsh",
                ["-c", "qemu:///system", "detach-interface", _, "bridge", "--mac", mac, ..],
            ) => {
                let last = mac.rsplit(':').next().unwrap_or("");
                let port: u32 = u32::from_str_radix(last, 16).unwrap_or(0);
                self.attached
                    .lock()
                    .unwrap()
                    .retain(|d| !d.ends_with(&format!("p{port}")));
                Ok(String::new())
            }
            ("lxc-info", ["-n", name, "-s", "-H"]) => self
                .states
                .lock()
                .unwrap()
                .get(*name)
                .map(|s| s.to_uppercase())
                .ok_or_else(|| "no such container".into()),
            ("tc", ["filter", "show", "dev", dev, "ingress"]) => Ok(self
                .wired
                .lock()
                .unwrap()
                .get(*dev)
                .map(|to| {
                    format!("action order 1: mirred (Egress Redirect to device {to}) stolen\n")
                })
                .unwrap_or_default()),
            ("tc", ["qdisc", "show", "dev", dev]) => {
                Ok(if self.netem.lock().unwrap().contains_key(*dev) {
                    "qdisc netem 8001: root refcnt 2 limit 10000\n".to_string()
                } else {
                    "qdisc noqueue 0: root refcnt 2\n".to_string()
                })
            }
            ("tc", ["qdisc", "replace", "dev", dev, "root", rest @ ..]) => {
                if *self.no_netem.lock().unwrap() {
                    return Err("Error: Specified qdisc kind is unknown.".into());
                }
                self.netem
                    .lock()
                    .unwrap()
                    .insert(dev.to_string(), rest.join(" "));
                Ok(String::new())
            }
            ("tc", ["qdisc", "del", "dev", dev, "root"]) => {
                self.netem.lock().unwrap().remove(*dev);
                Ok(String::new())
            }
            ("tc", ["qdisc", "del", "dev", dev, "ingress"]) => {
                self.wired.lock().unwrap().remove(*dev);
                Ok(String::new())
            }
            ("tc", ["filter", "add", "dev", dev, .., "dev", to]) => {
                self.wired
                    .lock()
                    .unwrap()
                    .insert(dev.to_string(), to.to_string());
                Ok(String::new())
            }
            _ => Ok(String::new()),
        }
    }
}

struct World {
    dir: Dir,
    fake: Fake,
}

impl World {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-net-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("labs")).unwrap();
        fs::create_dir_all(p.join("run")).unwrap();
        let fake = Fake::default();
        *fake.uplink.lock().unwrap() = Some("eth0".into());
        World { dir: Dir(p), fake }
    }

    fn paths(&self) -> Paths {
        Paths {
            labs: self.dir.0.join("labs"),
            run: self.dir.0.join("run"),
            images: self.dir.0.join("images"),
        }
    }

    fn engine(&self) -> Engine<'_> {
        Engine {
            runner: &self.fake,
            paths: self.paths(),
            lxc_dir: self.dir.0.join("lxc"),
        }
    }

    /// A node with `ports` ports; `running` says what libvirt or LXC answers.
    fn node(&self, lab: &str, node: &str, kind: &str, mode: &str, ports: u32, running: bool) {
        let dir = self.paths().labs.join(lab).join(node);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("node.json"),
            serde_json::json!({"kind": kind, "lab": lab, "node": node,
                "nics": {"count": ports, "mode": mode, "model": "e1000"}})
            .to_string(),
        )
        .unwrap();
        self.fake.states.lock().unwrap().insert(
            format!("nervi-{lab}-{node}"),
            if running { "running" } else { "stopped" }.into(),
        );
    }
}

fn end(node: &str, port: u32) -> End {
    End {
        node: node.into(),
        port,
    }
}

#[test]
fn names_fit_in_fifteen_characters_and_do_not_move() {
    assert_eq!(lab_tag("lab1"), lab_tag("lab1"));
    assert_ne!(lab_tag("lab1"), lab_tag("lab2"));
    for n in [1, 99, 999] {
        assert!(cable_bridge("a-very-long-lab-name-24ch", n).len() <= 15);
    }
    assert!(cloud_bridge("lab1").len() <= 15);
    for port in [0, 9, 31] {
        let dev = port_dev("a-very-long-lab-name-24ch", "a-very-long-node-name-1", port);
        assert!(dev.len() <= 15, "{dev}");
        assert!(dev.starts_with("nvt"));
    }
    assert_ne!(port_dev("l", "a", 0), port_dev("l", "b", 0));
    assert_eq!(cable_bridge("lab1", 3), format!("nv{}l3", lab_tag("lab1")));
}

#[test]
fn every_lxc_command_says_which_folder_to_look_in() {
    let w = World::new("lxc-path");
    w.node("lab1", "r1", "ct", "ports_at_boot", 1, true);
    w.engine().cloud("lab1", Some(1), &[end("r1", 0)]).unwrap();
    let folder = w.dir.0.join("lxc").display().to_string();
    for program in ["lxc-info", "lxc-attach"] {
        let calls = w.fake.commands(program);
        assert!(!calls.is_empty(), "{program} did not run");
        for call in calls {
            assert!(
                call.starts_with(&format!("-P {folder} ")),
                "{program}: {call}"
            );
        }
    }
}

#[test]
fn a_cable_between_two_running_containers_makes_one_bridge_with_both_ports_on_it() {
    let w = World::new("ct-cable");
    w.node("lab1", "r1", "ct", "ports_at_boot", 2, true);
    w.node("lab1", "r2", "ct", "ports_at_boot", 2, true);
    let answer = w
        .engine()
        .cable("lab1", 1, &[end("r1", 0), end("r2", 0)], "bridge", true)
        .unwrap();
    let bridge = cable_bridge("lab1", 1);
    assert_eq!(answer["bridges"], serde_json::json!([bridge]));
    assert!(w.fake.ran(
        "ip",
        &format!(
            "link add name {bridge} type bridge stp_state 0 ageing_time 0 group_fwd_mask 0xfff8"
        )
    ));
    assert!(w.fake.ran("ip", &format!("link set {bridge} mtu 9000")));
    for node in ["r1", "r2"] {
        let dev = port_dev("lab1", node, 0);
        assert!(
            w.fake
                .ran("ip", &format!("link set dev {dev} master {bridge}")),
            "{node}"
        );
        assert!(w.fake.ran("ip", &format!("link set {dev} up")), "{node}");
        // port 1 is on no cable: its host end belongs to no bridge and its link is down
        let free = port_dev("lab1", node, 1);
        assert!(w.fake.ran("ip", &format!("link set dev {free} nomaster")));
        assert!(w.fake.ran("ip", &format!("link set {free} down")));
    }
    assert_eq!(answer["warnings"], serde_json::json!([]));
}

#[test]
fn doing_it_twice_makes_nothing_twice() {
    let w = World::new("twice");
    w.node("lab1", "r1", "ct", "ports_at_boot", 1, true);
    w.node("lab1", "r2", "ct", "ports_at_boot", 1, true);
    let ends = [end("r1", 0), end("r2", 0)];
    w.engine().cable("lab1", 1, &ends, "bridge", true).unwrap();
    w.fake.clear();
    w.engine().cable("lab1", 1, &ends, "bridge", true).unwrap();
    assert!(!w.fake.ran("ip", "link add"), "{:?}", w.fake.commands("ip"));
}

#[test]
fn a_cable_that_makes_no_sense_is_refused() {
    let w = World::new("refuse");
    w.node("lab1", "r1", "ct", "ports_at_boot", 2, true);
    w.node("lab1", "r2", "ct", "ports_at_boot", 2, true);
    let e = w.engine();
    assert!(e
        .cable("lab1", 0, &[end("r1", 0), end("r2", 0)], "bridge", true)
        .is_err());
    assert!(e.cable("lab1", 1, &[end("r1", 0)], "bridge", true).is_err());
    assert!(e
        .cable("lab1", 1, &[end("r1", 0), end("r1", 0)], "bridge", true)
        .is_err());
    assert!(e
        .cable("lab1", 1, &[end("r1", 0), end("r2", 0)], "wire", true)
        .is_err());
    let why = e
        .cable("lab1", 1, &[end("r1", 5), end("r2", 0)], "bridge", true)
        .unwrap_err();
    assert!(why.contains("has 2 ports"), "{why}");
    assert!(e
        .cable("lab1", 1, &[end("../x", 0), end("r2", 0)], "bridge", true)
        .is_err());
    assert!(e
        .cable("Lab 1", 1, &[end("r1", 0), end("r2", 0)], "bridge", true)
        .is_err());
    e.cable("lab1", 1, &[end("r1", 0), end("r2", 0)], "bridge", true)
        .unwrap();
    let why = e
        .cable("lab1", 2, &[end("r1", 0), end("r2", 1)], "bridge", true)
        .unwrap_err();
    assert!(why.contains("already plugged into cable 1"), "{why}");
    assert!(e.uncable("lab1", 9).is_err());
}

#[test]
fn a_node_that_is_off_gets_its_ports_when_it_starts() {
    let w = World::new("later");
    w.node("lab1", "r1", "ct", "ports_at_boot", 1, true);
    w.node("lab1", "r2", "ct", "ports_at_boot", 1, false);
    w.engine()
        .cable("lab1", 1, &[end("r1", 0), end("r2", 0)], "bridge", true)
        .unwrap();
    let off = port_dev("lab1", "r2", 0);
    assert!(
        !w.fake.ran("ip", &off),
        "nothing is done to a port that does not exist"
    );
    w.fake
        .states
        .lock()
        .unwrap()
        .insert("nervi-lab1-r2".into(), "running".into());
    w.engine().sync_lab("lab1").unwrap();
    assert!(w.fake.ran(
        "ip",
        &format!("link set dev {off} master {}", cable_bridge("lab1", 1))
    ));
}

#[test]
fn unplugging_a_cable_removes_its_bridge_and_parks_the_ports() {
    let w = World::new("uncable");
    w.node("lab1", "p1", "vm", "ports_at_boot", 1, true);
    w.node("lab1", "p2", "vm", "ports_at_boot", 1, true);
    w.engine()
        .cable("lab1", 1, &[end("p1", 0), end("p2", 0)], "bridge", true)
        .unwrap();
    w.fake.clear();
    w.engine().uncable("lab1", 1).unwrap();
    let dev = port_dev("lab1", "p1", 0);
    assert!(w
        .fake
        .ran("ip", &format!("link set dev {dev} master nvparked")));
    assert!(w
        .fake
        .ran("virsh", &format!("domif-setlink nervi-lab1-p1 {dev} down")));
    assert!(w
        .fake
        .ran("ip", &format!("link del {}", cable_bridge("lab1", 1))));
    assert!(w
        .fake
        .bridges
        .lock()
        .unwrap()
        .iter()
        .all(|b| b == "nvparked"));
}

#[test]
fn a_cable_into_a_running_vm_needs_no_reboot_and_its_link_follows_the_cable() {
    let w = World::new("vm");
    w.node("lab1", "p1", "vm", "ports_at_boot", 2, true);
    w.node("lab1", "p2", "vm", "ports_at_boot", 2, true);
    w.engine()
        .cable("lab1", 1, &[end("p1", 1), end("p2", 1)], "bridge", true)
        .unwrap();
    let dev = port_dev("lab1", "p1", 1);
    assert!(w.fake.ran(
        "ip",
        &format!("link set dev {dev} master {}", cable_bridge("lab1", 1))
    ));
    assert!(w
        .fake
        .ran("virsh", &format!("domif-setlink nervi-lab1-p1 {dev} up")));
    // the cable goes down: both machines see the link go down, nothing is unplugged
    w.fake.clear();
    w.engine()
        .cable("lab1", 1, &[end("p1", 1), end("p2", 1)], "bridge", false)
        .unwrap();
    assert!(w
        .fake
        .ran("virsh", &format!("domif-setlink nervi-lab1-p1 {dev} down")));
    assert!(w.fake.ran(
        "virsh",
        &format!(
            "domif-setlink nervi-lab1-p2 {} down",
            port_dev("lab1", "p2", 1)
        )
    ));
    assert!(!w.fake.ran("virsh", "detach-interface"));
}

#[test]
fn a_hotplug_vm_gets_its_card_added_when_plugged_and_removed_when_unplugged() {
    let w = World::new("hot");
    w.node("lab1", "v1", "vm", "hotplug", 2, true);
    w.node("lab1", "c1", "ct", "ports_at_boot", 1, true);
    w.engine()
        .cable("lab1", 1, &[end("v1", 0), end("c1", 0)], "bridge", true)
        .unwrap();
    let dev = port_dev("lab1", "v1", 0);
    let attach = w
        .fake
        .commands("virsh")
        .into_iter()
        .find(|c| c.contains("attach-interface"))
        .unwrap();
    assert!(
        attach.contains(&format!(
            "bridge {} --target {dev}",
            cable_bridge("lab1", 1)
        )),
        "{attach}"
    );
    assert!(
        attach.contains("--model e1000") && attach.contains("--live"),
        "{attach}"
    );
    // the second port is not plugged: no card
    assert!(!w.fake.ran("virsh", &port_dev("lab1", "v1", 1)));
    w.fake.clear();
    w.engine().uncable("lab1", 1).unwrap();
    assert!(w
        .fake
        .ran("virsh", "detach-interface nervi-lab1-v1 bridge --mac"));
    assert!(w.fake.attached.lock().unwrap().is_empty());
}

#[test]
fn a_direct_cable_joins_the_two_ports_without_a_bridge() {
    let w = World::new("direct");
    w.node("lab1", "s1", "ct", "ports_at_boot", 1, true);
    w.node("lab1", "s2", "ct", "ports_at_boot", 1, true);
    w.engine()
        .cable("lab1", 1, &[end("s1", 0), end("s2", 0)], "direct", true)
        .unwrap();
    let (a, b) = (port_dev("lab1", "s1", 0), port_dev("lab1", "s2", 0));
    assert_eq!(w.fake.wired.lock().unwrap().get(&a), Some(&b));
    assert_eq!(w.fake.wired.lock().unwrap().get(&b), Some(&a));
    assert!(
        !w.fake.ran("ip", "link add"),
        "a direct cable has no bridge"
    );
    assert!(w.fake.ran("tc", "mirred egress redirect"));
    // again: nothing is rewired
    w.fake.clear();
    w.engine().sync_lab("lab1").unwrap();
    assert!(!w.fake.ran("tc", "filter add"));
    // taking the cable away takes the wires away
    w.engine().uncable("lab1", 1).unwrap();
    assert!(w.fake.wired.lock().unwrap().is_empty());
}

#[test]
fn a_direct_cable_waits_for_the_other_end_to_run() {
    let w = World::new("direct-wait");
    w.node("lab1", "s1", "ct", "ports_at_boot", 1, true);
    w.node("lab1", "s2", "ct", "ports_at_boot", 1, false);
    w.engine()
        .cable("lab1", 1, &[end("s1", 0), end("s2", 0)], "direct", true)
        .unwrap();
    assert!(w.fake.wired.lock().unwrap().is_empty());
    let a = port_dev("lab1", "s1", 0);
    assert!(
        w.fake
            .ran("tc", &format!("qdisc del dev {a} ingress")),
        "a redirect from an earlier cable must not stay: {a}"
    );
    w.fake
        .states
        .lock()
        .unwrap()
        .insert("nervi-lab1-s2".into(), "running".into());
    w.engine().sync_lab("lab1").unwrap();
    assert_eq!(w.fake.wired.lock().unwrap().len(), 2);
}

#[test]
fn the_lab_cloud_has_a_subnet_dhcp_and_a_firewall_that_keeps_labs_apart() {
    let w = World::new("cloud");
    w.node("lab1", "c1", "ct", "ports_at_boot", 1, true);
    w.engine().cloud("lab1", Some(7), &[end("c1", 0)]).unwrap();
    let bridge = cloud_bridge("lab1");
    assert!(w.fake.ran(
        "ip",
        &format!("link add name {bridge} type bridge stp_state 0")
    ));
    assert!(
        !w.fake.ran(
            "ip",
            &format!("link add name {bridge} type bridge stp_state 0 ageing")
        ),
        "a cloud learns addresses"
    );
    assert!(w
        .fake
        .ran("ip", &format!("addr add 10.200.7.1/24 dev {bridge}")));
    assert!(w.fake.ran(
        "ip",
        &format!("link set dev {} master {bridge}", port_dev("lab1", "c1", 0))
    ));
    let dns = w.fake.commands("dnsmasq").pop().unwrap();
    assert!(
        dns.contains("--listen-address=10.200.7.1")
            && dns.contains("--dhcp-range=10.200.7.10,10.200.7.250"),
        "{dns}"
    );
    assert!(
        dns.contains("--bind-interfaces") && dns.contains(&format!("--interface={bridge}")),
        "{dns}"
    );
    assert!(
        dns.contains("--except-interface=nvparked") && dns.contains("--except-interface=lxcbr0"),
        "an old lab's IPv6 socket on nvparked must not stop this cloud: {dns}"
    );
    assert!(w.fake.ran("sysctl", "net.ipv4.ip_forward=1"));
    let rules = fs::read_to_string(w.paths().run.join("nervi.nft")).unwrap();
    assert!(
        rules.contains(&format!("iifname \"{bridge}\" ip daddr {{ 10.0.0.0/8")),
        "{rules}"
    );
    assert!(
        rules.contains(&format!("iifname \"{bridge}\" oifname \"eth0\" accept")),
        "{rules}"
    );
    assert!(
        rules.contains("ip saddr 10.200.7.0/24 oifname \"eth0\" masquerade"),
        "{rules}"
    );
    assert!(w.fake.ran("nft", "-f "));
    // a second lab may not take the same subnet
    w.node("lab2", "c1", "ct", "ports_at_boot", 1, true);
    let why = w
        .engine()
        .cloud("lab2", Some(7), &[end("c1", 0)])
        .unwrap_err();
    assert!(
        why.contains("10.200.7.0/24 is already the cloud of lab lab1"),
        "{why}"
    );
    w.engine().cloud("lab2", Some(8), &[end("c1", 0)]).unwrap();
    let rules = fs::read_to_string(w.paths().run.join("nervi.nft")).unwrap();
    assert!(
        rules.contains(&cloud_bridge("lab2")) && rules.contains("10.200.8.0/24"),
        "{rules}"
    );
}

#[test]
fn a_port_is_on_a_cable_or_on_the_cloud_not_both() {
    let w = World::new("either");
    w.node("lab1", "c1", "ct", "ports_at_boot", 2, true);
    w.node("lab1", "c2", "ct", "ports_at_boot", 2, true);
    w.engine()
        .cable("lab1", 1, &[end("c1", 0), end("c2", 0)], "bridge", true)
        .unwrap();
    let why = w
        .engine()
        .cloud("lab1", Some(3), &[end("c1", 0)])
        .unwrap_err();
    assert!(why.contains("already plugged into cable 1"), "{why}");
    w.engine().cloud("lab1", Some(3), &[end("c1", 1)]).unwrap();
    let why = w
        .engine()
        .cable("lab1", 2, &[end("c1", 1), end("c2", 1)], "bridge", true)
        .unwrap_err();
    assert!(why.contains("the cloud"), "{why}");
}

#[test]
fn a_lab_without_a_default_route_gets_no_way_out_but_stays_closed() {
    let w = World::new("offline");
    *w.fake.uplink.lock().unwrap() = None;
    w.node("lab1", "c1", "ct", "ports_at_boot", 1, true);
    w.engine().cloud("lab1", Some(2), &[end("c1", 0)]).unwrap();
    let rules = fs::read_to_string(w.paths().run.join("nervi.nft")).unwrap();
    assert!(
        !rules.contains("masquerade") && !rules.contains("oifname \"eth0\""),
        "{rules}"
    );
    assert!(
        rules.contains(&format!("iifname \"{}\" drop", cloud_bridge("lab1"))),
        "{rules}"
    );
}

#[test]
fn a_cloud_switched_off_gets_no_way_out_but_the_other_cloud_keeps_its_own() {
    let rules = firewall_rules(
        &[("nvaaaac".into(), 4, false), ("nvbbbbc".into(), 5, true)],
        Some("eno1"),
    );
    assert!(
        !rules.contains("ip saddr 10.200.4.0/24 oifname \"eno1\" masquerade"),
        "the cloud with internet off has no NAT: {rules}"
    );
    assert!(
        !rules.contains("iifname \"nvaaaac\" oifname \"eno1\" accept"),
        "the cloud with internet off cannot forward out: {rules}"
    );
    assert!(
        rules.contains("ip saddr 10.200.5.0/24 oifname \"eno1\" masquerade"),
        "the other cloud keeps its NAT: {rules}"
    );
    assert!(
        rules.contains("iifname \"nvaaaac\" ip daddr 10.200.4.1 udp dport 53 accept"),
        "DNS still answers in the closed cloud: {rules}"
    );
}

#[test]
fn the_firewall_drops_what_a_lab_must_not_reach() {
    let rules = firewall_rules(
        &[("nvaaaac".into(), 1, true), ("nvbbbbc".into(), 2, true)],
        Some("eno1"),
    );
    for private in [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "127.0.0.0/8",
    ] {
        assert!(rules.contains(private), "{private}");
    }
    // the host: only DNS, DHCP and ping on its own cloud, everything else dropped
    // the host's own addresses answer nothing to a lab but its gateway's DNS, DHCP and ping
    assert!(rules.contains("iifname \"nvaaaac\" ip daddr 10.200.1.1 udp dport 53 accept"));
    assert!(rules.contains("iifname \"nvaaaac\" ip daddr 10.200.1.1 icmp type echo-request accept"));
    assert!(rules.contains("iifname \"nvaaaac\" udp dport 67 accept"));
    assert!(rules.contains("iifname \"nvaaaac\" drop"));
    // the answers to what the computer itself starts (a Playground's web page) get back in, before the drop that stops the machine starting anything
    let reply = rules
        .find("iifname \"nvaaaac\" ct state established,related accept")
        .expect("replies are let in");
    assert!(reply < rules.find("iifname \"nvaaaac\" drop").unwrap());
    // the table is replaced as a whole and no other table is mentioned
    assert!(rules.starts_with("add table inet nervi\ndelete table inet nervi\n"));
    assert_eq!(rules.matches("table ").count(), 3);
    // the drop of one lab's cloud comes after its accepts
    let accept = rules
        .find("iifname \"nvaaaac\" oifname \"eno1\" accept")
        .unwrap();
    let drop = rules.rfind("iifname \"nvaaaac\" drop").unwrap();
    assert!(accept < drop);
}

#[test]
fn deleting_a_lab_takes_everything_of_it_away_and_nothing_else() {
    let w = World::new("delete");
    w.node("lab1", "c1", "ct", "ports_at_boot", 2, true);
    w.node("lab1", "c2", "ct", "ports_at_boot", 2, true);
    w.node("lab2", "c1", "ct", "ports_at_boot", 1, true);
    w.engine()
        .cable("lab1", 1, &[end("c1", 0), end("c2", 0)], "bridge", true)
        .unwrap();
    w.engine().cloud("lab1", Some(4), &[end("c1", 1)]).unwrap();
    w.engine().cloud("lab2", Some(5), &[end("c1", 0)]).unwrap();
    w.fake.clear();
    let answer = w.engine().delete_lab("lab1").unwrap();
    assert_eq!(answer["removed"], true);
    let left = w.fake.bridges.lock().unwrap().clone();
    assert_eq!(left, BTreeSet::from([cloud_bridge("lab2")]));
    assert!(!w.paths().labs.join("lab1").join("net.json").exists());
    let rules = fs::read_to_string(w.paths().run.join("nervi.nft")).unwrap();
    assert!(
        rules.contains("10.200.5.0/24") && !rules.contains("10.200.4.0/24"),
        "{rules}"
    );
    // the last cloud gone: the whole table goes
    w.fake.clear();
    w.engine().delete_lab("lab2").unwrap();
    assert!(w.fake.ran("nft", "delete table inet nervi"));
    assert_eq!(w.engine().delete_lab("lab2").unwrap()["removed"], false);
}

#[test]
fn collecting_removes_unknown_labs_and_stray_bridges_but_keeps_the_rest() {
    let w = World::new("collect");
    w.node("lab1", "c1", "ct", "ports_at_boot", 1, true);
    w.node("lab2", "c1", "ct", "ports_at_boot", 1, true);
    w.engine().cloud("lab1", Some(1), &[end("c1", 0)]).unwrap();
    w.engine().cloud("lab2", Some(2), &[end("c1", 0)]).unwrap();
    w.fake.bridges.lock().unwrap().insert("nvzzzzl1".into()); // nobody's
    w.fake.bridges.lock().unwrap().insert("virbr0".into()); // not Nervi's
    let answer = w.engine().collect(&["lab1".to_string()]).unwrap();
    let removed = answer["removed"].as_array().unwrap();
    assert!(removed.iter().any(|r| r == "lab2"), "{removed:?}");
    assert!(removed.iter().any(|r| r == "nvzzzzl1"), "{removed:?}");
    let left = w.fake.bridges.lock().unwrap().clone();
    assert!(
        left.contains(&cloud_bridge("lab1")) && left.contains("virbr0"),
        "{left:?}"
    );
    assert!(
        !left.contains("nvzzzzl1") && !left.contains(&cloud_bridge("lab2")),
        "{left:?}"
    );
}

#[test]
fn list_says_what_is_wired() {
    let w = World::new("list");
    w.node("lab1", "c1", "ct", "ports_at_boot", 1, true);
    w.node("lab1", "c2", "ct", "ports_at_boot", 1, true);
    w.engine()
        .cable("lab1", 2, &[end("c1", 0), end("c2", 0)], "bridge", true)
        .unwrap();
    let listed = w.engine().list("lab1");
    assert_eq!(listed["cables"]["2"]["mode"], "bridge");
    assert_eq!(
        listed["bridges"],
        serde_json::json!([cable_bridge("lab1", 2)])
    );
}

#[test]
fn the_traffic_counters_of_a_labs_ports_are_read_from_the_computer() {
    let w = World::new("stats");
    w.node("lab1", "r1", "ct", "ports_at_boot", 2, true);
    w.node("lab1", "r2", "ct", "ports_at_boot", 1, false);
    let sys = w.dir.0.join("sys");
    let dev = |node: &str, port: u32| sys.join(port_dev("lab1", node, port));
    fs::create_dir_all(dev("r1", 0).join("statistics")).unwrap();
    for (file, value) in [
        ("rx_packets", "10"),
        ("tx_packets", "32"),
        ("rx_bytes", "1000"),
        ("tx_bytes", "4096"),
    ] {
        fs::write(
            dev("r1", 0).join("statistics").join(file),
            format!("{value}\n"),
        )
        .unwrap();
    }
    fs::write(dev("r1", 0).join("carrier"), "1\n").unwrap();
    // r1's second port has no device on the computer, and r2 is off: neither is reported
    let stats = w.engine().stats_in("lab1", &sys);
    let ports = stats["ports"].as_array().unwrap();
    assert_eq!(ports.len(), 1);
    assert_eq!(
        (
            ports[0]["node"].as_str(),
            ports[0]["port"].as_u64(),
            ports[0]["rx_packets"].as_u64(),
            ports[0]["tx_packets"].as_u64()
        ),
        (Some("r1"), Some(0), Some(10), Some(32))
    );
    assert_eq!(
        (ports[0]["rx_bytes"].as_u64(), ports[0]["tx_bytes"].as_u64()),
        (Some(1000), Some(4096))
    );
    assert_eq!(ports[0]["carrier"], true);
    // a link that is down has no carrier
    fs::write(dev("r1", 0).join("carrier"), "0\n").unwrap();
    assert_eq!(
        w.engine().stats_in("lab1", &sys)["ports"][0]["carrier"],
        false
    );
    assert_eq!(
        w.engine().stats_in("lab9", &sys)["ports"],
        serde_json::json!([])
    );
}

#[test]
fn a_container_on_the_lab_cloud_is_made_to_ask_for_an_address_once() {
    let w = World::new("dhcp");
    w.node("lab1", "c1", "ct", "ports_at_boot", 2, true);
    w.node("lab1", "c2", "ct", "ports_at_boot", 1, true);
    w.node("lab1", "v1", "vm", "ports_at_boot", 1, true);
    w.engine()
        .cloud("lab1", Some(1), &[end("c1", 0), end("v1", 0)])
        .unwrap();
    let asks: Vec<String> = w
        .fake
        .commands("lxc-attach")
        .into_iter()
        .filter(|c| c.contains("udhcpc"))
        .collect();
    let folder = w.dir.0.join("lxc").display().to_string();
    assert_eq!(
        asks,
        vec![format!("-P {folder} -n nervi-lab1-c1 -- udhcpc -b -i eth0")],
        "the container, on its own port; not the VM, not a container off the cloud"
    );
    // it has an address now: syncing again does not start another client
    w.fake.clear();
    w.engine().sync_lab("lab1").unwrap();
    assert!(!w.fake.ran("lxc-attach", "udhcpc"));
    // a port on a cable, not the cloud, is left alone
    w.engine()
        .cable("lab1", 1, &[end("c1", 1), end("c2", 0)], "bridge", true)
        .unwrap();
    assert!(!w.fake.ran("lxc-attach", "-i eth1"));
}

#[test]
fn a_container_without_a_dhcp_client_gets_a_fixed_address_and_the_rest_goes_on() {
    let w = World::new("dhcp-none");
    w.node("lab1", "c1", "ct", "ports_at_boot", 1, true);
    w.node("lab1", "c2", "ct", "ports_at_boot", 1, true);
    w.fake
        .no_client
        .lock()
        .unwrap()
        .insert("nervi-lab1-c1".into());
    let answer = w
        .engine()
        .cloud("lab1", Some(1), &[end("c1", 0), end("c2", 0)])
        .unwrap();
    let warnings = answer["warnings"].as_array().unwrap();
    assert!(warnings.is_empty(), "the fallback is not a warning: {warnings:?}");
    let commands = w.fake.commands("lxc-attach").join("\n");
    assert!(
        commands.contains("10.200.1.") && commands.contains("ip addr add"),
        "the container without a client got a fixed address and a route:\n{commands}"
    );
    assert!(
        commands.contains("echo nameserver 10.200.1.1"),
        "and a nameserver:\n{commands}"
    );
    assert!(
        w.fake.addressed.lock().unwrap().contains("nervi-lab1-c2"),
        "the other container still asked by DHCP"
    );
    // plugged in but its link down: nobody is asked
    let w = World::new("dhcp-down");
    w.node("lab1", "c1", "ct", "ports_at_boot", 1, true);
    w.engine().cloud("lab1", Some(1), &[end("c1", 0)]).unwrap();
    assert!(w.fake.ran("lxc-attach", "udhcpc"));
}

#[test]
fn a_computer_with_ufw_on_is_told_how_to_let_the_lab_through() {
    let w = World::new("ufw");
    w.node("lab1", "c1", "ct", "ports_at_boot", 1, true);
    *w.fake.ufw.lock().unwrap() = Some("Status: active\n\nTo   Action  From\n".into());
    let answer = w.engine().cloud("lab1", Some(1), &[end("c1", 0)]).unwrap();
    let warning = answer["warnings"][0].as_str().unwrap();
    let bridge = cloud_bridge("lab1");
    assert!(
        warning.contains(&format!("sudo ufw allow in on {bridge}")),
        "{warning}"
    );
    assert!(
        warning.contains(&format!("sudo ufw route allow in on {bridge}")),
        "{warning}"
    );
    // ufw off, or not installed: nothing to say
    *w.fake.ufw.lock().unwrap() = Some("Status: inactive\n".into());
    assert_eq!(
        w.engine().sync_lab("lab1").unwrap()["warnings"],
        serde_json::json!([])
    );
    *w.fake.ufw.lock().unwrap() = None;
    assert_eq!(
        w.engine().sync_lab("lab1").unwrap()["warnings"],
        serde_json::json!([])
    );
}

#[test]
fn a_cable_with_delay_loss_and_a_bandwidth_limit_sets_netem_on_both_ports_once() {
    let w = World::new("impair");
    w.node("qlab1", "r1", "ct", "ports_at_boot", 2, true);
    w.node("qlab1", "r2", "ct", "ports_at_boot", 2, true);
    let ends = [end("r1", 0), end("r2", 0)];
    let impair = Impair {
        delay_ms: 100,
        jitter_ms: 10,
        loss_centi: 150,
        rate_kbit: 1000,
        ..Impair::default()
    };
    let answer = w
        .engine()
        .cable_with("qlab1", 1, &ends, "bridge", true, impair.clone())
        .unwrap();
    assert_eq!(answer["warnings"], serde_json::json!([]));
    let want = "netem limit 10000 delay 100ms 10ms loss 1.50% rate 1000kbit";
    for node in ["r1", "r2"] {
        let dev = port_dev("qlab1", node, 0);
        assert_eq!(
            w.fake.netem.lock().unwrap().get(&dev).map(String::as_str),
            Some(want),
            "{node}"
        );
        // the free port 1 has nothing
        assert!(!w
            .fake
            .netem
            .lock()
            .unwrap()
            .contains_key(&port_dev("qlab1", node, 1)));
    }
    // synced again with the same cable: nothing is reset
    w.fake.clear();
    w.engine()
        .cable_with("qlab1", 1, &ends, "bridge", true, impair)
        .unwrap();
    assert!(
        !w.fake.ran("tc", "qdisc replace"),
        "{:?}",
        w.fake.commands("tc")
    );
    // a different value is applied
    w.engine()
        .cable_with(
            "qlab1",
            1,
            &ends,
            "bridge",
            true,
            Impair {
                delay_ms: 20,
                ..Impair::default()
            },
        )
        .unwrap();
    assert_eq!(
        w.fake
            .netem
            .lock()
            .unwrap()
            .get(&port_dev("qlab1", "r1", 0))
            .map(String::as_str),
        Some("netem limit 10000 delay 20ms")
    );
}

#[test]
fn a_perfect_cable_a_removed_cable_and_a_direct_cable() {
    let w = World::new("impair-clear");
    w.node("qlab2", "r1", "ct", "ports_at_boot", 1, true);
    w.node("qlab2", "r2", "ct", "ports_at_boot", 1, true);
    let ends = [end("r1", 0), end("r2", 0)];
    let slow = Impair {
        delay_ms: 50,
        ..Impair::default()
    };
    // a direct cable carries it too (the redirect leaves through the other port's queue)
    w.engine()
        .cable_with("qlab2", 1, &ends, "direct", true, slow.clone())
        .unwrap();
    assert_eq!(w.fake.netem.lock().unwrap().len(), 2);
    // set back to perfect: both are cleared
    w.engine()
        .cable_with("qlab2", 1, &ends, "direct", true, Impair::default())
        .unwrap();
    assert!(w.fake.netem.lock().unwrap().is_empty());
    // impaired, then the cable is taken away: the ports are cleared too
    w.engine()
        .cable_with("qlab2", 1, &ends, "bridge", true, slow)
        .unwrap();
    assert_eq!(w.fake.netem.lock().unwrap().len(), 2);
    w.engine().uncable("qlab2", 1).unwrap();
    assert!(w.fake.netem.lock().unwrap().is_empty());
}

#[test]
fn a_device_that_is_off_is_not_touched_and_gets_it_when_it_starts() {
    let w = World::new("impair-off");
    w.node("qlab3", "r1", "ct", "ports_at_boot", 1, true);
    w.node("qlab3", "r2", "ct", "ports_at_boot", 1, false);
    let ends = [end("r1", 0), end("r2", 0)];
    let slow = Impair {
        delay_ms: 30,
        ..Impair::default()
    };
    w.engine()
        .cable_with("qlab3", 1, &ends, "bridge", true, slow)
        .unwrap();
    assert_eq!(
        w.fake.netem.lock().unwrap().len(),
        1,
        "only the running one"
    );
    w.fake
        .states
        .lock()
        .unwrap()
        .insert("nervi-qlab3-r2".into(), "running".into());
    w.engine().sync_lab("qlab3").unwrap();
    assert_eq!(w.fake.netem.lock().unwrap().len(), 2);
}

#[test]
fn a_computer_without_netem_says_so_and_the_cable_still_works() {
    let w = World::new("impair-nonetem");
    *w.fake.no_netem.lock().unwrap() = true;
    w.node("qlab4", "r1", "ct", "ports_at_boot", 1, true);
    w.node("qlab4", "r2", "ct", "ports_at_boot", 1, true);
    let answer = w
        .engine()
        .cable_with(
            "qlab4",
            1,
            &[end("r1", 0), end("r2", 0)],
            "bridge",
            true,
            Impair {
                loss_centi: 100,
                ..Impair::default()
            },
        )
        .unwrap();
    let warnings = answer["warnings"].to_string();
    assert!(warnings.contains("no netem module"), "{warnings}");
    assert!(warnings.contains("sch_netem"), "{warnings}");
    assert!(
        w.fake.ran("ip", "master"),
        "the cable itself was still made"
    );
}

#[test]
fn what_cannot_be_asked_of_a_cable_is_refused() {
    let w = World::new("impair-refuse");
    w.node("qlab5", "r1", "ct", "ports_at_boot", 1, true);
    w.node("qlab5", "r2", "ct", "ports_at_boot", 1, true);
    let ends = [end("r1", 0), end("r2", 0)];
    for bad in [
        Impair {
            jitter_ms: 5,
            ..Impair::default()
        },
        Impair {
            reorder_centi: 100,
            ..Impair::default()
        },
        Impair {
            loss_centi: 10_001,
            ..Impair::default()
        },
        Impair {
            delay_ms: 60_001,
            ..Impair::default()
        },
        Impair {
            rate_kbit: 3,
            ..Impair::default()
        },
    ] {
        assert!(
            w.engine()
                .cable_with("qlab5", 1, &ends, "bridge", true, bad.clone())
                .is_err(),
            "{bad:?}"
        );
    }
    assert!(w.fake.netem.lock().unwrap().is_empty());
    assert_eq!(
        Impair {
            delay_ms: 80,
            reorder_centi: 2500,
            corrupt_centi: 5,
            duplicate_centi: 100,
            ..Impair::default()
        }
        .netem_args()
        .join(" "),
        "netem limit 10000 delay 80ms corrupt 0.05% duplicate 1.00% reorder 25.00%"
    );
}

#[test]
fn a_start_repairs_every_lab_and_starts_its_dhcp_again() {
    let w = World::new("reconcile");
    w.node("lab1", "r1", "ct", "ports_at_boot", 1, true);
    let net = serde_json::json!({
        "cables": {},
        "cloud": { "index": 3, "ports": [ { "node": "r1", "port": 0 } ] }
    });
    fs::write(
        w.paths().labs.join("lab1").join("net.json"),
        net.to_string(),
    )
    .unwrap();
    // a previous run left the service gone and its lease file deleted, as an upgrade can
    let run = w.paths().run.join("lab1");
    fs::create_dir_all(&run).unwrap();
    let _ = fs::remove_file(run.join("dnsmasq.leases"));

    let answer = w.engine().reconcile();
    assert_eq!(answer["repaired"], 1);
    assert_eq!(answer["failed"], 0);
    assert!(w.fake.ran("sysctl", "net.ipv4.ip_forward=1"));
    assert!(
        w.fake
            .ran("dnsmasq", &format!("--interface={}", cloud_bridge("lab1"))),
        "the lab's DHCP server is started again"
    );
    assert!(
        w.fake.ran("nft", "-f"),
        "the firewall table is written again"
    );
}

#[test]
fn a_lab_with_no_wiring_still_leaves_the_parked_bridge() {
    // A container's ports come up on the shared parked bridge. A container that bridges its own ports would loop through it and
    // flood every lab, so a start of the computer (and of any node) takes the unused ports off it and puts their links down.
    let w = World::new("unwired");
    w.node("lab1", "r1", "ct", "ports_at_boot", 3, true);
    let answer = w.engine().reconcile();
    assert_eq!(answer["repaired"], 1);
    for port in 0..3 {
        let dev = port_dev("lab1", "r1", port);
        assert!(
            w.fake.ran("ip", &format!("link set dev {dev} nomaster")),
            "port {port} leaves the parked bridge"
        );
        assert!(
            w.fake.ran("ip", &format!("link set {dev} down")),
            "port {port} carries nothing"
        );
        assert!(!w.fake.ran("ip", &format!("link set dev {dev} master nvparked")));
    }
}
