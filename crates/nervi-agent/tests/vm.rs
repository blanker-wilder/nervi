//! The VM engine against a pretend libvirt: which programs are run with which arguments, what the domain XML holds, idempotence, wipe,
//! delete and garbage collection (including a build that was interrupted).

use nervi_agent::vm::*;
use nervi_agent::workloads::Runner;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const SHA: &str = "1b7af784841125887e688254229e282829e17245d0e47fe7280da9b68a30d9e1";

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-vm-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// libvirt, qemu-img and ip, pretended: domains by name with a state, every command recorded.
#[derive(Default)]
struct Fake {
    domains: Mutex<HashMap<String, String>>,
    /// each domain's UUID, as libvirt keeps it
    uuids: Mutex<HashMap<String, String>>,
    log: Mutex<Vec<Vec<String>>>,
    bridge: Mutex<bool>,
    /// the video cards `virsh domcapabilities` lists (empty: vga, cirrus, virtio, bochs)
    video: Mutex<Vec<&'static str>>,
}

impl Fake {
    fn with_foreign(name: &str) -> Self {
        let f = Fake::default();
        f.domains
            .lock()
            .unwrap()
            .insert(name.into(), "shut off".into());
        f.uuids
            .lock()
            .unwrap()
            .insert(name.into(), "11111111-2222-4333-8444-555555555555".into());
        f
    }
    fn commands(&self, program: &str) -> Vec<Vec<String>> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c[0] == program)
            .cloned()
            .collect()
    }
    fn state(&self, name: &str) -> Option<String> {
        self.domains.lock().unwrap().get(name).cloned()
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
        match program {
            "qemu-img" => {
                fs::write(args.last().unwrap(), b"overlay").map_err(|e| e.to_string())?;
                Ok(String::new())
            }
            "ip" => match args {
                ["link", "show", _] if *self.bridge.lock().unwrap() => Ok(String::new()),
                ["link", "show", _] => Err("Device does not exist".into()),
                ["link", "add", ..] => {
                    *self.bridge.lock().unwrap() = true;
                    Ok(String::new())
                }
                _ => Ok(String::new()),
            },
            "virsh" => {
                assert_eq!(&args[..2], ["-c", "qemu:///system"]);
                let rest = &args[2..];
                let mut domains = self.domains.lock().unwrap();
                match rest {
                    ["domstate", name] => domains
                        .get(*name)
                        .cloned()
                        .ok_or_else(|| "failed to get domain".to_string()),
                    ["list", "--all"] => {
                        let mut out = " Id   Name   State\n--------------------\n".to_string();
                        for (name, state) in domains.iter() {
                            let id = if state == "running" { "1" } else { "-" };
                            out.push_str(&format!(" {id}    {name}   {state}\n"));
                        }
                        Ok(out + "\n")
                    }
                    ["domcapabilities", ..] => {
                        let offered = self.video.lock().unwrap().clone();
                        let offered = if offered.is_empty() {
                            vec!["vga", "cirrus", "virtio", "bochs"]
                        } else {
                            offered
                        };
                        let values: String = offered
                            .iter()
                            .map(|v| format!("<value>{v}</value>"))
                            .collect();
                        Ok(format!("<domainCapabilities><devices><video supported='yes'><enum name='modelType'>{values}</enum></video><hostdev supported='yes'><enum name='mode'><value>subsystem</value></enum></hostdev></devices></domainCapabilities>"))
                    }
                    ["define", file] => {
                        let xml = fs::read_to_string(file).unwrap();
                        let name = xml
                            .split("<name>")
                            .nth(1)
                            .unwrap()
                            .split("</name>")
                            .next()
                            .unwrap()
                            .to_string();
                        // libvirt's rule: a definition with the name of a machine that exists must carry that machine's UUID; one without
                        // a UUID gets a new random one, and is refused
                        let mut uuids = self.uuids.lock().unwrap();
                        let given = xml
                            .split("<uuid>")
                            .nth(1)
                            .and_then(|r| r.split("</uuid>").next())
                            .map(str::to_string);
                        let wanted = given.unwrap_or_else(|| {
                            format!("00000000-0000-4000-8000-{:012x}", uuids.len() + 1000)
                        });
                        match uuids.get(&name) {
                            Some(old) if *old != wanted => Err(format!(
                                "error: operation failed: domain '{name}' already exists with uuid {old}"
                            )),
                            _ => {
                                uuids.insert(name.clone(), wanted);
                                domains.entry(name).or_insert_with(|| "shut off".into());
                                Ok(String::new())
                            }
                        }
                    }
                    ["domuuid", name] => self
                        .uuids
                        .lock()
                        .unwrap()
                        .get(*name)
                        .map(|u| format!("{u}\n"))
                        .ok_or_else(|| "failed to get domain".to_string()),
                    ["start", name] => domains
                        .get_mut(*name)
                        .map(|s| *s = "running".into())
                        .map(|_| String::new())
                        .ok_or_else(|| "no domain".to_string()),
                    ["destroy", name] => domains
                        .get_mut(*name)
                        .map(|s| *s = "shut off".into())
                        .map(|_| String::new())
                        .ok_or_else(|| "no domain".to_string()),
                    ["shutdown", name] | ["reboot", name] => domains
                        .contains_key(*name)
                        .then(String::new)
                        .ok_or_else(|| "no domain".to_string()),
                    ["undefine", .., name] => domains
                        .remove(*name)
                        .inspect(|_| {
                            self.uuids.lock().unwrap().remove(*name);
                        })
                        .map(|_| String::new())
                        .ok_or_else(|| "no domain".to_string()),
                    other => panic!("unexpected virsh {other:?}"),
                }
            }
            other => panic!("unexpected program {other}"),
        }
    }
}

fn profile(extra: serde_json::Value) -> Profile {
    let mut base = json!({"ram_mb": 512, "vcpus": 1, "nic_count": 2, "nic_mode": "ports_at_boot", "display_mode": "terminal", "kvm": "allow"});
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    serde_json::from_value(base).unwrap()
}

fn spec(lab: &str, node: &str, extra: serde_json::Value) -> Spec {
    Spec {
        lab: lab.into(),
        node: node.into(),
        image: SHA.into(),
        profile: profile(extra),
        guest: None,
    }
}

struct World {
    dir: Dir,
    fake: Fake,
    kvm: bool,
}

impl World {
    fn new(name: &str, kvm: bool) -> Self {
        let dir = Dir::new(name);
        fs::create_dir_all(dir.0.join("images")).unwrap();
        fs::write(
            dir.0.join("images").join(format!("{SHA}.qcow2")),
            b"QFI\xfb master",
        )
        .unwrap();
        World {
            dir,
            fake: Fake::default(),
            kvm,
        }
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
            host_has_kvm: self.kvm,
            host_arch: "x86_64".into(),
            guest_owner: None,
        }
    }
    fn node_dir(&self, lab: &str, node: &str) -> PathBuf {
        self.paths().node_dir(lab, node)
    }
}

#[test]
fn names_are_plain() {
    for ok in ["a", "r1", "lab7", "core-sw-2"] {
        assert!(valid_name(ok), "{ok}");
    }
    for bad in [
        "",
        "A",
        "-a",
        "a-",
        "a_b",
        "a/b",
        "../x",
        "a b",
        "a;b",
        "é",
        &"x".repeat(25),
    ] {
        assert!(!valid_name(bad), "{bad:?}");
    }
    assert_eq!(domain_name("lab7", "r1"), "nervi-lab7-r1");
}

#[test]
fn kvm_or_slow_emulation() {
    assert_eq!(accel_for("require", true), Accel::Kvm);
    assert_eq!(accel_for("allow", true), Accel::Kvm);
    assert_eq!(accel_for("disable", true), Accel::Tcg);
    // the owner's temporary allowance: no /dev/kvm still runs, slowly
    assert_eq!(accel_for("require", false), Accel::Tcg);
    assert_eq!(accel_for("allow", false), Accel::Tcg);
}

#[test]
fn a_spec_is_checked_before_anything_is_made() {
    let ok = spec("lab1", "r1", json!({}));
    assert!(check_spec(&ok, "x86_64").is_ok());
    let bad = |s: Spec| check_spec(&s, "x86_64").unwrap_err();
    assert!(bad(spec("Lab", "r1", json!({}))).contains("name"));
    assert!(bad(spec("lab1", "r1;id", json!({}))).contains("name"));
    assert!(bad(Spec {
        image: "../../etc/passwd".into(),
        ..ok.clone()
    })
    .contains("sha256"));
    assert!(bad(spec("l", "r", json!({"ram_mb": 4}))).contains("memory"));
    assert!(bad(spec("l", "r", json!({"vcpus": 0}))).contains("CPUs"));
    assert!(bad(spec("l", "r", json!({"nic_count": 33}))).contains("ports"));
    assert!(bad(spec("l", "r", json!({"nic_model": "ne3000"}))).contains("card"));
    assert!(bad(spec("l", "r", json!({"machine_type": "isa"}))).contains("machine type"));
    assert!(bad(spec("l", "r", json!({"cpu_model": "host; rm"}))).contains("CPU"));
    // never another kind of CPU
    assert!(check_spec(&ok, "aarch64")
        .unwrap_err()
        .contains("never emulates"));
    assert!(
        check_spec(&spec("l", "r", json!({"arch": "aarch64"})), "x86_64")
            .unwrap_err()
            .contains("never emulates")
    );
}

#[test]
fn extra_arguments_are_checked_again_here() {
    let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(check_extra_args(&args(&["-cpu", "host,+vmx", "-smp", "2,sockets=1"])).is_ok());
    assert!(check_extra_args(&args(&["-device", "e1000,mac=52:54:00:12:34:56"])).is_ok());
    assert!(check_extra_args(&args(&["-smbios", "type=1,product=VM-VEX"])).is_ok());
    assert!(check_extra_args(&args(&[
        "-smbios",
        "type=1,manufacturer=Bochs,product=Bochs,serial=chassis_no=0:slot=0:type=1:assembly_id=0x0D20:platform=251:master=0:channelized=no"
    ]))
    .is_ok());
    for bad in [
        "type=4,product=x",
        "type=1,file=x",
        "product=VM-VEX",
        "type=1,product=",
        "type=1,bogus=1",
        "type=1,product=a/b",
        "file=smbios.bin",
    ] {
        assert!(check_extra_args(&args(&["-smbios", bad])).is_err(), "{bad}");
    }
    for bad in [
        args(&["-chardev", "socket"]),
        args(&["-drive", "file=x"]),
        args(&["-cpu"]),
        args(&["-cpu", "a/b"]),
        args(&["-cpu", "../x"]),
        args(&["-global", "a.b=disk.img"]),
        args(&["-device", "e1000,romfile=x.rom"]),
        args(&["-cpu", "host;id"]),
        args(&["-cpu", "host", "-monitor", "stdio"]),
        args(&["cpu", "host"]),
    ] {
        assert!(check_extra_args(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_domain_xml_follows_the_profile() {
    let w = World::new("xml", true);
    let p = w.paths();
    let xml = domain_xml(
        &spec(
            "lab1",
            "r1",
            json!({"nic_count": 3, "nic_model": "vmxnet3"}),
        ),
        &p,
        Accel::Kvm,
    );
    assert!(xml.contains("<domain type='kvm'"));
    assert!(xml.contains("<name>nervi-lab1-r1</name>"));
    assert!(xml.contains("host-passthrough"));
    assert_eq!(
        xml.matches("<interface type='bridge'>").count(),
        3,
        "all ports at boot"
    );
    assert_eq!(xml.matches("<link state='down'/>").count(), 3);
    assert!(xml.contains(&format!("<source bridge='{PARKED_BRIDGE}'/>")));
    assert!(xml.contains("<model type='vmxnet3'/>"));
    assert!(
        xml.contains("<model type='none'/>"),
        "terminal only: no screen"
    );
    assert!(!xml.contains("<graphics"));
    assert!(xml.contains("disk.qcow2"));
    assert!(xml.contains("<seclabel type='none' model='dac'/>"));
    assert!(xml.contains("r1.serial") && xml.contains("<serial type='unix'>"));
    assert!(!xml.contains("pcie-root-port"), "spare ports only on q35");

    let tcg = domain_xml(&spec("lab1", "r1", json!({})), &p, Accel::Tcg);
    assert!(tcg.contains("<domain type='qemu'"));
    assert!(
        tcg.contains("qemu64") && !tcg.contains("host-passthrough"),
        "no passthrough without KVM"
    );

    let hot = domain_xml(
        &spec(
            "lab1",
            "r1",
            json!({"nic_mode": "hotplug", "machine_type": "q35", "display_mode": "both", "firmware": "uefi"}),
        ),
        &p,
        Accel::Kvm,
    );
    assert_eq!(
        hot.matches("<interface").count(),
        0,
        "hot-plug machines start with no ports"
    );
    assert_eq!(hot.matches("pcie-root-port").count(), 4);
    let root = hot.find("<controller type='pci' index='0' model='pcie-root'/>");
    assert!(
        root.is_some_and(|at| at < hot.find("pcie-root-port").unwrap()),
        "libvirt refuses a q35 machine whose first PCI controller is a port"
    );
    assert!(
        hot.contains("<graphics type='vnc'><listen type='socket' socket='")
            && hot.contains("r1.vnc")
    );
    assert!(hot.contains("firmware='efi'") && hot.contains("machine='q35'"));

    let named = domain_xml(
        &spec("lab1", "r1", json!({"cpu_model": "Haswell"})),
        &p,
        Accel::Kvm,
    );
    assert!(named.contains("<model fallback='allow'>Haswell</model>"));

    let extra = domain_xml(
        &spec("lab1", "r1", json!({"extra_args": ["-cpu", "host,+vmx"]})),
        &p,
        Accel::Kvm,
    );
    assert!(
        extra.contains("<qemu:arg value='-cpu'/>")
            && extra.contains("<qemu:arg value='host,+vmx'/>")
    );
    assert!(!xml.contains("qemu:arg"));
}

/// Every disk in a domain XML as (bus, target dev, source file).
fn disks(xml: &str) -> Vec<(String, String, String)> {
    xml.split("<disk ")
        .skip(1)
        .map(|entry| {
            let entry = entry.split("</disk>").next().unwrap();
            let field = |key: &str| {
                entry
                    .split(key)
                    .nth(1)
                    .unwrap_or_else(|| panic!("no {key} in {entry}"))
                    .split('\'')
                    .next()
                    .unwrap()
                    .to_string()
            };
            (
                field("bus='"),
                field("target dev='"),
                field("<source file='"),
            )
        })
        .collect()
}

/// The configuration ISO takes a target of its own on every chipset and disk layout: never the main disk, the configuration disk or an
/// installer CD-ROM, which the machine would refuse to define.
#[test]
fn the_config_iso_never_takes_another_disks_target() {
    let w = World::new("configiso-target", true);
    let p = w.paths();
    let dir = w.node_dir("lab1", "r1");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(nervi_agent::config_iso::NAME), b"\x00CD001").unwrap();
    let installer = Path::new("/var/lib/nervi/images/installer.iso");
    let mut checked = 0;

    for machine in ["pc", "q35"] {
        for disk_bus in ["virtio", "ide", "sata", "scsi"] {
            for config_disk in [false, true] {
                for interface in ["ide", "virtio", "scsi", "sata"] {
                    for installer_cd in [false, true] {
                        let case = format!(
                            "{machine}/{disk_bus}/{config_disk}/{interface}/{installer_cd}"
                        );
                        let s = spec(
                            "lab1",
                            "r1",
                            json!({
                                "machine_type": machine,
                                "disk_bus": disk_bus,
                                "config_disk": config_disk,
                                "config_disk_interface": interface,
                            }),
                        );
                        let xml =
                            domain_xml_with(&s, &p, Accel::Kvm, installer_cd.then_some(installer));
                        let all = disks(&xml);
                        let (bus, dev, _) = all
                            .iter()
                            .find(|(_, _, source)| source.ends_with(nervi_agent::config_iso::NAME))
                            .unwrap_or_else(|| panic!("{case}: no configuration ISO attached"));
                        assert_eq!(
                            bus.as_str(),
                            if machine == "q35" { "sata" } else { "ide" },
                            "{case}: the ISO goes on the machine's own bus"
                        );
                        for (other_bus, other_dev, source) in &all {
                            if source.ends_with(nervi_agent::config_iso::NAME) {
                                continue;
                            }
                            assert_ne!(
                                (bus, dev),
                                (other_bus, other_dev),
                                "{case}: the ISO takes {other_bus}/{other_dev} used by {source}"
                            );
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked, 128);
}

#[test]
fn xml_is_escaped() {
    assert_eq!(xml_escape("a<b>&\"'\n"), "a&lt;b&gt;&amp;&quot;&apos;");
}

#[test]
fn macs_are_stable_and_per_port() {
    assert_eq!(mac_for("l", "r", 0), mac_for("l", "r", 0));
    assert_ne!(mac_for("l", "r", 0), mac_for("l", "r", 1));
    assert_ne!(mac_for("l", "r", 0), mac_for("l", "s", 0));
    assert!(mac_for("l", "r", 5).starts_with("52:54:00:") && mac_for("l", "r", 5).ends_with(":05"));
}

#[test]
fn applying_makes_an_overlay_on_the_master_and_defines_the_machine() {
    let w = World::new("apply", true);
    let s = spec("lab1", "r1", json!({}));
    let answer = w.engine().apply(&s).unwrap();
    assert_eq!(answer["domain"], "nervi-lab1-r1");
    assert_eq!(answer["state"], "stopped");
    assert_eq!(answer["emulation"], "kvm");
    assert_eq!(answer["changed"], true);
    assert_eq!(answer["ports"].as_array().unwrap().len(), 2);
    let master = w.paths().master(SHA);
    let disk = w.node_dir("lab1", "r1").join("disk.qcow2");
    assert_eq!(
        w.fake.commands("qemu-img"),
        vec![vec![
            "qemu-img",
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-o",
            "cluster_size=4096",
            "-b",
            master.to_str().unwrap(),
            disk.to_str().unwrap()
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>()],
        "an argument list, with the master as the backing file"
    );
    assert!(w.node_dir("lab1", "r1").join("node.json").is_file());
    assert!(!w.node_dir("lab1", "r1").join(".building").exists());
    assert!(w.node_dir("lab1", "r1").join("domain.xml").is_file());
    assert_eq!(
        fs::read(&master).unwrap(),
        b"QFI\xfb master",
        "the master is untouched"
    );
    assert!(
        *w.fake.bridge.lock().unwrap(),
        "the bridge for unplugged ports was made"
    );
}

#[test]
fn a_host_without_kvm_runs_slowly_and_says_so() {
    let w = World::new("tcg", false);
    let answer = w
        .engine()
        .apply(&spec("lab1", "r1", json!({"kvm": "require"})))
        .unwrap();
    assert_eq!(answer["emulation"], "slow");
    assert!(
        fs::read_to_string(w.node_dir("lab1", "r1").join("domain.xml"))
            .unwrap()
            .contains("<domain type='qemu'")
    );
    let list = w.engine().list().unwrap();
    assert_eq!(list["kvm"], false);
    assert_eq!(list["nodes"][0]["emulation"], "slow");
}

#[test]
fn applying_twice_changes_nothing_and_changing_a_running_machine_is_refused() {
    let w = World::new("idem", true);
    let s = spec("lab1", "r1", json!({}));
    w.engine().apply(&s).unwrap();
    let again = w.engine().apply(&s).unwrap();
    assert_eq!(again["changed"], false);
    assert_eq!(w.fake.commands("qemu-img").len(), 1, "no second overlay");
    assert_eq!(
        w.fake
            .commands("virsh")
            .iter()
            .filter(|c| c.contains(&"define".to_string()))
            .count(),
        1
    );
    // a change while stopped redefines (the disk stays)
    let bigger = spec("lab1", "r1", json!({"ram_mb": 1024}));
    assert_eq!(w.engine().apply(&bigger).unwrap()["changed"], true);
    assert_eq!(
        w.fake.commands("qemu-img").len(),
        1,
        "the node keeps its disk"
    );
    // a running machine is not changed under its feet
    w.engine().power("lab1", "r1", "on").unwrap();
    assert!(w
        .engine()
        .apply(&spec("lab1", "r1", json!({"ram_mb": 2048})))
        .unwrap_err()
        .contains("running"));
}

#[test]
fn a_master_that_is_not_there_makes_no_machine() {
    let w = World::new("nomaster", true);
    fs::remove_file(w.paths().master(SHA)).unwrap();
    assert!(w
        .engine()
        .apply(&spec("lab1", "r1", json!({})))
        .unwrap_err()
        .contains("not on this computer"));
    assert!(w.fake.state("nervi-lab1-r1").is_none());
}

#[test]
fn a_machine_that_is_not_nervis_is_never_taken_over() {
    let w = World {
        fake: Fake::with_foreign("nervi-lab1-r1"),
        ..World::new("foreign", true)
    };
    assert!(w
        .engine()
        .apply(&spec("lab1", "r1", json!({})))
        .unwrap_err()
        .contains("not Nervi's"));
    assert!(w.engine().delete("lab1", "r1").unwrap()["removed"] == false);
    assert_eq!(w.fake.state("nervi-lab1-r1").as_deref(), Some("shut off"));
}

#[test]
fn power_actions() {
    let w = World::new("power", true);
    w.engine().apply(&spec("lab1", "r1", json!({}))).unwrap();
    assert_eq!(
        w.engine().power("lab1", "r1", "on").unwrap()["state"],
        "running"
    );
    assert_eq!(
        w.engine().power("lab1", "r1", "on").unwrap()["state"],
        "running",
        "already on is fine"
    );
    w.engine().power("lab1", "r1", "reboot").unwrap();
    assert_eq!(
        w.engine().power("lab1", "r1", "off").unwrap()["state"],
        "stopped"
    );
    assert_eq!(
        w.engine().power("lab1", "r1", "off").unwrap()["state"],
        "stopped"
    );
    assert!(w.engine().power("lab1", "r1", "explode").is_err());
    assert!(w
        .engine()
        .power("lab1", "nope", "on")
        .unwrap_err()
        .contains("no such node"));
    assert!(w.engine().power("lab1", "../x", "on").is_err());
}

#[test]
fn wiping_gives_a_new_disk() {
    let w = World::new("wipe", true);
    w.engine().apply(&spec("lab1", "r1", json!({}))).unwrap();
    w.engine().power("lab1", "r1", "on").unwrap();
    let disk = w.node_dir("lab1", "r1").join("disk.qcow2");
    fs::write(&disk, b"changed by the guest").unwrap();
    let answer = w.engine().wipe("lab1", "r1").unwrap();
    assert_eq!(answer["state"], "stopped", "switched off first");
    assert_eq!(fs::read(&disk).unwrap(), b"overlay", "a fresh overlay");
    assert_eq!(w.fake.commands("qemu-img").len(), 2);
}

#[test]
fn deleting_removes_everything_of_the_node() {
    let w = World::new("delete", true);
    w.engine().apply(&spec("lab1", "r1", json!({}))).unwrap();
    w.engine().apply(&spec("lab1", "r2", json!({}))).unwrap();
    w.engine().power("lab1", "r1", "on").unwrap();
    fs::create_dir_all(w.paths().run.join("lab1")).unwrap();
    fs::write(w.paths().run.join("lab1/r1.serial"), "").unwrap();
    assert_eq!(w.engine().delete("lab1", "r1").unwrap()["removed"], true);
    assert!(w.fake.state("nervi-lab1-r1").is_none());
    assert!(!w.node_dir("lab1", "r1").exists());
    assert!(!w.paths().run.join("lab1/r1.serial").exists());
    assert!(
        w.fake.state("nervi-lab1-r2").is_some(),
        "the other node stays"
    );
    w.engine().delete("lab1", "r2").unwrap();
    assert!(
        !w.paths().labs.join("lab1").exists(),
        "an empty lab folder goes too"
    );
    assert_eq!(w.engine().delete("lab1", "r2").unwrap()["removed"], false);
}

#[test]
fn collecting_removes_what_is_not_wanted_and_what_was_left_half_built() {
    let w = World::new("gc", true);
    let keep_me = ("lab1".to_string(), "r1".to_string());
    for (lab, node) in [("lab1", "r1"), ("lab1", "r2"), ("lab2", "x")] {
        w.engine().apply(&spec(lab, node, json!({}))).unwrap();
    }
    // a build that was killed after the overlay: a folder with .building and no machine
    let half = w.node_dir("lab3", "dead");
    fs::create_dir_all(&half).unwrap();
    fs::write(half.join(".building"), "").unwrap();
    fs::write(half.join("disk.qcow2"), "x").unwrap();
    // a machine somebody else made, with the same prefix
    w.fake
        .domains
        .lock()
        .unwrap()
        .insert("nervi-lab7-hand".into(), "shut off".into());

    let answer = w.engine().collect(std::slice::from_ref(&keep_me)).unwrap();
    let mut removed: Vec<String> = answer["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    removed.sort();
    assert_eq!(removed, vec!["lab1/r2", "lab2/x", "lab3/dead"]);
    assert!(w.fake.state("nervi-lab1-r1").is_some());
    assert!(w.fake.state("nervi-lab1-r2").is_none() && w.fake.state("nervi-lab2-x").is_none());
    assert!(!half.exists());
    assert!(
        w.fake.state("nervi-lab7-hand").is_some(),
        "never touches what Nervi did not make"
    );
    // nothing is left of the removed nodes' lab folders
    assert!(!w.paths().labs.join("lab2").exists() && !w.paths().labs.join("lab3").exists());
    // a second run finds nothing to do
    assert_eq!(
        w.engine().collect(&[keep_me]).unwrap()["removed"],
        json!([])
    );
}

#[test]
fn a_wanted_node_that_was_half_built_is_removed_so_the_next_apply_starts_clean() {
    let w = World::new("gc2", true);
    w.engine().apply(&spec("lab1", "r1", json!({}))).unwrap();
    fs::write(w.node_dir("lab1", "r1").join(".building"), "").unwrap();
    let answer = w.engine().collect(&[("lab1".into(), "r1".into())]).unwrap();
    assert_eq!(answer["removed"], json!(["lab1/r1"]));
    let again = w.engine().apply(&spec("lab1", "r1", json!({}))).unwrap();
    assert_eq!(again["changed"], true);
}

#[test]
fn the_list_reports_what_is_there() {
    let w = World::new("list", true);
    w.engine().apply(&spec("lab1", "r1", json!({}))).unwrap();
    w.engine().apply(&spec("lab1", "r2", json!({}))).unwrap();
    w.engine().power("lab1", "r1", "on").unwrap();
    w.fake.log.lock().unwrap().clear();
    let list = w.engine().list().unwrap();
    let node = &list["nodes"][0];
    assert_eq!(list["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(list["nodes"][1]["state"], "stopped");
    assert_eq!(
        w.fake.commands("virsh"),
        vec![vec!["virsh", "-c", "qemu:///system", "list", "--all"]],
        "one call for every node, however many there are"
    );
    assert_eq!(
        (
            node["lab"].as_str(),
            node["node"].as_str(),
            node["state"].as_str()
        ),
        (Some("lab1"), Some("r1"), Some("running"))
    );
    assert_eq!(node["emulation"], "kvm");
    assert_eq!(node["unfinished"], false);
    assert!(
        node["disk_bytes"].is_u64(),
        "the size of the node's disk layer is reported"
    );
    assert_eq!(state_word("shut off"), "stopped");
    assert_eq!(state_word("running"), "running");
    assert_eq!(state_word("paused"), "paused");
    assert_eq!(state_word("weird"), "other");
}

#[test]
fn the_domain_table_of_virsh_is_read_with_two_word_states() {
    let text = " Id   Name            State\n--------------------------------\n 3    nervi-l8-n38    running\n -    nervi-l8-n39    shut off\n -    other-vm        in shutdown\n\n";
    let states = domain_states(text);
    assert_eq!(states.len(), 3);
    assert_eq!(states["nervi-l8-n38"], "running");
    assert_eq!(states["nervi-l8-n39"], "shut off");
    assert_eq!(state_word(&states["other-vm"]), "running");
    assert!(domain_states("").is_empty());
}

#[test]
fn a_disk_says_how_big_it_looks_to_its_machine() {
    let dir = Dir::new("qcow-size");
    let file = dir.0.join("disk.qcow2");
    let mut header = vec![0u8; 72];
    header[..4].copy_from_slice(b"QFI\xfb");
    header[24..32].copy_from_slice(&(10u64 * 1024 * 1024 * 1024).to_be_bytes());
    fs::write(&file, &header).unwrap();
    assert_eq!(qcow2_virtual_size(&file), 10 * 1024 * 1024 * 1024);
    // not a qcow2, too short, or missing: 0
    fs::write(&file, vec![0u8; 72]).unwrap();
    assert_eq!(qcow2_virtual_size(&file), 0);
    fs::write(&file, b"QFI\xfb").unwrap();
    assert_eq!(qcow2_virtual_size(&file), 0);
    assert_eq!(qcow2_virtual_size(&dir.0.join("none")), 0);
}

#[allow(dead_code)]
fn unused(_: &Path) {}

#[test]
fn the_screen_gets_the_video_card_asked_for() {
    let paths = Paths {
        labs: "/l".into(),
        run: "/r".into(),
        images: "/i".into(),
    };
    let xml = |extra: serde_json::Value| domain_xml(&spec("lab1", "r1", extra), &paths, Accel::Kvm);
    // vga with its video memory, as before; virtio and bochs are sized by libvirt; a terminal-only machine has no card at all
    assert!(xml(json!({"display_mode": "screen", "vram_mb": 32}))
        .contains("<video><model type='vga' vram='32768'/></video>"));
    assert!(
        xml(json!({"display_mode": "screen", "video_model": "virtio"}))
            .contains("<video><model type='virtio'/></video>")
    );
    assert!(
        xml(json!({"display_mode": "both", "video_model": "qxl", "vram_mb": 64}))
            .contains("<model type='qxl' vram='65536'/>")
    );
    assert!(
        xml(json!({"display_mode": "screen", "video_model": "bochs"}))
            .contains("<model type='bochs'/>")
    );
    assert!(xml(json!({"video_model": "virtio"})).contains("<video><model type='none'/></video>"));
    assert!(check_spec(
        &spec("lab1", "r1", json!({"video_model": "matrox"})),
        "x86_64"
    )
    .unwrap_err()
    .contains("video model"));
}

#[test]
fn vga_keeps_the_old_digest_so_no_machine_is_defined_again() {
    let old = spec("lab1", "r1", json!({"display_mode": "screen"}));
    let vga = spec(
        "lab1",
        "r1",
        json!({"display_mode": "screen", "video_model": "vga"}),
    );
    let virtio = spec(
        "lab1",
        "r1",
        json!({"display_mode": "screen", "video_model": "virtio"}),
    );
    assert_eq!(spec_digest(&old, Accel::Kvm), spec_digest(&vga, Accel::Kvm));
    assert_ne!(
        spec_digest(&vga, Accel::Kvm),
        spec_digest(&virtio, Accel::Kvm)
    );
}

#[test]
fn the_video_cards_libvirt_offers_are_read_from_its_capabilities() {
    let caps = "<domainCapabilities>\n  <devices>\n    <video supported='yes'>\n      <enum name='modelType'>\n        <value>vga</value>\n        <value>cirrus</value>\n        <value>virtio</value>\n        <value>none</value>\n        <value>bochs</value>\n        <value>ramfb</value>\n      </enum>\n    </video>\n    <hostdev supported='yes'><enum name='mode'><value>subsystem</value></enum></hostdev>\n  </devices>\n</domainCapabilities>";
    assert_eq!(
        video_models(caps),
        vec!["vga", "cirrus", "virtio", "none", "bochs", "ramfb"]
    );
    assert!(video_models(
        "<domainCapabilities><devices><video supported='no'/></devices></domainCapabilities>"
    )
    .is_empty());
    assert!(video_models("").is_empty());
}

#[test]
fn a_video_card_this_computer_lacks_is_refused_before_libvirt_is_asked_to_define() {
    let w = World::new("video", true);
    *w.fake.video.lock().unwrap() = vec!["vga", "cirrus", "bochs"];
    let wanted = spec(
        "lab1",
        "r1",
        json!({"display_mode": "screen", "video_model": "qxl", "machine_type": "q35"}),
    );
    let refused = w.engine().apply(&wanted).unwrap_err();
    assert!(
        refused.contains("no qxl video card for a q35 machine (it offers: vga, cirrus, bochs)"),
        "{refused}"
    );
    let log = w.fake.log.lock().unwrap().clone();
    assert!(log.iter().any(|c| c
        .join(" ")
        .contains("domcapabilities --arch x86_64 --machine q35 --virttype kvm")));
    assert!(!log
        .iter()
        .any(|c| c.get(3).map(String::as_str) == Some("define")));
    drop(log);

    // one it has is defined; vga never asks
    w.engine()
        .apply(&spec(
            "lab1",
            "r1",
            json!({"display_mode": "screen", "video_model": "bochs"}),
        ))
        .unwrap();
    assert!(
        fs::read_to_string(w.node_dir("lab1", "r1").join("domain.xml"))
            .unwrap()
            .contains("<model type='bochs'/>")
    );
    w.fake.log.lock().unwrap().clear();
    w.engine()
        .apply(&spec("lab1", "r2", json!({"display_mode": "screen"})))
        .unwrap();
    assert!(!w
        .fake
        .log
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.join(" ").contains("domcapabilities")));
}

#[test]
fn changing_a_stopped_machines_screen_keeps_its_uuid_so_libvirt_accepts_it() {
    // "operation failed: domain 'nervi-l12-n43' already exists with uuid …": the owner changed a machine's display from virtio to vga
    let w = World::new("uuid", true);
    let virtio = spec(
        "lab12",
        "n43",
        json!({"display_mode": "screen", "video_model": "virtio"}),
    );
    w.engine().apply(&virtio).unwrap();
    let first = w.fake.uuids.lock().unwrap().clone();
    let vga = spec(
        "lab12",
        "n43",
        json!({"display_mode": "screen", "video_model": "vga"}),
    );
    assert_eq!(w.engine().apply(&vga).unwrap()["changed"], true);
    assert_eq!(*w.fake.uuids.lock().unwrap(), first, "the same machine");
    let xml = fs::read_to_string(w.node_dir("lab12", "n43").join("domain.xml")).unwrap();
    let uuid = first.values().next().unwrap();
    assert!(
        xml.contains(&format!("</name>\n  <uuid>{uuid}</uuid>\n")),
        "{xml}"
    );
    assert!(xml.contains("<model type='vga'"));
    // a machine that was never defined gets no UUID of ours: libvirt makes its own
    let fresh = fs::read_to_string(
        {
            w.engine().apply(&spec("lab12", "n44", json!({}))).unwrap();
            w.node_dir("lab12", "n44")
        }
        .join("domain.xml"),
    )
    .unwrap();
    assert!(!fresh.contains("<uuid>"));
}
