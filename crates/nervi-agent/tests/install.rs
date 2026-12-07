//! Install from an ISO against a pretend libvirt and qemu-img: the machine with the installer in its CD-ROM, the blank disk, the refusals, and
//! turning the finished disk into a master (and nothing else) when the machine is off.

use nervi_agent::images::{Progress, Store};
use nervi_agent::install::LAB;
use nervi_agent::vm::{Engine, Paths, Profile};
use nervi_agent::workloads::Runner;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

const ISO: &str = "3333333333333333333333333333333333333333333333333333333333333333";

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-install-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("images")).unwrap();
        fs::write(p.join("images").join(format!("{ISO}.iso")), b"an installer").unwrap();
        Dir(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Fake {
    domains: Mutex<HashMap<String, String>>,
    log: Mutex<Vec<Vec<String>>>,
}

impl Fake {
    fn commands(&self, program: &str) -> Vec<Vec<String>> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c[0] == program)
            .cloned()
            .collect()
    }
    fn set_state(&self, name: &str, state: &str) {
        self.domains
            .lock()
            .unwrap()
            .insert(name.into(), state.into());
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
        match (program, args.first().copied()) {
            ("qemu-img", Some("create")) => {
                fs::write(args[args.len() - 2], b"blank").map_err(|e| e.to_string())?;
                Ok(String::new())
            }
            ("ip", _) => Ok(String::new()),
            ("virsh", _) => {
                let mut domains = self.domains.lock().unwrap();
                match &args[2..] {
                    // this fake keeps no UUIDs: the machines it knows have none to keep
                    ["domuuid", _] => Err("failed to get domain".to_string()),
                    ["domstate", name] => domains
                        .get(*name)
                        .cloned()
                        .ok_or_else(|| "failed to get domain".to_string()),
                    ["define", file] => {
                        let xml = fs::read_to_string(file).unwrap();
                        let name = xml
                            .split("<name>")
                            .nth(1)
                            .unwrap()
                            .split("</name>")
                            .next()
                            .unwrap();
                        domains
                            .entry(name.into())
                            .or_insert_with(|| "shut off".into());
                        Ok(String::new())
                    }
                    ["start", name] => {
                        domains.insert((*name).into(), "running".into());
                        Ok(String::new())
                    }
                    ["destroy", name] => {
                        domains.insert((*name).into(), "shut off".into());
                        Ok(String::new())
                    }
                    ["undefine", .., name] => domains
                        .remove(*name)
                        .map(|_| String::new())
                        .ok_or_else(|| "no domain".to_string()),
                    other => panic!("unexpected virsh {other:?}"),
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

fn profile(extra: serde_json::Value) -> Profile {
    let mut base = json!({"ram_mb": 1024, "vcpus": 2, "nic_count": 4, "display_mode": "terminal", "machine_type": "q35", "kvm": "allow"});
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    serde_json::from_value(base).unwrap()
}

struct World {
    dir: Dir,
    fake: Fake,
}

impl World {
    fn new(name: &str) -> Self {
        World {
            dir: Dir::new(name),
            fake: Fake::default(),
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
            host_has_kvm: true,
            host_arch: "x86_64".into(),
            guest_owner: None,
        }
    }
    fn store(&self) -> Store {
        Store::new(self.dir.0.join("images"), vec![])
    }
}

#[test]
fn starting_makes_a_blank_disk_and_a_machine_that_boots_the_installer() {
    let w = World::new("start");
    let answer = w
        .engine()
        .install_start(7, ISO, 20, profile(json!({})))
        .unwrap();
    assert_eq!(
        (answer["lab"].as_str(), answer["node"].as_str()),
        (Some("install"), Some("i7"))
    );
    assert_eq!(answer["state"], "running");

    let dir = w.paths().node_dir(LAB, "i7");
    assert_eq!(
        w.fake.commands("qemu-img"),
        vec![vec![
            "qemu-img",
            "create",
            "-q",
            "-f",
            "qcow2",
            dir.join("disk.qcow2").to_str().unwrap(),
            "20G"
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>()]
    );
    let xml = fs::read_to_string(dir.join("domain.xml")).unwrap();
    assert!(xml.contains("<name>nervi-install-i7</name>"));
    assert!(
        xml.contains("<boot dev='hd'/><boot dev='cdrom'/>"),
        "disk first, then the CD"
    );
    assert!(xml.contains(&format!(
        "device='cdrom'><driver name='qemu' type='raw'/><source file='{}/images/{ISO}.iso'/>",
        w.dir.0.display()
    )));
    assert!(xml.contains("<readonly/>"));
    assert!(xml.contains("type='vnc'"), "an installer gets a screen");
    assert_eq!(
        xml.matches("<interface").count(),
        1,
        "one port, parked with its link down"
    );
    assert!(xml.contains("<source bridge='nvparked'/>") && xml.contains("<link state='down'/>"));
    let node: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("node.json")).unwrap()).unwrap();
    assert_eq!(node["install"], true);
    assert_eq!(
        (
            node["nics"]["count"].as_u64(),
            node["nics"]["mode"].as_str()
        ),
        (Some(1), Some("ports_at_boot"))
    );
    assert!(!dir.join(".building").exists());
    assert_eq!(
        fs::read(w.paths().images.join(format!("{ISO}.iso"))).unwrap(),
        b"an installer"
    );
}

#[test]
fn starting_is_refused_for_what_is_not_right() {
    let w = World::new("refuse");
    let e = w.engine();
    assert!(e.install_start(1, "nope", 20, profile(json!({}))).is_err());
    assert!(e.install_start(1, ISO, 0, profile(json!({}))).is_err());
    assert!(e.install_start(1, ISO, 5000, profile(json!({}))).is_err());
    let other = "4".repeat(64);
    assert!(e
        .install_start(1, &other, 20, profile(json!({})))
        .unwrap_err()
        .contains("not on this computer"));
    assert!(e
        .install_start(1, ISO, 20, profile(json!({"ram_mb": 1})))
        .is_err());
    assert!(w.fake.commands("qemu-img").is_empty(), "nothing was made");
    e.install_start(1, ISO, 20, profile(json!({}))).unwrap();
    assert!(e
        .install_start(1, ISO, 20, profile(json!({})))
        .unwrap_err()
        .contains("already"));
}

#[test]
fn finishing_waits_for_the_machine_to_be_off() {
    let w = World::new("running");
    w.engine()
        .install_start(2, ISO, 20, profile(json!({})))
        .unwrap();
    let why = w
        .engine()
        .install_finish(2, &w.store(), &Progress::default())
        .unwrap_err();
    assert!(why.contains("still on"), "{why}");
    assert!(w
        .fake
        .commands("qemu-img")
        .iter()
        .all(|c| c[1] != "convert"));
    assert!(w
        .engine()
        .install_finish(99, &w.store(), &Progress::default())
        .unwrap_err()
        .contains("no such install"));
}

#[test]
fn finishing_makes_a_read_only_master_and_removes_the_temporary_machine() {
    let w = World::new("finish");
    w.engine()
        .install_start(3, ISO, 20, profile(json!({})))
        .unwrap();
    w.fake.set_state("nervi-install-i3", "shut off");
    // the installer wrote the system onto the disk; saving keeps that disk as it is
    fs::write(w.paths().node_dir(LAB, "i3").join("disk.qcow2"), b"a finished system").unwrap();
    let answer = w
        .engine()
        .install_finish(3, &w.store(), &Progress::default())
        .unwrap();

    let sha: String = Sha256::digest(b"a finished system")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        (answer["sha256"].as_str(), answer["kind"].as_str()),
        (Some(sha.as_str()), Some("qcow2"))
    );
    assert_eq!(answer["removed"], true);
    let master = w.paths().master(&sha);
    assert_eq!(fs::read(&master).unwrap(), b"a finished system");
    assert_eq!(
        fs::metadata(&master).unwrap().permissions().mode() & 0o777,
        0o444
    );
    assert!(
        w.fake
            .commands("qemu-img")
            .iter()
            .all(|c| c[1] != "convert"),
        "saving copies nothing: the installed disk is the master"
    );
    assert!(
        !w.paths().node_dir(LAB, "i3").exists(),
        "the disk and the files are gone"
    );
    assert!(w.fake.domains.lock().unwrap().is_empty(), "and the machine");
    assert!(
        w.paths().images.join(format!("{ISO}.iso")).is_file(),
        "the installer stays"
    );
    assert!(!w.dir.0.join("images/.install-3.part").exists());
}

#[test]
fn a_node_that_is_not_an_install_cannot_be_finished() {
    let w = World::new("notinstall");
    let dir = w.paths().node_dir("lab1", "r1");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("disk.qcow2"), b"x").unwrap();
    fs::write(dir.join("node.json"), r#"{"kind":"vm"}"#).unwrap();
    assert!(w
        .engine()
        .install_finish(1, &w.store(), &Progress::default())
        .is_err());
    assert!(dir.join("disk.qcow2").is_file());
}
