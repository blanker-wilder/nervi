//! The container engine against a pretend LXC: the settings it writes, idempotence, the privileged choice, wipe, delete and garbage collection,
//! and that it never mixes up virtual machines and containers.

use nervi_agent::ct::*;
use nervi_agent::images::{Progress, Store};
use nervi_agent::vm::Paths;
use nervi_agent::workloads::Runner;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const SHA: &str = "412454ed98025ad9cd910d13f3d448b184e81502baa83180e89f98d0f13674be";

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-ct-{name}-{}", std::process::id()));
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

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let target = to.join(e.file_name());
        if e.path().is_dir() {
            copy_tree(&e.path(), &target);
        } else {
            fs::copy(e.path(), target).unwrap();
        }
    }
}

#[derive(Default)]
struct Fake {
    states: Mutex<HashMap<String, String>>,
    log: Mutex<Vec<Vec<String>>>,
    inputs: Mutex<Vec<String>>,
    /// the time limit each `run_limited` was given, in seconds
    limits: Mutex<Vec<u64>>,
    /// what a setup script answers: (it succeeded, what it printed); none means "done"
    script_out: Mutex<Option<(bool, String)>>,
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
    fn capture(&self, program: &str, args: &[&str]) -> Result<(bool, String), String> {
        let mut entry = vec![program.to_string()];
        entry.extend(args.iter().map(|a| a.to_string()));
        self.log.lock().unwrap().push(entry);
        let last = without_path(args).last().copied().unwrap_or("");
        Ok((last != "false", format!("ran: {last}\n")))
    }
    fn run_input(&self, program: &str, args: &[&str], input: &str) -> Result<String, String> {
        let mut entry = vec![program.to_string()];
        entry.extend(args.iter().map(|a| a.to_string()));
        self.log.lock().unwrap().push(entry);
        self.inputs.lock().unwrap().push(input.to_string());
        Ok(String::new())
    }
    fn run_limited(
        &self,
        program: &str,
        args: &[&str],
        input: Option<&str>,
        limit: std::time::Duration,
    ) -> Result<(bool, String), String> {
        let mut entry = vec![program.to_string()];
        entry.extend(args.iter().map(|a| a.to_string()));
        self.log.lock().unwrap().push(entry);
        self.limits.lock().unwrap().push(limit.as_secs());
        if let Some(text) = input {
            self.inputs.lock().unwrap().push(text.to_string());
        }
        Ok(self
            .script_out
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| (true, "done\n".into())))
    }
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let mut entry = vec![program.to_string()];
        entry.extend(args.iter().map(|a| a.to_string()));
        self.log.lock().unwrap().push(entry);
        let args = without_path(args);
        let mut states = self.states.lock().unwrap();
        match (program, args) {
            ("cp", ["-a", from, to]) => {
                copy_tree(Path::new(from), Path::new(to));
                Ok(String::new())
            }
            ("lxc-info", ["-n", name, "-s", "-H"]) => Ok(states
                .get(*name)
                .cloned()
                .unwrap_or_else(|| "STOPPED".into())),
            ("lxc-info", ["-n", _name, "-p", "-H"]) => Ok("1234\n".into()),
            ("lxc-info", ["--version"]) => Ok("5.0.4\n".into()),
            ("lxc-ls", ["-1"]) => Ok("nervi-lab1-c1\n".into()),
            ("lxc-start", ["-n", name, "-d", "-o", log, "-l", "ERROR"]) => {
                if states.get("fail-apparmor").map(String::as_str) == Some("yes") {
                    // the lxc log sits in the node folder; the config is under <root>/lxc/<container>/config
                    let root = Path::new(log).ancestors().nth(4).unwrap();
                    let config = root.join("lxc").join(name).join("config");
                    let allowed = fs::read_to_string(&config)
                        .map(|text| {
                            text.contains("lxc.apparmor.allow_incomplete")
                                && text.contains("lxc.apparmor.profile = unconfined")
                        })
                        .unwrap_or(false);
                    if !allowed {
                        fs::write(
                            log,
                            "lxc-start x 2026 ERROR    apparmor - ../src/lxc/lsm/apparmor.c:apparmor_prepare:1134 - Failed to initialize LSM\n",
                        )
                        .unwrap();
                        return Err("No such file or directory - Failed to receive the container state".into());
                    }
                    states.remove("fail-apparmor");
                    states.insert(name.to_string(), "RUNNING".into());
                    return Ok(String::new());
                }
                if states.get("fail-start").map(String::as_str) == Some("yes") {
                    fs::write(
                        log,
                        "lxc-start x 2026 ERROR    overlay - ../src/lxc/storage/overlay.c:ovl_mount:490 - No such device - Failed to mount overlay\nlxc-start x 2026 ERROR    start - ../src/lxc/start.c:lxc_spawn:1 - Failed to spawn\n",
                    )
                    .unwrap();
                    return Err("Received container state ABORTING instead of RUNNING".into());
                }
                states.insert(name.to_string(), "RUNNING".into());
                Ok(String::new())
            }
            ("lxc-stop", ["-n", name, "-k"]) => {
                states.insert(name.to_string(), "STOPPED".into());
                Ok(String::new())
            }
            ("lxc-stop", _) => Ok(String::new()),
            ("mkfs.ext4", _) | ("mount", _) | ("umount", _) | ("chown", _) => Ok(String::new()),
            ("lxc-usernsexec", _) => Ok(String::new()),
            ("tar", _) => {
                let out = std::process::Command::new("tar")
                    .args(args)
                    .output()
                    .map_err(|e| e.to_string())?;
                if out.status.success() {
                    Ok(String::new())
                } else {
                    Err(String::from_utf8_lossy(&out.stderr).into())
                }
            }
            ("lxc-attach", ["-n", _, "--", "cat", "/proc/mounts"]) => {
                Ok("/dev/root / overlay rw,redirect_dir=on 0 0\n".into())
            }
            ("lxc-attach", ["-n", _, "--", "sh", "-c", _]) => Ok(String::new()),
            // the parked bridge is there already (a start makes it when it is not)
            ("ip", ["link", "show", "nvparked"]) => Ok("5: nvparked: <BROADCAST,UP>\n".into()),
            ("lxc-attach", [.., "sh", user]) => {
                if *user == "taken" {
                    return Err("it failed".into());
                }
                Ok("sudo=yes\n".into())
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

impl Fake {
    fn inputs(&self) -> Vec<String> {
        self.inputs.lock().unwrap().clone()
    }
}

struct World {
    dir: Dir,
    fake: Fake,
}

impl World {
    fn new(name: &str) -> Self {
        let dir = Dir::new(name);
        let rootfs = dir.0.join("images").join(SHA).join("rootfs");
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::write(rootfs.join("etc/hostname"), "alpine\n").unwrap();
        World {
            dir,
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
            lxc_dir: self.dir.0.join("lxc"),
            host_arch: "x86_64".into(),
            id_base: 100_000,
            euid: 0,
            shift_owners: false,
        }
    }
    fn node_dir(&self, lab: &str, node: &str) -> PathBuf {
        self.paths().node_dir(lab, node)
    }
    fn config(&self, lab: &str, node: &str) -> String {
        fs::read_to_string(
            self.dir
                .0
                .join("lxc")
                .join(format!("nervi-{lab}-{node}"))
                .join("config"),
        )
        .unwrap()
    }
}

fn spec(lab: &str, node: &str, extra: serde_json::Value) -> Spec {
    let mut p = json!({"ram_mb": 128, "vcpus": 2});
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    Spec {
        lab: lab.into(),
        node: node.into(),
        image: SHA.into(),
        profile: serde_json::from_value(p).unwrap(),
        guest: None,
    }
}

#[test]
fn a_spec_is_checked() {
    assert!(check_spec(&spec("lab1", "c1", json!({}))).is_ok());
    assert!(check_spec(&spec("Lab", "c1", json!({}))).is_err());
    assert!(check_spec(&spec("lab1", "c1;id", json!({}))).is_err());
    assert!(check_spec(&Spec {
        image: "../../etc".into(),
        ..spec("l", "c", json!({}))
    })
    .is_err());
    assert!(check_spec(&spec("l", "c", json!({"ram_mb": 8}))).is_err());
    assert!(check_spec(&spec("l", "c", json!({"vcpus": 65}))).is_err());
    assert!(check_spec(&spec("l", "c", json!({"nic_count": 40}))).is_err());
}

#[test]
fn the_id_range_comes_from_subuid_or_is_100000() {
    assert_eq!(id_base_from(""), 100_000);
    assert_eq!(id_base_from("root:200000:65536\n"), 200_000);
    assert_eq!(
        id_base_from("user:300000:65536\nroot:231072:65536\n"),
        231_072
    );
    assert_eq!(
        id_base_from("root:200000:1000\n"),
        100_000,
        "too small a range"
    );
    assert_eq!(
        id_base_from("root:0:65536\n"),
        100_000,
        "never the host's own ids"
    );
    assert_eq!(id_base_from("garbage\nroot:x:y\n"), 100_000);
}

#[test]
fn an_unprivileged_container_maps_its_ids_and_has_limits() {
    let w = World::new("unpriv");
    let s = spec("lab1", "c1", json!({}));
    let upper = w.node_dir("lab1", "c1").join("upper");
    let lower = w.paths().images.join(SHA).join("rootfs-100000");
    let text = config_text(&s, &lower, &upper, 100_000, "x86_64").unwrap();
    assert!(text.contains("lxc.include = /usr/share/lxc/config/userns.conf"));
    assert!(
        text.contains("lxc.idmap = u 0 100000 65536")
            && text.contains("lxc.idmap = g 0 100000 65536")
    );
    assert!(text.contains(&format!(
        "lxc.rootfs.path = overlay:{}:{}",
        lower.display(),
        upper.display()
    )));
    assert!(text.contains("lxc.uts.name = nervi-lab1-c1"));
    assert!(text.contains("lxc.cgroup2.memory.max = 134217728"));
    assert!(text.contains("lxc.cgroup2.cpu.max = 200000 100000"));
    assert!(text.contains("lxc.cgroup2.pids.max = 4096"));
    assert!(text.contains("lxc.net.0.type = empty"));
    assert!(text.contains("lxc.arch = linux64"));
}

#[test]
fn a_lab_with_a_cpu_budget_keeps_its_container_inside_the_slice() {
    let w = World::new("slice");
    let s = spec("lab1", "c1", json!({"cpu_budget": 2, "cpu_owner": 161, "cpu_person": 4}));
    let text = config_text(
        &s,
        &w.paths().images.join(SHA).join("rootfs-100000"),
        &w.node_dir("lab1", "c1").join("upper"),
        100_000,
        "x86_64",
    )
    .unwrap();
    // LXC must make lxc.payload.<name> under the unit that systemd-run started in the lab's slice, not at the root
    assert!(text.contains("lxc.cgroup.relative = 1"), "{text}");
    // a budget without its person is refused: the slice belongs to someone
    let solo = spec("lab1", "c9", json!({"cpu_budget": 2}));
    assert!(check_spec(&solo).is_err());
    let s = spec("lab1", "c2", json!({}));
    let text = config_text(
        &s,
        &w.paths().images.join(SHA).join("rootfs-100000"),
        &w.node_dir("lab1", "c2").join("upper"),
        100_000,
        "x86_64",
    )
    .unwrap();
    assert!(!text.contains("lxc.cgroup.relative"), "no budget: LXC makes its own scope");
}

#[test]
fn privileged_is_an_explicit_choice_with_no_map_and_a_warning() {
    let w = World::new("priv");
    let s = spec("lab1", "p1", json!({"privileged": true}));
    let text = config_text(
        &s,
        &w.paths().images.join(SHA).join("rootfs"),
        &w.node_dir("lab1", "p1").join("upper"),
        100_000,
        "aarch64",
    )
    .unwrap();
    assert!(!text.contains("idmap") && !text.contains("userns.conf"));
    assert!(text.contains("lxc.arch = aarch64"));
    let answer = w.engine().apply(&s).unwrap();
    assert_eq!(answer["privileged"], true);
    assert!(answer["warning"]
        .as_str()
        .unwrap()
        .contains("root on the computer"));
    assert!(answer["id_base"].is_null());
    assert!(
        w.fake.commands("cp").is_empty(),
        "the unshifted image is used as it is"
    );
    assert!(w.config("lab1", "p1").contains(&format!(
        "overlay:{}",
        w.paths().images.join(SHA).join("rootfs").display()
    )));
}

#[test]
fn odd_folder_names_are_not_written_into_settings() {
    let w = World::new("odd");
    let s = spec("lab1", "c1", json!({}));
    assert!(config_text(
        &s,
        Path::new("/a b/rootfs"),
        Path::new("/x/upper"),
        100_000,
        "x86_64"
    )
    .is_err());
    assert!(config_text(
        &s,
        Path::new("/x/rootfs"),
        Path::new("/x/up\nper"),
        100_000,
        "x86_64"
    )
    .is_err());
    assert!(config_text(
        &s,
        Path::new("/x/../rootfs"),
        Path::new("/x/upper"),
        100_000,
        "x86_64"
    )
    .is_err());
    drop(w);
}

#[test]
fn applying_makes_layers_a_settings_file_and_a_shifted_image_once() {
    let w = World::new("apply");
    let answer = w.engine().apply(&spec("lab1", "c1", json!({}))).unwrap();
    assert_eq!(answer["container"], "nervi-lab1-c1");
    assert_eq!(answer["state"], "stopped");
    assert_eq!(answer["changed"], true);
    assert_eq!(answer["id_base"], 100_000);
    assert!(answer.get("warning").is_none());
    let dir = w.node_dir("lab1", "c1");
    assert!(dir.join("upper").is_dir() && dir.join("work").is_dir());
    assert!(!dir.join(".building").exists());
    assert!(
        w.paths()
            .images
            .join(SHA)
            .join("rootfs-100000/etc/hostname")
            .is_file(),
        "the shifted copy is the lower layer"
    );
    assert!(fs::read_to_string(dir.join("node.json"))
        .unwrap()
        .contains("\"kind\":\"ct\""));
    // a second container from the same image uses the same shifted copy
    w.engine().apply(&spec("lab1", "c2", json!({}))).unwrap();
    assert_eq!(w.fake.commands("cp").len(), 1);
    assert!(!w.paths().images.join(SHA).join(".shift-100000").exists());
}

#[test]
fn applying_twice_changes_nothing_and_a_running_container_is_not_changed() {
    let w = World::new("idem");
    let s = spec("lab1", "c1", json!({}));
    w.engine().apply(&s).unwrap();
    assert_eq!(w.engine().apply(&s).unwrap()["changed"], false);
    assert_eq!(
        w.engine()
            .apply(&spec("lab1", "c1", json!({"ram_mb": 256})))
            .unwrap()["changed"],
        true
    );
    assert!(w.config("lab1", "c1").contains("memory.max = 268435456"));
    w.engine().power("lab1", "c1", "on").unwrap();
    assert!(w
        .engine()
        .apply(&spec("lab1", "c1", json!({"ram_mb": 512})))
        .unwrap_err()
        .contains("running"));
}

#[test]
fn an_image_that_is_not_unpacked_makes_nothing() {
    let w = World::new("noimage");
    let s = Spec {
        image: "f".repeat(64),
        ..spec("lab1", "c1", json!({}))
    };
    assert!(w
        .engine()
        .apply(&s)
        .unwrap_err()
        .contains("not an unpacked container image"));
    assert!(!w.node_dir("lab1", "c1").exists());
}

#[test]
fn a_container_that_is_not_nervis_is_not_taken_over() {
    let w = World::new("foreign");
    fs::create_dir_all(w.dir.0.join("lxc/nervi-lab1-c1")).unwrap();
    fs::write(
        w.dir.0.join("lxc/nervi-lab1-c1/config"),
        "lxc.uts.name = mine\n",
    )
    .unwrap();
    assert!(w
        .engine()
        .apply(&spec("lab1", "c1", json!({})))
        .unwrap_err()
        .contains("not Nervi's"));
    assert_eq!(w.engine().delete("lab1", "c1").unwrap()["removed"], false);
    assert!(w.dir.0.join("lxc/nervi-lab1-c1/config").is_file());
    assert_eq!(w.engine().collect(&[]).unwrap()["removed"], json!([]));
}

#[test]
fn power_actions() {
    let w = World::new("power");
    w.engine().apply(&spec("lab1", "c1", json!({}))).unwrap();
    assert_eq!(
        w.engine().power("lab1", "c1", "on").unwrap()["state"],
        "running"
    );
    assert_eq!(
        w.engine().power("lab1", "c1", "on").unwrap()["state"],
        "running"
    );
    assert_eq!(
        w.fake.commands("lxc-start").len(),
        1,
        "already on: nothing started"
    );
    assert_eq!(
        w.engine().power("lab1", "c1", "off").unwrap()["state"],
        "stopped"
    );
    assert!(w
        .engine()
        .power("lab1", "c1", "reboot")
        .unwrap_err()
        .contains("not running"));
    assert!(w.engine().power("lab1", "c1", "explode").is_err());
    assert!(w
        .engine()
        .power("lab1", "nope", "on")
        .unwrap_err()
        .contains("no such node"));
    assert!(w.engine().power("lab1", "../c1", "on").is_err());
    // a clean stop waits and then kills; it is run on its own thread by the caller
    w.engine().finish_stop("lab1", "c1", false);
    w.engine().finish_stop("lab1", "c1", true);
    let stops = w.fake.commands("lxc-stop");
    assert!(stops
        .iter()
        .any(|c| c.ends_with(&["-t".into(), "30".into()])));
    assert!(stops.iter().any(|c| c.contains(&"-r".to_string())));
}

#[test]
fn wiping_gives_a_new_writable_layer() {
    let w = World::new("wipe");
    w.engine().apply(&spec("lab1", "c1", json!({}))).unwrap();
    w.engine().power("lab1", "c1", "on").unwrap();
    let upper = w.node_dir("lab1", "c1").join("upper");
    fs::write(upper.join("changed"), "x").unwrap();
    let answer = w.engine().wipe("lab1", "c1").unwrap();
    assert_eq!(answer["state"], "stopped");
    assert!(upper.is_dir() && !upper.join("changed").exists());
    assert!(w.node_dir("lab1", "c1").join("work").is_dir());
}

#[test]
fn deleting_removes_the_container_and_its_layers_but_not_the_shared_image() {
    let w = World::new("delete");
    w.engine().apply(&spec("lab1", "c1", json!({}))).unwrap();
    w.engine().apply(&spec("lab1", "c2", json!({}))).unwrap();
    w.engine().power("lab1", "c1", "on").unwrap();
    assert_eq!(w.engine().delete("lab1", "c1").unwrap()["removed"], true);
    assert!(!w.node_dir("lab1", "c1").exists());
    assert!(!w.dir.0.join("lxc/nervi-lab1-c1").exists());
    assert!(w.dir.0.join("lxc/nervi-lab1-c2/config").is_file());
    assert!(
        w.paths().images.join(SHA).join("rootfs-100000").is_dir(),
        "the shared lower layer stays"
    );
    assert_eq!(w.engine().delete("lab1", "c1").unwrap()["removed"], false);
}

#[test]
fn collecting_removes_unwanted_and_half_built_containers() {
    let w = World::new("gc");
    for n in ["c1", "c2", "c3"] {
        w.engine().apply(&spec("lab1", n, json!({}))).unwrap();
    }
    // c3 was killed while being built
    fs::write(w.node_dir("lab1", "c3").join(".building"), "ct").unwrap();
    // a build killed before anything but the folder
    let half = w.node_dir("lab9", "dead");
    fs::create_dir_all(&half).unwrap();
    fs::write(half.join(".building"), "ct").unwrap();
    let answer = w
        .engine()
        .collect(&[("lab1".into(), "c1".into()), ("lab1".into(), "c3".into())])
        .unwrap();
    let mut removed: Vec<String> = answer["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    removed.sort();
    assert_eq!(removed, vec!["lab1/c2", "lab1/c3", "lab9/dead"]);
    assert!(w.node_dir("lab1", "c1").is_dir());
    assert!(!w.dir.0.join("lxc/nervi-lab1-c3").exists());
    assert_eq!(
        w.engine().collect(&[("lab1".into(), "c1".into())]).unwrap()["removed"],
        json!([])
    );
}

#[test]
fn listing_reports_state_and_the_privileged_flag() {
    let w = World::new("list");
    w.engine().apply(&spec("lab1", "c1", json!({}))).unwrap();
    w.engine()
        .apply(&spec("lab1", "p1", json!({"privileged": true})))
        .unwrap();
    w.engine().power("lab1", "c1", "on").unwrap();
    let list = w.engine().list().unwrap();
    let nodes = list["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    let brief = |n: &serde_json::Value| {
        (
            n["node"].as_str().unwrap().to_string(),
            n["state"].as_str().unwrap().to_string(),
            n["privileged"].as_bool().unwrap(),
            n["unfinished"].as_bool().unwrap(),
        )
    };
    assert_eq!(
        brief(&nodes[0]),
        ("c1".into(), "running".into(), false, false)
    );
    assert_eq!(
        brief(&nodes[1]),
        ("p1".into(), "stopped".into(), true, false)
    );
    for n in nodes {
        assert_eq!(n["disk_bytes"], 0, "nothing has been written to its layer");
        assert!(
            n["disk_total_bytes"].as_u64().unwrap() > 0,
            "the size of the file system that holds it"
        );
    }
}

#[test]
fn containers_and_virtual_machines_do_not_touch_each_other() {
    use nervi_agent::vm;
    let w = World::new("kinds");
    w.engine().apply(&spec("lab1", "c1", json!({}))).unwrap();
    // a VM node folder of the same lab
    let vm_dir = w.node_dir("lab1", "v1");
    fs::create_dir_all(&vm_dir).unwrap();
    fs::write(
        vm_dir.join("node.json"),
        json!({"kind": "vm", "lab": "lab1", "node": "v1"}).to_string(),
    )
    .unwrap();
    // an old VM folder with no kind
    let old = w.node_dir("lab1", "v0");
    fs::create_dir_all(&old).unwrap();
    fs::write(old.join("node.json"), "{}").unwrap();
    assert_eq!(
        vm::node_kind(&w.node_dir("lab1", "c1")).as_deref(),
        Some("ct")
    );
    assert!(
        vm::is_vm_node(&vm_dir)
            && vm::is_vm_node(&old)
            && !vm::is_vm_node(&w.node_dir("lab1", "c1"))
    );
    // collecting containers never removes the VM folders
    w.engine().collect(&[]).unwrap();
    assert!(vm_dir.is_dir() && old.is_dir());
    assert!(!w.node_dir("lab1", "c1").exists());
    // a VM node name cannot be used for a container
    assert!(w
        .engine()
        .apply(&spec("lab1", "v1", json!({})))
        .unwrap_err()
        .contains("virtual machine"));
    assert!(w
        .engine()
        .power("lab1", "v1", "on")
        .unwrap_err()
        .contains("no such node"));
}

#[test]
fn shifting_moves_every_owner_by_the_base() {
    // changing owners needs root: skip quietly elsewhere
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    use std::os::unix::fs::{symlink, MetadataExt};
    let dir = Dir::new("shift");
    // being root is not enough inside a user namespace that has no uid 100000 (a nested development container): skip there too
    let probe = dir.0.join("probe");
    fs::write(&probe, "").unwrap();
    if std::os::unix::fs::chown(&probe, Some(100_000), Some(100_000)).is_err() {
        return;
    }
    let root = dir.0.join("rootfs");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/passwd"), "root").unwrap();
    symlink("/etc/passwd", root.join("link")).unwrap();
    shift_tree(&root, 100_000).unwrap();
    for p in [root.clone(), root.join("etc"), root.join("etc/passwd")] {
        let m = fs::symlink_metadata(&p).unwrap();
        assert_eq!((m.uid(), m.gid()), (100_000, 100_000), "{p:?}");
    }
    let link = fs::symlink_metadata(root.join("link")).unwrap();
    assert_eq!(
        link.uid(),
        100_000,
        "the link itself is moved, not what it points at"
    );
    assert_ne!(fs::metadata("/etc/passwd").unwrap().uid(), 100_000);
}

#[test]
fn the_signals_that_stop_a_container_follow_its_init() {
    let dir = Dir::new("signals");
    let alpine = dir.0.join("alpine");
    fs::create_dir_all(alpine.join("etc")).unwrap();
    fs::write(alpine.join("etc/alpine-release"), "3.22\n").unwrap();
    assert_eq!(init_signals(&alpine), Some(("SIGUSR2", "SIGTERM")));
    let debian = dir.0.join("debian");
    fs::create_dir_all(debian.join("sbin")).unwrap();
    std::os::unix::fs::symlink("/lib/systemd/systemd", debian.join("sbin/init")).unwrap();
    assert_eq!(init_signals(&debian), Some(("SIGRTMIN+4", "SIGINT")));
    let other = dir.0.join("other");
    fs::create_dir_all(&other).unwrap();
    assert_eq!(init_signals(&other), None);
    let s = spec("l", "c", json!({}));
    let text = config_text(&s, &alpine, Path::new("/x/upper"), 100_000, "x86_64").unwrap();
    assert!(
        text.contains("lxc.signal.halt = SIGUSR2") && text.contains("lxc.signal.reboot = SIGTERM")
    );
    assert!(
        !config_text(&s, &other, Path::new("/x/upper"), 100_000, "x86_64")
            .unwrap()
            .contains("lxc.signal")
    );
}

#[test]
fn a_container_that_will_not_start_says_why_from_lxcs_own_log() {
    let w = World::new("startfail");
    w.engine().apply(&spec("lab1", "c1", json!({}))).unwrap();
    w.fake
        .states
        .lock()
        .unwrap()
        .insert("fail-start".into(), "yes".into());
    let err = w.engine().power("lab1", "c1", "on").unwrap_err();
    assert!(err.contains("ABORTING"), "{err}");
    assert!(
        err.contains("Failed to mount overlay") && err.contains("Failed to spawn"),
        "{err}"
    );
    assert_eq!(error_lines(Path::new("/nonexistent")), "");
}

#[test]
fn a_host_without_apparmor_gets_the_line_and_starts_on_the_second_try() {
    let w = World::new("apparmor");
    w.engine().apply(&spec("lab1", "c1", json!({}))).unwrap();
    w.fake
        .states
        .lock()
        .unwrap()
        .insert("fail-apparmor".into(), "yes".into());
    let answer = w.engine().power("lab1", "c1", "on").unwrap();
    assert_eq!(answer["state"], "running");
    let config = w.config("lab1", "c1");
    assert_eq!(
        config.matches("lxc.apparmor.allow_incomplete = 1").count(),
        1,
        "{config}"
    );
    assert_eq!(
        config.matches("lxc.apparmor.profile = unconfined").count(),
        1,
        "{config}"
    );
}

#[test]
fn a_refused_id_range_says_how_to_give_root_one() {
    let dir = std::env::temp_dir().join(format!("nervi-ct-subuid-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("lxc.log");
    std::fs::write(
        &log,
        "lxc-start c 1 ERROR    idmap_utils - ../src/lxc/idmap_utils.c:lxc_map_ids:245 - newuidmap failed to write mapping \"newuidmap: uid range [0-65536) -> [100000-165536) not allowed\"\n",
    )
    .unwrap();
    let text = error_lines(&log);
    assert!(text.contains("usermod --add-subuids"), "{text}");
    assert!(text.contains("/etc/subuid"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_process_limit_and_no_swap_are_in_the_settings() {
    let w = World::new("pids");
    let lower = w.paths().images.join(SHA).join("rootfs-100000");
    let upper = w.node_dir("lab1", "c1").join("upper");
    let text = config_text(
        &spec("lab1", "c1", json!({"pids": 512})),
        &lower,
        &upper,
        100_000,
        "x86_64",
    )
    .unwrap();
    assert!(text.contains("lxc.cgroup2.pids.max = 512"));
    assert!(text.contains("lxc.cgroup2.memory.swap.max = 0"));
    assert!(check_spec(&spec("a", "b", json!({"pids": 63}))).is_err());
    assert!(check_spec(&spec("a", "b", json!({"disk_gb": 0}))).is_err());
    assert!(check_spec(&spec("a", "b", json!({"disk_gb": 5000}))).is_err());
}

#[test]
fn a_disk_limit_is_a_formatted_file_with_the_layers_inside_it() {
    let w = World::new("disk");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({"disk_gb": 2}))).unwrap();
    let dir = w.node_dir("lab1", "c1");
    let img = fs::metadata(dir.join("disk.img")).unwrap();
    assert_eq!(img.len(), 2 * 1024 * 1024 * 1024);
    assert_eq!(w.fake.commands("mkfs.ext4").len(), 1);
    let mount = &w.fake.commands("mount")[0];
    assert_eq!(mount[1], "-o");
    assert!(mount[3].ends_with("disk.img") && mount[4].ends_with("c1/disk"));
    assert!(dir.join("disk/upper").is_dir() && dir.join("disk/work").is_dir());
    assert!(!dir.join("upper").exists());
    let text = w.config("lab1", "c1");
    assert!(text.contains(&format!(
        "{}:{}",
        w.paths().images.join(SHA).join("rootfs-100000").display(),
        dir.join("disk/upper").display()
    )));
}

#[test]
fn the_disk_size_of_a_container_that_exists_cannot_change() {
    let w = World::new("disk-change");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({"disk_gb": 2}))).unwrap();
    let err = e
        .apply(&spec("lab1", "c1", json!({"disk_gb": 4})))
        .unwrap_err();
    assert!(err.contains("cannot change"), "{err}");
    let err = e.apply(&spec("lab1", "c1", json!({}))).unwrap_err();
    assert!(err.contains("cannot change"), "{err}");
    // the same size with another process limit is fine
    assert!(e
        .apply(&spec("lab1", "c1", json!({"disk_gb": 2, "pids": 256})))
        .is_ok());
}

#[test]
fn a_container_made_before_its_disk_says_the_limit_is_not_in_force() {
    let w = World::new("disk-old");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({"disk_gb": 2}))).unwrap();
    let node = w.node_dir("lab1", "c1");
    fs::remove_file(node.join("disk.img")).unwrap();
    fs::remove_dir_all(node.join("disk")).unwrap();
    let answer = e.apply(&spec("lab1", "c1", json!({"disk_gb": 2}))).unwrap();
    assert_eq!(answer["disk_enforced"], serde_json::json!(false));
    assert!(
        answer["disk_warning"]
            .as_str()
            .is_some_and(|w| w.contains("not in force") && w.contains("recreate")),
        "{answer}"
    );
    assert_eq!(e.power("lab1", "c1", "on").unwrap()["state"], "running");
}

#[test]
fn a_failed_format_leaves_no_disk_behind() {
    struct NoMkfs(Fake);
    impl Runner for NoMkfs {
        fn installed(&self, p: &str) -> bool {
            self.0.installed(p)
        }
        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            if program == "mkfs.ext4" {
                return Err("mkfs.ext4 is not installed".into());
            }
            self.0.run(program, args)
        }
    }
    let w = World::new("disk-fail");
    let runner = NoMkfs(Fake::default());
    let e = Engine {
        runner: &runner,
        paths: w.paths(),
        lxc_dir: w.dir.0.join("lxc"),
        host_arch: "x86_64".into(),
        id_base: 100_000,
        euid: 0,
        shift_owners: false,
    };
    let answer = e
        .apply(&spec("lab1", "c1", json!({"disk_gb": 2})))
        .unwrap();
    assert_eq!(answer["disk_enforced"], serde_json::json!(false));
    assert!(
        answer["disk_warning"]
            .as_str()
            .is_some_and(|w| w.contains("could not be formatted")),
        "{answer}"
    );
    assert!(!w.node_dir("lab1", "c1").join("disk.img").exists());
}

#[test]
fn wiping_and_deleting_a_limited_disk_unmounts_nothing_that_is_not_mounted_and_clears_the_layers() {
    let w = World::new("disk-wipe");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({"disk_gb": 1}))).unwrap();
    let dir = w.node_dir("lab1", "c1");
    fs::write(dir.join("disk/upper/file"), "x").unwrap();
    e.wipe("lab1", "c1").unwrap();
    assert!(dir.join("disk/upper").is_dir() && !dir.join("disk/upper/file").exists());
    assert!(e.delete("lab1", "c1").unwrap()["removed"] == json!(true));
    assert!(!dir.exists());
}

#[test]
fn account_names_and_passwords_are_checked() {
    for bad in [
        "",
        "Root",
        "1abc",
        "a b",
        "a:b",
        "ro/ot",
        "root",
        "nobody",
        &"a".repeat(33),
    ] {
        assert!(check_account(bad, "long-enough-pw").is_err(), "{bad}");
    }
    for good in ["ada", "_x", "ada-1", "a_b"] {
        assert!(check_account(good, "long-enough-pw").is_ok(), "{good}");
    }
    for bad in ["short", "line\nbreak-pw", &"p".repeat(129)] {
        assert!(check_account("ada", bad).is_err());
    }
}

#[test]
fn an_account_is_made_in_a_running_container_with_the_password_on_stdin() {
    let w = World::new("account");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({}))).unwrap();
    assert!(e
        .account("lab1", "c1", "ada", "secret-password")
        .unwrap_err()
        .contains("not running"));
    e.power("lab1", "c1", "on").unwrap();
    let answer = e.account("lab1", "c1", "ada", "secret-password").unwrap();
    assert_eq!(answer["sudo"], json!(true));
    assert_eq!(w.fake.inputs(), vec!["ada:secret-password\n".to_string()]);
    let seen = format!("{:?}", w.fake.log.lock().unwrap());
    assert!(
        !seen.contains("secret-password") || seen.matches("secret-password").count() == 1,
        "the password appears only once, as input"
    );
    let argv_has_password = w
        .fake
        .log
        .lock()
        .unwrap()
        .iter()
        .any(|c| c[1..].iter().any(|a| a.contains("secret-password")));
    assert!(!argv_has_password);
    let meta: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(w.node_dir("lab1", "c1").join("node.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(meta["login"], json!("ada"));
    // applying again keeps the recorded login
    e.power("lab1", "c1", "off").unwrap();
    e.apply(&spec("lab1", "c1", json!({"pids": 300}))).unwrap();
    let meta: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(w.node_dir("lab1", "c1").join("node.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(meta["login"], json!("ada"));
}

#[test]
fn a_bad_account_is_refused_before_anything_runs() {
    let w = World::new("account-bad");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({}))).unwrap();
    e.power("lab1", "c1", "on").unwrap();
    assert!(e.account("lab1", "c1", "root", "secret-password").is_err());
    assert!(e.account("lab1", "c1", "ada", "short").is_err());
    assert!(e.account("lab1", "c1", "taken", "secret-password").is_err());
    assert_eq!(
        w.fake
            .commands("lxc-attach")
            .iter()
            .filter(|c| c.iter().any(|a| a == "taken"))
            .count(),
        1,
        "only the account whose name and password passed the checks reached the container"
    );
    assert_eq!(
        w.fake
            .commands("lxc-attach")
            .iter()
            .filter(|c| c.iter().any(|a| a == "ada") || c.iter().any(|a| a == "root"))
            .count(),
        0,
        "a refused account never reached the container"
    );
    assert!(w.fake.inputs().is_empty());
}

#[test]
fn a_command_runs_in_a_running_container_as_its_login_user_and_the_output_comes_back() {
    let w = World::new("exec");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({}))).unwrap();
    assert!(e
        .exec("lab1", "c1", "ls", 5)
        .unwrap_err()
        .contains("not running"));
    e.power("lab1", "c1", "on").unwrap();
    let root = e.exec("lab1", "c1", "echo hi", 5).unwrap();
    assert_eq!(root, json!({"ok": true, "out": "ran: echo hi\n"}));
    // no login: the cleared environment gets root's home, so $HOME/.noob_history is /root/.noob_history as the browser terminal writes it
    let last = w.fake.commands("lxc-attach").pop().unwrap();
    let tail: Vec<&str> = last[last.len() - 8..].iter().map(String::as_str).collect();
    assert_eq!(
        tail,
        ["-v", "HOME=/root", "--", "timeout", "5", "sh", "-c", "echo hi"]
    );
    assert_eq!(
        e.exec("lab1", "c1", "false", 5).unwrap()["ok"],
        json!(false)
    );
    e.account("lab1", "c1", "ada", "secret-password").unwrap();
    e.exec("lab1", "c1", "id -un", 500).unwrap();
    let last = w.fake.commands("lxc-attach").pop().unwrap();
    let tail: Vec<&str> = last[last.len() - 7..].iter().map(String::as_str).collect();
    // a login sets HOME itself: no -v, the learner's home stays su -l's business
    assert_eq!(tail, ["timeout", "60", "su", "-l", "ada", "-c", "id -un"]);
    assert!(!last.iter().any(|a| a.starts_with("HOME=")));
    assert!(e.exec("lab1", "c1", "", 5).is_err());
    assert!(e.exec("lab1", "c1", &"x".repeat(4001), 5).is_err());
}

#[test]
fn advanced_settings_are_checked_and_written_after_the_generated_ones() {
    let w = World::new("extra");
    let s = spec(
        "lab1",
        "c1",
        json!({"extra": ["lxc.environment = TERM=xterm", "lxc.cgroup2.memory.high = 400M", "lxc.sysctl.net.ipv4.ip_forward = 1", "lxc.net.0.mtu = 1400"]}),
    );
    assert!(check_spec(&s).is_ok());
    let upper = w.node_dir("lab1", "c1").join("upper");
    let lower = w.paths().images.join(SHA).join("rootfs-100000");
    let text = config_text(&s, &lower, &upper, 100_000, "x86_64").unwrap();
    let at = text
        .find("# advanced settings")
        .expect("a section for them");
    assert!(
        at > text.find("lxc.cgroup2.pids.max").unwrap(),
        "after the limits Nervi sets"
    );
    assert!(text.contains("lxc.environment = TERM=xterm") && text.contains("lxc.net.0.mtu = 1400"));
    assert_ne!(
        spec_digest(&s, 100_000),
        spec_digest(&spec("lab1", "c1", json!({})), 100_000),
        "a change is a change"
    );
}

#[test]
fn settings_that_could_escape_or_lift_the_limits_are_refused() {
    for bad in [
        "lxc.mount.entry = /etc etc none bind 0 0",
        "lxc.hook.pre-start = /bin/sh",
        "lxc.cgroup2.devices.allow = a",
        "lxc.apparmor.profile = unconfined",
        "lxc.cgroup2.memory.max = 99999999999",
        "lxc.cgroup2.pids.max = 100000",
        "lxc.include = /etc/shadow",
        "lxc.rootfs.path = /",
        "lxc.environment = A B=1",
        "lxc.cgroup2.memory.high = 400M\nlxc.hook.mount = x",
        "no equals sign",
        "lxc.net.40.mtu = 1400",
        "lxc.net.0.mtu = 100000",
        "lxc.sysctl.net.ipv4.ip_forward = 1; rm",
    ] {
        let s = spec("lab1", "c1", json!({"extra": [bad]}));
        assert!(check_spec(&s).is_err(), "{bad} must be refused");
    }
    let many: Vec<String> = (0..21)
        .map(|i| format!("lxc.environment = A{i}=1"))
        .collect();
    assert!(check_spec(&spec("lab1", "c1", json!({"extra": many}))).is_err());
}

#[test]
fn an_old_container_keeps_its_digest_when_there_are_no_advanced_settings() {
    let a = spec("lab1", "c1", json!({}));
    let b = spec("lab1", "c1", json!({"extra": []}));
    assert_eq!(spec_digest(&a, 100_000), spec_digest(&b, 100_000));
}

#[test]
fn nesting_adds_its_lines_and_changes_the_digest_only_when_on() {
    let w = World::new("nest");
    let on = spec("lab1", "c1", json!({"nesting": true}));
    let upper = w.node_dir("lab1", "c1").join("upper");
    let lower = w.paths().images.join(SHA).join("rootfs-100000");
    let text = config_text(&on, &lower, &upper, 100_000, "x86_64").unwrap();
    assert!(
        text.contains("lxc.mount.auto = proc:rw sys:rw cgroup:rw")
            && text.contains("lxc.apparmor.profile = unconfined")
    );
    assert!(!config_text(
        &spec("lab1", "c1", json!({})),
        &lower,
        &upper,
        100_000,
        "x86_64"
    )
    .unwrap()
    .contains("# nesting"));
    assert_ne!(
        spec_digest(&on, 100_000),
        spec_digest(&spec("lab1", "c1", json!({})), 100_000)
    );
}

#[test]
fn unrestricted_accepts_any_lxc_setting_except_the_ones_nervi_owns() {
    for ok in [
        "lxc.cgroup2.devices.allow = a",
        "lxc.cap.drop =",
        "lxc.mount.auto = proc:rw sys:rw",
        "lxc.net.0.mtu = 1400",
    ] {
        let s = spec("lab1", "c1", json!({"extra": [ok], "unrestricted": true}));
        assert!(check_spec(&s).is_ok(), "{ok} should pass unrestricted");
        assert!(
            check_spec(&spec("lab1", "c1", json!({"extra": [ok]}))).is_err() || ok.contains("mtu"),
            "{ok} is not for the safe list"
        );
    }
    for bad in [
        "lxc.cgroup2.memory.max = 99999999999",
        "lxc.cgroup2.pids.max = 100000",
        "lxc.cgroup2.cpu.max = max",
        "lxc.cgroup2.memory.swap.max = max",
        "lxc.rootfs.path = /",
        "lxc.idmap = u 0 0 65536",
        "lxc.net.0.veth.pair = x",
        "lxc.include = /etc/shadow",
        "devices.allow = a",
        "lxc.Bad Name = 1",
        "features: nesting=1",
    ] {
        let s = spec("lab1", "c1", json!({"extra": [bad], "unrestricted": true}));
        assert!(
            check_spec(&s).is_err(),
            "{bad} must be refused even unrestricted"
        );
    }
}

#[test]
fn unrestricted_refuses_settings_that_act_on_the_computer_itself() {
    for bad in [
        "lxc.hook.pre-start = /bin/sh -c 'id > /root/pwned'",
        "lxc.hook.start-host = /tmp/x",
        "lxc.log.file = /etc/cron.d/x",
        "lxc.console.logfile = /etc/profile.d/x.sh",
        "lxc.console.path = /dev/tty1",
        "lxc.namespace.keep = user",
        "lxc.namespace.share.net = 1",
        "lxc.cgroup.dir = /",
        "lxc.cgroup.memory.limit_in_bytes = -1",
        "lxc.rootfs.mount = /",
        "lxc.mount.fstab = /etc/fstab",
        "lxc.monitor.unshare = 1",
        "lxc.seccomp.notify.proxy = unix:/run/x.sock",
    ] {
        let err = check_extra_line(bad, true).unwrap_err();
        assert!(err.contains("computer itself"), "{bad}: {err}");
    }
    assert!(check_extra_line("lxc.cgroup2.devices.allow = a", true).is_ok());
    assert!(check_extra_line("lxc.execute.cmd = /bin/true", true).is_ok());
}

#[test]
fn a_mount_entry_may_only_bind_the_playgrounds_own_folder() {
    let w = World::new("mounts");
    let folder = shared_folder(&w.node_dir("lab1", "c1"));
    let f = folder.display();
    let good = format!("lxc.mount.entry = {f} mnt/shared none bind,create=dir 0 0");
    let s = spec("lab1", "c1", json!({"extra": [good], "unrestricted": true}));
    w.engine().apply(&s).unwrap();
    assert!(folder.is_dir(), "the folder is made when a line binds it");
    assert!(w
        .config("lab1", "c1")
        .contains(&format!("lxc.mount.entry = {f} mnt/shared")));
    assert!(
        !shared_folder(&w.node_dir("lab1", "c2")).exists() && {
            w.engine().apply(&spec("lab1", "c2", json!({}))).unwrap();
            !shared_folder(&w.node_dir("lab1", "c2")).exists()
        },
        "and only then"
    );
    for bad in [
        "lxc.mount.entry = /dev/fuse dev/fuse none bind,create=file 0 0".to_string(),
        "lxc.mount.entry = /etc etc none bind 0 0".to_string(),
        format!("lxc.mount.entry = {f}/x mnt/x none bind,create=dir 0 0"),
        format!("lxc.mount.entry = {f}/../../.. mnt/x none bind,create=dir 0 0"),
        format!("lxc.mount.entry = {f} /etc none bind,create=dir 0 0"),
        format!("lxc.mount.entry = {f} mnt/../../x none bind,create=dir 0 0"),
        format!("lxc.mount.entry = {f} mnt/shared"),
        "lxc.mount.entry = tmpfs tmp tmpfs defaults 0 0".to_string(),
        "lxc.mount = /etc/fstab".to_string(),
    ] {
        let s = spec(
            "lab1",
            "c3",
            json!({"extra": [bad.clone()], "unrestricted": true}),
        );
        assert!(w.engine().apply(&s).is_err(), "{bad} must be refused");
    }
    let other = shared_folder(&w.node_dir("lab1", "c1"))
        .display()
        .to_string();
    let s = spec(
        "lab1",
        "c4",
        json!({"extra": [format!("lxc.mount.entry = {other} mnt/s none bind 0 0")], "unrestricted": true}),
    );
    let err = w.engine().apply(&s).unwrap_err();
    assert!(
        err.contains("this playground's folder"),
        "another container's folder is refused: {err}"
    );
}

#[test]
fn every_lxc_command_carries_the_folder_it_must_look_in() {
    let w = World::new("lxc-path");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({}))).unwrap();
    e.power("lab1", "c1", "on").unwrap();
    e.account("lab1", "c1", "ada", "secret-password").unwrap();
    e.exec("lab1", "c1", "echo hi", 5).unwrap();
    e.probe(
        "lab1",
        "c1",
        &[json!({"kind": "process_running", "name": "init"})],
    )
    .unwrap();
    e.provision("lab1", "c1", "true\n", 5).unwrap();
    let doctor = e.doctor(None).unwrap();
    assert_eq!(doctor["lxc_version"], json!("5.0.4"));
    e.wipe("lab1", "c1").unwrap();
    e.finish_stop("lab1", "c1", false);
    e.delete("lab1", "c1").unwrap();
    let folder = w.dir.0.join("lxc").display().to_string();
    let log = w.fake.log.lock().unwrap();
    let calls: Vec<&Vec<String>> = log.iter().filter(|c| c[0].starts_with("lxc-")).collect();
    assert!(calls.len() >= 8, "{log:?}");
    for call in calls {
        assert_eq!(call.get(1).map(String::as_str), Some("-P"), "{call:?}");
        assert_eq!(
            call.get(2).map(String::as_str),
            Some(folder.as_str()),
            "{call:?}"
        );
    }
}

/// An LXC that has a version and no container: what the doctor has to explain.
struct EmptyLxc;

impl Runner for EmptyLxc {
    fn installed(&self, _: &str) -> bool {
        true
    }
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        match (program, without_path(args)) {
            ("lxc-info", ["--version"]) => Ok("5.0.4\n".into()),
            ("lxc-ls", ["-1"]) => Ok("other-thing\n".into()),
            ("lxc-info", _) => {
                Err("Failed to get container: no such container nervi-lab1-c1".into())
            }
            _ => Err("unexpected".into()),
        }
    }
}

#[test]
fn lxc_that_cannot_find_a_container_says_the_folder_and_lxcs_own_words() {
    let dir = Dir::new("no-state");
    let w = World::new("no-state-world");
    let node = w.node_dir("lab1", "c1");
    fs::create_dir_all(&node).unwrap();
    fs::write(
        node.join("node.json"),
        json!({"kind": "ct", "lab": "lab1", "node": "c1"}).to_string(),
    )
    .unwrap();
    let e = Engine {
        runner: &EmptyLxc,
        paths: w.paths(),
        lxc_dir: dir.0.join("lxc"),
        host_arch: "x86_64".into(),
        id_base: 100_000,
        euid: 0,
        shift_owners: false,
    };
    let err = e.power("lab1", "c1", "on").unwrap_err();
    assert!(
        err.contains(&format!(
            "nervi-lab1-c1 is in {}",
            dir.0.join("lxc").display()
        )),
        "{err}"
    );
    assert!(err.contains("no such container"), "{err}");
}

#[test]
fn the_doctor_says_where_lxc_looks_and_what_it_answers() {
    let w = World::new("doctor");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({}))).unwrap();
    let answer = e.doctor(None).unwrap();
    assert_eq!(
        answer["lxc_dir"].as_str(),
        Some(w.dir.0.join("lxc").to_string_lossy().as_ref())
    );
    assert_eq!(answer["exists"], json!(true));
    assert!(answer["writable"].is_boolean());
    assert!(answer["euid"].is_u64());
    assert!(answer["subuid"].is_array() && answer["subgid"].is_array());
    assert_eq!(answer["usernet"]["path"], json!("/etc/lxc/lxc-usernet"));
    assert!(answer["usernet"]["has_line"].is_boolean());
    assert_eq!(answer["lxc_version"], json!("5.0.4"));
    assert!(answer["lxc_ls"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n == "nervi-lab1-c1"));
    assert!(answer.get("node").is_none(), "no node was asked about");

    let one = e.doctor(Some(("lab1", "c1"))).unwrap();
    assert_eq!(one["node"]["container"], json!("nervi-lab1-c1"));
    assert_eq!(
        one["node"]["config"].as_str(),
        Some(
            w.dir
                .0
                .join("lxc/nervi-lab1-c1/config")
                .to_string_lossy()
                .as_ref()
        )
    );
    assert_eq!(one["node"]["config_exists"], json!(true));
    assert_eq!(one["node"]["state"], json!("stopped"));
    assert_eq!(one["node"]["lxc_info"], json!("STOPPED"));
    assert!(one["node"]["lxc_info_error"].is_null());
    assert!(e.doctor(Some(("lab1", "../etc"))).is_err());
    assert!(e.doctor(Some(("lab1", ""))).is_err());
}

#[test]
fn the_doctor_reports_the_real_lxc_error_for_a_node_it_cannot_find() {
    let dir = Dir::new("doctor-broken");
    let w = World::new("doctor-broken-world");
    let e = Engine {
        runner: &EmptyLxc,
        paths: w.paths(),
        lxc_dir: dir.0.join("lxc"),
        host_arch: "x86_64".into(),
        id_base: 100_000,
        euid: 0,
        shift_owners: false,
    };
    let answer = e.doctor(Some(("lab1", "c1"))).unwrap();
    assert_eq!(answer["node"]["config_exists"], json!(false));
    assert!(answer["node"]["state"].is_null());
    assert!(answer["node"]["lxc_info"].is_null());
    assert!(
        answer["node"]["lxc_info_error"]
            .as_str()
            .unwrap()
            .contains("no such container"),
        "{}",
        answer["node"]
    );
    assert_eq!(answer["lxc_ls"], json!(["other-thing"]));
}

#[test]
fn a_setup_script_runs_on_stdin_with_a_time_limit_and_its_tail_is_kept() {
    let w = World::new("provision");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({}))).unwrap();
    assert!(e
        .provision("lab1", "c1", "true\n", 30)
        .unwrap_err()
        .contains("not running"));
    e.power("lab1", "c1", "on").unwrap();
    *w.fake.script_out.lock().unwrap() = Some((false, "line 1\nline 2\n".into()));
    let answer = e.provision("lab1", "c1", "mkdir -p /srv\n", 120).unwrap();
    assert_eq!(answer["ok"], json!(false));
    assert_eq!(answer["out"], json!("line 1\nline 2\n"));
    assert!(answer["seconds"].is_u64());
    let last = w.fake.commands("lxc-attach").pop().unwrap();
    let tail: Vec<&str> = last[last.len() - 4..].iter().map(String::as_str).collect();
    assert_eq!(tail, ["--clear-env", "--", "/bin/sh", "-s"]);
    assert_eq!(
        w.fake.inputs().last().map(String::as_str),
        Some("mkdir -p /srv\n"),
        "the script goes in on standard input"
    );
    assert_eq!(w.fake.limits.lock().unwrap().last(), Some(&120));
    assert_eq!(
        fs::read_to_string(w.node_dir("lab1", "c1").join("setup.log")).unwrap(),
        "line 1\nline 2\n"
    );

    // a large output is cut to its last 64 KB, in the answer and in the log
    let big = format!("{}END", "x".repeat(70 * 1024));
    *w.fake.script_out.lock().unwrap() = Some((true, big));
    let answer = e.provision("lab1", "c1", "true\n", 1).unwrap();
    let out = answer["out"].as_str().unwrap();
    assert_eq!(out.len(), 64 * 1024, "the cap");
    assert!(out.ends_with("END"), "the tail, not the head");
    let log = fs::read_to_string(w.node_dir("lab1", "c1").join("setup.log")).unwrap();
    assert_eq!(log, out);

    for (script, seconds) in [("", 10), ("true\n", 0), ("true\n", 1801)] {
        assert!(
            e.provision("lab1", "c1", script, seconds).is_err(),
            "{script:?} / {seconds}"
        );
    }
    assert!(e.provision("lab1", "nope", "true\n", 10).is_err());
    assert!(e.provision("../x", "c1", "true\n", 10).is_err());
}

#[test]
fn a_hostname_and_the_overlay_options_are_written() {
    let w = World::new("hostname");
    let lower = w.paths().images.join(SHA).join("rootfs-100000");
    let upper = w.node_dir("lab1", "c1").join("upper");
    let s = spec("lab1", "c1", json!({"hostname": "playground-1"}));
    check_spec(&s).unwrap();
    let text = config_text(&s, &lower, &upper, 100_000, "x86_64").unwrap();
    assert!(text.contains("lxc.uts.name = playground-1"), "{text}");
    let path = text.find("lxc.rootfs.path = overlay:").unwrap();
    let options = text
        .find("lxc.rootfs.options = redirect_dir=on")
        .expect("the overlay mount allows redirects");
    assert!(options > path, "the option follows the rootfs line");
    let default = config_text(
        &spec("lab1", "c1", json!({})),
        &lower,
        &upper,
        100_000,
        "x86_64",
    )
    .unwrap();
    assert!(default.contains("lxc.uts.name = nervi-lab1-c1"));
    for bad in ["", "Up", "a_b", "-x", "x-", "a.b", "a b"] {
        assert!(
            check_spec(&spec("l", "c", json!({"hostname": bad}))).is_err(),
            "{bad:?} must be refused"
        );
    }
    let long = "a".repeat(64);
    assert!(check_spec(&spec("l", "c", json!({"hostname": long}))).is_err());
    assert!(check_spec(&spec("l", "c", json!({"hostname": "a"}))).is_ok());
    assert!(check_spec(&spec("l", "c", json!({"hostname": "9-play"}))).is_ok());
    assert!(check_spec(&spec("l", "c", json!({"rootfs": "btrfs"}))).is_err());
}

#[test]
fn a_copy_root_is_its_own_folder_in_the_settings() {
    let w = World::new("copy-config");
    let lower = w.paths().images.join(SHA).join("rootfs");
    let node = w.node_dir("lab1", "c1");
    let s = spec("lab1", "c1", json!({"rootfs": "copy", "privileged": true}));
    let text = config_text(&s, &lower, &node.join("upper"), 100_000, "x86_64").unwrap();
    assert!(text.contains(&format!(
        "lxc.rootfs.path = dir:{}",
        node.join("rootfs").display()
    )));
    assert!(
        !text.contains("lxc.rootfs.options"),
        "a plain folder needs no overlay options"
    );
    let with_disk = w.node_dir("lab1", "c2");
    let s = spec(
        "lab1",
        "c2",
        json!({"rootfs": "copy", "disk_gb": 2, "privileged": true}),
    );
    let text = config_text(&s, &lower, &with_disk.join("disk/upper"), 100_000, "x86_64").unwrap();
    assert!(text.contains(&format!(
        "lxc.rootfs.path = dir:{}",
        with_disk.join("disk/rootfs").display()
    )));
}

#[test]
fn a_copy_root_is_made_from_the_image_and_kept_across_restarts() {
    let w = World::new("copy-apply");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({"rootfs": "copy"})))
        .unwrap();
    let dir = w.node_dir("lab1", "c1");
    let copy = dir.join("rootfs");
    assert!(
        copy.join("etc/hostname").is_file(),
        "the image's files are in the copy"
    );
    assert!(w
        .config("lab1", "c1")
        .contains(&format!("lxc.rootfs.path = dir:{}", copy.display())));
    let cp = w.fake.commands("cp");
    assert_eq!(cp.len(), 2, "the shifted image and the copy: {cp:?}");
    assert_eq!(cp[1][1], "-a");
    assert_eq!(
        cp[1][2],
        format!(
            "{}/.",
            w.paths().images.join(SHA).join("rootfs-100000").display()
        )
    );
    assert!(cp[1][3].ends_with("c1/rootfs/"));
    let chown = w.fake.commands("chown");
    assert_eq!(
        chown.last().unwrap(),
        &vec![
            "chown".to_string(),
            "-R".to_string(),
            "100000:100000".to_string(),
            format!("{}/", copy.display())
        ],
        "an unprivileged container's files belong to its id range"
    );
    let meta: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("node.json")).unwrap()).unwrap();
    assert_eq!(meta["rootfs"], json!("copy"));

    // what is inside survives a power cycle and a settings change
    fs::write(copy.join("made-by-the-user"), "keep me\n").unwrap();
    e.power("lab1", "c1", "on").unwrap();
    e.power("lab1", "c1", "off").unwrap();
    e.apply(&spec("lab1", "c1", json!({"rootfs": "copy", "pids": 300})))
        .unwrap();
    assert_eq!(
        fs::read_to_string(copy.join("made-by-the-user")).unwrap(),
        "keep me\n"
    );
    assert_eq!(w.fake.commands("cp").len(), 2, "copied once only");

    // and the mode cannot be switched on a container that exists
    let err = e
        .apply(&spec("lab1", "c1", json!({"pids": 300})))
        .unwrap_err();
    assert!(err.contains("root filesystem cannot change"), "{err}");
}

#[test]
fn a_copy_root_can_live_inside_the_limited_disk() {
    let w = World::new("copy-disk");
    let e = w.engine();
    e.apply(&spec("lab1", "c2", json!({"rootfs": "copy", "disk_gb": 1})))
        .unwrap();
    let dir = w.node_dir("lab1", "c2");
    assert!(dir.join("disk/rootfs/etc/hostname").is_file());
    assert!(w.config("lab1", "c2").contains(&format!(
        "lxc.rootfs.path = dir:{}",
        dir.join("disk/rootfs").display()
    )));
    // wiping gives back the image's tree
    fs::write(dir.join("disk/rootfs/changed"), "x").unwrap();
    e.wipe("lab1", "c2").unwrap();
    assert!(!dir.join("disk/rootfs/changed").exists());
    assert!(dir.join("disk/rootfs/etc/hostname").is_file());
}

#[test]
fn an_ordinary_account_copies_through_lxc_usernsexec() {
    let w = World::new("copy-userns");
    let e = Engine {
        runner: &w.fake,
        paths: w.paths(),
        lxc_dir: w.dir.0.join("lxc"),
        host_arch: "x86_64".into(),
        id_base: 100_000,
        euid: 1000,
        shift_owners: false,
    };
    e.apply(&spec("lab1", "c1", json!({"rootfs": "copy"})))
        .unwrap();
    let _copy = w.node_dir("lab1", "c1").join("rootfs");
    let call = w
        .fake
        .commands("lxc-usernsexec")
        .into_iter()
        .find(|c| c.iter().any(|a| a == "cp"))
        .unwrap();
    assert_eq!(
        call[..7],
        [
            "lxc-usernsexec".to_string(),
            "-m".to_string(),
            "u:0:100000:65536".to_string(),
            "-m".to_string(),
            "g:0:100000:65536".to_string(),
            "--".to_string(),
            "cp".to_string()
        ]
    );
    assert_eq!(call[7], "-r");
    assert_eq!(call[8], "--preserve=mode,ownership");
    assert_eq!(
        call[9],
        format!(
            "{}/.",
            w.paths().images.join(SHA).join("rootfs-100000").display()
        )
    );
    assert!(call[10].ends_with("c1/rootfs/"));
    assert!(
        w.fake.commands("chown").is_empty(),
        "the map itself gives the files their owners"
    );
    assert!(
        w.fake
            .commands("lxc-usernsexec")
            .iter()
            .any(|c| c.iter().any(|a| a == "mkdir") && c.iter().any(|a| a.ends_with("c1/rootfs"))),
        "the destination was made by the mapped root"
    );
}

#[test]
fn a_missing_usernsexec_is_an_error_not_a_fallback() {
    struct NoUserns(Fake);
    impl Runner for NoUserns {
        fn installed(&self, p: &str) -> bool {
            p != "lxc-usernsexec" && self.0.installed(p)
        }
        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            self.0.run(program, args)
        }
    }
    let w = World::new("copy-no-userns");
    let runner = NoUserns(Fake::default());
    let e = Engine {
        runner: &runner,
        paths: w.paths(),
        lxc_dir: w.dir.0.join("lxc"),
        host_arch: "x86_64".into(),
        id_base: 100_000,
        euid: 1000,
        shift_owners: false,
    };
    let err = e
        .apply(&spec("lab1", "c1", json!({"rootfs": "copy"})))
        .unwrap_err();
    assert!(err.contains("lxc-usernsexec"), "{err}");
    assert!(
        runner.0.commands("cp").len() == 1,
        "only the shifted image was copied"
    );
}

/// An LXC whose `lxc-start` refuses the redirect option while it is in the config.
struct RefusesRedirect {
    fake: Fake,
    config: PathBuf,
}

impl Runner for RefusesRedirect {
    fn installed(&self, p: &str) -> bool {
        self.fake.installed(p)
    }
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        if program == "lxc-start"
            && fs::read_to_string(&self.config).is_ok_and(|t| t.contains(REDIRECT_OPTION))
        {
            let mut entry = vec![program.to_string()];
            entry.extend(args.iter().map(|a| a.to_string()));
            self.fake.log.lock().unwrap().push(entry);
            return Err(
                "mount: wrong fs type, bad option, bad superblock on overlay, unrecognised mount option".into(),
            );
        }
        self.fake.run(program, args)
    }
}

#[test]
fn a_host_that_refuses_redirects_is_tried_again_without_them() {
    let w = World::new("redirect");
    let config = w.dir.0.join("lxc/nervi-lab1-c1/config");
    let runner = RefusesRedirect {
        fake: Fake::default(),
        config: config.clone(),
    };
    let e = Engine {
        runner: &runner,
        paths: w.paths(),
        lxc_dir: w.dir.0.join("lxc"),
        host_arch: "x86_64".into(),
        id_base: 100_000,
        euid: 0,
        shift_owners: false,
    };
    e.apply(&spec("lab1", "c1", json!({}))).unwrap();
    assert!(w.config("lab1", "c1").contains(REDIRECT_OPTION));
    let answer = e.power("lab1", "c1", "on").unwrap();
    assert_eq!(answer["state"], "running");
    assert_eq!(answer["redirect_dir"], json!(false));
    assert_eq!(
        runner.fake.commands("lxc-start").len(),
        2,
        "started once more"
    );
    let text = w.config("lab1", "c1");
    assert!(!text.contains("redirect_dir"), "{text}");
    assert!(
        text.contains("lxc.cgroup2.memory.max = 134217728")
            && text.contains("lxc.cgroup2.pids.max = 4096"),
        "only the redirect line was removed: {text}"
    );
    // a start that works says the option is still there
    e.apply(&spec("lab1", "c2", json!({}))).unwrap();
    let good = Fake::default();
    let e = Engine {
        runner: &good,
        paths: w.paths(),
        lxc_dir: w.dir.0.join("lxc"),
        host_arch: "x86_64".into(),
        id_base: 100_000,
        euid: 0,
        shift_owners: false,
    };
    assert_eq!(
        e.power("lab1", "c2", "on").unwrap()["redirect_dir"],
        json!(true)
    );
}

#[test]
fn a_copy_container_is_packed_from_its_own_tree() {
    let w = World::new("copy-template");
    let e = w.engine();
    e.apply(&spec(
        "lab1",
        "c1",
        json!({"rootfs": "copy", "privileged": true}),
    ))
    .unwrap();
    let copy = w.node_dir("lab1", "c1").join("rootfs");
    fs::write(copy.join("note.txt"), "my work\n").unwrap();
    let store = Store::new(w.paths().images.clone(), vec![]);
    let answer = e
        .save_template("lab1", "c1", &store, &Progress::default())
        .unwrap();
    assert_eq!(answer["kind"], json!("rootfs"));
    let tar = w.fake.commands("tar").pop().unwrap();
    let at = tar.iter().position(|a| a == "-C").unwrap();
    assert_eq!(tar[at + 1], copy.to_string_lossy());
    assert!(w.fake.commands("mount").is_empty(), "no overlay mount");
    let sha = answer["sha256"].as_str().unwrap();
    assert_eq!(
        fs::read_to_string(w.paths().images.join(sha).join("rootfs/note.txt")).unwrap(),
        "my work\n"
    );
}

#[test]
fn a_root_password_goes_in_on_stdin() {
    let w = World::new("root-password");
    let e = w.engine();
    e.apply(&spec("lab1", "c1", json!({}))).unwrap();
    assert!(e
        .root_password("lab1", "c1", "secret-password")
        .unwrap_err()
        .contains("not running"));
    e.power("lab1", "c1", "on").unwrap();
    assert_eq!(
        e.root_password("lab1", "c1", "secret-password").unwrap(),
        json!({"ok": true})
    );
    assert_eq!(
        w.fake.inputs().last().map(String::as_str),
        Some("root:secret-password\n")
    );
    let attach = w.fake.commands("lxc-attach").pop().unwrap();
    assert_eq!(
        &attach[attach.len() - 3..],
        ["--clear-env", "--", "chpasswd"]
    );
    let argv_has_password = w
        .fake
        .log
        .lock()
        .unwrap()
        .iter()
        .any(|c| c[1..].iter().any(|a| a.contains("secret-password")));
    assert!(!argv_has_password, "never on a command line");
    for bad in ["short", "line\nbreak-pw", &"p".repeat(129)] {
        assert!(
            e.root_password("lab1", "c1", bad).is_err(),
            "{bad:?} must be refused"
        );
    }
    assert!(e.root_password("lab1", "nope", "secret-password").is_err());
    assert!(e.root_password("lab1", "../c1", "secret-password").is_err());
}

#[test]
fn an_ordinary_agent_uses_its_own_subuid_range_not_roots() {
    let subuid = "root:200000:65536\nnavy-agent:100000:65536\n";
    assert_eq!(id_base_for(subuid, "root"), 200000);
    assert_eq!(id_base_for(subuid, "navy-agent"), 100000);
    assert_eq!(id_base_for("navy-agent:100000:65536\n", "root"), DEFAULT_ID_BASE);
}

#[test]
fn a_switch_is_one_bridge_with_every_data_port_in_it() {
    let w = World::new("switch");
    let s = spec("lab1", "sw1", json!({"nic_count": 4}));
    w.engine().apply(&s).unwrap();
    w.engine().power("lab1", "sw1", "on").unwrap();
    let answer = w.engine().bridge("lab1", "sw1", &[3, 0, 1, 2, 0], true).unwrap();
    assert_eq!(answer["bridge"], "br0");
    assert_eq!(answer["ports"], json!([0, 1, 2, 3]), "every port once, in order");
    assert_eq!(answer["dhcp"], true);

    let calls = w.fake.commands("lxc-attach");
    let argv = calls.last().expect("the bridge was made in the container");
    assert!(argv.iter().any(|a| a == "nervi-lab1-sw1"), "{argv:?}");
    assert!(argv.iter().any(|a| a == "--"), "{argv:?}");
    let script = argv.last().unwrap();
    assert!(script.contains("ip link add br0 type bridge"), "{script}");
    for port in 0..4 {
        assert!(script.contains(&format!("ip link set eth{port} master br0 up")), "{script}");
    }
    assert!(
        script.contains("stp_state 1 forward_delay 200"),
        "spanning tree blocks a loop instead of flooding it: {script}"
    );
    assert!(
        script.contains("timeout 8 dhclient -1 -d br0"),
        "dhclient stays in the foreground so the timeout ends it: {script}"
    );
    assert!(script.contains("ip -4 addr flush dev eth2"), "a port keeps no address of its own");
    assert!(
        script.contains("pkill -f \"dhclient.* eth2$\""),
        "the image's own DHCP client on a port is stopped: {script}"
    );

    // A second call is harmless: the same bridge and ports, without another address request.
    let again = w.engine().bridge("lab1", "sw1", &[0, 1, 2, 3], false).unwrap();
    assert_eq!(again["dhcp"], false);
    let last = w.fake.commands("lxc-attach").pop().unwrap();
    assert!(
        !last.last().unwrap().contains("dhclient -1 br0"),
        "no second address request"
    );
}

#[test]
fn a_switch_bridge_refuses_a_stopped_container_bad_ports_and_a_stranger() {
    let w = World::new("switch-refuse");
    let s = spec("lab1", "sw1", json!({"nic_count": 4}));
    let engine = w.engine();
    engine.apply(&s).unwrap();
    assert!(engine.bridge("lab1", "sw1", &[0, 1], false).is_err(), "not started yet");
    engine.power("lab1", "sw1", "on").unwrap();
    assert!(engine.bridge("lab1", "sw1", &[], false).is_err());
    assert!(engine.bridge("lab1", "sw1", &[32], false).is_err());
    assert!(engine.bridge("lab1", "nope", &[0], false).is_err());
    assert!(engine.bridge("lab1", "../sw1", &[0], false).is_err());
    assert!(
        engine.bridge("lab1", "sw1", &(0..33).collect::<Vec<_>>(), false).is_err(),
        "at most 32 ports"
    );
}

// Item 238 (2026-11-24): a status question waits 15 s, not 60; a timed-out start or question ends that container's stuck monitor.
#[test]
fn status_questions_wait_less_and_only_the_containers_own_monitor_is_matched() {
    use nervi_agent::ct::{is_monitor_of, limit_for};
    assert_eq!(limit_for("lxc-info").as_secs(), 15);
    assert_eq!(limit_for("lxc-ls").as_secs(), 15);
    assert_eq!(limit_for("lxc-start").as_secs(), 60);
    let line = "[lxc monitor] /home/nervi-agent/.local/share/lxc nervi-l138-n541 ";
    assert!(is_monitor_of(line, "nervi-l138-n541"));
    assert!(!is_monitor_of(line, "nervi-l138-n54"));
    assert!(!is_monitor_of("/usr/bin/lxc-info -P /x -n nervi-l138-n541", "nervi-l138-n541"));
    use nervi_agent::ct::is_scope_of;
    assert!(is_scope_of("lxc-nervi-l138-n541-0.scope", "nervi-l138-n541"));
    assert!(is_scope_of("lxc-nervi-l138-n541-12.scope", "nervi-l138-n541"));
    assert!(!is_scope_of("lxc-nervi-l138-n5410-0.scope", "nervi-l138-n541"));
    assert!(!is_scope_of("lxc-nervi-l138-n541-0.service", "nervi-l138-n541"));
    assert!(!is_scope_of("lxc-nervi-l138-n541-x.scope", "nervi-l138-n541"));
}

#[test]
fn an_unprivileged_agents_overlay_is_mounted_with_userxattr() {
    let text = "lxc.rootfs.path = overlay:/i/rootfs:/l/upper\nlxc.rootfs.options = redirect_dir=on\nlxc.uts.name = a\n";
    let out = nervi_agent::ct::with_userxattr(text).unwrap();
    assert_eq!(out, "lxc.rootfs.path = overlay:/i/rootfs:/l/upper\nlxc.rootfs.options = userxattr\nlxc.uts.name = a\n");
    // a container whose redirect line was taken out earlier gets it too, once
    assert_eq!(nervi_agent::ct::with_userxattr(&out).unwrap(), out);
    assert!(nervi_agent::ct::with_userxattr("lxc.rootfs.path = dir:/l/rootfs\n").is_none(), "a copy has no overlay");
}

