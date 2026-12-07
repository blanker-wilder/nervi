//! Virtual machines without the `libvirt` group (2026-11-26, docs/nervi/AGENT_BOUNDARY.md, stage 2).
//!
//! The right to *manage* the system's libvirt is root in all but name: whoever writes a machine's definition can have QEMU run as
//! user 0, or have libvirt (root) change who owns a file. The agent therefore no longer has it. What it needs is split:
//!
//! * **reading** (states, statistics, interfaces, leases) goes over libvirt's read-only connection, which needs no group;
//! * **everything that changes something** is one typed request to the root helper (`disk_helper.rs`), which builds each command
//!   itself. For a definition it takes the machine's *settings* and writes the XML with the same builder the agent used
//!   (`vm::domain_xml_mgmt`): never XML, never a path. Every path comes from the checked lab and node names under the agent
//!   account's home, and the definition always says `<seclabel type='none' model='dac'/>`: libvirt changes no file's owner and QEMU
//!   runs as its own unprivileged user. So a disk file the agent tampered with reaches only what that user may reach.
//!
//! An agent that is still in the group (not yet migrated, or running as root) talks to libvirt itself, as before.

use crate::net::{cable_bridge, cloud_bridge, port_dev, MAX_CABLE, MAX_PORTS};
use crate::images::is_sha256;
use crate::vm::{domain_xml_mgmt, mac_for, Accel, Paths, Spec, NIC_MODELS, PARKED_BRIDGE};
use crate::workloads::Runner;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const URI: &str = "qemu:///system";
const GROUP: &str = "libvirt";
/// How long one libvirt command of the helper may take.
const LIMIT: Duration = Duration::from_secs(90);

/// The `libvirt` group's id, when the computer has the group.
pub fn libvirt_gid() -> Option<u32> {
    group_id(&std::fs::read_to_string("/etc/group").ok()?, GROUP)
}

fn group_id(groups: &str, name: &str) -> Option<u32> {
    groups.lines().find_map(|line| {
        let mut f = line.split(':');
        (f.next()? == name).then(|| f.nth(1)?.parse().ok())?
    })
}

/// Whether a `/proc/<pid>/status` lists group `gid`.
pub fn status_holds_group(status: &str, gid: u32) -> bool {
    status
        .lines()
        .filter(|l| l.starts_with("Groups:") || l.starts_with("Gid:"))
        .flat_map(|l| l.split_whitespace().skip(1))
        .any(|g| g.parse() == Ok(gid))
}

/// True when this process must go through the helper: an ordinary account that is not in the `libvirt` group, with the helper there.
pub fn brokered() -> bool {
    // SAFETY: only returns a number
    if unsafe { libc::geteuid() } == 0 || !crate::disk_helper::available() {
        return false;
    }
    let Some(gid) = libvirt_gid() else {
        return false;
    };
    !std::fs::read_to_string("/proc/self/status").is_ok_and(|s| status_holds_group(&s, gid))
}

/// What a `virsh` command of the agent becomes without the group.
#[derive(Debug, PartialEq)]
pub enum Route {
    /// asked over the read-only connection
    Read,
    /// a request to the helper
    Ask(Value),
}

/// `nervi-<lab>-<node>`: the only names a request may carry.
fn parts(domain: &str) -> Result<(String, String), String> {
    domain
        .strip_prefix("nervi-")
        .and_then(|rest| rest.split_once('-'))
        .filter(|(lab, node)| plain_name(lab) && plain_name(node))
        .map(|(lab, node)| (lab.to_string(), node.to_string()))
        .ok_or_else(|| format!("{domain} is not a machine of Nervi's"))
}

fn plain_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 24 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn after<'a>(args: &[&'a str], flag: &str) -> Option<&'a str> {
    args.iter().position(|a| *a == flag).and_then(|i| args.get(i + 1)).copied()
}

/// The port whose interface (by MAC or by its name on the computer) a command is about.
fn port_of(lab: &str, node: &str, mac_or_dev: &str) -> Result<u32, String> {
    (0..MAX_PORTS)
        .find(|p| mac_for(lab, node, *p).eq_ignore_ascii_case(mac_or_dev) || port_dev(lab, node, *p) == mac_or_dev)
        .ok_or_else(|| format!("{mac_or_dev} is not a port of {node}"))
}

/// The agent's own `virsh` arguments (without the connection) turned into a read or a typed request.
pub fn route(args: &[&str]) -> Result<Route, String> {
    let verb = args.first().copied().unwrap_or("");
    let domain = || args.get(1).copied().ok_or_else(|| "the machine is missing".to_string());
    let target = || -> Result<(String, String), String> { parts(domain()?) };
    Ok(match verb {
        "list" | "domstate" | "domuuid" | "domiflist" | "domstats" => Route::Read,
        "domifaddr" if after(args, "--source") != Some("agent") => Route::Read,
        "domifaddr" => {
            let (lab, node) = target()?;
            Route::Ask(json!({"op": "guest_addresses", "lab": lab, "node": node}))
        }
        "domcapabilities" => Route::Ask(json!({
            "op": "capabilities", "virttype": after(args, "--virttype"), "arch": after(args, "--arch"),
            "machine": after(args, "--machine")
        })),
        "start" | "shutdown" | "destroy" | "reboot" | "managedsave" => {
            let (lab, node) = target()?;
            Route::Ask(json!({"op": "power", "lab": lab, "node": node, "verb": verb}))
        }
        "undefine" => {
            // the name is the argument that is not a switch
            let name = args[1..].iter().find(|a| !a.starts_with("--")).ok_or("the machine is missing")?;
            let (lab, node) = parts(name)?;
            Route::Ask(json!({"op": "undefine", "lab": lab, "node": node}))
        }
        "attach-interface" => {
            let (lab, node) = target()?;
            let bridge = args.get(3).copied().ok_or("the bridge is missing")?;
            let port = port_of(&lab, &node, after(args, "--mac").ok_or("the MAC is missing")?)?;
            Route::Ask(json!({"op": "attach_port", "lab": lab, "node": node, "port": port, "bridge": bridge,
                              "model": after(args, "--model")}))
        }
        "detach-interface" => {
            let (lab, node) = target()?;
            let port = port_of(&lab, &node, after(args, "--mac").ok_or("the MAC is missing")?)?;
            Route::Ask(json!({"op": "detach_port", "lab": lab, "node": node, "port": port}))
        }
        "domif-setlink" => {
            let (lab, node) = target()?;
            let port = port_of(&lab, &node, args.get(2).copied().ok_or("the port is missing")?)?;
            Route::Ask(json!({"op": "link", "lab": lab, "node": node, "port": port,
                              "up": args.get(3).copied() == Some("up")}))
        }
        other => return Err(format!("the agent may not ask libvirt to {other}")),
    })
}

/// The one way the agent runs `virsh` against the system's libvirt. `args` carry no connection.
pub fn virsh(runner: &dyn Runner, args: &[&str]) -> Result<String, String> {
    if !brokered() {
        let mut full = vec!["-c", URI];
        full.extend_from_slice(args);
        return runner.run("virsh", &full);
    }
    match route(args)? {
        Route::Read => {
            let mut full = vec!["-r", "-c", URI];
            full.extend_from_slice(args);
            runner.run("virsh", &full)
        }
        Route::Ask(request) => crate::disk_helper::vm(request),
    }
}

// ---- the helper's side (root)

/// Where the agent account keeps things: the helper works these out itself and takes no path from a request.
pub fn agent_paths(home: &Path) -> Paths {
    Paths {
        labs: home.join("nervi/labs"),
        images: home.join("nervi/images"),
        run: home.join(".local/state/nervi/run"),
    }
}

/// Words in an extra QEMU argument that name something on the computer. The site's own check allows only a few flags and plain values;
/// this one does not trust that the site or the agent made it.
const FILE_KEYS: [&str; 14] = [
    "file", "filename", "romfile", "path", "dir", "kernel", "initrd", "dtb", "bios", "chardev", "memdev", "drive", "host", "sysfsdev",
];
const HOST_DEVICES: [&str; 7] = ["vfio", "pci-assign", "loader", "ivshmem", "usb-host", "scsi-generic", "vhost-"];

pub fn extra_args_reach_nothing(args: &[String]) -> Result<(), String> {
    crate::vm::check_extra_args(args)?;
    for pair in args.chunks(2) {
        let (flag, value) = (pair[0].as_str(), pair[1].to_ascii_lowercase());
        // identity strings are free text
        if flag == "-smbios" {
            continue;
        }
        // only a `key=value` sets something (`-cpu host` is a processor, `host=…` names a device of the computer)
        for (key, _) in value.split(',').filter_map(|word| word.split_once('=')) {
            // `-global driver.property=value`: the property is what counts, with or without the "experimental" x- in front
            let key = key.rsplit('.').next().unwrap_or(key).trim_start_matches("x-");
            if FILE_KEYS.contains(&key) {
                return Err(format!("an extra argument may not set {key}="));
            }
        }
        if flag == "-device" && HOST_DEVICES.iter().any(|d| value.starts_with(d) || value.starts_with(&format!("driver={d}"))) {
            return Err("an extra argument may not give the machine something of the computer's".into());
        }
    }
    Ok(())
}

/// The definition for a `define` request. Public so the rules can be tested without libvirt.
pub fn definition(request: &Value, paths: &Paths, host_arch: &str) -> Result<(String, String), String> {
    let spec: Spec = serde_json::from_value(request["spec"].clone()).map_err(|e| format!("the machine's settings: {e}"))?;
    crate::vm::check_spec(&spec, host_arch)?;
    if !plain_name(&spec.lab) || !plain_name(&spec.node) {
        return Err("a lab or node name is not allowed".into());
    }
    extra_args_reach_nothing(&spec.profile.extra_args)?;
    let accel = match request["accel"].as_str() {
        Some("kvm") => Accel::Kvm,
        Some("slow") => Accel::Tcg,
        _ => return Err("the emulation is kvm or slow".into()),
    };
    // an installer's disc: only a master of the image store, named by its sha256
    let cdrom = match request["cdrom"].as_str() {
        None => None,
        Some(sha) if is_sha256(sha) => Some(paths.images.join(format!("{sha}.iso"))),
        Some(_) => return Err("the installer is named by its sha256".into()),
    };
    let mgmt = match &request["mgmt"] {
        Value::Null => None,
        nic => {
            let nic: crate::mgmtnet::Nic = serde_json::from_value(nic.clone()).map_err(|e| format!("the management card: {e}"))?;
            if nic.bridge != crate::mgmtnet::bridge_name(&spec.lab) || nic.port > spec.profile.nic_count || nic.port >= MAX_PORTS {
                return Err("the management card is not this lab's".into());
            }
            Some(nic)
        }
    };
    // the run folder gets the sockets libvirt makes: it must be a real folder at every step
    real_folders(&paths.run, &spec.lab)?;
    let xml = domain_xml_mgmt(&spec, paths, accel, cdrom.as_deref(), mgmt.as_ref());
    Ok((crate::vm::domain_name(&spec.lab, &spec.node), xml))
}

fn real_folders(root: &Path, child: &str) -> Result<(), String> {
    for folder in [root.to_path_buf(), root.join(child)] {
        if std::fs::symlink_metadata(&folder).is_ok_and(|m| !m.is_dir()) {
            return Err(format!("{} is not a plain folder", folder.display()));
        }
    }
    Ok(())
}

/// A lab bridge: a cable's, the lab cloud's, the management network's, or the parked one. Never one of the computer's own.
fn lab_bridge(lab: &str, bridge: &str) -> bool {
    bridge == PARKED_BRIDGE
        || bridge == cloud_bridge(lab)
        || bridge == crate::mgmtnet::bridge_name(lab)
        || (1..=MAX_CABLE).any(|n| bridge == cable_bridge(lab, n))
}

/// The `virsh` arguments for a request other than `define`, built from checked fields only.
pub fn command(request: &Value) -> Result<Vec<String>, String> {
    let text = |key: &str| request[key].as_str().unwrap_or("");
    let words = |list: &[&str]| list.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    let op = text("op");
    if op == "capabilities" {
        let (virttype, arch, machine) = (text("virttype"), text("arch"), text("machine"));
        if !["kvm", "qemu"].contains(&virttype) || !["x86_64", "aarch64"].contains(&arch) || !["pc", "q35", "virt"].contains(&machine) {
            return Err("that is not a kind of machine".into());
        }
        return Ok(words(&["domcapabilities", "--virttype", virttype, "--arch", arch, "--machine", machine]));
    }
    let (lab, node) = (text("lab"), text("node"));
    if !plain_name(lab) || !plain_name(node) {
        return Err("a lab or node name is not allowed".into());
    }
    let name = crate::vm::domain_name(lab, node);
    let port = || -> Result<u32, String> {
        request["port"].as_u64().filter(|p| *p < u64::from(MAX_PORTS)).map(|p| p as u32).ok_or_else(|| "that is not a port".into())
    };
    Ok(match op {
        "power" => {
            let verb = text("verb");
            if !["start", "shutdown", "destroy", "reboot", "managedsave"].contains(&verb) {
                return Err("that is not a power action".into());
            }
            words(&[verb, &name])
        }
        "undefine" => words(&["undefine", "--nvram", &name]),
        "guest_addresses" => words(&["domifaddr", &name, "--source", "agent"]),
        "attach_port" => {
            let port = port()?;
            let bridge = text("bridge");
            if !lab_bridge(lab, bridge) {
                return Err(format!("{bridge} is not a bridge of lab {lab}"));
            }
            let model = text("model");
            if !NIC_MODELS.iter().any(|(_, v)| *v == model) {
                return Err("that is not a network card Nervi knows".into());
            }
            words(&["attach-interface", &name, "bridge", bridge, "--target", &port_dev(lab, node, port),
                    "--mac", &mac_for(lab, node, port), "--model", model, "--live"])
        }
        "detach_port" => words(&["detach-interface", &name, "bridge", "--mac", &mac_for(lab, node, port()?), "--live"]),
        "link" => {
            let up = request["up"].as_bool().ok_or("up or down is missing")?;
            words(&["domif-setlink", &name, &port_dev(lab, node, port()?), if up { "up" } else { "down" }])
        }
        _ => return Err("that is not something the helper does with machines".into()),
    })
}

/// Runs `virsh` as the helper, with a clean environment and a time limit. `Ok` is what it printed.
fn helper_virsh(args: &[String]) -> Result<String, String> {
    let program = crate::doctor::locate("virsh").unwrap_or_else(|| PathBuf::from("virsh"));
    let child = Command::new(program)
        .args(["-c", URI])
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("virsh could not start: {e}"))?;
    let done = crate::disk_helper::finish(child, LIMIT, 1 << 20).map_err(|e| e.to_string())?;
    match done.status {
        Some(status) if status.success() => Ok(done.out),
        Some(_) => Err(done.err.trim().to_string()),
        None => Err(format!("libvirt did not answer in {} s", LIMIT.as_secs())),
    }
}

/// The helper's answer to one `vm` request from the agent account whose home is `home`.
pub fn serve(request: &Value, home: &Path) -> Value {
    let paths = agent_paths(home);
    let done = if request["op"] == "define" {
        define(request, &paths)
    } else if request["op"] == "prepare" {
        prepare_guest(request, &paths)
    } else {
        command(request).and_then(|args| {
            // `define` checked the run folder once; a `start` is often much later, and the agent owns that folder in between. A link
            // swapped in since would make libvirt (root) create or replace this lab's console sockets wherever it points (I-271):
            // checked again, right before the one moment libvirt actually creates them, not just at define time.
            if request["op"] == "power" && request["verb"] == "start" {
                real_folders(&paths.run, text_field(request, "lab"))?;
            }
            helper_virsh(&args)
        })
    };
    match done {
        Ok(out) => json!({"ok": true, "out": out}),
        Err(e) => json!({"ok": false, "error": e}),
    }
}

fn text_field<'a>(request: &'a Value, key: &str) -> &'a str {
    request[key].as_str().unwrap_or("")
}

/// Defines the machine from a file in the helper's own folder (nothing else can write it). Answers with the XML it used.
fn define(request: &Value, paths: &Paths) -> Result<String, String> {
    let (name, xml) = definition(request, paths, &crate::vm::host_arch())?;
    // a machine that exists keeps its identity, or libvirt refuses the new definition
    let xml = match helper_virsh(&["domuuid".into(), name.clone()]).ok().map(|u| u.trim().to_string()) {
        Some(uuid) if crate::vm::is_uuid(&uuid) => crate::vm::with_uuid(&xml, &uuid),
        _ => xml,
    };
    let file = PathBuf::from(format!("/run/nervi/{name}.xml"));
    let _ = std::fs::remove_file(&file);
    std::fs::write(&file, &xml).map_err(|e| format!("the definition could not be written: {e}"))?;
    let done = helper_virsh(&["define".into(), file.to_string_lossy().into_owned()]);
    let _ = std::fs::remove_file(&file);
    done.map(|_| xml)
}


// ---- installing the guest agent into a VM's own disk (Show path from a VM) ----

/// The unit that runs the guest agent in a VM: no config file, no token, no enrolment — the virtio channel is the identity.
const GUEST_UNIT: &str = "\
[Unit]
Description=Nervi guest agent (guest channel)
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/nervi-guest run
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
";
const PREPARE_LIMIT: Duration = Duration::from_secs(180);

/// Writes the guest agent and its unit into a stopped VM's overlay. The overlay is the node's own qcow2, so the shared image master is
/// never touched; a wipe makes a new overlay and the next start prepares that one.
fn prepare_guest(request: &Value, paths: &Paths) -> Result<String, String> {
    let (lab, node) = (text_field(request, "lab"), text_field(request, "node"));
    if !plain_name(lab) || !plain_name(node) {
        return Err("that is not a machine of Nervi's".into());
    }
    let dir = paths.node_dir(lab, node);
    if !dir.is_dir() {
        return Err("that machine does not exist".into());
    }
    let disk = dir.join("disk.qcow2");
    not_a_link(&disk)?;
    if !disk.is_file() {
        return Err("that machine has no disk".into());
    }
    let name = crate::vm::domain_name(lab, node);
    if helper_virsh(&["domstate".into(), name]).is_ok_and(|state| state.contains("running")) {
        return Err("stop the machine before installing the guest agent".into());
    }
    let guest = dir.join("guest.bin");
    not_a_link(&guest)?;
    if !guest.is_file() {
        return Err("the guest agent was not sent".into());
    }
    let wanted = text_field(request, "guest_sha256");
    let actual = sha256_file(&guest)?;
    if wanted.is_empty() || wanted != actual {
        return Err("the guest agent does not match its sha256".into());
    }

    let nbd = free_nbd().ok_or_else(|| {
        "the nbd kernel module is not loaded (run: modprobe nbd max_part=16, once)".to_string()
    })?;
    let _ = run_tool("qemu-nbd", &["-d", &nbd]);
    run_tool("qemu-nbd", &["-c", &nbd, "-f", "qcow2", &disk.to_string_lossy()])?;
    let result = (|| {
        let part = root_partition(&nbd)?;
        let mount = PathBuf::from(format!("/run/nervi/prepare-{}", std::process::id()));
        let _ = fs::remove_dir_all(&mount);
        fs::create_dir_all(&mount).map_err(|e| format!("could not make the mount point: {e}"))?;
        run_tool("mount", &["-o", "nosuid,nodev", &part, &mount.to_string_lossy()])?;
        let installed = install_files(&mount, &guest);
        let _ = run_tool("umount", &[&mount.to_string_lossy()]);
        let _ = fs::remove_dir_all(&mount);
        installed
    })();
    let _ = run_tool("qemu-nbd", &["-d", &nbd]);
    result.map(|_| format!("guest agent installed into {node}"))
}

fn install_files(root: &Path, guest: &Path) -> Result<(), String> {
    if !root.join("usr/lib/systemd/systemd").exists() && !root.join("lib/systemd/systemd").exists() {
        return Err("this image does not use systemd; the guest agent is not installed".into());
    }
    let bin = root.join("usr/local/bin");
    fs::create_dir_all(&bin).map_err(|e| format!("could not make /usr/local/bin: {e}"))?;
    fs::copy(guest, bin.join("nervi-guest")).map_err(|e| format!("could not write nervi-guest: {e}"))?;
    fs::set_permissions(bin.join("nervi-guest"), fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("could not set nervi-guest's mode: {e}"))?;

    let units = root.join("etc/systemd/system");
    fs::create_dir_all(&units).map_err(|e| format!("could not make /etc/systemd/system: {e}"))?;
    fs::write(units.join("nervi-guest.service"), GUEST_UNIT)
        .map_err(|e| format!("could not write nervi-guest.service: {e}"))?;
    let wants = units.join("multi-user.target.wants");
    fs::create_dir_all(&wants).map_err(|e| format!("could not make multi-user.target.wants: {e}"))?;
    let link = wants.join("nervi-guest.service");
    let _ = fs::remove_file(&link);
    std::os::unix::fs::symlink("/etc/systemd/system/nervi-guest.service", &link)
        .map_err(|e| format!("could not enable nervi-guest.service: {e}"))?;
    Ok(())
}

fn not_a_link(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|_| format!("{} is missing", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} is a link", path.display()));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("could not read the guest agent: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("could not read the guest agent: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn free_nbd() -> Option<String> {
    (0..16).map(|i| format!("/dev/nbd{i}")).find(|path| Path::new(path).exists())
}

/// The largest ext4, xfs or btrfs partition is the root; a disk with no partition table is mounted whole. LVM is refused in words.
fn root_partition(nbd: &str) -> Result<String, String> {
    // qemu-nbd returns before the kernel has finished reading the partition table: ask again for a moment.
    for attempt in 0..12 {
        let listing = run_tool("lsblk", &["-b", "-ln", "-o", "NAME,FSTYPE,SIZE", nbd])?;
        let mut found: Vec<(u64, String)> = listing
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                let name = words.next()?;
                let fstype = words.next()?;
                let size: u64 = words.next()?.parse().ok()?;
                matches!(fstype, "ext4" | "xfs" | "btrfs").then(|| (size, format!("/dev/{name}")))
            })
            .collect();
        found.sort_by_key(|(size, _)| std::cmp::Reverse(*size));
        if let Some((_, part)) = found.into_iter().next() {
            return Ok(part);
        }
        let whole = run_tool("lsblk", &["-ln", "-o", "FSTYPE", nbd])?;
        if matches!(whole.trim(), "ext4" | "xfs" | "btrfs") {
            return Ok(nbd.to_string());
        }
        if attempt == 0 {
            let _ = run_tool("udevadm", &["settle"]);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err("no Linux root partition was found (LVM and unusual layouts are not supported yet)".into())
}

fn run_tool(program: &str, args: &[&str]) -> Result<String, String> {
    let child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program} could not start: {e}"))?;
    let done = crate::disk_helper::finish(child, PREPARE_LIMIT, 1 << 20).map_err(|e| e.to_string())?;
    if done.status.is_some_and(|status| status.success()) {
        Ok(done.out)
    } else {
        Err(format!("{program}: {}", done.err.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> Paths {
        agent_paths(Path::new("/home/nervi-agent"))
    }

    fn request(profile: Value) -> Value {
        let mut p = json!({"ram_mb": 512, "vcpus": 1, "nic_count": 2});
        for (k, v) in profile.as_object().unwrap() {
            p[k] = v.clone();
        }
        json!({"op": "define", "accel": "kvm", "spec": {"lab": "l1", "node": "n2", "image": "a".repeat(64), "profile": p}})
    }

    fn build(r: &Value) -> Result<(String, String), String> {
        definition(r, &paths(), "x86_64")
    }

    #[test]
    fn the_helper_writes_the_definition_with_paths_of_its_own_and_libvirt_changes_no_owner() {
        let mut r = request(json!({}));
        // whatever else a request carries is not looked at
        r["xml"] = json!("<domain><seclabel type='static' model='dac'><label>0:0</label></seclabel></domain>");
        r["disk"] = json!("/etc/shadow");
        let (name, xml) = build(&r).unwrap();
        assert_eq!(name, "nervi-l1-n2");
        assert!(xml.contains("<source file='/home/nervi-agent/nervi/labs/l1/n2/disk.qcow2'/>"));
        assert_eq!(xml.matches("<seclabel").count(), 1);
        assert!(xml.contains("<seclabel type='none' model='dac'/>"));
        assert!(!xml.contains("<emulator") && !xml.contains("0:0") && !xml.contains("shadow") && !xml.contains("<hostdev"));
    }

    #[test]
    fn settings_that_would_reach_the_computer_are_refused() {
        for args in [
            json!(["-device", "loader,file=vmlinuz"]),
            json!(["-device", "vfio-pci,host=01:00.0"]),
            json!(["-device", "virtio-net-pci,romfile=x"]),
            json!(["-device", "driver=vfio-pci"]),
            json!(["-machine", "kernel=vmlinuz"]),
            json!(["-global", "driver.x-file=y"]),
            json!(["-drive", "x"]),
            json!(["-device", "x,path=y"]),
        ] {
            let r = request(json!({"extra_args": args}));
            assert!(build(&r).is_err(), "{args}");
        }
        let fine = request(json!({"extra_args": ["-smbios", "type=1,product=VM-VEX", "-cpu", "host,+vmx", "-device", "virtio-rng-pci"]}));
        assert!(build(&fine).is_ok());
        for bad in [
            json!({"machine_type": "pc'/><emulator>/bin/sh</emulator>"}),
            json!({"cpu_model": "x</model><y>"}),
            json!({"firmware": "/etc/passwd"}),
        ] {
            assert!(build(&request(bad.clone())).is_err(), "{bad}");
        }
        let mut r = request(json!({}));
        r["spec"]["lab"] = json!("l1/../..");
        assert!(build(&r).is_err());
        let mut r = request(json!({}));
        r["cdrom"] = json!("/etc/shadow");
        assert!(build(&r).is_err());
        let mut r = request(json!({}));
        r["mgmt"] = json!({"port": 0, "bridge": "br0", "address": "10.0.0.1", "host": "10.0.0.254"});
        assert!(build(&r).is_err());
    }

    #[test]
    fn the_catalogs_own_extra_arguments_are_accepted() {
        // every distinct set the site's models carried on 2026-11-26
        for line in [
            "-smbios type=0,vendor=Bochs,version=Bochs -smbios type=3,manufacturer=Bochs -smbios type=1,manufacturer=Bochs,product=Bochs,serial=chassis_no=0:slot=0:type=1:assembly_id=0x0D20:platform=251:master=0:channelized=no -cpu qemu64",
            "-smbios type=0,vendor=Bochs,version=Bochs -smbios type=3,manufacturer=Bochs -smbios type=1,manufacturer=Bochs,product=Bochs,serial=chassis_no=0:slot=0:type=1:assembly_id=0x0DA9:platform=272:master=0:channelized=no -cpu qemu64",
            "-smbios type=0,vendor=Bochs,version=Bochs -smbios type=3,manufacturer=Bochs -smbios type=1,manufacturer=Bochs,product=Bochs,serial=chassis_no=0:slot=0:type=1:assembly_id=0x0D20:platform=251:master=0:channelized=no -cpu IvyBridge,ibpb=on,md-clear=on,spec-ctrl=on,ssbd=on,vmx=on",
            "-smbios type=1,product=VM-VMX,family=lab -cpu IvyBridge,ibpb=on,md-clear=on,spec-ctrl=on,ssbd=on,vmx=on",
            "-smbios type=1,product=VM-VEX",
        ] {
            let args: Vec<&str> = line.split_whitespace().collect();
            build(&request(json!({"extra_args": args}))).unwrap_or_else(|e| panic!("{line}: {e}"));
        }
    }

    #[test]
    fn a_port_goes_on_the_labs_own_bridges_only() {
        let ask = |bridge: &str| command(&json!({"op": "attach_port", "lab": "l1", "node": "n2", "port": 0, "bridge": bridge, "model": "virtio"}));
        assert!(ask(PARKED_BRIDGE).is_ok() && ask(&cable_bridge("l1", 3)).is_ok() && ask(&cloud_bridge("l1")).is_ok());
        for foreign in ["br0", "virbr0", "docker0", "lxcbr0", "eth0", &cloud_bridge("l2"), ""] {
            assert!(ask(foreign).is_err(), "{foreign}");
        }
    }

    #[test]
    fn starting_a_machine_rechecks_the_run_folder_right_then_not_only_at_define() {
        // `define` checked the run folder once; between then and a `start`, much later, the agent owns that folder (I-271). A plain
        // file standing in for a link the agent swapped in after `define` must still be caught, right before libvirt would use it.
        let home = std::env::temp_dir().join(format!("nervi-vmbroker-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let run = home.join(".local/state/nervi/run");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(run.join("l1"), "not a folder").unwrap();
        let answer = serve(&json!({"op": "power", "verb": "start", "lab": "l1", "node": "n2"}), &home);
        assert_eq!(answer["ok"], json!(false));
        assert!(answer["error"].as_str().unwrap().contains("not a plain folder"), "{answer}");
        // the same request for a verb that does not create new sockets is not held to the same check (the folder being a plain file
        // does not matter to it), and reaches virsh, which is not installed in this test's PATH, so it fails there instead
        let answer = serve(&json!({"op": "power", "verb": "shutdown", "lab": "l1", "node": "n2"}), &home);
        assert!(!answer["error"].as_str().unwrap().contains("not a plain folder"), "{answer}");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn only_nervis_machines_and_known_actions() {
        for bad in [
            json!({"op": "power", "lab": "l1", "node": "n2", "verb": "dumpxml"}),
            json!({"op": "power", "lab": "--connect=x", "node": "n2", "verb": "start"}),
            json!({"op": "edit", "lab": "l1", "node": "n2"}),
            json!({"op": "capabilities", "virttype": "kvm", "arch": "x86_64", "machine": "pc;x"}),
        ] {
            assert!(command(&bad).is_err(), "{bad}");
        }
        assert!(route(&["destroy", "someones-vm"]).is_err());
        for verb in ["define", "create", "edit", "attach-device", "qemu-monitor-command", "migrate", "domblkcopy"] {
            assert!(route(&[verb, "nervi-l1-n2"]).is_err(), "{verb}");
        }
    }

    #[test]
    fn the_agents_own_commands_become_reads_or_requests_the_helper_rebuilds_the_same() {
        for read in [&["list", "--all"][..], &["domstate", "x"], &["domifaddr", "x", "--source", "arp"], &["domstats", "--raw"]] {
            assert_eq!(route(read).unwrap(), Route::Read);
        }
        let (dev, mac) = (port_dev("l1", "n2", 3), mac_for("l1", "n2", 3));
        let bridge = cable_bridge("l1", 1);
        for original in [
            vec!["start", "nervi-l1-n2"],
            vec!["destroy", "nervi-l1-n2"],
            vec!["domif-setlink", "nervi-l1-n2", &dev, "down"],
            vec!["attach-interface", "nervi-l1-n2", "bridge", &bridge, "--target", &dev, "--mac", &mac, "--model", "virtio", "--live"],
            vec!["detach-interface", "nervi-l1-n2", "bridge", "--mac", &mac, "--live"],
            vec!["domcapabilities", "--virttype", "kvm", "--arch", "x86_64", "--machine", "q35"],
        ] {
            let Route::Ask(request) = route(&original).unwrap() else {
                panic!("{original:?} changes something");
            };
            assert_eq!(command(&request).unwrap(), original);
        }
    }

    #[test]
    fn the_group_is_read_from_the_process() {
        assert_eq!(group_id("kvm:x:993:\nlibvirt:x:106:nervi-agent\n", "libvirt"), Some(106));
        assert!(status_holds_group("Gid:\t989\t989\nGroups:\t106 989 993 \n", 106));
        assert!(!status_holds_group("Gid:\t989\t989\nGroups:\t989 993 \n", 106));
    }

    /// Every path under `dir`, relative, files and links alike.
    fn tree(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(next) = stack.pop() {
            for entry in std::fs::read_dir(&next).unwrap().flatten() {
                let path = entry.path();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                if meta.is_dir() {
                    stack.push(path);
                } else {
                    found.push(
                        path.strip_prefix(dir)
                            .unwrap()
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        found.sort();
        found
    }

    #[test]
    fn the_guest_and_its_unit_are_the_only_files_written() {
        let base = std::env::temp_dir().join(format!("nervi-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("usr/lib/systemd")).unwrap();
        std::fs::write(root.join("usr/lib/systemd/systemd"), b"x").unwrap();
        let binary = base.join("nervi-guest");
        std::fs::write(&binary, b"#!/bin/sh\necho nervi-guest\n").unwrap();

        install_files(&root, &binary).unwrap();

        assert_eq!(
            tree(&root),
            vec![
                "etc/systemd/system/multi-user.target.wants/nervi-guest.service".to_string(),
                "etc/systemd/system/nervi-guest.service".to_string(),
                "usr/lib/systemd/systemd".to_string(),
                "usr/local/bin/nervi-guest".to_string(),
            ],
            "only the program and its unit: no enrolment script, no second unit"
        );
        let installed = std::fs::read(root.join("usr/local/bin/nervi-guest")).unwrap();
        assert_eq!(installed, b"#!/bin/sh\necho nervi-guest\n");
        assert_eq!(
            std::fs::metadata(root.join("usr/local/bin/nervi-guest"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let unit = std::fs::read_to_string(root.join("etc/systemd/system/nervi-guest.service")).unwrap();
        assert!(unit.contains("ExecStart=/usr/local/bin/nervi-guest run"), "{unit}");
        assert!(!unit.contains("enroll") && !unit.contains("NERVI_GUEST_CONFIG"), "{unit}");
        assert_eq!(
            std::fs::read_link(root.join("etc/systemd/system/multi-user.target.wants/nervi-guest.service"))
                .unwrap(),
            Path::new("/etc/systemd/system/nervi-guest.service"),
            "the unit is enabled at boot"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_image_without_systemd_gets_no_guest() {
        let base = std::env::temp_dir().join(format!("nervi-install-nosd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let binary = base.join("nervi-guest");
        std::fs::write(&binary, b"x").unwrap();
        let err = install_files(&base, &binary).unwrap_err();
        assert!(err.contains("systemd"), "{err}");
        assert!(!base.join("usr/local/bin/nervi-guest").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}
