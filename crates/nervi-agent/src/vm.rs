//! The virtual-machine engine (PROMPT §4.4). One node is one libvirt domain `nervi-<lab>-<node>` whose disk is a qcow2 overlay on a master image
//! (`qemu-img create -b`: a few KB, made in milliseconds, the master is never written). The node's files live in
//! `/var/lib/nervi/labs/<lab>/<node>/` (`NERVI_LABS_DIR` changes it); a `node.json` there marks it as Nervi's, so garbage collection never
//! touches a domain somebody else made. Every program gets an argument list; every name is checked; the domain XML is built with escaping.
//!
//! A host without `/dev/kvm` still runs VMs, by QEMU's slow software emulation (the owner's temporary testing allowance, PROMPT §10.1 item 16):
//! domain type `qemu`, a plain CPU model, and `emulation: "slow"` in every answer so the pages can say so. It never emulates another
//! architecture: an x86 model on an aarch64 host is refused.

use crate::images::is_sha256;
use nervi_proto::rpc::b64_decode;
use crate::workloads::{both_outputs, capture_program, run_program, run_program_input, Runner};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const DEFAULT_LABS_DIR: &str = "/var/lib/nervi/labs";
pub const DEFAULT_RUN_DIR: &str = "/run/nervi";
/// A name of a lab or a node: lower-case letters, digits and dashes.
const NAME_MAX: usize = 24;
/// The bridge that holds the ports of a machine until a cable is plugged in (their link is down).
pub const PARKED_BRIDGE: &str = "nvparked";
/// After an ACPI shutdown request, how long the guest has before it is switched off.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
const COMMAND_LIMIT: Duration = Duration::from_secs(60);
const MAX_EXTRA_ARGS: usize = 20;

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// What kind of node a folder holds: "vm" or "ct" (a container, `ct.rs`), or None when the folder is not Nervi's. Folders made before containers
/// existed have no kind and are VMs; a build in progress says what it builds in its `.building` marker.
pub fn node_kind(dir: &Path) -> Option<String> {
    if let Ok(text) = fs::read_to_string(dir.join("node.json")) {
        let kind = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v["kind"].as_str().map(str::to_string));
        return Some(kind.unwrap_or_else(|| "vm".into()));
    }
    let building = fs::read_to_string(dir.join(".building")).ok()?;
    Some(if building.trim() == "ct" { "ct" } else { "vm" }.to_string())
}

pub fn is_vm_node(dir: &Path) -> bool {
    node_kind(dir).as_deref() == Some("vm")
}

/// The size a qcow2 disk presents to its machine (what the machine can fill), read from the file's header: 8 bytes, big-endian, at offset 24.
/// 0 when the file is not a readable qcow2.
pub fn qcow2_virtual_size(path: &Path) -> u64 {
    use std::io::Read;
    let mut header = [0u8; 32];
    match fs::File::open(path).and_then(|mut f| f.read_exact(&mut header)) {
        Ok(()) if &header[..4] == b"QFI\xfb" => {
            u64::from_be_bytes(header[24..32].try_into().unwrap_or([0; 8]))
        }
        _ => 0,
    }
}

pub fn domain_name(lab: &str, node: &str) -> String {
    format!("nervi-{lab}-{node}")
}

#[derive(Clone, Debug, Deserialize, PartialEq, serde::Serialize)]
pub struct Profile {
    pub ram_mb: u32,
    pub vcpus: u32,
    #[serde(default = "default_vram")]
    pub vram_mb: u32,
    /// the screen's video card (VIDEO_MODELS); a site older than this setting sends none, and gets vga as before
    #[serde(default = "default_video")]
    pub video_model: String,
    #[serde(default)]
    pub nic_count: u32,
    #[serde(default = "default_nic_model")]
    pub nic_model: String,
    #[serde(default = "default_nic_mode")]
    pub nic_mode: String,
    #[serde(default = "default_display")]
    pub display_mode: String,
    #[serde(default = "default_machine")]
    pub machine_type: String,
    #[serde(default = "default_firmware")]
    pub firmware: String,
    #[serde(default = "default_cpu")]
    pub cpu_model: String,
    #[serde(default = "default_disk_bus")]
    pub disk_bus: String,
    #[serde(default = "default_kvm")]
    pub kvm: String,
    #[serde(default = "default_arch")]
    pub arch: String,
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Attach the small FAT config disk (`config.img`) as a second disk. Only models whose image reads it opt in.
    #[serde(default)]
    pub config_disk: bool,
    #[serde(default = "default_config_disk_interface")]
    pub config_disk_interface: String,
    /// `files` for the generic FAT disk, `junos_vmm` for the Juniper `vmm-config.tgz` layout.
    #[serde(default = "default_config_disk_format")]
    pub config_disk_format: String,
    /// the lab's whole CPU budget in vCPUs: its guests run in the lab's slice with the containers, under the owner's person slice
    /// (see `slice.rs`). None: no slice.
    #[serde(default)]
    pub cpu_budget: Option<u32>,
    /// the lab owner's person id (the slice and its budget belong to that person), and that person's own vCPU quota on this computer
    /// (None: no quota). Required with `cpu_budget`.
    #[serde(default)]
    pub cpu_owner: Option<u64>,
    #[serde(default)]
    pub cpu_person: Option<u32>,
}

fn default_vram() -> u32 {
    16
}
fn default_video() -> String {
    "vga".into()
}

/// The video cards a machine's screen may have. `vga` is the default; the others are checked against what this computer's libvirt and
/// QEMU offer before a machine is defined with one (`Engine::check_video`).
pub const VIDEO_MODELS: [&str; 5] = ["vga", "virtio", "qxl", "cirrus", "bochs"];
fn default_nic_model() -> String {
    "virtio-net-pci".into()
}
fn default_nic_mode() -> String {
    "hotplug".into()
}
fn default_display() -> String {
    "terminal".into()
}
fn default_machine() -> String {
    "pc".into()
}
fn default_firmware() -> String {
    "bios".into()
}
fn default_cpu() -> String {
    "host".into()
}
fn default_disk_bus() -> String {
    "virtio".into()
}
fn default_kvm() -> String {
    "allow".into()
}
fn default_arch() -> String {
    "x86_64".into()
}
fn default_config_disk_interface() -> String {
    "ide".into()
}
fn default_config_disk_format() -> String {
    "files".into()
}

#[derive(Clone, Debug, Deserialize, PartialEq, serde::Serialize)]
pub struct Spec {
    pub lab: String,
    pub node: String,
    /// sha256 of the master image in the image store
    pub image: String,
    pub profile: Profile,
    /// Show path from a VM: the guest agent to put in this node's disk. It talks to the agent over the node's channel
    /// (`guestchan.rs`), so it needs no code, site address or token.
    #[serde(default)]
    pub guest: Option<Guest>,
}

/// The guest agent's program (base64) and its sha256, written into the node's own disk. The host identity is the channel, so nothing
/// else travels with it.
#[derive(Clone, Debug, Deserialize, PartialEq, serde::Serialize)]
pub struct Guest {
    pub sha256: String,
    #[serde(default)]
    pub b64: String,
}

/// Whether the guest runs under KVM or in slow software emulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accel {
    Kvm,
    Tcg,
}

impl Accel {
    pub fn name(self) -> &'static str {
        match self {
            Accel::Kvm => "kvm",
            Accel::Tcg => "slow",
        }
    }
}

/// KVM when the model wants it (or may have it) and the host has it; otherwise software emulation, which only `require` and `allow` get as
/// the owner's temporary testing allowance, and `disable` asks for.
pub fn accel_for(kvm_mode: &str, host_has_kvm: bool) -> Accel {
    match (kvm_mode, host_has_kvm) {
        ("disable", _) => Accel::Tcg,
        (_, true) => Accel::Kvm,
        (_, false) => Accel::Tcg,
    }
}


/// The libvirt name of a network card model.
pub(crate) fn nic_model_name(key: &str) -> &'static str {
    NIC_MODELS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .unwrap_or("e1000")
}

pub(crate) const NIC_MODELS: [(&str, &str); 6] = [
    ("virtio-net-pci", "virtio"),
    ("e1000", "e1000"),
    ("e1000e", "e1000e"),
    ("vmxnet3", "vmxnet3"),
    ("rtl8139", "rtl8139"),
    ("i82559er", "i82559er"),
];

/// What the profile must be before anything is made from it. The site checks the same things; the agent does not trust it.
pub fn check_spec(spec: &Spec, host_arch: &str) -> Result<(), String> {
    if !valid_name(&spec.lab) || !valid_name(&spec.node) {
        return Err(
            "a lab or node name is not allowed (lower-case letters, digits and dashes)".into(),
        );
    }
    if !is_sha256(&spec.image) {
        return Err("the image must be a sha256".into());
    }
    let p = &spec.profile;
    let one_of = |value: &str, list: &[&str], what: &str| {
        if list.contains(&value) {
            Ok(())
        } else {
            Err(format!("{what} is not one of {}", list.join(", ")))
        }
    };
    if !(16..=262_144).contains(&p.ram_mb) {
        return Err("memory must be between 16 and 262144 MB".into());
    }
    if !(1..=64).contains(&p.vcpus) {
        return Err("CPUs must be between 1 and 64".into());
    }
    if !(1..=512).contains(&p.vram_mb) {
        return Err("video memory must be between 1 and 512 MB".into());
    }
    if p.nic_count > 32 {
        return Err("at most 32 network ports".into());
    }
    if !NIC_MODELS.iter().any(|(k, _)| *k == p.nic_model) {
        return Err("the network card is not one Nervi knows".into());
    }
    one_of(&p.nic_mode, &["hotplug", "ports_at_boot"], "the port mode")?;
    one_of(
        &p.display_mode,
        &["terminal", "screen", "both"],
        "the console",
    )?;
    one_of(&p.machine_type, &["pc", "q35"], "the machine type")?;
    one_of(&p.video_model, &VIDEO_MODELS, "the video model")?;
    one_of(&p.firmware, &["bios", "uefi"], "the firmware")?;
    one_of(
        &p.disk_bus,
        &["virtio", "sata", "ide", "scsi", "nvme"],
        "the disk",
    )?;
    one_of(&p.kvm, &["require", "allow", "disable"], "the KVM setting")?;
    if p.cpu_model != "host"
        && !(p.cpu_model.len() <= 41
            && p.cpu_model.starts_with(|c: char| c.is_ascii_alphanumeric())
            && p.cpu_model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')))
    {
        return Err("the CPU model is not a model name".into());
    }
    if p.arch != "x86_64" && p.arch != "aarch64" {
        return Err("unknown computer type".into());
    }
    if p.arch != host_arch {
        return Err(format!(
            "this machine needs a {} computer and this one is {host_arch}; Nervi never emulates another kind of CPU",
            p.arch
        ));
    }
    check_extra_args(&p.extra_args)
}

/// The extra QEMU arguments again, with the site's rules: only -cpu, -smp, -machine, -device, -global and -smbios, each followed by one value made of
/// plain words (no slash, no `..`, no quotes, no file name).
pub fn check_extra_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_EXTRA_ARGS || !args.len().is_multiple_of(2) {
        return Err("the extra arguments are not flag and value pairs".into());
    }
    for pair in args.chunks(2) {
        let (flag, value) = (pair[0].as_str(), pair[1].as_str());
        if !["-cpu", "-smp", "-machine", "-device", "-global", "-smbios"].contains(&flag) {
            return Err(format!("{flag} is not an allowed extra argument"));
        }
        if flag == "-smbios" && !smbios_ok(value) {
            return Err("the value for -smbios is not allowed".into());
        }
        let plain = !value.is_empty()
            && value.len() <= 200
            && !value.contains("..")
            && value.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'.' | b',' | b'=' | b':' | b'+' | b'-')
            });
        let file_like = [
            ".img", ".qcow", ".iso", ".raw", ".bin", ".fd", ".rom", ".sock",
        ]
        .iter()
        .any(|e| value.to_ascii_lowercase().contains(e));
        if !plain || file_like {
            return Err(format!("the value for {flag} is not allowed"));
        }
    }
    Ok(())
}

/// `type=0..3` then identity strings (`product=VM-VEX`): nothing that names a file, and no stray options.
fn smbios_ok(value: &str) -> bool {
    let mut parts = value.split(',');
    if !matches!(
        parts.next(),
        Some("type=0" | "type=1" | "type=2" | "type=3")
    ) {
        return false;
    }
    parts.all(|part| {
        let Some((key, val)) = part.split_once('=') else {
            return false;
        };
        [
            "manufacturer",
            "product",
            "version",
            "serial",
            "family",
            "sku",
            "vendor",
            "date",
            "release",
            "asset",
            "location",
        ]
        .contains(&key)
            && !val.is_empty()
    })
}

/// The `<model>` of a screen's video card. Video memory is given only to the cards that take it (vga, qxl, cirrus); libvirt sizes virtio
/// and bochs itself.
pub fn video_xml(model: &str, vram_mb: u32) -> String {
    match model {
        "vga" | "qxl" | "cirrus" => {
            format!("<model type='{model}' vram='{}'/>", vram_mb as u64 * 1024)
        }
        other => format!("<model type='{other}'/>"),
    }
}

/// The video cards libvirt says this computer offers, from `virsh domcapabilities`: the values of `<enum name='modelType'>` inside
/// `<video supported='yes'>`.
pub fn video_models(capabilities: &str) -> Vec<String> {
    let Some(start) = capabilities.find("<video") else {
        return Vec::new();
    };
    let section = &capabilities[start..];
    let section = &section[..section.find("</video>").unwrap_or(section.len())];
    if section.contains("supported='no'") || section.contains("supported=\"no\"") {
        return Vec::new();
    }
    section
        .split("<value>")
        .skip(1)
        .filter_map(|v| v.split("</value>").next())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

/// A stable short digest of the spec; a node is only redefined when it changes.
pub fn spec_digest(spec: &Spec, accel: Accel) -> String {
    spec_digest_with(spec, accel, false)
}

/// The same, with the configuration ISO's presence: adding or removing `config.iso` defines the machine again, so the CD-ROM appears or
/// goes away at its next start.
fn spec_digest_with(spec: &Spec, accel: Accel, config_iso: bool) -> String {
    let p = &spec.profile;
    let text = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{:?}",
        spec.lab,
        spec.node,
        spec.image,
        p.ram_mb,
        p.vcpus,
        p.vram_mb,
        p.nic_count,
        p.nic_model,
        p.nic_mode,
        p.display_mode,
        p.machine_type,
        p.firmware,
        p.cpu_model,
        p.disk_bus,
        p.kvm,
        accel.name(),
        p.extra_args
    );
    // vga, the old fixed card, leaves the digest as it was, so no existing machine is defined again because of this setting
    let text = if p.video_model == "vga" {
        text
    } else {
        format!("{text}|video={}", p.video_model)
    };
    // the lab's CPU slice: only counted when set, so a guest made before the slices existed keeps its digest
    let text = match (p.cpu_budget, p.cpu_owner) {
        (Some(budget), Some(owner)) => {
            format!("{text}|slice={owner}:{budget}:{}", p.cpu_person.unwrap_or(0))
        }
        _ => text,
    };
    // a machine without a configuration ISO keeps the digest it had before this feature
    let text = if config_iso {
        format!("{text}|configiso")
    } else {
        text
    };
    Sha256::digest(text.as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Sockets made in this folder let the agent account connect, whoever makes them. QEMU and libvirt create a machine's console and
/// screen sockets as their own users, mode 0775: only a right over every file of the computer let the agent in, and it no longer has
/// one. A default POSIX ACL does it instead, set by the folder's owner (the agent), for that folder's new files only: the agent
/// account may read and write them, and no other account gains anything. A failure only means the ACL is not there.
pub(crate) fn let_agent_in(dir: &Path) {
    // SAFETY: only returns a number
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return;
    }
    let Ok(path) = std::ffi::CString::new(dir.to_string_lossy().as_bytes()) else {
        return;
    };
    let value = default_acl(uid);
    // SAFETY: both strings end in NUL and the value's length is passed with it
    let _ = unsafe {
        libc::setxattr(path.as_ptr(), c"system.posix_acl_default".as_ptr(), value.as_ptr().cast(), value.len(), 0)
    };
}

/// The guest's own user may create its channel socket in the node's folder: a POSIX ACL entry for that uid, access and default. The
/// agent keeps its own rights (the folder stays its own). A folder where ACLs are not supported is left as it is.
pub(crate) fn let_guest_in(dir: &Path, uid: u32, gid: u32) {
    const NONE: u32 = u32::MAX;
    let entries = [
        (0x01u16, 7u16, NONE),
        (0x02, 7, uid),
        (0x04, 7, NONE),
        (0x10, 7, NONE),
        (0x20, 5, NONE),
    ];
    let value = acl_bytes(&entries);
    let Ok(path) = std::ffi::CString::new(dir.to_string_lossy().as_bytes()) else {
        return;
    };
    // SAFETY: both names end in NUL and the value's length is passed with it
    let access = unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"system.posix_acl_access".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    let default = unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"system.posix_acl_default".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    if access != 0 || default != 0 {
        // no ACLs on this file system: the guest's group may write, and nothing else
        if let Ok(meta) = fs::metadata(dir) {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(meta.permissions().mode() | 0o070));
        }
        // SAFETY: the path is a valid NUL-terminated string; a group the agent is not in simply refuses
        let _ = unsafe { libc::chown(path.as_ptr(), u32::MAX, gid) };
    }
}

/// The kernel's form of a POSIX ACL: version 2, then tag/perm/id triples.
fn acl_bytes(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut out = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        out.extend(tag.to_le_bytes());
        out.extend(perm.to_le_bytes());
        out.extend(id.to_le_bytes());
    }
    out
}

/// The kernel's form of `user::rwx, user:<uid>:rwx, group::rwx, mask::rwx, other::r-x`.
fn default_acl(uid: u32) -> Vec<u8> {
    const NONE: u32 = u32::MAX;
    acl_bytes(&[
        (0x01u16, 7u16, NONE),
        (0x02, 7, uid),
        (0x04, 7, NONE),
        (0x10, 7, NONE),
        (0x20, 5, NONE),
    ])
}

/// MAC addresses are made from the node's name, so they are the same every time it is defined: 52:54:00:xx:yy:zz, zz the port number.
pub fn mac_for(lab: &str, node: &str, port: u32) -> String {
    let d = Sha256::digest(format!("{lab}/{node}").as_bytes());
    format!("52:54:00:{:02x}:{:02x}:{:02x}", d[0], d[1], port as u8)
}

/// The places a node's files and sockets are.
#[derive(Clone, Debug)]
pub struct Paths {
    pub labs: PathBuf,
    pub run: PathBuf,
    pub images: PathBuf,
}

impl Paths {
    pub fn from_env() -> Self {
        Self {
            labs: std::env::var("NERVI_LABS_DIR")
                .unwrap_or_else(|_| {
                    crate::data_root()
                        .join("labs")
                        .to_string_lossy()
                        .to_string()
                })
                .into(),
            run: crate::run_root(),
            images: std::env::var("NERVI_IMAGES_DIR")
                .unwrap_or_else(|_| {
                    crate::data_root()
                        .join("images")
                        .to_string_lossy()
                        .to_string()
                })
                .into(),
        }
    }
    pub fn node_dir(&self, lab: &str, node: &str) -> PathBuf {
        self.labs.join(lab).join(node)
    }
    pub fn master(&self, sha: &str) -> PathBuf {
        self.images.join(format!("{sha}.qcow2"))
    }
}

/// The domain XML for a node. `qemu_owner` is the user and group the guest runs as (for the disk and the sockets).
/// A UUID as libvirt prints it: 36 characters, hexadecimal digits and the four dashes. Anything else is not put into XML.
pub(crate) fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// `xml` with `<uuid>` right after the machine's name.
pub(crate) fn with_uuid(xml: &str, uuid: &str) -> String {
    xml.replacen("</name>\n", &format!("</name>\n  <uuid>{uuid}</uuid>\n"), 1)
}

/// Where a configuration ISO's CD-ROM goes: after the main disk and the config disk, on the bus this machine's chipset has (IDE on `pc`,
/// SATA on `q35`). The installer CD already sits on that bus, so its target is kept free too and the two never share a name.
fn config_iso_target(machine: &str, p: &Profile, installer: bool) -> (&'static str, String) {
    let (bus, prefix, config_disk_here) = if machine == "q35" {
        (
            "sata",
            "sd",
            p.config_disk && p.config_disk_interface == "sata",
        )
    } else {
        (
            "ide",
            "hd",
            p.config_disk && p.config_disk_interface == "ide",
        )
    };
    // 'a' is the main disk's slot; 'b' the config disk's when it is on this bus; the installer CD has its own target (sdb on q35, hdc on
    // pc). The first letter none of them uses is the CD's.
    let mut taken = vec![0u8];
    if config_disk_here {
        taken.push(1);
    }
    if installer {
        taken.push(if machine == "q35" { 1 } else { 2 });
    }
    let index = (1u8..)
        .find(|slot| !taken.contains(slot))
        .expect("one of hdb..hdd is free");
    (bus, format!("{prefix}{}", (b'a' + index) as char))
}

pub fn domain_xml(spec: &Spec, paths: &Paths, accel: Accel) -> String {
    domain_xml_with(spec, paths, accel, None)
}

/// The same, with an installer ISO as a CD-ROM when `cdrom` is given: the disk is tried first and the CD second, so a blank disk starts the
/// installer and a disk with a system on it starts that.
pub fn domain_xml_with(spec: &Spec, paths: &Paths, accel: Accel, cdrom: Option<&Path>) -> String {
    domain_xml_mgmt(spec, paths, accel, cdrom, None)
}

/// The domain XML with one port on the lab's management bridge instead of the parked bridge (`mgmtnet::Nic`): its link is up from the
/// first moment, and the reserved address comes from the management network's DHCP.
pub(crate) fn domain_xml_mgmt(
    spec: &Spec,
    paths: &Paths,
    accel: Accel,
    cdrom: Option<&Path>,
    mgmt: Option<&crate::mgmtnet::Nic>,
) -> String {
    let p = &spec.profile;
    let name = domain_name(&spec.lab, &spec.node);
    let dir = paths.node_dir(&spec.lab, &spec.node);
    let sock = |ext: &str| {
        paths
            .run
            .join(&spec.lab)
            .join(format!("{}.{ext}", spec.node))
    };
    let esc_path = |path: &Path| xml_escape(&path.to_string_lossy());
    let machine = if p.arch == "aarch64" {
        "virt"
    } else {
        p.machine_type.as_str()
    };
    let (dom_type, cpu) = match accel {
        Accel::Kvm if p.cpu_model == "host" => (
            "kvm",
            "<cpu mode='host-passthrough' check='none'/>".to_string(),
        ),
        Accel::Kvm => (
            "kvm",
            format!(
                "<cpu mode='custom' match='exact'><model fallback='allow'>{}</model></cpu>",
                xml_escape(&p.cpu_model)
            ),
        ),
        // software emulation cannot pass the host's CPU through: a plain model every QEMU knows
        Accel::Tcg => (
            "qemu",
            "<cpu mode='custom' match='exact'><model fallback='allow'>qemu64</model></cpu>"
                .to_string(),
        ),
    };
    let (bus, dev) = match p.disk_bus.as_str() {
        "virtio" => ("virtio", "vda"),
        "ide" => ("ide", "hda"),
        "scsi" => ("scsi", "sda"),
        _ => ("sata", "sda"),
    };
    let mut x = String::new();
    x.push_str(&format!(
        "<domain type='{dom_type}' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>\n"
    ));
    x.push_str(&format!("  <name>{}</name>\n", xml_escape(&name)));
    x.push_str(&format!(
        "  <memory unit='MiB'>{}</memory>\n  <vcpu>{}</vcpu>\n",
        p.ram_mb, p.vcpus
    ));
    let firmware = if p.firmware == "uefi" {
        " firmware='efi'"
    } else {
        ""
    };
    x.push_str(&format!(
        "  <os{firmware}><type arch='{}' machine='{}'>hvm</type><boot dev='hd'/>{}</os>\n",
        xml_escape(&p.arch),
        xml_escape(machine),
        if cdrom.is_some() {
            "<boot dev='cdrom'/>"
        } else {
            ""
        }
    ));
    x.push_str("  <features><acpi/><apic/></features>\n");
    x.push_str(&format!("  {cpu}\n"));
    x.push_str("  <clock offset='utc'/>\n");
    x.push_str("  <on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash>\n");
    // libvirt leaves the files' owners alone: the overlay is made readable by the guest's user here, and the master is mode 0444
    x.push_str("  <seclabel type='none' model='dac'/>\n");
    x.push_str("  <devices>\n");
    x.push_str(&format!(
        "    <disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='{}'/><target dev='{dev}' bus='{bus}'/></disk>\n",
        esc_path(&dir.join("disk.qcow2"))
    ));
    if p.config_disk {
        let (cd_bus, cd_dev) = match p.config_disk_interface.as_str() {
            "virtio" => ("virtio", "vdb"),
            "scsi" => ("scsi", "sdb"),
            "sata" => ("sata", "sdb"),
            _ => ("ide", "hdb"),
        };
        x.push_str(&format!(
            "    <disk type='file' device='disk'><driver name='qemu' type='raw'/><source file='{}'/><target dev='{cd_dev}' bus='{cd_bus}'/></disk>\n",
            esc_path(&dir.join("config.img"))
        ));
    }
    // A configuration ISO is attached only when it is there when the machine is defined (never hot-plugged into a running one). The disk
    // starts first; the image reads the CD itself.
    let config_iso = dir.join(crate::config_iso::NAME);
    if config_iso.is_file() {
        let (iso_bus, iso_dev) = config_iso_target(machine, p, cdrom.is_some());
        x.push_str(&format!(
            "    <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='{}' startupPolicy='optional'/><target dev='{iso_dev}' bus='{iso_bus}'/><readonly/></disk>\n",
            esc_path(&config_iso)
        ));
    }
    if let Some(iso) = cdrom {
        let (cd_bus, cd_dev) = if machine == "q35" {
            ("sata", "sdb")
        } else {
            ("ide", "hdc")
        };
        x.push_str(&format!(
            "    <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='{}'/><target dev='{cd_dev}' bus='{cd_bus}'/><readonly/></disk>\n",
            esc_path(iso)
        ));
    }
    if machine == "q35" {
        // spare ports so a network card can be added while the machine runs; the root comes first, or libvirt gives index 0 to a port and
        // refuses the machine
        x.push_str("    <controller type='pci' index='0' model='pcie-root'/>\n");
        for _ in 0..4 {
            x.push_str("    <controller type='pci' model='pcie-root-port'/>\n");
        }
    }
    let model = NIC_MODELS
        .iter()
        .find(|(k, _)| *k == p.nic_model)
        .map(|(_, v)| *v)
        .unwrap_or("e1000");
    if p.nic_mode == "ports_at_boot" {
        for port in 0..p.nic_count {
            let management = mgmt.filter(|nic| nic.port == port);
            let (source, link) = match management {
                Some(nic) => (nic.bridge.as_str(), "up"),
                None => (PARKED_BRIDGE, "down"),
            };
            x.push_str(&format!(
                "    <interface type='bridge'><mac address='{}'/><source bridge='{source}'/><target dev='{}'/><model type='{model}'/><link state='{link}'/></interface>\n",
                mac_for(&spec.lab, &spec.node, port),
                crate::net::port_dev(&spec.lab, &spec.node, port)
            ));
        }
    }
    // A management card past the model's ports is always in the domain at boot, whatever the profile does with its own ports.
    if let Some(nic) = mgmt.filter(|nic| nic.port >= p.nic_count) {
        let port = nic.port;
        x.push_str(&format!(
            "    <interface type='bridge'><mac address='{}'/><source bridge='{}'/><target dev='{}'/><model type='{model}'/><link state='up'/></interface>\n",
            mac_for(&spec.lab, &spec.node, port),
            nic.bridge,
            crate::net::port_dev(&spec.lab, &spec.node, port)
        ));
    }
    x.push_str(&format!(
        "    <serial type='unix'><source mode='bind' path='{}'/><log file='{}' append='on'/><target port='0'/></serial>\n",
        esc_path(&sock("serial")),
        esc_path(&dir.join("serial.log"))
    ));
    // The guest agent's channel: QEMU binds this socket in the node's own folder, and the agent connects to it (`guestchan.rs`).
    x.push_str(&format!(
        "    <channel type='unix'><source mode='bind' path='{}'/><target type='virtio' name='{}'/></channel>\n",
        esc_path(&dir.join(crate::guestchan::SOCKET_NAME)),
        crate::guestchan::VIRTIO_PORT
    ));
    if p.display_mode == "terminal" {
        x.push_str("    <video><model type='none'/></video>\n");
    } else {
        x.push_str(&format!(
            "    <graphics type='vnc'><listen type='socket' socket='{}'/></graphics>\n    <video>{}</video>\n",
            esc_path(&sock("vnc")),
            video_xml(&p.video_model, p.vram_mb)
        ));
        x.push_str("    <input type='tablet' bus='usb'/>\n");
    }
    x.push_str("    <memballoon model='none'/>\n  </devices>\n");
    if !p.extra_args.is_empty() {
        x.push_str("  <qemu:commandline>\n");
        for arg in &p.extra_args {
            x.push_str(&format!("    <qemu:arg value='{}'/>\n", xml_escape(arg)));
        }
        x.push_str("  </qemu:commandline>\n");
    }
    x.push_str("</domain>\n");
    x
}

/// The state words the pages use.
pub fn state_word(virsh_state: &str) -> &'static str {
    match virsh_state.trim() {
        "running" | "idle" | "in shutdown" => "running",
        "paused" | "pmsuspended" => "paused",
        "shut off" | "crashed" => "stopped",
        _ => "other",
    }
}

/// The table of `virsh list --all` as {domain name: state}: the rows under the dashes, each "Id Name State", where the id is "-" for a machine
/// that is off and the state can be two words ("shut off").
pub fn domain_states(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .skip_while(|l| !l.trim_start().starts_with("---"))
        .skip(1)
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (_id, name) = (words.next()?, words.next()?);
            let state = words.collect::<Vec<_>>().join(" ");
            (!state.is_empty()).then(|| (name.to_string(), state))
        })
        .collect()
}

/// What a machine's definition is made from: what the helper is given instead of XML.
pub(crate) struct Definition<'a> {
    pub spec: &'a Spec,
    pub accel: Accel,
    /// the sha256 of an installer's ISO in the image store
    pub cdrom: Option<&'a str>,
    pub mgmt: Option<&'a crate::mgmtnet::Nic>,
}

pub struct Engine<'a> {
    pub runner: &'a dyn Runner,
    pub paths: Paths,
    pub host_has_kvm: bool,
    pub host_arch: String,
    /// the user and group the guests run as (for the overlay and the sockets), if known
    pub guest_owner: Option<(u32, u32)>,
}

pub(crate) fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

impl<'a> Engine<'a> {
    /// Defines (or defines again) a machine from `xml`, written to `xml_path`. A machine that is defined already keeps its UUID: the XML has
    /// none, so libvirt would make a new one, and it refuses a definition with the name of an existing machine and another UUID ("domain
    /// … already exists with uuid …"), which is what changing a stopped machine (its screen's video card, its memory) used to meet.
    pub(crate) fn define_domain(
        &self,
        name: &str,
        xml: String,
        xml_path: &Path,
        settings: &Definition,
    ) -> Result<(), String> {
        if crate::vmbroker::brokered() {
            // the root helper writes the definition itself, from the settings alone (`vmbroker.rs`); `xml` is not sent. The guest
            // program's bytes stay in this process (they go into the disk below), so the helper's request is not megabytes large.
            let mut spec = settings.spec.clone();
            if let Some(guest) = spec.guest.as_mut() {
                guest.b64.clear();
            }
            let made = crate::disk_helper::vm(json!({"op": "define", "spec": spec, "accel": settings.accel.name(),
                "cdrom": settings.cdrom, "mgmt": settings.mgmt}))
            .map_err(|e| format!("libvirt refused the machine: {e}"))?;
            return fs::write(xml_path, made).map_err(|e| e.to_string());
        }
        let xml = match self
            .virsh(&["domuuid", name])
            .ok()
            .map(|u| u.trim().to_string())
        {
            Some(uuid) if is_uuid(&uuid) => with_uuid(&xml, &uuid),
            _ => xml,
        };
        fs::write(xml_path, xml).map_err(|e| e.to_string())?;
        self.virsh(&["define", &xml_path.to_string_lossy()])
            .map(|_| ())
            .map_err(|e| format!("libvirt refused the machine: {e}"))
    }

    pub(crate) fn virsh(&self, args: &[&str]) -> Result<String, String> {
        crate::vmbroker::virsh(self.runner, args)
    }

    /// A screen with a card other than vga: refused here, with the cards it could have, when this computer's libvirt does not offer it
    /// (an older QEMU, another kind of computer), rather than a machine libvirt will not define.
    pub(crate) fn check_video(&self, p: &Profile, accel: Accel) -> Result<(), String> {
        if p.display_mode == "terminal" || p.video_model == "vga" {
            return Ok(());
        }
        let machine = if p.arch == "aarch64" {
            "virt"
        } else {
            p.machine_type.as_str()
        };
        let virttype = match accel {
            Accel::Kvm => "kvm",
            Accel::Tcg => "qemu",
        };
        let capabilities = self
            .virsh(&[
                "domcapabilities",
                "--arch",
                &p.arch,
                "--machine",
                machine,
                "--virttype",
                virttype,
            ])
            .map_err(|e| {
                format!("could not ask libvirt which video cards this computer has: {e}")
            })?;
        let offered = video_models(&capabilities);
        if offered.iter().any(|m| m == &p.video_model) {
            return Ok(());
        }
        Err(format!(
            "this computer's QEMU has no {} video card for a {machine} machine (it offers: {}); choose another video model for this machine",
            p.video_model,
            if offered.is_empty() { "none listed".to_string() } else { offered.join(", ") }
        ))
    }

    pub(crate) fn state_of(&self, name: &str) -> Option<String> {
        self.virsh(&["domstate", name])
            .ok()
            .map(|s| state_word(&s).to_string())
    }

    pub(crate) fn domain_exists(&self, name: &str) -> bool {
        self.virsh(&["domstate", name]).is_ok()
    }

    pub(crate) fn chown_guest(&self, path: &Path) {
        if let Some((uid, gid)) = self.guest_owner {
            if let Ok(c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
                // an ordinary account cannot give a file away; it can give it to a group it is in (kvm, QEMU's group on Debian), and
                // that group must then be able to write what QEMU writes
                if unsafe { libc::chown(c.as_ptr(), uid, gid) } != 0 && unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) } == 0 {
                    if let Ok(meta) = fs::metadata(path) {
                        use std::os::unix::fs::PermissionsExt;
                        let owner = meta.permissions().mode() & 0o700;
                        let _ = fs::set_permissions(path, fs::Permissions::from_mode(meta.permissions().mode() | (owner >> 3)));
                    }
                }
            }
        }
    }

    pub(crate) fn make_dir(&self, path: &Path, owned_by_guest: bool) -> Result<(), String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(path)
            .map_err(|e| format!("cannot make {}: {e}", path.display()))?;
        if owned_by_guest {
            self.chown_guest(path);
            let_agent_in(path);
        }
        Ok(())
    }

    /// Makes the node's overlay on its master. The master is checked first: a real file in the image store, read-only.
    fn make_overlay(&self, spec: &Spec, dir: &Path) -> Result<(), String> {
        let master = self.paths.master(&spec.image);
        let meta = fs::symlink_metadata(&master)
            .map_err(|_| "that image is not on this computer".to_string())?;
        if !meta.is_file() {
            return Err("that image is not a plain file".into());
        }
        let disk = dir.join("disk.qcow2");
        let _ = fs::remove_file(&disk);
        let _ = fs::remove_file(dir.join("guest.prepared"));
        let _ = fs::remove_file(dir.join("guest.bin"));
        let _ = fs::remove_file(dir.join(crate::config_iso::NAME));
        let master_s = master.to_string_lossy().to_string();
        let disk_s = disk.to_string_lossy().to_string();
        self.runner
            .run(
                "qemu-img",
                &[
                    "create",
                    "-q",
                    "-f",
                    "qcow2",
                    "-F",
                    "qcow2",
                    "-o",
                    "cluster_size=4096",
                    "-b",
                    &master_s,
                    &disk_s,
                ],
            )
            .map_err(|e| format!("could not make the disk: {e}"))?;
        fs::set_permissions(&disk, fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;
        self.chown_guest(&disk);
        Ok(())
    }


    /// Puts the guest agent in this node's own disk. The disk is only touched while the machine is stopped; a failure is reported to the
    /// site and never blocks the machine from starting. No seed and no code: the guest reaches the agent over the node's channel.
    fn install_guest(&self, spec: &Spec, dir: &Path) -> Result<(), String> {
        let Some(guest) = &spec.guest else {
            return Ok(());
        };
        if guest.sha256.is_empty() {
            return Ok(());
        }
        if guest.b64.trim().is_empty() {
            return Err("the guest agent was not sent".into());
        }
        if self.state_of(&domain_name(&spec.lab, &spec.node)).as_deref() == Some("running") {
            return Err("stop the machine once to install the guest agent".into());
        }
        let bytes = b64_decode(&guest.b64).ok_or("the guest agent is not base64")?;
        let sha: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if sha != guest.sha256.to_ascii_lowercase() {
            return Err("the guest agent does not match its sha256".into());
        }
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let bin = dir.join("guest.bin");
        fs::write(&bin, &bytes).map_err(|e| format!("could not store the guest agent: {e}"))?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;

        let marker = dir.join("guest.prepared");
        if fs::read_to_string(&marker).is_ok_and(|text| text.trim() == sha) {
            return Ok(());
        }
        crate::disk_helper::vm(json!({"op": "prepare", "lab": spec.lab, "node": spec.node, "guest_sha256": sha}))
            .map_err(|e| format!("the guest agent could not be installed: {e}"))?;
        fs::write(&marker, sha).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub(crate) fn ensure_parked_bridge(&self) -> Result<(), String> {
        if self
            .runner
            .run("ip", &["link", "show", PARKED_BRIDGE])
            .is_ok()
        {
            return Ok(());
        }
        self.runner
            .run(
                "ip",
                &["link", "add", "name", PARKED_BRIDGE, "type", "bridge"],
            )
            .map_err(|e| format!("could not make the bridge for unplugged ports: {e}"))?;
        self.runner
            .run("ip", &["link", "set", PARKED_BRIDGE, "up"])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Makes (or leaves as it is) one node, defined and stopped. Idempotent: the same spec twice changes nothing.
    pub fn apply(&self, spec: &Spec) -> Result<Value, String> {
        self.apply_with(spec, None)
    }

    /// [`apply`] with the site's `mgmt_port`: that NIC belongs to the lab's management bridge (`mgmtnet.rs`) with its reserved address
    /// instead of a cable. A lab without a management network ignores the field, so every start can send the same spec.
    pub fn apply_with(&self, spec: &Spec, mgmt_port: Option<u32>) -> Result<Value, String> {
        let nic = crate::mgmtnet::nic_for(&self.paths, &spec.lab, &spec.node, mgmt_port)?;
        if let Some(nic) = &nic {
            // One index past the model's ports is the dedicated management card; anything further is a mistake.
            if nic.port > spec.profile.nic_count {
                return Err(format!(
                    "node {} has {} ports and can take one more for management, not port {}",
                    spec.node, spec.profile.nic_count, nic.port
                ));
            }
            // the bridge must be there before libvirt starts the machine on it
            crate::mgmtnet::ensure_bridge(self.runner, &nic.bridge, &nic.host)?;
        }
        if spec.profile.config_disk {
            let dir = self.paths.node_dir(&spec.lab, &spec.node);
            crate::config_disk::ensure_format(&dir, &spec.profile.config_disk_format)?;
        }
        let _guard = lock();
        let started = Instant::now();
        check_spec(spec, &self.host_arch)?;
        let accel = accel_for(&spec.profile.kvm, self.host_has_kvm);
        let name = domain_name(&spec.lab, &spec.node);
        let dir = self.paths.node_dir(&spec.lab, &spec.node);
        let mut digest = spec_digest_with(spec, accel, dir.join(crate::config_iso::NAME).is_file());
        if let Some(nic) = &nic {
            // a changed management port is a changed machine, and an unchanged one keeps the digest (and with it, the domain)
            digest = format!("{digest}|mgmt={}:{}", nic.port, nic.address);
        }
        let marker = dir.join("node.json");
        if node_kind(&dir).is_some_and(|k| k != "vm") {
            return Err("a container with that name exists in this lab".into());
        }
        // QEMU binds the guest channel's socket in this folder, and the agent connects to it: the guest's user may make it, and the
        // agent's own default ACL lets the agent open what QEMU made.
        if let Some((uid, gid)) = self.guest_owner {
            if dir.is_dir() {
                let_guest_in(&dir, uid, gid);
                let_agent_in(&dir);
            }
        }
        let exists = self.domain_exists(&name);
        if exists && marker.is_file() {
            let old = fs::read_to_string(&marker).unwrap_or_default();
            if spec.guest.is_none()
                && serde_json::from_str::<Value>(&old)
                    .ok()
                    .and_then(|v| v["digest"].as_str().map(str::to_string))
                    .as_deref()
                    == Some(digest.as_str())
            {
                if self.state_of(&name).as_deref() == Some("running") {
                    crate::guestchan::start_vm(&self.paths, &spec.lab, &spec.node);
                }
                return Ok(self.answer(spec, accel, false, started, None));
            }
            if self.state_of(&name).as_deref() != Some("stopped") {
                return Err("the machine is running; switch it off before changing it".into());
            }
        }
        if exists && !marker.is_file() {
            return Err("a machine with that name exists and is not Nervi's".into());
        }
        self.make_dir(&self.paths.labs, false)?;
        self.make_dir(&self.paths.labs.join(&spec.lab), false)?;
        self.make_dir(&dir, false)?;
        // the folder is new: QEMU's user may make the channel's socket in it, and the agent may open what QEMU made
        if let Some((uid, gid)) = self.guest_owner {
            let_guest_in(&dir, uid, gid);
            let_agent_in(&dir);
        }
        fs::write(dir.join(".building"), "vm").map_err(|e| e.to_string())?;
        let run_lab = self.paths.run.join(&spec.lab);
        self.make_dir(&self.paths.run, true)?;
        self.make_dir(&run_lab, true)?;
        if !dir.join("disk.qcow2").is_file() || !exists {
            self.make_overlay(spec, &dir)?;
        }
        // A VM's guest agent goes into its own overlay, never the shared master. A failure is reported, not fatal: the machine still
        // starts, and the page can say why the agent is missing.
        let guest_error = self.install_guest(spec, &dir).err();
        if spec.profile.nic_mode == "ports_at_boot" && spec.profile.nic_count > 0 {
            self.ensure_parked_bridge()?;
        }
        self.check_video(&spec.profile, accel)?;
        let xml = domain_xml_mgmt(spec, &self.paths, accel, None, nic.as_ref());
        let settings = Definition { spec, accel, cdrom: None, mgmt: nic.as_ref() };
        self.define_domain(&name, xml, &dir.join("domain.xml"), &settings)?;
        let node_json = json!({"kind": "vm", "lab": spec.lab, "node": spec.node, "digest": digest, "image": spec.image, "emulation": accel.name(),
            "cpu_budget": spec.profile.cpu_budget, "cpu_owner": spec.profile.cpu_owner,
            "cpu_person": spec.profile.cpu_person,
            "nics": {"count": spec.profile.nic_count, "mode": spec.profile.nic_mode, "model": nic_model_name(&spec.profile.nic_model)}});
        fs::write(&marker, node_json.to_string()).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(dir.join(".building"));
        if self.state_of(&name).as_deref() == Some("running") {
            crate::guestchan::start_vm(&self.paths, &spec.lab, &spec.node);
        }
        Ok(self.answer(spec, accel, true, started, guest_error))
    }

    fn answer(&self, spec: &Spec, accel: Accel, changed: bool, started: Instant, guest_error: Option<String>) -> Value {
        let name = domain_name(&spec.lab, &spec.node);
        json!({
            "domain": name,
            "state": self.state_of(&name).unwrap_or_else(|| "other".into()),
            "emulation": accel.name(),
            "changed": changed,
            "elapsed_ms": started.elapsed().as_millis() as u64,
            "ports": crate::vm::port_macs(spec),
            "guest_error": guest_error,
        })
    }

    /// on | shutdown | off | reboot
    pub fn power(&self, lab: &str, node: &str, action: &str) -> Result<Value, String> {
        let _guard = lock();
        if !valid_name(lab) || !valid_name(node) {
            return Err("a lab or node name is not allowed".into());
        }
        let name = domain_name(lab, node);
        if !is_vm_node(&self.paths.node_dir(lab, node)) {
            return Err("there is no such node".into());
        }
        let started = Instant::now();
        if action == "on" {
            // a machine defined before this rule: its sockets are made at this start
            let_agent_in(&self.paths.run.join(lab));
        }
        let verb = match action {
            "on" => "start",
            "shutdown" => "shutdown",
            "off" => "destroy",
            "reboot" => "reboot",
            _ => return Err("the action must be on, shutdown, off or reboot".into()),
        };
        let state = self
            .state_of(&name)
            .ok_or("libvirt does not know this node")?;
        match (action, state.as_str()) {
            ("on", "running") | ("off", "stopped") | ("shutdown", "stopped") => {}
            (_, _) => {
                self.virsh(&[verb, &name])
                    .map_err(|e| format!("libvirt: {e}"))?;
            }
        }
        match action {
            "on" => {
                // a machine defined before this rule has no ACLs for the channel's socket yet
                if let Some((uid, gid)) = self.guest_owner {
                    let dir = self.paths.node_dir(lab, node);
                    if dir.is_dir() {
                        let_guest_in(&dir, uid, gid);
                        let_agent_in(&dir);
                    }
                }
                crate::guestchan::start_vm(&self.paths, lab, node);
            }
            "off" | "shutdown" => crate::guestchan::stop(lab, node),
            _ => {}
        }
        // A lab with a CPU budget: the guest runs in the lab's slice. libvirt starts it in a scope of its own and only root may move a
        // running process between cgroups, so the disk helper does the move; the slice itself is the account's, made here.
        if action == "on" {
            let meta = fs::read_to_string(self.paths.node_dir(lab, node).join("node.json"))
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok());
            let budget = meta
                .as_ref()
                .and_then(|m| m["cpu_budget"].as_u64())
                .filter(|n| *n > 0)
                .map(|n| n as u32);
            let owner = meta
                .as_ref()
                .and_then(|m| m["cpu_owner"].as_u64())
                .filter(|n| *n > 0);
            let person = meta
                .as_ref()
                .and_then(|m| m["cpu_person"].as_u64())
                .filter(|n| *n > 0)
                .map(|n| n as u32);
            if let (Some(vcpus), Some(owner)) = (budget, owner) {
                crate::slice::ensure(owner, lab, person, vcpus)?;
                if unsafe { libc::geteuid() } != 0 && crate::disk_helper::available() {
                    if let Err(e) = crate::disk_helper::move_vm(lab, node, owner) {
                        eprintln!(
                            "nervi-agent: the guest of {name} is not in its CPU slice yet: {e}"
                        );
                    }
                }
            }
        }
        Ok(
            json!({"domain": name, "state": self.state_of(&name).unwrap_or_default(), "elapsed_ms": started.elapsed().as_millis() as u64}),
        )
    }

    /// Waits (up to the grace period) for a shut-down request to be obeyed, then switches the machine off.
    pub fn force_off_after_grace(&self, lab: &str, node: &str) {
        let name = domain_name(lab, node);
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        while Instant::now() < deadline {
            if self.state_of(&name).as_deref() != Some("running") {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let _guard = lock();
        let _ = self.virsh(&["destroy", &name]);
    }

    /// A new disk: the machine is switched off if needed, and starts again from the master.
    /// ML8: saves a running machine's memory to disk and stops it (managedsave), or starts it again from that state.
    pub fn park(&self, lab: &str, node: &str, unpark: bool) -> Result<Value, String> {
        let _guard = lock();
        if !valid_name(lab) || !valid_name(node) {
            return Err("a lab or node name is not allowed".into());
        }
        let name = domain_name(lab, node);
        if !is_vm_node(&self.paths.node_dir(lab, node)) {
            return Err("there is no such node".into());
        }
        let state = self.state_of(&name).ok_or("libvirt does not know this node")?;
        if unpark {
            if state != "running" {
                self.virsh(&["start", &name]).map_err(|e| format!("libvirt: {e}"))?;
            }
            Ok(json!({"ok": true, "state": "running", "parked": false}))
        } else {
            if state == "running" {
                self.virsh(&["managedsave", &name]).map_err(|e| format!("libvirt: {e}"))?;
            }
            Ok(json!({"ok": true, "state": "parked", "parked": true}))
        }
    }

    pub fn wipe(&self, lab: &str, node: &str) -> Result<Value, String> {
        let _guard = lock();
        if !valid_name(lab) || !valid_name(node) {
            return Err("a lab or node name is not allowed".into());
        }
        let dir = self.paths.node_dir(lab, node);
        if !is_vm_node(&dir) {
            return Err("there is no such node".into());
        }
        let meta: Value = fs::read_to_string(dir.join("node.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .ok_or("there is no such node")?;
        let image = meta["image"].as_str().unwrap_or("");
        let name = domain_name(lab, node);
        crate::guestchan::stop(lab, node);
        if self.state_of(&name).as_deref() == Some("running") {
            let _ = self.virsh(&["destroy", &name]);
        }
        let spec = Spec {
            lab: lab.into(),
            node: node.into(),
            image: image.into(),
            profile: serde_json::from_value(json!({"ram_mb": 16, "vcpus": 1}))
                .map_err(|e| e.to_string())?,
            guest: None,
        };
        self.make_overlay(&spec, &dir)?;
        Ok(json!({"domain": name, "state": self.state_of(&name).unwrap_or_default()}))
    }

    /// Everything of a node goes: the machine, its disk, its files and sockets.
    pub fn delete(&self, lab: &str, node: &str) -> Result<Value, String> {
        let _guard = lock();
        if !valid_name(lab) || !valid_name(node) {
            return Err("a lab or node name is not allowed".into());
        }
        Ok(json!({"removed": self.remove_node(lab, node)?}))
    }

    pub(crate) fn remove_node(&self, lab: &str, node: &str) -> Result<bool, String> {
        let name = domain_name(lab, node);
        let dir = self.paths.node_dir(lab, node);
        crate::guestchan::stop(lab, node);
        let ours = is_vm_node(&dir);
        let mut removed = false;
        if ours && self.domain_exists(&name) {
            if self.state_of(&name).as_deref() == Some("running") {
                let _ = self.virsh(&["destroy", &name]);
            }
            self.virsh(&["undefine", "--nvram", &name])
                .or_else(|_| self.virsh(&["undefine", &name]))
                .map_err(|e| format!("libvirt: {e}"))?;
            removed = true;
        }
        if ours && dir.is_dir() {
            fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
            removed = true;
        }
        for ext in ["serial", "console", "vnc"] {
            let _ = fs::remove_file(self.paths.run.join(lab).join(format!("{node}.{ext}")));
        }
        let _ = fs::remove_dir(self.paths.run.join(lab));
        let _ = fs::remove_dir(self.paths.labs.join(lab));
        Ok(removed)
    }

    /// The nodes Nervi made on this computer: [{lab, node, state, emulation}], read from the node folders and libvirt.
    ///
    /// It only reads, so it does not wait for the lock: a lab that is starting holds it for a long time, and the lab's page asks every few seconds.
    /// The states come from one `virsh list --all`, not one call per node, so a busy computer still answers before the hub gives up.
    pub fn list(&self) -> Result<Value, String> {
        let owned = self.owned_nodes();
        let states = if owned.is_empty() {
            Default::default()
        } else {
            let text = self
                .virsh(&["list", "--all"])
                .map_err(|e| format!("libvirt did not answer: {e}"))?;
            domain_states(&text)
        };
        let mut nodes = Vec::new();
        for (lab, node) in owned {
            let meta: Value =
                fs::read_to_string(self.paths.node_dir(&lab, &node).join("node.json"))
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or(Value::Null);
            let building = self.paths.node_dir(&lab, &node).join(".building").exists();
            nodes.push(json!({
                "lab": lab, "node": node,
                "state": states.get(&domain_name(&lab, &node)).map_or("missing", |s| state_word(s)),
                "emulation": meta["emulation"], "unfinished": building,
                "guest": crate::guestchan::status(&lab, &node),
                "disk_bytes": fs::metadata(self.paths.node_dir(&lab, &node).join("disk.qcow2")).map(|m| m.len()).unwrap_or(0),
                "disk_total_bytes": qcow2_virtual_size(&self.paths.node_dir(&lab, &node).join("disk.qcow2")),
            }));
        }
        Ok(json!({"nodes": nodes, "kvm": self.host_has_kvm}))
    }

    /// (lab, node) of every folder that is Nervi's (has a node.json or a .building marker).
    fn owned_nodes(&self) -> Vec<(String, String)> {
        let mut found = Vec::new();
        let Ok(labs) = fs::read_dir(&self.paths.labs) else {
            return found;
        };
        for lab in labs.filter_map(Result::ok) {
            let lab_name = lab.file_name().to_string_lossy().to_string();
            if !valid_name(&lab_name) {
                continue;
            }
            let Ok(nodes) = fs::read_dir(lab.path()) else {
                continue;
            };
            for node in nodes.filter_map(Result::ok) {
                let node_name = node.file_name().to_string_lossy().to_string();
                let dir = node.path();
                if valid_name(&node_name) && is_vm_node(&dir) {
                    found.push((lab_name.clone(), node_name));
                }
            }
        }
        found.sort();
        found
    }

    /// Garbage collection and reconcile: every Nervi node not in `keep` goes (machine, disk, files), and so does any node whose build was
    /// interrupted (a `.building` marker, or no machine behind its folder) and is not rebuilt by the next apply.
    pub fn collect(&self, keep: &[(String, String)]) -> Result<Value, String> {
        let _guard = lock();
        let mut removed = Vec::new();
        for (lab, node) in self.owned_nodes() {
            let wanted = keep.iter().any(|(l, n)| *l == lab && *n == node);
            let dir = self.paths.node_dir(&lab, &node);
            let unfinished =
                dir.join(".building").exists() || !self.domain_exists(&domain_name(&lab, &node));
            if (!wanted || unfinished) && self.remove_node(&lab, &node)? {
                removed.push(format!("{lab}/{node}"));
            }
        }
        Ok(json!({"removed": removed}))
    }
}

/// [{port, mac}] of a node's ports.
pub fn port_macs(spec: &Spec) -> Vec<Value> {
    (0..spec.profile.nic_count)
        .map(|i| json!({"port": i, "mac": mac_for(&spec.lab, &spec.node, i)}))
        .collect()
}

/// The user and group the guests run as: `libvirt-qemu` (Debian, Ubuntu) or `qemu` (others), from /etc/passwd.
pub fn guest_owner() -> Option<(u32, u32)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    ["libvirt-qemu", "qemu"].iter().find_map(|user| {
        passwd.lines().find_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() > 3 && f[0] == *user {
                Some((f[2].parse().ok()?, f[3].parse().ok()?))
            } else {
                None
            }
        })
    })
}

pub struct LongRunner;

impl Runner for LongRunner {
    fn installed(&self, program: &str) -> bool {
        crate::doctor::locate(program).is_some()
    }
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        run_program(program, args, COMMAND_LIMIT)
    }
    fn run_input(&self, program: &str, args: &[&str], input: &str) -> Result<String, String> {
        run_program_input(program, args, COMMAND_LIMIT, Some(input))
    }
    fn capture(&self, program: &str, args: &[&str]) -> Result<(bool, String), String> {
        capture_program(program, args, COMMAND_LIMIT, None).map(|(ok, out, _)| (ok, out))
    }
    /// EVALUATION I1: Show path and the other probes build their runner from this type. Without this method every probe from a
    /// container failed with "this runner cannot run a command with its own time limit" on an agent without the root disk helper.
    fn run_limited(
        &self,
        program: &str,
        args: &[&str],
        input: Option<&str>,
        limit: Duration,
    ) -> Result<(bool, String), String> {
        capture_program(program, args, limit, input)
            .map(|(ok, out, err)| (ok, both_outputs(out, err)))
    }
}

pub fn host_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64".into(),
        "aarch64" => "aarch64".into(),
        other => other.into(),
    }
}

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is missing"))
}

/// The VM requests. Returns None for a method that is not a VM method.
pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if !method.starts_with("vm_") {
        return None;
    }
    let method = method.to_string();
    let params = params.clone();
    let work = move || -> Result<Value, String> {
        let runner = LongRunner;
        let engine = Engine {
            runner: &runner,
            paths: Paths::from_env(),
            host_has_kvm: Path::new("/dev/kvm").exists(),
            host_arch: host_arch(),
            guest_owner: guest_owner(),
        };
        match method.as_str() {
            "vm_apply" => {
                let spec_value = params.get("spec").cloned().unwrap_or(Value::Null);
                let mgmt_port = crate::mgmtnet::option_port(&spec_value, "mgmt_port")?;
                let spec: Spec = serde_json::from_value(spec_value)
                    .map_err(|e| format!("the spec is not valid: {e}"))?;
                engine.apply_with(&spec, mgmt_port)
            }
            "vm_power" => {
                let (lab, node, action) = (
                    text(&params, "lab")?,
                    text(&params, "node")?,
                    text(&params, "action")?,
                );
                if action == "on" {
                    crate::reserve::limit_guests(); // the machines stay inside the reserve (once a minute at most)
                }
                let answer = engine.power(lab, node, action)?;
                if action == "on" {
                    crate::net::node_started(lab);
                }
                if action == "shutdown" {
                    let (lab, node) = (lab.to_string(), node.to_string());
                    std::thread::spawn(move || {
                        let runner = LongRunner;
                        let engine = Engine {
                            runner: &runner,
                            paths: Paths::from_env(),
                            host_has_kvm: false,
                            host_arch: host_arch(),
                            guest_owner: None,
                        };
                        engine.force_off_after_grace(&lab, &node);
                    });
                }
                Ok(answer)
            }
            "vm_park" => engine.park(
                text(&params, "lab")?,
                text(&params, "node")?,
                params.get("unpark").and_then(Value::as_bool).unwrap_or(false),
            ),
            "vm_wipe" => engine.wipe(text(&params, "lab")?, text(&params, "node")?),
            "vm_delete" => engine.delete(text(&params, "lab")?, text(&params, "node")?),
            "vm_list" => engine.list(),
            "vm_gc" => {
                let keep: Vec<(String, String)> = params
                    .get("keep")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|k| {
                                Some((
                                    k.get("lab")?.as_str()?.to_string(),
                                    k.get("node")?.as_str()?.to_string(),
                                ))
                            })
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
mod digest_tests {
    #[test]
    fn the_folder_rule_names_the_agent_and_gives_others_no_writing() {
        let value = super::default_acl(997);
        assert_eq!(value.len(), 4 + 5 * 8);
        assert_eq!(&value[..4], &2u32.to_le_bytes());
        assert_eq!(&value[12..20], &[0x02, 0, 7, 0, 0xe5, 0x03, 0, 0]);
        assert_eq!(&value[36..40], &[0x20, 0, 5, 0], "others: read and enter only");
    }

    use super::*;

    fn spec(budget: Option<u32>, owner: Option<u64>, person: Option<u32>) -> Spec {
        serde_json::from_value(serde_json::json!({
            "lab": "lab",
            "node": "node1",
            "image": "a".repeat(64),
            "profile": {
                "ram_mb": 512,
                "vcpus": 1,
                "cpu_budget": budget,
                "cpu_owner": owner,
                "cpu_person": person
            }
        }))
        .expect("a valid test spec")
    }

    #[test]
    fn a_lab_slice_is_part_of_the_digest() {
        let plain = spec_digest(&spec(None, None, None), Accel::Kvm);
        let sliced = spec_digest(&spec(Some(2), Some(7), Some(4)), Accel::Kvm);
        assert_ne!(
            plain, sliced,
            "a guest that gains a slice must be defined again"
        );
    }

    #[test]
    fn a_device_without_a_slice_keeps_the_digest_it_had() {
        let plain = spec_digest(&spec(None, None, None), Accel::Kvm);
        let person_only = spec_digest(&spec(None, None, Some(4)), Accel::Kvm);
        assert_eq!(
            plain, person_only,
            "an old guest must not be redefined by an upgrade"
        );
    }

    #[test]
    fn the_person_quota_is_recorded_once_a_slice_exists() {
        let sliced = spec_digest(&spec(Some(2), Some(7), Some(4)), Accel::Kvm);
        let other_person = spec_digest(&spec(Some(2), Some(7), Some(8)), Accel::Kvm);
        assert_ne!(sliced, other_person);
    }

    #[test]
    fn a_guest_payload_is_only_the_program_and_its_sha256() {
        let spec: Spec = serde_json::from_value(json!({
            "lab": "l1", "node": "n1", "image": "a".repeat(64),
            "profile": {"ram_mb": 16, "vcpus": 1},
            "guest": {"sha256": "b".repeat(64), "b64": "aGVsbG8="}
        }))
        .unwrap();
        let guest = spec.guest.expect("the guest payload");
        assert_eq!(guest.sha256, "b".repeat(64));
        assert_eq!(guest.b64, "aGVsbG8=");
        // the old fields are not part of the payload any more: the channel is the identity
        let from_old: Spec = serde_json::from_value(json!({
            "lab": "l1", "node": "n1", "image": "a".repeat(64),
            "profile": {"ram_mb": 16, "vcpus": 1},
            "guest": {"sha256": "c".repeat(64), "code": "one-time", "site": "http://site.test"}
        }))
        .unwrap();
        let old = from_old.guest.expect("the guest payload");
        assert_eq!(old.sha256, "c".repeat(64));
        assert!(old.b64.is_empty(), "nothing is downloaded any more");
    }

    fn test_paths(name: &str) -> Paths {
        let base = std::env::temp_dir().join(format!("nervi-vm-unit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        Paths {
            labs: base.join("labs"),
            run: base.join("run"),
            images: base.join("images"),
        }
    }

    #[test]
    fn the_domain_has_the_guest_channel_and_no_seed_disk() {
        let paths = test_paths("channel");
        let xml = domain_xml(&spec(None, None, None), &paths, Accel::Kvm);
        let channel = format!(
            "<channel type='unix'><source mode='bind' path='{}'/><target type='virtio' name='org.nervi.guest'/></channel>",
            paths.node_dir("lab", "node1").join("guest.sock").display()
        );
        assert!(xml.contains(&channel), "{xml}");
        assert!(!xml.contains("nervi-seed"), "the seed ISO is gone");
        assert_eq!(
            xml.matches("<disk type='file' device='cdrom'>").count(),
            0,
            "a node with no configuration ISO has no CD-ROM"
        );
        assert!(!xml.contains("seed-files") && !xml.contains("config.iso"));
        let _ = fs::remove_dir_all(paths.labs.parent().unwrap());
    }

    struct ListFake;
    impl Runner for ListFake {
        fn installed(&self, _: &str) -> bool {
            true
        }
        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            match (program, args) {
                ("virsh", ["-c", "qemu:///system", "list", "--all"]) => Ok(
                    " Id   Name   State\n--------------------\n 1    nervi-labx-n1   running\n\n"
                        .into(),
                ),
                _ => Err("unexpected".into()),
            }
        }
    }

    #[test]
    fn the_list_says_whether_a_guest_is_online() {
        let paths = test_paths("list");
        let dir = paths.node_dir("labx", "n1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("node.json"), r#"{"kind":"vm","emulation":"kvm"}"#).unwrap();
        crate::guestchan::record_for_test("labx", "n1", "0.2.130", 1_760_000_000);
        let engine = Engine {
            runner: &ListFake,
            paths: paths.clone(),
            host_has_kvm: true,
            host_arch: "x86_64".into(),
            guest_owner: None,
        };
        let list = engine.list().unwrap();
        assert_eq!(
            list["nodes"][0]["guest"],
            json!({"online": true, "version": "0.2.130", "last_seen": 1_760_000_000u64})
        );
        let _ = fs::remove_dir_all(paths.labs.parent().unwrap());
    }

    /// EVALUATION I1: Show path and Live wire build their runner from `vm::LongRunner`; it must run a command with its own time limit
    /// (before, it fell back to the trait's "cannot run a command with its own time limit" error and every probe failed).
    #[test]
    fn the_plain_runner_runs_a_command_with_its_own_time_limit() {
        let runner = LongRunner;
        let (ok, out) = runner
            .run_limited("echo", &["probe"], None, Duration::from_secs(5))
            .expect("the runner must support run_limited");
        assert!(ok);
        assert_eq!(out.trim(), "probe");
        let (ok, _) = runner
            .run_limited("false", &[], None, Duration::from_secs(5))
            .expect("a failing command keeps its output and says it failed");
        assert!(!ok);
        let (_, out) = runner
            .run_limited("cat", &[], Some("typed"), Duration::from_secs(5))
            .expect("input goes to the program's standard input");
        assert_eq!(out.trim(), "typed");
    }
}
