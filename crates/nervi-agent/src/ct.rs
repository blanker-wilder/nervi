//! The container engine (PROMPT §4.4): pure LXC, driven with the `lxc-*` tools and argument lists. One node is one container
//! `nervi-<lab>-<node>`, defined in LXC's own folder for this account (`<lxc dir>/<name>/config`, so `lxc-ls` and the machine list see it;
//! `lxc` says how the folder is chosen and every command is given it as `-P`) with its writable layer in
//! `/var/lib/nervi/labs/<lab>/<node>/{upper,work}`. Its root is an overlayfs: the image unpacked once (`<sha256>/rootfs`) is the
//! read-only lower layer for every container made from it, so making a node copies nothing.
//!
//! **Unprivileged by default**: the container gets a user-namespace map (`lxc.idmap`, 65536 ids starting at `id_base`, 100000 unless the host's
//! `/etc/subuid` says otherwise), so root inside is an ordinary high uid on the host. Files in the image belong to uid 0, so for such a map the
//! image is shifted once into `<sha256>/rootfs-<id_base>` (a copy owned by the mapped range), which is the lower layer. **Privileged** is an
//! explicit per-node choice: no map, the unshifted image, root in the container is root on the computer; the answers say so.

use crate::images::is_sha256;
use crate::lxc;
use crate::vm::{domain_name, node_kind, state_word, valid_name, Paths};
use crate::workloads::{both_outputs, capture_program, run_program, run_program_input, Runner};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const DEFAULT_ID_BASE: u32 = 100_000;
pub const ID_COUNT: u32 = 65_536;
const COMMAND_LIMIT: Duration = Duration::from_secs(60);
/// How long a container has to stop when asked nicely, before it is killed.
const STOP_GRACE: u32 = 30;
const CPU_PERIOD: u32 = 100_000;
const PIDS_MAX: u32 = 4096;
const DISK_FILE: &str = "disk.img";
/// The longest a setup script may run; the shortest is one second.
pub const MAX_SCRIPT_SECONDS: u32 = 1800;
/// The most a setup script may be (a request cannot carry more than this through the hub either).
const MAX_SCRIPT_LEN: usize = 256 * 1024;
/// How much of a setup script's output is kept, in `setup.log` and in the answer.
const SETUP_LOG_LIMIT: usize = 64 * 1024;
/// Where LXC keeps the accounts that may make network devices without root.
const USERNET_FILE: &str = "/etc/lxc/lxc-usernet";

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Profile {
    pub ram_mb: u32,
    pub vcpus: u32,
    #[serde(default)]
    pub nic_count: u32,
    /// root in the container is root on the computer (default: no)
    #[serde(default)]
    pub privileged: bool,
    /// most processes at once (default PIDS_MAX)
    #[serde(default)]
    pub pids: Option<u32>,
    /// a hard limit on what the container writes, in GB, kept in a file of that size on the computer; none: no limit
    #[serde(default)]
    pub disk_gb: Option<u32>,
    /// this container's own cap, in microseconds per 100 ms; the site sends the lab's whole budget and the agent never raises a device
    /// above its own vCPUs. None: the device's own vCPUs are its cap.
    #[serde(default)]
    pub cpu_quota: Option<u32>,
    /// the lab's whole CPU budget in vCPUs. When set (with `cpu_owner`), every machine of the lab runs in one lab slice under the
    /// owner's person slice, so the devices share it work-conservingly (one busy device gets all of it). None: no slice (a site older
    /// than this setting).
    #[serde(default)]
    pub cpu_budget: Option<u32>,
    /// the lab owner's person id: the slice and its budget belong to that person (PROMPT §10.2 item 309). Required with `cpu_budget`.
    #[serde(default)]
    pub cpu_owner: Option<u64>,
    /// the owner's own vCPU quota on this computer, which is the ceiling over all their labs. None: no quota (the computer's owner).
    #[serde(default)]
    pub cpu_person: Option<u32>,
    /// extra settings for the container's config file, `key = value` each (a playground's "Advanced config"); only the keys `check_extra` allows
    #[serde(default)]
    pub extra: Vec<String>,
    /// containers inside this one (Docker, LXC): the mounts and the security profile that need
    #[serde(default)]
    pub nesting: bool,
    /// `extra` may hold any LXC setting except the ones Nervi owns (see `OWNED_KEYS`); only on the person's own computer
    #[serde(default)]
    pub unrestricted: bool,
    /// "copy" gives the container a root filesystem of its own; "overlay" (the default) shares the image as a read-only lower layer
    #[serde(default)]
    pub rootfs: Option<String>,
    /// the name the container knows itself by (default: the container's name, `nervi-<lab>-<node>`)
    #[serde(default)]
    pub hostname: Option<String>,
}

/// The root filesystem mode a profile asks for: `copy` or `overlay` (the default).
pub fn rootfs_mode(p: &Profile) -> &str {
    p.rootfs.as_deref().unwrap_or("overlay")
}

/// A hostname the container may carry: one DNS label, which is what a machine name is.
pub fn valid_hostname(host: &str) -> bool {
    let b = host.as_bytes();
    (1..=63).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn check_hostname(host: &str) -> Result<(), String> {
    if valid_hostname(host) {
        Ok(())
    } else {
        Err("the hostname must be a name of 1 to 63 lower-case letters, digits or dashes, starting and ending with a letter or digit".into())
    }
}

/// Settings Nervi writes itself (or refuses because they move the container out of the cgroup its limits are in), and the ones that would let
/// a container lift the limits it was given or change what it is: never accepted in `extra`, even unrestricted.
const OWNED_KEYS: [&str; 15] = [
    "lxc.cgroup2.memory.max",
    "lxc.cgroup2.memory.swap.max",
    "lxc.cgroup2.cpu.max",
    "lxc.cgroup2.pids.max",
    "lxc.rootfs.path",
    "lxc.rootfs.options",
    "lxc.idmap",
    "lxc.uts.name",
    "lxc.arch",
    "lxc.start.auto",
    "lxc.signal.halt",
    "lxc.signal.reboot",
    "lxc.include",
    "lxc.hook.version",
    "lxc.cgroup.relative",
];

/// Settings LXC acts on as root in the computer's own namespaces (hooks run host commands, log and console files are written on the host,
/// `lxc.namespace.*` can join the host's namespaces or drop the user namespace, the cgroup v1 and `lxc.cgroup.dir` keys move the container
/// out of its limits, `lxc.seccomp.notify.*` talks to a host socket): never accepted in `extra`, even unrestricted, so the most a bad site can
/// do with Unrestricted is change the container, not take the computer.
const HOST_SIDE_PREFIXES: [&str; 8] = [
    "lxc.hook.",
    "lxc.log.",
    "lxc.namespace.",
    "lxc.cgroup.",
    "lxc.rootfs.",
    "lxc.monitor.",
    "lxc.seccomp.notify.",
    "lxc.mount.fstab",
];
const HOST_SIDE_KEYS: [&str; 3] = ["lxc.console.logfile", "lxc.console.path", "lxc.mount"];

/// The lines Nesting adds: the mounts a container runtime needs read-write, and no AppArmor profile in the way. Best effort: Docker in an
/// unprivileged container may need more, which the Advanced config can add.
pub const NESTING_LINES: [&str; 2] = [
    "lxc.mount.auto = proc:rw sys:rw cgroup:rw",
    "lxc.apparmor.profile = unconfined",
];

/// The most extra setting lines one container may have.
pub const MAX_EXTRA: usize = 20;
/// The overlay mount option that lets a package manager rename a directory that only exists in the image (without it, dpkg fails with
/// EXDEV). It has to be on the mount from the start; a live remount inside the container is refused.
pub const REDIRECT_OPTION: &str = "lxc.rootfs.options = redirect_dir=on";
/// The mount option for an overlay that is mounted inside the container's user namespace (an unprivileged container of an
/// unprivileged agent). There the kernel refuses the `trusted.*` attributes overlayfs marks folders with, so a folder made inside
/// an image's folder could not be renamed ("Invalid cross-device link" from dpkg and apt) and removing an image folder failed with an
/// input/output error. With `userxattr` the marks are `user.*` attributes, which the namespace may write. Linux 5.11 and later.
pub const USERXATTR_OPTION: &str = "lxc.rootfs.options = userxattr";

/// The settings with `userxattr` as the overlay's option (in place of the redirect line), `None` when the root is not an overlay.
pub fn with_userxattr(text: &str) -> Option<String> {
    if !text.lines().any(|l| l.starts_with("lxc.rootfs.path = overlay:")) {
        return None;
    }
    let mut out = String::new();
    for line in text.lines() {
        if line.trim() == REDIRECT_OPTION || line.trim() == USERXATTR_OPTION {
            continue;
        }
        out.push_str(line);
        out.push('\n');
        if line.starts_with("lxc.rootfs.path = overlay:") {
            out.push_str(USERXATTR_OPTION);
            out.push('\n');
        }
    }
    Some(out)
}

fn word_chars(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// Checks one extra setting line (`key = value`) against the settings a person may change on a container. These only tune the container's own
/// limits and environment; nothing that mounts host files, allows devices, runs hooks, changes the security profile or overrides the memory,
/// CPU, process or swap limits Nervi sets. Returns the line as it is written to the config.
pub fn check_extra_line(line: &str, unrestricted: bool) -> Result<String, String> {
    let (key, value) = line
        .split_once('=')
        .map(|(k, v)| (k.trim(), v.trim()))
        .ok_or_else(|| format!("\"{line}\" is not key = value (with an equals sign)"))?;
    if value.len() > 200 || value.chars().any(|c| c.is_control()) {
        return Err(format!("{key} needs a value of up to 200 plain characters"));
    }
    if unrestricted {
        // any LXC setting, empty value included (`lxc.cap.drop =` keeps every capability), except the ones Nervi owns
        let named = key.starts_with("lxc.")
            && key.len() > 4
            && key.len() <= 80
            && key
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
        if !named {
            return Err(format!("\"{key}\" is not an LXC setting name"));
        }
        let owned = OWNED_KEYS.contains(&key)
            || (key.starts_with("lxc.net.") && !key.ends_with(".mtu"))
            || key.starts_with("lxc.signal.");
        if owned {
            return Err(format!("{key} is set by Nervi and cannot be changed"));
        }
        if HOST_SIDE_KEYS.contains(&key) || HOST_SIDE_PREFIXES.iter().any(|p| key.starts_with(p)) {
            return Err(format!(
                "{key} acts on the computer itself, not the container, and is not accepted"
            ));
        }
        if key == "lxc.mount.entry" {
            mount_entry_source(value)?;
        }
        return Ok(format!("{key} = {value}").trim_end().to_string());
    }
    if value.is_empty() {
        return Err(format!("{key} needs a value of up to 200 plain characters"));
    }
    let digits = |lo: u64, hi: u64| value.parse::<u64>().is_ok_and(|n| (lo..=hi).contains(&n));
    let ok = match key {
        "lxc.environment" => value.split_once('=').is_some_and(|(n, v)| {
            n.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && word_chars(n, "_")
                && !v.is_empty()
        }),
        "lxc.cgroup2.memory.high" => {
            value == "max"
                || (word_chars(value, "")
                    && value
                        .trim_end_matches(['K', 'M', 'G'])
                        .parse::<u64>()
                        .is_ok())
        }
        "lxc.cgroup2.cpu.weight" => digits(1, 10_000),
        "lxc.init.cwd" => value.starts_with('/') && word_chars(&value[1..], "/._-"),
        k if k.starts_with("lxc.sysctl.net.") => {
            word_chars(&k["lxc.sysctl.net.".len()..], "._-") && word_chars(value, "._:-")
        }
        k if k.starts_with("lxc.net.") && k.ends_with(".mtu") => {
            let n = &k["lxc.net.".len()..k.len() - ".mtu".len()];
            n.parse::<u8>().is_ok_and(|n| n < 32) && digits(576, 9000)
        }
        _ => return Err(format!("{key} is not a setting you can change here")),
    };
    if ok {
        Ok(format!("{key} = {value}"))
    } else {
        Err(format!("{key} does not accept \"{value}\""))
    }
}

/// The folder on the computer a container's `lxc.mount.entry` lines may bind: `<node dir>/shared`, made for it and owned by its root. The
/// node dir is root's, so nothing in the container can swap the folder for a link; binding anything inside it is refused, since the container
/// could have made that a link to a host path.
pub fn shared_folder(node_dir: &Path) -> PathBuf {
    node_dir.join("shared")
}

/// The source of an `lxc.mount.entry` value (`source target type options [dump pass]`), once it is a bind of an absolute path onto a target
/// inside the container: the target relative and without `..`. Which source is allowed is checked by `check_mounts`.
fn mount_entry_source(value: &str) -> Result<&str, String> {
    let fields: Vec<&str> = value.split_whitespace().collect();
    let refuse = || {
        Err("lxc.mount.entry must bind the playground's own folder: `<folder> <path in the container> none bind,create=dir 0 0`".to_string())
    };
    let [source, target, _kind, options, ..] = fields[..] else {
        return refuse();
    };
    let bind = options.split(',').any(|o| o == "bind" || o == "rbind");
    if !bind
        || !source.starts_with('/')
        || target.starts_with('/')
        || target.split('/').any(|p| p == "..")
        || source.split('/').any(|p| p == "..")
    {
        return refuse();
    }
    Ok(source)
}

/// Every `lxc.mount.entry` binds exactly `folder` (see `shared_folder`). Returns whether there is one, so the folder is made only when used.
pub fn check_mounts(extra: &[String], folder: &Path) -> Result<bool, String> {
    let want = folder.to_string_lossy();
    let mut any = false;
    for line in extra {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "lxc.mount.entry" {
            continue;
        }
        let source = mount_entry_source(value.trim())?;
        if source.trim_end_matches('/') != want {
            return Err(format!("lxc.mount.entry may only bind this playground's folder on the computer, {want} (not {source})"));
        }
        any = true;
    }
    Ok(any)
}

/// Every line must pass `check_extra_line`; at most MAX_EXTRA lines.
pub fn check_extra(lines: &[String], unrestricted: bool) -> Result<Vec<String>, String> {
    if lines.len() > MAX_EXTRA {
        return Err(format!("at most {MAX_EXTRA} advanced settings"));
    }
    lines
        .iter()
        .map(|l| check_extra_line(l, unrestricted))
        .collect()
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct Spec {
    pub lab: String,
    pub node: String,
    /// sha256 of the container image (a root filesystem tarball in the image store, already unpacked)
    pub image: String,
    pub profile: Profile,
    /// The guest agent to put in this container's own root (base64 and its sha256). It reaches the agent over the node's channel
    /// (`guestchan.rs`), so there is no code, site address or token.
    #[serde(default)]
    pub guest: Option<crate::vm::Guest>,
}

pub fn check_spec(spec: &Spec) -> Result<(), String> {
    if !valid_name(&spec.lab) || !valid_name(&spec.node) {
        return Err(
            "a lab or node name is not allowed (lower-case letters, digits and dashes)".into(),
        );
    }
    if !is_sha256(&spec.image) {
        return Err("the image must be a sha256".into());
    }
    let p = &spec.profile;
    if !(16..=262_144).contains(&p.ram_mb) {
        return Err("memory must be between 16 and 262144 MB".into());
    }
    if !(1..=64).contains(&p.vcpus) {
        return Err("CPUs must be between 1 and 64".into());
    }
    if p.nic_count > 32 {
        return Err("at most 32 network ports".into());
    }
    if p.pids.is_some_and(|n| !(64..=32_768).contains(&n)) {
        return Err("the process limit must be between 64 and 32768".into());
    }
    if p.disk_gb.is_some_and(|n| !(1..=4096).contains(&n)) {
        return Err("the disk limit must be between 1 and 4096 GB".into());
    }
    if p.cpu_budget.is_some_and(|n| !crate::slice::valid_budget(n)) {
        return Err("a lab's CPU budget must be between 1 and 64 vCPUs".into());
    }
    if p.cpu_person.is_some_and(|n| !crate::slice::valid_budget(n)) {
        return Err("a person's CPU budget must be between 1 and 64 vCPUs".into());
    }
    if p.cpu_owner.is_some_and(|n| !crate::slice::valid_owner(n)) {
        return Err("that is not a person on this site".into());
    }
    if p.cpu_budget.is_some() != p.cpu_owner.is_some() {
        return Err("a CPU budget needs the lab owner's id (and the other way round)".into());
    }
    if p.cpu_quota
        .is_some_and(|n| !(1..=64 * 100_000).contains(&n))
    {
        return Err("a CPU share must be between 1 and 6400000 microseconds per 100 ms".into());
    }
    if !matches!(rootfs_mode(p), "copy" | "overlay") {
        return Err("the root filesystem must be copy or overlay".into());
    }
    if let Some(host) = &p.hostname {
        check_hostname(host)?;
    }
    check_extra(&p.extra, p.unrestricted)?;
    Ok(())
}

/// The id range an unprivileged container is mapped to: the first `root:<start>:<count>` of /etc/subuid with room for 65536 ids, else 100000.
pub fn id_base_from(subuid: &str) -> u32 {
    id_base_for(subuid, "root")
}

/// The id range for the account the agent runs as. An ordinary agent cannot map root's range with `newuidmap`, so it must use its own line
/// in /etc/subuid (navy-agent); root uses root's. The first line with room for 65536 ids wins, else 100000.
pub fn id_base_for(subuid: &str, user: &str) -> u32 {
    subuid
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.trim().split(':').collect();
            if f.len() == 3 && f[0] == user {
                Some((f[1].parse::<u32>().ok()?, f[2].parse::<u32>().ok()?))
            } else {
                None
            }
        })
        .find(|(start, count)| *count >= ID_COUNT && *start > 0)
        .map(|(start, _)| start)
        .unwrap_or(DEFAULT_ID_BASE)
}

/// Whether a path is safe to write into a config file: plain characters, no spaces or newlines (LXC reads one setting per line).
fn plain_path(p: &Path) -> Result<String, String> {
    let s = p.to_string_lossy().to_string();
    if s.starts_with('/')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-'))
    {
        Ok(s)
    } else {
        Err(format!(
            "the folder {s} has characters Nervi does not put in a container's settings"
        ))
    }
}

/// LXC's `lxc.arch` for this computer.
fn lxc_arch(host_arch: &str) -> &'static str {
    if host_arch == "aarch64" {
        "aarch64"
    } else {
        "linux64"
    }
}

/// The signals that ask a container's init to power off and to reboot: busybox init (Alpine) and systemd each want their own; LXC's default
/// (SIGPWR) is not understood by either, and the container would wait out the whole grace period before being killed.
pub fn init_signals(lower: &Path) -> Option<(&'static str, &'static str)> {
    if lower.join("etc/alpine-release").is_file() {
        return Some(("SIGUSR2", "SIGTERM"));
    }
    let init_is_systemd = fs::read_link(lower.join("sbin/init"))
        .map(|t| t.to_string_lossy().contains("systemd"))
        .unwrap_or(false)
        || lower.join("lib/systemd/systemd").is_file()
        || lower.join("usr/lib/systemd/systemd").is_file();
    init_is_systemd.then_some(("SIGRTMIN+4", "SIGINT"))
}

/// Where a copy root filesystem lives: `disk/rootfs` inside the container's limited disk when it has one, else `rootfs` beside its layers.
pub fn copy_root(dir: &Path) -> PathBuf {
    if dir.join(DISK_FILE).is_file() {
        dir.join("disk").join("rootfs")
    } else {
        dir.join("rootfs")
    }
}

/// The writable root of a container: its own copied tree, or the upper layer of its overlay.
fn writable_root(spec: &Spec, dir: &Path) -> PathBuf {
    if rootfs_mode(&spec.profile) == "copy" {
        copy_root(dir)
    } else {
        dir.join("upper")
    }
}

/// The sha256 of the guest program already in the container's root, when one is there.
pub fn installed_guest(spec: &Spec, dir: &Path) -> Option<String> {
    let bytes = fs::read(writable_root(spec, dir).join("usr/local/bin/nervi-guest")).ok()?;
    Some(
        Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// Whether the guest program this spec carries is already in the container's root (or there is none to install).
fn guest_current(spec: &Spec, dir: &Path) -> bool {
    match &spec.guest {
        None => true,
        Some(guest) => {
            installed_guest(spec, dir).as_deref() == Some(guest.sha256.to_ascii_lowercase().as_str())
        }
    }
}

/// Whether the container already has the guest unit: a later apply that no longer carries the program keeps the mount.
fn has_guest_unit(spec: &Spec, dir: &Path) -> bool {
    writable_root(spec, dir)
        .join("etc/systemd/system/nervi-guest.service")
        .is_file()
}

/// The container's settings file.
pub fn config_text(
    spec: &Spec,
    lower: &Path,
    upper: &Path,
    id_base: u32,
    host_arch: &str,
) -> Result<String, String> {
    config_text_with(spec, lower, upper, id_base, host_arch, None)
}

/// [`config_text`] with the site's management port: that veth gets the reserved address, so the container needs no DHCP client.
pub fn config_text_with(
    spec: &Spec,
    lower: &Path,
    upper: &Path,
    id_base: u32,
    host_arch: &str,
    mgmt: Option<&crate::mgmtnet::Nic>,
) -> Result<String, String> {
    config_text_guest(spec, lower, upper, id_base, host_arch, mgmt, None)
}

/// [`config_text_with`] with the folder that holds the node's guest socket: it is mounted at `/var/lib/nervi` in the container, so
/// `nervi-guest` reaches the agent over `/run/nervi/guest.sock` (`guestchan.rs`).
pub fn config_text_guest(
    spec: &Spec,
    lower: &Path,
    upper: &Path,
    id_base: u32,
    host_arch: &str,
    mgmt: Option<&crate::mgmtnet::Nic>,
    guest_dir: Option<&Path>,
) -> Result<String, String> {
    let name = domain_name(&spec.lab, &spec.node);
    let p = &spec.profile;
    let mode = rootfs_mode(p);
    if !matches!(mode, "copy" | "overlay") {
        return Err("the root filesystem must be copy or overlay".into());
    }
    let uts = match p.hostname.as_deref() {
        Some(host) => {
            check_hostname(host)?;
            host
        }
        None => name.as_str(),
    };
    let mut c = String::new();
    c.push_str("# made by nervi-agent; changes are overwritten\n");
    // A lab with a CPU budget starts its containers inside that lab's slice, which is under the owner's person slice (slice.rs). LXC
    // must then make `lxc.payload.<name>` under the unit it was started in; without this it creates the cgroup at the root of the
    // hierarchy and the slice does not hold it.
    if p.cpu_budget.is_some() && p.cpu_owner.is_some() {
        c.push_str("lxc.cgroup.relative = 1\n");
    }
    c.push_str("lxc.include = /usr/share/lxc/config/common.conf\n");
    if !p.privileged {
        c.push_str("lxc.include = /usr/share/lxc/config/userns.conf\n");
    }
    c.push_str(&format!(
        "lxc.arch = {}\nlxc.uts.name = {uts}\n",
        lxc_arch(host_arch)
    ));
    if !p.privileged {
        c.push_str(&format!(
            "lxc.idmap = u 0 {id_base} {ID_COUNT}\nlxc.idmap = g 0 {id_base} {ID_COUNT}\n"
        ));
    }
    match mode {
        "copy" => {
            // the container's own tree; the folder holding the layers says whether the disk holds it too
            let base = upper
                .parent()
                .ok_or_else(|| "the layer folder has no parent".to_string())?;
            c.push_str(&format!(
                "lxc.rootfs.path = dir:{}\n",
                plain_path(&base.join("rootfs"))?
            ));
        }
        _ => {
            c.push_str(&format!(
                "lxc.rootfs.path = overlay:{}:{}\n",
                plain_path(lower)?,
                plain_path(upper)?
            ));
            // a directory rename in the lower layer (dpkg does this) needs redirects; hosts that refuse them are retried without
            // this line by `power` (see REDIRECT_OPTION)
            c.push_str(&format!("{REDIRECT_OPTION}\n"));
        }
    }
    // One veth per port, named on the host so the networks code can find it. Every one starts on the parked bridge: an unprivileged
    // container may only create a veth on a bridge named in /etc/lxc/lxc-usernet, and one constant name is a quota the installer can
    // grant. The agent moves the host end to a cable or the management bridge after the start.
    let ports = p.nic_count.max(mgmt.map_or(0, |nic| nic.port + 1));
    if ports == 0 {
        c.push_str("lxc.net.0.type = empty\n");
    }
    for port in 0..ports {
        c.push_str(&format!(
            "lxc.net.{port}.type = veth\nlxc.net.{port}.veth.pair = {}\nlxc.net.{port}.name = eth{port}\nlxc.net.{port}.hwaddr = {}\nlxc.net.{port}.flags = up\nlxc.net.{port}.link = {}\n",
            crate::net::port_dev(&spec.lab, &spec.node, port),
            crate::vm::mac_for(&spec.lab, &spec.node, port),
            crate::vm::PARKED_BRIDGE
        ));
        // the management port's reserved address: nothing in the container has to ask for it
        if let Some(nic) = mgmt.filter(|nic| nic.port == port) {
            c.push_str(&format!(
                "lxc.net.{port}.ipv4.address = {}/24\n",
                nic.address
            ));
        }
    }
    if let Some((halt, reboot)) = init_signals(lower) {
        c.push_str(&format!(
            "lxc.signal.halt = {halt}\nlxc.signal.reboot = {reboot}\n"
        ));
    }
    c.push_str(&format!(
        "lxc.cgroup2.memory.max = {}\n",
        p.ram_mb as u64 * 1024 * 1024
    ));
    // the device's own vCPUs cap it; a CPU budget gives it no more than its share of the lab's, so the shares add up to the budget
    let own = p.vcpus as u64 * CPU_PERIOD as u64;
    let quota = p.cpu_quota.map(|q| (q as u64).min(own)).unwrap_or(own);
    c.push_str(&format!("lxc.cgroup2.cpu.max = {quota} {CPU_PERIOD}\n"));
    // swap would let a container use more memory than it was given
    c.push_str("lxc.cgroup2.memory.swap.max = 0\n");
    c.push_str(&format!(
        "lxc.cgroup2.pids.max = {}\nlxc.start.auto = 0\n",
        p.pids.unwrap_or(PIDS_MAX)
    ));
    // nproc reads the affinity mask, so a container only sees its own vCPUs when the cpuset controller pins it. The controller must be
    // delegated to the account's user manager (the installer's drop-in); without it this line is left out and the start still works.
    // `nproc` reads the affinity mask, so a container only sees its own vCPUs when the cpuset controller pins it. `power` makes sure
    // the controller is enabled down to the account's app.slice first, where LXC's own scope is created.
    if !p.privileged {
        if let Some(list) = crate::workloads::cpuset_line(&spec.lab, &spec.node, p.vcpus) {
            c.push_str(&format!("lxc.cgroup2.cpuset.cpus = {list}\n"));
        }
    }
    if p.nesting {
        c.push_str("# nesting\n");
        for line in NESTING_LINES {
            c.push_str(line);
            c.push('\n');
        }
    }
    let extra = check_extra(&p.extra, p.unrestricted)?;
    if !extra.is_empty() {
        c.push_str("# advanced settings\n");
        for line in extra {
            c.push_str(&line);
            c.push('\n');
        }
    }
    if let Some(dir) = guest_dir {
        // the node's own runtime folder, where the agent listens for this container's guest
        c.push_str(&format!(
            "lxc.mount.entry = {} {} none bind,create=dir 0 0\n",
            plain_path(dir)?,
            GUEST_DIR_TARGET
        ));
    }
    Ok(c)
}

/// The folder inside a container the node's guest socket folder is mounted at (LXC's mount entries are relative to the root).
const GUEST_DIR_TARGET: &str = "var/lib/nervi";

/// Whether a container's config already carries the reserved address of its management port and the resolver file.
fn has_mgmt_lines(
    config: &Path,
    mgmt: Option<&crate::mgmtnet::Nic>,
    resolv: Option<&Path>,
) -> bool {
    let Some(nic) = mgmt else {
        return true;
    };
    let address = format!("lxc.net.{}.ipv4.address = {}/24", nic.port, nic.address);
    let Ok(text) = fs::read_to_string(config) else {
        return false;
    };
    if !text.lines().any(|line| line == address) {
        return false;
    }
    match resolv {
        Some(path) => fs::read_to_string(path).is_ok_and(|t| t.contains("nameserver ")),
        None => true,
    }
}

/// A container resolves through the host: it has no DHCP client on the management port, so nothing else would write `/etc/resolv.conf`.
/// The file is written into the container's own writable layer, replacing an image's symlink (systemd-resolved points at a path that does
/// not exist inside an unprivileged container), and it stays across restarts because it is part of the container's disk.
pub(crate) fn write_container_resolv(
    paths: &Paths,
    spec: &Spec,
    nic: &crate::mgmtnet::Nic,
    owner: Option<u32>,
) -> Result<PathBuf, String> {
    let dir = paths.node_dir(&spec.lab, &spec.node);
    let writable = if rootfs_mode(&spec.profile) == "copy" {
        copy_root(&dir)
    } else {
        dir.join("upper")
    };
    let target = writable.join("etc").join("resolv.conf");
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot make {}: {e}", parent.display()))?;
    }
    // replacing the image's symlink: a file in the upper layer hides it, and overwriting its target is not ours to do
    if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
        let _ = fs::remove_file(&target);
    }
    fs::write(&target, format!("nameserver {}\n", nic.host_address()))
        .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
    // An unprivileged container's root is a mapped uid: every folder made here must belong to it, or the container sees a read-only
    // filesystem (and the guest agent cannot write `/etc/nervi-guest` or `/tmp`).
    if let Some(id) = owner {
        use std::os::unix::fs::chown;
        let _ = chown(&writable, Some(id), Some(id));
        if let Some(parent) = target.parent() {
            let _ = chown(parent, Some(id), Some(id));
        }
        let _ = chown(&target, Some(id), Some(id));
    }
    Ok(target)
}

pub fn spec_digest(spec: &Spec, id_base: u32) -> String {
    spec_digest_with(spec, id_base, None)
}

/// [`spec_digest`] with the management port (its number and its reserved address): a changed one is a container defined again.
fn spec_digest_with(spec: &Spec, id_base: u32, mgmt: Option<&crate::mgmtnet::Nic>) -> String {
    spec_digest_full(spec, id_base, mgmt, spec.profile.cpu_quota)
}

/// [`spec_digest_with`] with the CPU share given: a running container whose only change is that share is not refused (2026-11-24).
fn spec_digest_full(
    spec: &Spec,
    id_base: u32,
    mgmt: Option<&crate::mgmtnet::Nic>,
    quota: Option<u32>,
) -> String {
    let p = &spec.profile;
    let text = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        spec.lab,
        spec.node,
        spec.image,
        p.ram_mb,
        p.vcpus,
        p.nic_count,
        p.privileged,
        if p.privileged { 0 } else { id_base },
        p.pids.unwrap_or(PIDS_MAX),
        p.disk_gb.unwrap_or(0),
        quota.unwrap_or(0)
    );
    // the lab's CPU slice (owner, budget, the person's quota): only counted when set, so a container made before the
    // slices existed keeps its digest until its lab sends them
    let text = match (p.cpu_budget, p.cpu_owner) {
        (Some(budget), Some(owner)) => {
            format!("{text}|slice={owner}:{budget}:{}", p.cpu_person.unwrap_or(0))
        }
        _ => text,
    };
    // only counted when there are some, so a container made before advanced settings existed keeps its digest
    let text = if p.extra.is_empty() {
        text
    } else {
        format!("{text}|{}", p.extra.join(";"))
    };
    let text = if p.nesting {
        format!("{text}|nesting")
    } else {
        text
    };
    let text = if p.unrestricted && !p.extra.is_empty() {
        format!("{text}|unrestricted")
    } else {
        text
    };
    // only counted when set, so a container made before these settings existed keeps its digest
    let text = match &p.hostname {
        Some(host) => format!("{text}|host={host}"),
        None => text,
    };
    let text = if rootfs_mode(p) == "copy" {
        format!("{text}|copy")
    } else {
        text
    };
    // only counted when there is a management port, so every other container keeps the digest it had
    let text = match mgmt {
        Some(nic) => format!("{text}|mgmt={}:{}", nic.port, nic.address),
        None => text,
    };
    Sha256::digest(text.as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A copy of the unpacked image whose files belong to the mapped id range: `cp -a` keeps modes, links and times, then every owner is
/// moved by `id_base`. Done once per image and range, in a work folder that is renamed into place only when finished.
pub fn shift_tree(root: &Path, id_base: u32) -> Result<(), String> {
    fn walk(path: &Path, base: u32) -> Result<(), String> {
        let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let c = std::ffi::CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| "a file name has a NUL".to_string())?;
        let rc = unsafe { libc::lchown(c.as_ptr(), meta.uid() + base, meta.gid() + base) };
        if rc != 0 {
            return Err(format!(
                "cannot change the owner of {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
                walk(&entry.map_err(|e| e.to_string())?.path(), base)?;
            }
        }
        Ok(())
    }
    walk(root, id_base)
}

/// The opposite of `shift_tree`: owners inside the mapped range go back to what they are inside the container.
pub fn unshift_tree(root: &Path, id_base: u32) -> Result<(), String> {
    fn walk(path: &Path, base: u32) -> Result<(), String> {
        let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let c = std::ffi::CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| "a file name has a NUL".to_string())?;
        let rc = unsafe {
            libc::lchown(
                c.as_ptr(),
                meta.uid().saturating_sub(base),
                meta.gid().saturating_sub(base),
            )
        };
        if rc != 0 {
            return Err(format!(
                "cannot change the owner of {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
                walk(&entry.map_err(|e| e.to_string())?.path(), base)?;
            }
        }
        Ok(())
    }
    walk(root, id_base)
}

pub struct Engine<'a> {
    pub runner: &'a dyn Runner,
    pub paths: Paths,
    pub lxc_dir: PathBuf,
    pub host_arch: String,
    pub id_base: u32,
    /// the account the agent runs as (0 is root); tests set it to exercise both ways of copying a root filesystem
    pub euid: u32,
    /// move the files' owners (needs root); tests that run without it turn it off
    pub shift_owners: bool,
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

impl<'a> Engine<'a> {
    fn config_dir(&self, name: &str) -> PathBuf {
        self.lxc_dir.join(name)
    }

    /// Runs an `lxc-*` command in this engine's folder (see `lxc`): a container made by a non-root agent is not in root's folder, and
    /// without `-P` LXC would look in the folder of whoever runs it and answer "no such container".
    fn ensure_parked_bridge(&self) -> Result<(), String> {
        let bridge = crate::vm::PARKED_BRIDGE;
        if self.runner.run("ip", &["link", "show", bridge]).is_ok() {
            return Ok(());
        }
        self.runner
            .run("ip", &["link", "add", "name", bridge, "type", "bridge"])
            .map_err(|e| format!("could not make the bridge for unplugged ports: {e}"))?;
        self.runner
            .run("ip", &["link", "set", bridge, "up"])
            .map(|_| ())
    }

    fn lxc(&self, program: &str, args: &[&str]) -> Result<String, String> {
        lxc::run(self.runner, &self.lxc_dir, program, args)
    }

    /// Starts the container. A lab with a CPU budget starts it inside the lab's slice (`slice.rs`) through `systemd-run --user`; any
    /// other container is started the plain way.
    fn start_container(
        &self,
        lab: &str,
        node: &str,
        name: &str,
        log: &Path,
        budget: Option<crate::slice::LabBudget>,
    ) -> Result<String, String> {
        if let (Some(slice), true) = (budget, self.euid != 0) {
            crate::slice::ensure(slice.owner, lab, slice.person, slice.vcpus)?;
            if let Err(e) = crate::slice::start_container(slice.owner, lab, node, &self.lxc_dir, log) {
                return Err(format!("{e}{}", error_lines(log)));
            }
            return Ok(String::new());
        }
        let log_s = log.to_string_lossy().to_string();
        self.lxc(
            "lxc-start",
            &["-n", name, "-d", "-o", &log_s, "-l", "ERROR"],
        )
    }

    /// Give each of a running container's host veth ends the name the rest of the agent looks for (`port_dev`). The container side
    /// knows its peers' host ifindexes (`iflink`), which is the only stable link across the two namespaces.
    /// `None` when the container cannot be asked; `Some(false)` while it shows no `ethN` whose host end is there yet.
    fn rename_veths(&self, lab: &str, node: &str, name: &str) -> Option<bool> {
        let out = self.lxc("lxc-info", &["-n", name, "-p", "-H"]).ok()?;
        let pid = out.trim().parse::<u32>().ok()?;
        let Ok(entries) = fs::read_dir(format!("/proc/{pid}/root/sys/class/net")) else {
            return Some(false);
        };
        let mut found = false;
        for entry in entries.flatten() {
            let iface = entry.file_name().to_string_lossy().to_string();
            let Some(port) = iface
                .strip_prefix("eth")
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(link) = fs::read_to_string(entry.path().join("iflink")) else {
                continue;
            };
            let Ok(index) = link.trim().parse::<u64>() else {
                continue;
            };
            let want = crate::net::port_dev(lab, node, port);
            let Some(have) = Self::host_ifname(index) else {
                continue;
            };
            found = true;
            if have == want {
                continue;
            }
            let _ = self
                .runner
                .run("ip", &["link", "set", "dev", &have, "name", &want]);
        }
        Some(found)
    }

    /// A `reboot` typed inside a container restarts it without the agent: LXC gives it new `veth…` ends and its cables are gone.
    /// For each running lab container whose first port is missing under Nervi's name, the ends are renamed. Returns the labs to wire
    /// again.
    pub fn heal_restarted(&self) -> Vec<String> {
        let _guard = lock();
        let mut labs: Vec<String> = Vec::new();
        for lab in fs::read_dir(&self.paths.labs).into_iter().flatten().flatten() {
            let lab_name = lab.file_name().to_string_lossy().to_string();
            for entry in fs::read_dir(lab.path()).into_iter().flatten().flatten() {
                let node = entry.file_name().to_string_lossy().to_string();
                let Some(meta) = fs::read_to_string(entry.path().join("node.json"))
                    .ok()
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                else {
                    continue;
                };
                if meta["kind"] != json!("ct") || meta["nics"]["count"].as_u64().unwrap_or(0) == 0 {
                    continue;
                }
                if Path::new("/sys/class/net").join(crate::net::port_dev(&lab_name, &node, 0)).exists() {
                    continue;
                }
                let name = domain_name(&lab_name, &node);
                if !self.state_of(&name).is_ok_and(|s| s == "running") {
                    continue;
                }
                if self.rename_veths(&lab_name, &node, &name) == Some(true) && !labs.contains(&lab_name) {
                    labs.push(lab_name.clone());
                }
            }
        }
        labs
    }

    /// The host interface with this ifindex, read from sysfs.
    fn host_ifname(index: u64) -> Option<String> {
        let entries = fs::read_dir("/sys/class/net").ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(text) = fs::read_to_string(path.join("ifindex")) else {
                continue;
            };
            if text.trim().parse::<u64>().ok() == Some(index) {
                return Some(path.file_name()?.to_string_lossy().into_owned());
            }
        }
        None
    }

    /// The state LXC gives for `name`, in Nervi's words. When LXC cannot answer, this is an error that says which folder was asked,
    /// with LXC's own complaint: a container that is missing or was made in another folder must not look like "no state".
    fn state_of(&self, name: &str) -> Result<String, String> {
        let text = self
            .lxc("lxc-info", &["-n", name, "-s", "-H"])
            .map_err(|e| {
                if e.contains("took too long") && end_stuck_monitor(name) > 0 {
                    return format!("{name} did not answer in 15 s; its stuck LXC monitor was ended, so it is stopped now. Try again.");
                }
                format!(
                    "LXC cannot say what {name} is in {}: {e}",
                    self.lxc_dir.display()
                )
            })?;
        Ok(state_name(&text))
    }

    fn make_dir(&self, path: &Path, owner: Option<u32>) -> Result<(), String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(path)
            .map_err(|e| format!("cannot make {}: {e}", path.display()))?;
        if let Some(id) = owner {
            if self.shift_owners && self.euid != 0 {
                return crate::userns::give_to_container(self.runner, id, path, false);
            }
            let c = std::ffi::CString::new(path.to_string_lossy().as_bytes())
                .map_err(|_| "bad path".to_string())?;
            if self.shift_owners && unsafe { libc::chown(c.as_ptr(), id, id) } != 0 {
                return Err(format!(
                    "cannot change the owner of {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(())
    }

    /// Where a container's writable layer lives: `disk/{upper,work}` inside its limited disk when it has one, else `{upper,work}` beside it.
    fn layers(dir: &Path) -> (PathBuf, PathBuf) {
        let base = if dir.join(DISK_FILE).is_file() {
            dir.join("disk")
        } else {
            dir.to_path_buf()
        };
        (base.join("upper"), base.join("work"))
    }

    fn is_mounted(path: &Path) -> bool {
        let want = path.to_string_lossy();
        fs::read_to_string("/proc/mounts")
            .map(|t| {
                t.lines()
                    .any(|l| l.split(' ').nth(1) == Some(want.as_ref()))
            })
            .unwrap_or(false)
    }

    /// Makes the container's limited disk: a sparse file of the size (nothing is used until something is written), formatted and mounted.
    /// An unprivileged agent asks the root helper, because it cannot format or mount a loop image itself (review item 241).
    fn make_disk(&self, lab: &str, node: &str, dir: &Path, gb: u32) -> Result<(), String> {
        if self.euid != 0 {
            let uid = unsafe { libc::geteuid() };
            let gid = unsafe { libc::getegid() };
            return crate::disk_helper::prepare(lab, node, Some(gb), uid, gid, self.id_base);
        }
        let img = dir.join(DISK_FILE);
        if !img.is_file() {
            let file = fs::File::create(&img).map_err(|e| format!("cannot make the disk: {e}"))?;
            file.set_len(gb as u64 * 1024 * 1024 * 1024)
                .map_err(|e| format!("cannot make a disk of {gb} GB: {e}"))?;
            let img_s = plain_path(&img)?;
            if let Err(e) = self.runner.run(
                "mkfs.ext4",
                &[
                    "-q",
                    "-F",
                    "-m",
                    "0",
                    "-E",
                    "lazy_itable_init=1,nodiscard",
                    &img_s,
                ],
            ) {
                let _ = fs::remove_file(&img);
                return Err(format!("the disk could not be formatted: {e}"));
            }
        }
        self.mount_disk(lab, node, dir)
    }

    /// Mounts the container's limited disk if it has one and it is not mounted (a restart of the computer unmounts it).
    fn mount_disk(&self, lab: &str, node: &str, dir: &Path) -> Result<(), String> {
        let img = dir.join(DISK_FILE);
        if !img.is_file() {
            return Ok(());
        }
        if self.euid != 0 {
            let meta: Value = fs::read_to_string(dir.join("node.json"))
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or(Value::Null);
            let upper_uid = meta["id_base"].as_u64().unwrap_or(self.id_base as u64) as u32;
            let uid = unsafe { libc::geteuid() };
            let gid = unsafe { libc::getegid() };
            return crate::disk_helper::prepare(lab, node, None, uid, gid, upper_uid);
        }
        let mount = dir.join("disk");
        if Self::is_mounted(&mount) {
            return Ok(());
        }
        self.make_dir(&mount, None)?;
        self.runner
            .run(
                "mount",
                &[
                    "-o",
                    "loop,noatime",
                    &plain_path(&img)?,
                    &plain_path(&mount)?,
                ],
            )
            .map(|_| ())
            .map_err(|e| format!("the disk could not be mounted: {e}"))
    }

    fn unmount_disk(&self, lab: &str, node: &str, dir: &Path) {
        if self.euid != 0 {
            let _ = crate::disk_helper::release(lab, node);
            return;
        }
        let mount = dir.join("disk");
        if Self::is_mounted(&mount) {
            if let Ok(m) = plain_path(&mount) {
                if self.runner.run("umount", &[&m]).is_err() {
                    let _ = self.runner.run("umount", &["-l", &m]);
                }
            }
        }
    }

    /// Removes a folder that may hold a container's files (`userns::remove_tree`).
    fn clear(&self, path: &Path, id_base: u32) -> Result<(), String> {
        crate::userns::remove_tree(self.runner, id_base, path)
    }

    /// The folder holding the unpacked image to use as the lower layer; for an unprivileged container the shifted copy, made now if it is not there.
    fn lower_for(&self, spec: &Spec) -> Result<PathBuf, String> {
        let image_dir = self.paths.images.join(&spec.image);
        let plain = image_dir.join("rootfs");
        if !plain.is_dir() {
            return Err("that image is not an unpacked container image on this computer".into());
        }
        if spec.profile.privileged {
            return Ok(plain);
        }
        let shifted = image_dir.join(format!("rootfs-{}", self.id_base));
        if shifted.is_dir() {
            return Ok(shifted);
        }
        let work = image_dir.join(format!(".shift-{}", self.id_base));
        let _ = self.clear(&work, self.id_base);
        self.runner
            .run(
                "cp",
                &["-a", &plain.to_string_lossy(), &work.to_string_lossy()],
            )
            .map_err(|e| format!("could not copy the image: {e}"))?;
        if self.shift_owners {
            // an ordinary account gives the copy to the container's root from the namespace (the files of the unpacked image are all
            // the agent's); a root agent moves every owner by the block's first id
            let shifted = if self.euid != 0 {
                crate::userns::give_to_container(self.runner, self.id_base, &work, true)
            } else {
                shift_tree(&work, self.id_base)
            };
            if let Err(e) = shifted {
                let _ = self.clear(&work, self.id_base);
                return Err(e);
            }
        }
        fs::rename(&work, &shifted).map_err(|e| format!("cannot finish the shifted image: {e}"))?;
        Ok(shifted)
    }

    /// Fills a copy root filesystem from the image. As root, `cp -a` keeps every owner, and an unprivileged container's tree is then given
    /// to its id range. As an ordinary account, `lxc-usernsexec` copies with the container's own map, so the files are owned by `id_base` on
    /// the computer and appear to belong to root inside. A missing `lxc-usernsexec` is an error, never a silent fallback.
    fn copy_rootfs(&self, lower: &Path, dest: &Path, id_base: Option<u32>) -> Result<(), String> {
        let from = format!("{}/.", plain_path(lower)?);
        let to = format!("{}/", plain_path(dest)?);
        if self.euid == 0 {
            self.runner
                .run("cp", &["-a", &from, &to])
                .map_err(|e| format!("could not copy the image into the container's files: {e}"))?;
            if let Some(id) = id_base {
                let owner = format!("{id}:{id}");
                self.runner
                    .run("chown", &["-R", &owner, &to])
                    .map_err(|e| {
                        format!("could not give the container's files to its id range: {e}")
                    })?;
            }
            return Ok(());
        }
        if !self.runner.installed("lxc-usernsexec") {
            return Err("copying a container's files as an ordinary account needs lxc-usernsexec, and it is not installed".into());
        }
        let id = id_base.unwrap_or(self.id_base);
        let (u, g) = (
            format!("u:0:{id}:{ID_COUNT}"),
            format!("g:0:{id}:{ID_COUNT}"),
        );
        // The destination folder was made by the mapped root, so `cp --preserve` may set its own mode and times. `cp -r` keeps the owners
        // and modes that matter, without touching timestamps.
        self.runner
            .run(
                "lxc-usernsexec",
                &[
                    "-m",
                    &u,
                    "-m",
                    &g,
                    "--",
                    "cp",
                    "-r",
                    "--preserve=mode,ownership",
                    &from,
                    &to,
                ],
            )
            .map(|_| ())
            .map_err(|e| format!("could not copy the image into the container's files: {e}"))
    }

    /// Packs one tree, owners as numbers (the image format).
    fn tar_tree(&self, from: &Path, part: &Path) -> Result<(), String> {
        self.runner
            .run(
                "tar",
                &[
                    "-C",
                    &plain_path(from)?,
                    "-czpf",
                    &plain_path(part)?,
                    "--numeric-owner",
                    ".",
                ],
            )
            .map(|_| ())
            .map_err(|e| format!("could not pack the files: {e}"))
    }

    /// LXC's container root (a mapped high uid) must be able to walk through the agent's home to reach the image and lab layers.
    /// The home belongs to navy-agent, so this is a chmod of its own folder; root agents need nothing. Best effort: a failure is reported
    /// by the start itself.
    fn make_home_traversable(&self) {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                let _ = fs::set_permissions(home, fs::Permissions::from_mode(0o755));
            }
        }
    }

    /// Writes the guest agent and its unit into the container's writable root filesystem, before it starts. `owner` is the container's
    /// root on the host (the first mapped id) for an unprivileged container: the files are copied under the container's own id map, so
    /// they belong to its root (an ordinary agent cannot give files to a mapped id from outside the namespace). The payload is checked
    /// against its sha256; a bad one is refused before anything is written.
    fn install_guest(&self, spec: &Spec, dir: &Path, owner: Option<u32>) -> Result<(), String> {
        let Some(guest) = &spec.guest else {
            return Ok(());
        };
        if guest.b64.trim().is_empty() {
            return Err("the guest agent was not sent".into());
        }
        let bytes = nervi_proto::rpc::b64_decode(&guest.b64).ok_or("the guest agent is not base64")?;
        let sha: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if sha != guest.sha256.to_ascii_lowercase() {
            return Err("the guest agent does not match its sha256".into());
        }
        let root = writable_root(spec, dir);
        if !root.is_dir() {
            return Err("the container's files are not there yet".into());
        }
        // The container's root usually owns the writable layer, so the agent stages the files in its own folder first.
        let stage = dir.join(".guest-install");
        let _ = fs::remove_dir_all(&stage);
        let staged_bin = stage.join("usr/local/bin");
        fs::create_dir_all(&staged_bin).map_err(|e| format!("could not stage the guest agent: {e}"))?;
        fs::write(staged_bin.join("nervi-guest"), &bytes)
            .map_err(|e| format!("could not stage the guest agent: {e}"))?;
        fs::set_permissions(staged_bin.join("nervi-guest"), fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("could not set the guest agent's mode: {e}"))?;
        let staged_unit = stage.join("etc/systemd/system");
        fs::create_dir_all(&staged_unit)
            .map_err(|e| format!("could not stage nervi-guest.service: {e}"))?;
        fs::write(staged_unit.join("nervi-guest.service"), CT_GUEST_UNIT)
            .map_err(|e| format!("could not stage nervi-guest.service: {e}"))?;
        fs::set_permissions(
            staged_unit.join("nervi-guest.service"),
            fs::Permissions::from_mode(0o644),
        )
        .map_err(|e| format!("could not set nervi-guest.service's mode: {e}"))?;
        let (stage_s, root_s) = (
            stage.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        );
        let command = ["sh", "-c", GUEST_INSTALL_SCRIPT, "nervi-guest", stage_s.as_str(), root_s.as_str()];
        // root may write anywhere, and so may the agent when it still owns the layer; otherwise the copy goes through the
        // container's own id map, which is how an ordinary account reaches a layer time gave to the container
        let direct = self.euid == 0 || writable(&root);
        let installed = if direct {
            self.runner.run("sh", &command[1..])
        } else {
            crate::userns::run(self.runner, self.id_base, &command)
        };
        let _ = fs::remove_dir_all(&stage);
        installed.map_err(|e| format!("the guest agent could not be installed: {e}"))?;
        if self.euid == 0 {
            if let Some(id) = owner {
                use std::os::unix::fs::chown;
                for path in [
                    root.join("usr/local/bin/nervi-guest"),
                    root.join("etc/systemd/system/nervi-guest.service"),
                ] {
                    let _ = chown(&path, Some(id), Some(id));
                }
            }
        }
        Ok(())
    }

    /// Makes (or leaves as it is) one stopped container. Idempotent; a running one is not changed.
    pub fn apply(&self, spec: &Spec) -> Result<Value, String> {
        self.apply_with(spec, None)
    }

    /// [`apply`] with the site's `mgmt_port`: that veth belongs to the lab's management bridge (`mgmtnet.rs`) and carries the reserved
    /// address in its config. A lab without a management network ignores the field, so every start can send the same spec.
    pub fn apply_with(&self, spec: &Spec, mgmt_port: Option<u32>) -> Result<Value, String> {
        let nic = crate::mgmtnet::nic_for(&self.paths, &spec.lab, &spec.node, mgmt_port)?;
        if let Some(nic) = &nic {
            if nic.port > spec.profile.nic_count {
                return Err(format!(
                    "node {} has {} ports and can take one more for management, not port {}",
                    spec.node, spec.profile.nic_count, nic.port
                ));
            }
            // the bridge must exist before the container's veth is plugged into it
            crate::mgmtnet::ensure_bridge(self.runner, &nic.bridge, &nic.host)?;
        }
        let _guard = lock();
        let started = Instant::now();
        check_spec(spec)?;
        self.make_home_traversable();
        let name = domain_name(&spec.lab, &spec.node);
        let dir = self.paths.node_dir(&spec.lab, &spec.node);
        if node_kind(&dir).is_some_and(|k| k != "ct") {
            return Err("a virtual machine with that name exists in this lab".into());
        }
        let shares_folder = check_mounts(&spec.profile.extra, &shared_folder(&dir))?;
        // An unprivileged agent cannot format or mount a loop-backed ext4 image itself; the root helper does it (disk_helper.rs), so the
        // disk is real for an ordinary agent too. A computer without the helper keeps the old behaviour and says so. A copy root is
        // not covered: the copy is made by the account in its own mount namespace, so that mode still has no hard disk.
        let unprivileged_disk = self.euid != 0
            && crate::disk_helper::available()
            && rootfs_mode(&spec.profile) == "overlay";
        let mut effective_disk = if self.euid == 0 || unprivileged_disk {
            spec.profile.disk_gb
        } else {
            None
        };
        let mut disk_warning: Option<String> = None;
        let digest = spec_digest_with(spec, self.id_base, nic.as_ref());
        let marker = dir.join("node.json");
        let config = self.config_dir(&name).join("config");
        let built = marker.is_file() && config.is_file();
        // the container resolves through the host's management address (see `write_container_resolv`)
        let resolv = match &nic {
            Some(nic) => Some(write_container_resolv(
                &self.paths,
                spec,
                nic,
                (!spec.profile.privileged).then_some(self.id_base),
            )?),
            None => None,
        };
        if built {
            let old: Value = fs::read_to_string(&marker)
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or(Value::Null);
            // the digest does not see the lab's wiring, so the reserved address is also read back from the file itself
            if old["digest"].as_str() == Some(digest.as_str())
                && has_mgmt_lines(&config, nic.as_ref(), resolv.as_deref())
                && guest_current(spec, &dir)
            {
                // A container made before its disk existed keeps its tree on the host; the limit is not in force until it is recreated.
                if effective_disk.is_some() && !dir.join(DISK_FILE).is_file() {
                    effective_disk = None;
                    disk_warning = Some(format!(
                        "this container was made before its disk, so the {} GB limit is not in force; recreate it to apply the size",
                        spec.profile.disk_gb.unwrap_or(0)
                    ));
                }
                // A container made before the AppArmor fallback still needs the line on a host without AppArmor.
                if !apparmor_enabled() {
                    relax_apparmor(&config);
                }
                // a container that is running keeps its guest channel after an agent restart
                if self.state_of(&name)? == "running" {
                    crate::guestchan::start_ct(
                        &self.paths,
                        &spec.lab,
                        &spec.node,
                        (!spec.profile.privileged).then_some(self.id_base),
                    );
                }
                return self.answer(
                    spec,
                    false,
                    started,
                    effective_disk,
                    disk_warning.as_deref(),
                );
            }
            if old["disk_gb"].as_u64() != effective_disk.map(u64::from) {
                // A container made before the disk was in force (an unprivileged agent before 0.2.82, or an older size) keeps its
                // tree on the computer. It may gain the disk only when nothing has been written: wipe it first, then start it.
                let gaining = old["disk_gb"].as_u64().unwrap_or(0) == 0
                    && effective_disk.is_some()
                    && !dir.join(DISK_FILE).is_file();
                let empty = |p: &Path| {
                    !p.exists()
                        || fs::read_dir(p)
                            .map(|mut d| d.next().is_none())
                            .unwrap_or(false)
                };
                let (upper, work) = Self::layers(&dir);
                if !gaining || !(empty(&upper) && empty(&work)) {
                    return Err("the disk size cannot change on a container that exists; wipe it or delete it first".into());
                }
            }
            // a container made before this setting existed has an overlay root
            if old["rootfs"].as_str().unwrap_or("overlay") != rootfs_mode(&spec.profile) {
                return Err("the root filesystem cannot change on a container that exists; wipe it or delete it first".into());
            }
            if self.state_of(&name)? == "running" {
                // A CPU budget can change while the lab runs (a quota added or removed, devices stopped). That share is applied to the
                // container at once; every other change still waits for a stop.
                let old_quota = old["cpu_quota"].as_u64().map(|n| n as u32);
                let same_but_quota = spec_digest_full(spec, self.id_base, nic.as_ref(), old_quota)
                    == old["digest"].as_str().unwrap_or("");
                if same_but_quota && old_quota != spec.profile.cpu_quota {
                    let quota = spec
                        .profile
                        .cpu_quota
                        .map(|q| q.min(spec.profile.vcpus * CPU_PERIOD))
                        .unwrap_or(spec.profile.vcpus * CPU_PERIOD);
                    let _ = self.lxc(
                        "lxc-cgroup",
                        &["-n", &name, "cpu.max", &format!("{quota} {CPU_PERIOD}")],
                    );
                    let mut fresh = old.clone();
                    fresh["digest"] = json!(digest);
                    fresh["cpu_quota"] = json!(spec.profile.cpu_quota);
                    fs::write(&marker, fresh.to_string()).map_err(|e| e.to_string())?;
                    return self.answer(spec, false, started, effective_disk, None);
                }
                return Err("the container is running; stop it before changing it".into());
            }
        } else if self.config_dir(&name).exists() && !marker.is_file() {
            return Err("a container with that name exists and is not Nervi's".into());
        }
        let lower = self.lower_for(spec)?;
        let owner = (!spec.profile.privileged).then_some(self.id_base);
        self.make_dir(&self.paths.labs, None)?;
        self.make_dir(&self.paths.labs.join(&spec.lab), None)?;
        self.make_dir(&dir, None)?;
        let rebuilding = dir.join(".building").exists();
        fs::write(dir.join(".building"), "ct").map_err(|e| e.to_string())?;
        if let Some(gb) = effective_disk {
            if let Err(e) = self.make_disk(&spec.lab, &spec.node, &dir, gb) {
                // A host without a usable loop device (a nested container, for example) can still run the copy; only the hard limit is lost.
                self.unmount_disk(&spec.lab, &spec.node, &dir);
                let _ = self.clear(&dir.join("disk"), self.id_base);
                let _ = fs::remove_file(dir.join(DISK_FILE));
                effective_disk = None;
                disk_warning = Some(format!("the {gb} GB disk limit could not be set ({e}); the container uses the computer's free space"));
            }
        }
        let (upper, work) = Self::layers(&dir);
        // with a helper-made disk, the folders already exist on the mounted image and this account cannot see them; it must not make
        // its own on the folder underneath.
        let disk_on_helper = self.euid != 0 && effective_disk.is_some();
        if !disk_on_helper {
            if !upper.is_dir() {
                self.make_dir(&upper, owner)?;
            }
            if !work.is_dir() {
                self.make_dir(&work, owner)?;
            }
        }
        if rootfs_mode(&spec.profile) == "copy" {
            // the tree is made once and kept: a later change to the settings must not throw away what is inside the container
            let copy = copy_root(&dir);
            if !copy.is_dir() || rebuilding {
                if self.euid == 0 {
                    let _ = self.clear(&copy, self.id_base);
                    self.make_dir(&copy, None)?;
                    self.copy_rootfs(&lower, &copy, owner)?;
                } else {
                    // The mapped container root must own the copy folder (an un-mapped folder cannot be chowned from the namespace).
                    // Make the container folder writable for a moment, let the mapped root make the tree, then close it again.
                    let parent = copy
                        .parent()
                        .ok_or_else(|| "the copy folder has no parent".to_string())?;
                    let old = fs::metadata(parent).ok().map(|m| m.permissions());
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o777));
                    let id = owner.unwrap_or(self.id_base);
                    let (u, g) = (
                        format!("u:0:{id}:{ID_COUNT}"),
                        format!("g:0:{id}:{ID_COUNT}"),
                    );
                    if copy.exists() {
                        self.runner
                            .run(
                                "lxc-usernsexec",
                                &["-m", &u, "-m", &g, "--", "rm", "-rf", &plain_path(&copy)?],
                            )
                            .map_err(|e| format!("could not clear the old container files: {e}"))?;
                    }
                    let made = self.runner.run(
                        "lxc-usernsexec",
                        &["-m", &u, "-m", &g, "--", "mkdir", "-p", &plain_path(&copy)?],
                    );
                    let copied = made.and_then(|_| self.copy_rootfs(&lower, &copy, owner));
                    if let Some(perms) = old {
                        let _ = fs::set_permissions(parent, perms);
                    }
                    copied?;
                }
            }
        }
        if shares_folder && !shared_folder(&dir).is_dir() {
            self.make_dir(&shared_folder(&dir), owner)?;
        }
        // The guest agent goes into the container's own root before it starts, with its unit; a failure is reported in the answer
        // and never blocks the container.
        let guest_dir = crate::guestchan::ct_dir(&self.paths, &spec.lab, &spec.node);
        let mount_guest = spec.guest.is_some() || has_guest_unit(spec, &dir);
        let guest_error = self.install_guest(spec, &dir, owner).err();
        let mut text = config_text_guest(
            spec,
            &lower,
            &upper,
            self.id_base,
            &self.host_arch,
            nic.as_ref(),
            mount_guest.then_some(guest_dir.as_path()),
        )?;
        // A host without AppArmor (a nested container, for example) cannot initialise LXC's LSM profile at all; the container then runs
        // with the host's own confinement, so the profile is left alone and the start is allowed to continue without one.
        if !apparmor_enabled() {
            text.push_str(APPARMOR_LINES);
        }
        self.make_dir(&self.config_dir(&name), None)?;
        fs::write(&config, text).map_err(|e| e.to_string())?;
        let login = fs::read_to_string(&marker)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v["login"].as_str().map(String::from));
        let node_json = json!({"kind": "ct", "lab": spec.lab, "node": spec.node, "digest": digest, "image": spec.image, "privileged": spec.profile.privileged, "id_base": self.id_base,
            "rootfs": rootfs_mode(&spec.profile), "hostname": spec.profile.hostname,
            "pids": spec.profile.pids, "vcpus": spec.profile.vcpus, "disk_gb": effective_disk, "cpu_quota": spec.profile.cpu_quota,
            "cpu_budget": spec.profile.cpu_budget, "cpu_owner": spec.profile.cpu_owner,
            "cpu_person": spec.profile.cpu_person, "login": login,
            "nics": {"count": spec.profile.nic_count, "mode": "ports_at_boot", "model": "veth"}});
        fs::write(&marker, node_json.to_string()).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(dir.join(".building"));
        let mut answer = self.answer(spec, true, started, effective_disk, disk_warning.as_deref())?;
        if let Some(error) = &guest_error {
            answer["guest_error"] = json!(error);
        }
        Ok(answer)
    }

    fn answer(
        &self,
        spec: &Spec,
        changed: bool,
        started: Instant,
        disk: Option<u32>,
        disk_warning: Option<&str>,
    ) -> Result<Value, String> {
        let name = domain_name(&spec.lab, &spec.node);
        let mut v = json!({
            "container": name,
            "state": self.state_of(&name)?,
            "privileged": spec.profile.privileged,
            "id_base": if spec.profile.privileged { Value::Null } else { json!(self.id_base) },
            "changed": changed,
            "elapsed_ms": started.elapsed().as_millis() as u64,
            "disk_gb": disk,
            "disk_enforced": disk.is_some(),
            "requested_disk_gb": spec.profile.disk_gb,
        });
        if let Some(warning) = disk_warning {
            v["disk_warning"] = json!(warning);
        }
        if spec.profile.privileged {
            v["warning"] = json!("privileged: root in this container is root on the computer");
        }
        Ok(v)
    }

    fn require_ct(&self, lab: &str, node: &str) -> Result<PathBuf, String> {
        if !valid_name(lab) || !valid_name(node) {
            return Err("a lab or node name is not allowed".into());
        }
        let dir = self.paths.node_dir(lab, node);
        if node_kind(&dir).as_deref() != Some("ct") {
            return Err("there is no such node".into());
        }
        Ok(dir)
    }

    /// Gives a running container a Unix account (made if it is not there, an existing ordinary one is only given the password) and records it as
    /// the one the browser shell logs in as. The password goes in through standard input: it is never in a command line, a file or a log.
    pub fn account(
        &self,
        lab: &str,
        node: &str,
        user: &str,
        password: &str,
    ) -> Result<Value, String> {
        let _guard = lock();
        let dir = self.require_ct(lab, node)?;
        check_account(user, password)?;
        let name = domain_name(lab, node);
        if self.state_of(&name)? != "running" {
            return Err("the container is not running".into());
        }
        let out = lxc::run(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &[
                "-n",
                &name,
                "--clear-env",
                "--",
                "sh",
                "-c",
                ACCOUNT_SCRIPT,
                "sh",
                user,
            ],
        )
        .map_err(|e| match e.as_str() {
            "it failed" => "the account could not be made in the container".to_string(),
            other => format!("the account could not be made: {other}"),
        })?;
        lxc::run_input(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &["-n", &name, "--clear-env", "--", "chpasswd"],
            &format!("{user}:{password}\n"),
        )
        .map_err(|_| "the password could not be set in the container".to_string())?;
        let marker = dir.join("node.json");
        let mut meta: Value = fs::read_to_string(&marker)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Value::Null);
        meta["login"] = json!(user);
        fs::write(&marker, meta.to_string()).map_err(|e| e.to_string())?;
        Ok(json!({"container": name, "user": user, "sudo": out.contains("sudo=yes")}))
    }

    /// Sets root's password in a running container. It goes in through standard input (never a command line, a file or a log), like
    /// `account` does for an ordinary user.
    pub fn root_password(&self, lab: &str, node: &str, password: &str) -> Result<Value, String> {
        let _guard = lock();
        self.require_ct(lab, node)?;
        check_password(password)?;
        let name = domain_name(lab, node);
        if self.state_of(&name)? != "running" {
            return Err("the container is not running".into());
        }
        lxc::run_input(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &["-n", &name, "--clear-env", "--", "chpasswd"],
            &format!("root:{password}\n"),
        )
        .map_err(|_| "the root password could not be set in the container".to_string())?;
        Ok(json!({"ok": true}))
    }

    /// Makes a container act as a switch: one Linux bridge (`br0`) and every data port (`eth0`, `eth1`…) in it. Idempotent: a start
    /// calls it again after a reboot. `dhcp` also asks the lab's Internet node for an address for the switch itself.
    pub fn bridge(
        &self,
        lab: &str,
        node: &str,
        ports: &[u32],
        dhcp: bool,
    ) -> Result<Value, String> {
        let _guard = lock();
        self.require_ct(lab, node)?;
        let name = domain_name(lab, node);
        if self.state_of(&name)? != "running" {
            return Err("the container is not running".into());
        }
        let mut ports = ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() || ports.len() > 32 || ports.iter().any(|port| *port > 31) {
            return Err("the switch needs 1 to 32 port numbers, each below 32".into());
        }
        let mut script = String::from(
            "set -e\n\
             if ip link show br0 >/dev/null 2>&1; then\n\
               if ! ip -d link show br0 | grep -q bridge; then echo 'br0 exists and is not a bridge' >&2; exit 3; fi\n\
             else\n\
               ip link add br0 type bridge\n\
             fi\n\
             ip link set br0 up\n\
             # Spanning tree, so a cable between two of the switch's own ports (or two switches cabled twice) is blocked instead of\n\
             # flooding the lab. A 2 s forward delay keeps the wait at the start short (about 4 s).\n\
             ip link set br0 type bridge stp_state 1 forward_delay 200 2>/dev/null || ip link set br0 type bridge stp_state 1\n",
        );
        for port in &ports {
            // The image may run a DHCP client on a data port at boot; a switch port must hold no address of its own, so the client is
            // stopped before the address is flushed and the port joins the bridge.
            script.push_str(&format!(
                "ip link show eth{port} >/dev/null 2>&1 || {{ echo 'eth{port} is missing' >&2; exit 4; }}\n\
                 pkill -f \"dhclient.* eth{port}$\" 2>/dev/null || true\n\
                 pkill -f \"udhcpc.* eth{port}$\" 2>/dev/null || true\n\
                 ip -4 addr flush dev eth{port} 2>/dev/null || true\n\
                 ip link set eth{port} master br0 up\n"
            ));
        }
        if dhcp {
            // `-d` keeps dhclient in the foreground, so the 8 s timeout ends it instead of leaving a daemon behind on every start; the
            // lease it wrote stays. A client left by an earlier call is stopped first.
            script.push_str(
                "pkill -f \"dhclient.* br0$\" 2>/dev/null || true\n\
                 if command -v dhclient >/dev/null 2>&1; then timeout 8 dhclient -1 -d br0 >/tmp/nervi-switch-dhcp.log 2>&1 || true; fi\n",
            );
        }
        lxc::run(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &["-n", &name, "--", "sh", "-c", &script],
        )
        .map_err(|e| format!("the switch bridge could not be made: {e}"))?;
        Ok(json!({"ok": true, "bridge": "br0", "ports": ports, "dhcp": dhcp}))
    }

    /// Runs one command in a running container (as the container's recorded login user when it has one, else as root) and gives back whether
    /// it succeeded and what it printed (the first 4000 characters). `seconds` is how long it may take (1 to 60).
    pub fn exec(
        &self,
        lab: &str,
        node: &str,
        command: &str,
        seconds: u32,
    ) -> Result<Value, String> {
        if command.is_empty() || command.len() > 4000 || command.contains('\0') {
            return Err("the command is empty, too long, or has a NUL".into());
        }
        let name = domain_name(lab, node);
        // the lock covers the checks only: the command runs in a container its user controls (they can replace `timeout`), so holding it
        // would let one learner stall every other container on the computer for up to COMMAND_LIMIT a call
        let meta: Value = {
            let _guard = lock();
            let dir = self.require_ct(lab, node)?;
            if self.state_of(&name)? != "running" {
                return Err("the container is not running".into());
            }
            fs::read_to_string(dir.join("node.json"))
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or(Value::Null)
        };
        let limit = seconds.clamp(1, 60).to_string();
        let home = format!("HOME={}", crate::ctprobe::ROOT_HOME);
        let mut args: Vec<&str> = vec!["-n", &name, "--clear-env"];
        match meta["login"]
            .as_str()
            .filter(|u| check_account(u, "placeholder-password").is_ok())
        {
            // `su -l` sets HOME itself for the learner account
            Some(user) => args.extend(["--", "timeout", &limit, "su", "-l", user, "-c", command]),
            // No login: `--clear-env` leaves no HOME, so `$HOME/.noob_history` would be `/.noob_history` while the browser terminal
            // (which sets HOME=/root) writes `/root/.noob_history`. Give the playground root's home explicitly.
            None => args.extend(["-v", &home, "--", "timeout", &limit, "sh", "-c", command]),
        }
        let (ok, out) = lxc::capture(self.runner, &self.lxc_dir, "lxc-attach", &args)?;
        Ok(json!({"ok": ok, "out": out.chars().take(4000).collect::<String>()}))
    }

    /// L11: sets or clears an IPv4 address on one of a running container's own ports. `address` is "a.b.c.d/prefix" or None to take the
    /// address off. The address is parsed here and passed as one argv item (never a shell), so nothing typed on a page can become a
    /// command.
    pub fn set_address(
        &self,
        lab: &str,
        node: &str,
        port: u32,
        address: Option<&str>,
    ) -> Result<Value, String> {
        if port > 31 {
            return Err("the port must be 0 to 31".into());
        }
        let _guard = lock();
        self.require_ct(lab, node)?;
        let name = domain_name(lab, node);
        if self.state_of(&name)? != "running" {
            return Err("the container is not running".into());
        }
        let dev = format!("eth{port}");
        let (ok, out) = match address.filter(|text| !text.is_empty()) {
            Some(text) => {
                let (ip, bits) = parse_cidr(text)?;
                let cidr = format!("{ip}/{bits}");
                lxc::capture(
                    self.runner,
                    &self.lxc_dir,
                    "lxc-attach",
                    &["-n", &name, "--", "ip", "addr", "replace", &cidr, "dev", &dev],
                )?
            }
            None => lxc::capture(
                self.runner,
                &self.lxc_dir,
                "lxc-attach",
                &["-n", &name, "--", "ip", "addr", "flush", "dev", &dev],
            )?,
        };
        if !ok {
            return Err(format!(
                "the container's network did not accept the address: {}",
                out.trim()
            ));
        }
        Ok(json!({"ok": true, "port": port, "address": address}))
    }

    /// ML8: freezes a running container in place (or unfreezes it). The container keeps its memory and its state; only its CPU stops.
    pub fn park(&self, lab: &str, node: &str, unpark: bool) -> Result<Value, String> {
        let _guard = lock();
        self.require_ct(lab, node)?;
        let name = domain_name(lab, node);
        let state = self.state_of(&name)?;
        if state != "running" && !(unpark && state == "paused") {
            return Err("the container is not running".into());
        }
        let verb = if unpark { "lxc-unfreeze" } else { "lxc-freeze" };
        self.lxc(verb, &["-n", &name])?;
        Ok(json!({"ok": true, "state": "running", "parked": !unpark}))
    }

    /// Host-side checks (see `ctprobe`): up to 20 probes against a running container, answered in the same order.
    pub fn probe(&self, lab: &str, node: &str, probes: &[Value]) -> Result<Value, String> {
        let _guard = lock();
        self.require_ct(lab, node)?;
        let name = domain_name(lab, node);
        if self.state_of(&name)? != "running" {
            return Err("the container is not running".into());
        }
        if probes.is_empty() || probes.len() > 20 {
            return Err("give 1 to 20 probes".into());
        }
        let pid: u32 = self
            .lxc("lxc-info", &["-n", &name, "-p", "-H"])?
            .trim()
            .parse()
            .map_err(|_| "the container's first process was not found".to_string())?;
        let root = PathBuf::from(format!("/proc/{pid}/root"));
        let target = crate::ctprobe::Target {
            runner: self.runner,
            lxc_dir: &self.lxc_dir,
            name: &name,
            root: &root,
            init_pid: pid,
        };
        // the file checks of an unprivileged agent are read from inside the container's user namespace, in one child
        let from_inside = if self.euid != 0 && self.shift_owners {
            let files: Vec<&Value> = probes.iter().filter(|p| crate::ctprobe::is_file_probe(p)).collect();
            if files.is_empty() {
                Vec::new()
            } else {
                let answer = crate::ctprobe::read_in_namespace(pid, &json!({"probes": files}))?;
                answer["results"].as_array().cloned().unwrap_or_default()
            }
        } else {
            Vec::new()
        };
        let mut from_inside = from_inside.into_iter();
        let results: Vec<Value> = probes
            .iter()
            .map(|p| {
                if self.euid != 0 && self.shift_owners && crate::ctprobe::is_file_probe(p) {
                    from_inside.next().unwrap_or_else(|| json!({"pass": false, "why": "the file could not be read"}))
                } else {
                    crate::ctprobe::run_probe(p, &target)
                }
            })
            .collect();
        Ok(json!({"results": results}))
    }

    /// Learn: what a running container holds (users, groups, packages, listening ports, processes, active services) and, with `path`, the
    /// text of one file. Read-only, through the probes' own readers.
    pub fn learn(&self, lab: &str, node: &str, path: Option<&str>) -> Result<Value, String> {        let _guard = lock();
        self.require_ct(lab, node)?;
        let name = domain_name(lab, node);
        if self.state_of(&name)? != "running" {
            return Err("the container is not running".into());
        }
        let pid: u32 = self
            .lxc("lxc-info", &["-n", &name, "-p", "-H"])?
            .trim()
            .parse()
            .map_err(|_| "the container's first process was not found".to_string())?;
        let root = PathBuf::from(format!("/proc/{pid}/root"));
        let target = crate::ctprobe::Target {
            runner: self.runner,
            lxc_dir: &self.lxc_dir,
            name: &name,
            root: &root,
            init_pid: pid,
        };
        match path {
            Some(wanted) if self.euid != 0 && self.shift_owners => {
                let mut held = crate::ctprobe::inventory(&target, None)?;
                held["file"] = crate::ctprobe::read_in_namespace(pid, &json!({"file": wanted}))?["file"].clone();
                Ok(held)
            }
            _ => crate::ctprobe::inventory(&target, path),
        }
    }

    /// Preview (ML21): one GET from the agent to a running container's own first address, at a port it listens on. Read-only; the answer is
    /// the status, three headers and at most 64 KB of body.
    pub fn fetch(&self, lab: &str, node: &str, port: u16, path: &str) -> Result<Value, String> {
        let _guard = lock();
        self.require_ct(lab, node)?;
        let name = domain_name(lab, node);
        if self.state_of(&name)? != "running" {
            return Err("the container is not running".into());
        }
        let pid: u32 = self
            .lxc("lxc-info", &["-n", &name, "-p", "-H"])?
            .trim()
            .parse()
            .map_err(|_| "the container's first process was not found".to_string())?;
        let root = PathBuf::from(format!("/proc/{pid}/root"));
        let target = crate::ctprobe::Target {
            runner: self.runner,
            lxc_dir: &self.lxc_dir,
            name: &name,
            root: &root,
            init_pid: pid,
        };
        crate::ctprobe::http_fetch(&target, port, path)
    }

    /// Runs a setup script in a running container as root, with the script on standard input (never on a command line, and never a file on
    /// the computer that the container could reach). The time limit is 1 to 1800 seconds; the last 64 KB of what it printed is kept in
    /// `setup.log` beside the node and returned with whether it succeeded.
    pub fn provision(
        &self,
        lab: &str,
        node: &str,
        script: &str,
        seconds: u32,
    ) -> Result<Value, String> {
        if script.trim().is_empty() {
            return Err("the script is empty".into());
        }
        if script.len() > MAX_SCRIPT_LEN {
            return Err(format!(
                "the script is longer than {} KB",
                MAX_SCRIPT_LEN / 1024
            ));
        }
        if script.contains('\0') {
            return Err("the script has a NUL in it".into());
        }
        if !(1..=MAX_SCRIPT_SECONDS).contains(&seconds) {
            return Err(format!(
                "the time limit is 1 to {MAX_SCRIPT_SECONDS} seconds"
            ));
        }
        // the lock covers the checks only: the script runs in a container its owner controls, and holding it would stall every other
        // container on the computer for as long as the script takes
        let (dir, name) = {
            let _guard = lock();
            let dir = self.require_ct(lab, node)?;
            let name = domain_name(lab, node);
            if self.state_of(&name)? != "running" {
                return Err("the container is not running".into());
            }
            (dir, name)
        };
        let started = Instant::now();
        let (ok, out) = lxc::run_limited(
            self.runner,
            &self.lxc_dir,
            "lxc-attach",
            &["-n", &name, "--clear-env", "--", "/bin/sh", "-s"],
            Some(script),
            Duration::from_secs(u64::from(seconds)),
        )?;
        let tail = lxc::tail(&out, SETUP_LOG_LIMIT);
        if let Err(e) = fs::write(dir.join("setup.log"), &tail) {
            return Err(format!(
                "the script ran, but its log could not be written: {e}"
            ));
        }
        Ok(json!({"ok": ok, "out": tail, "seconds": started.elapsed().as_secs()}))
    }

    /// What is needed to see why LXC will not answer: the folder every command is given and whether this account may write there, what
    /// LXC says about itself and about the containers it sees, this account's id range and its line in `lxc-usernet`, and for a node its
    /// settings file and state. No secret is read (nothing from the container, no key or password).
    pub fn doctor(&self, target: Option<(&str, &str)>) -> Result<Value, String> {
        let euid = unsafe { libc::geteuid() };
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let user = lxc::user_name(euid, &passwd);
        let usernet_text = fs::read_to_string(USERNET_FILE);
        let usernet_present = usernet_text.is_ok();
        let usernet_line = match (&usernet_text, user.as_deref()) {
            (Ok(text), Some(user)) => lxc::usernet_line(text, user),
            _ => None,
        };
        let subuid_text = fs::read_to_string("/etc/subuid").unwrap_or_default();
        let subgid_text = fs::read_to_string("/etc/subgid").unwrap_or_default();
        let subuid: Vec<String> = user
            .as_deref()
            .map(|u| lxc::subid_ranges(&subuid_text, u))
            .unwrap_or_default();
        let subgid: Vec<String> = user
            .as_deref()
            .map(|u| lxc::subid_ranges(&subgid_text, u))
            .unwrap_or_default();
        let usernet_note_value = if usernet_line.is_some() {
            Value::Null
        } else {
            json!(usernet_note(usernet_present))
        };
        let mut answer = json!({
            "lxc_dir": self.lxc_dir.to_string_lossy(),
            "exists": self.lxc_dir.is_dir(),
            "writable": writable(&self.lxc_dir),
            "user": user,
            "euid": euid,
            "lxc_version": Value::Null,
            "lxc_version_error": Value::Null,
            "lxc_ls": Value::Null,
            "lxc_ls_error": Value::Null,
            "subuid": subuid,
            "subgid": subgid,
            "usernet": {
                "path": USERNET_FILE,
                "present": usernet_present,
                "has_line": usernet_line.is_some(),
                "line": usernet_line,
                "note": usernet_note_value,
            },
        });
        match self.lxc("lxc-info", &["--version"]) {
            Ok(text) => answer["lxc_version"] = json!(text.trim()),
            Err(e) => answer["lxc_version_error"] = json!(e),
        }
        match self.lxc("lxc-ls", &["-1"]) {
            Ok(text) => {
                answer["lxc_ls"] = json!(text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>())
            }
            Err(e) => answer["lxc_ls_error"] = json!(e),
        }
        if let Some((lab, node)) = target {
            if !valid_name(lab) || !valid_name(node) {
                return Err("a lab or node name is not allowed".into());
            }
            let name = domain_name(lab, node);
            let config = self.config_dir(&name).join("config");
            let mut detail = json!({
                "lab": lab,
                "node": node,
                "container": name,
                "config": config.to_string_lossy(),
                "config_exists": config.is_file(),
                "state": Value::Null,
                "lxc_info": Value::Null,
                "lxc_info_error": Value::Null,
            });
            match self.lxc("lxc-info", &["-n", &name, "-s", "-H"]) {
                Ok(text) => {
                    detail["state"] = json!(state_name(&text));
                    detail["lxc_info"] = json!(text.trim());
                }
                Err(e) => detail["lxc_info_error"] = json!(e),
            }
            answer["node"] = detail;
        }
        Ok(answer)
    }

    /// on | shutdown | off | reboot. `shutdown` and `reboot` ask the container nicely and return at once; the caller then runs `finish_stop`.
    pub fn power(&self, lab: &str, node: &str, action: &str) -> Result<Value, String> {
        let _guard = lock();
        self.require_ct(lab, node)?;
        self.make_home_traversable();
        let name = domain_name(lab, node);
        let started = Instant::now();
        let state = self.state_of(&name)?;
        // whether the overlay still mounts with redirect_dir=on: Some(false) means the start needed it taken out
        let mut redirect: Option<bool> = None;
        match (action, state.as_str()) {
            ("on", "running") | ("off" | "shutdown", "stopped") => {}
            ("on", _) => {
                // every veth starts on the parked bridge (lxc-usernet allows only that one); the VM engine made it, a computer that
                // only ever ran containers, or one wiped since, has none and lxc-user-nic then fails ("Could not get MTU for netdev nvparked")
                self.ensure_parked_bridge()?;
                // a container that is not running has no business with a cgroup; what an earlier crash left would hang this start
                clear_leftover_cgroups(&name);
                let node_dir = self.paths.node_dir(lab, node);
                self.mount_disk(lab, node, &node_dir)?;
                let log = self.paths.node_dir(lab, node).join("lxc.log");
                let config = self.config_dir(&name).join("config");
                let meta: Value =
                    fs::read_to_string(self.paths.node_dir(lab, node).join("node.json"))
                        .ok()
                        .and_then(|t| serde_json::from_str(&t).ok())
                        .unwrap_or(Value::Null);
                // The guest socket folder must exist before LXC mounts it; the listener is idempotent and the guest connects when it boots.
                let guest_owner = (meta["privileged"].as_bool() != Some(true))
                    .then(|| meta["id_base"].as_u64().unwrap_or(self.id_base as u64) as u32);
                crate::guestchan::start_ct(&self.paths, lab, node, guest_owner);
                let budget = meta["cpu_budget"]
                    .as_u64()
                    .filter(|n| *n > 0)
                    .map(|n| n as u32);
                let owner = meta["cpu_owner"].as_u64().filter(|n| *n > 0);
                let person = meta["cpu_person"]
                    .as_u64()
                    .filter(|n| *n > 0)
                    .map(|n| n as u32);
                let sliced = budget.is_some() && owner.is_some();
                let slice = budget.zip(owner).map(|(vcpus, owner)| crate::slice::LabBudget {
                    owner,
                    person,
                    vcpus,
                });
                if self.euid != 0 {
                    // cpuset must be enabled down to the container's own cgroup for its CPU window. With a budget the container stays
                    // inside the lab's slice (the relative line); without one LXC makes a scope of its own under app.slice.
                    let _ = crate::workloads::enable_cpuset();
                    if let Ok(text) = fs::read_to_string(&config) {
                        let text = if sliced {
                            with_relative(&text)
                        } else {
                            without_relative(&text).unwrap_or(text)
                        };
                        let _ = fs::write(&config, text);
                    }
                }
                // an overlay mounted in the container's own user namespace needs `userxattr`; containers made before get it here
                let in_namespace = self.euid != 0
                    && meta["privileged"].as_bool() != Some(true)
                    && meta["rootfs"].as_str() != Some("copy");
                if in_namespace {
                    if let Some(text) = fs::read_to_string(&config).ok().and_then(|t| with_userxattr(&t)) {
                        fs::write(&config, text).map_err(|e| format!("lxc: the settings could not be written: {e}"))?;
                    }
                }
                let start = || {
                    let _ = std::fs::remove_file(&log);
                    self.start_container(lab, node, &name, &log, slice)
                };
                // the agent listens for this container's guest before it starts, so the unit connects at boot
                let guest_owner = (meta["privileged"].as_bool() != Some(true))
                    .then(|| meta["id_base"].as_u64().unwrap_or(self.id_base as u64) as u32);
                crate::guestchan::start_ct(&self.paths, lab, node, guest_owner);
                let mut first = start();
                if let Err(e) = &first {
                    if e.contains("took too long") {
                        let ended = end_stuck_monitor(&name);
                        crate::guestchan::stop(lab, node);
                        return Err(format!(
                            "lxc-start did not finish in {} s{}; the container is stopped.{}",
                            COMMAND_LIMIT.as_secs(),
                            if ended > 0 {
                                ", so its stuck monitor was ended"
                            } else {
                                ""
                            },
                            error_lines(&log)
                        ));
                    }
                }
                if first.is_err() {
                    // A host where AppArmor's module is visible but unusable (a nested container: securityfs is not mounted) refuses the
                    // start before anything else. The option only relaxes that check, so add it and try again.
                    if log_says_apparmor(&log) && relax_apparmor(&config) {
                        settle();
                        first = start();
                    }
                }
                if let Err(e) = first {
                    // a host or kernel that refuses redirects would keep the container from starting at all; take the one line out and
                    // try once more, leaving every other setting as it is
                    let rewritten = fs::read_to_string(&config)
                        .ok()
                        .and_then(|text| without_line(&text, REDIRECT_OPTION).or_else(|| without_line(&text, USERXATTR_OPTION)));
                    let Some(text) = rewritten else {
                        let config_log = self.config_dir(&name).join("lxc.log");
                        let extra = if config_log == log {
                            String::new()
                        } else {
                            error_lines(&config_log)
                        };
                        crate::guestchan::stop(lab, node);
                        return Err(format!("lxc: {e}{}{extra}", error_lines(&log)));
                    };
                    if let Err(w) = fs::write(&config, text) {
                        crate::guestchan::stop(lab, node);
                        return Err(format!(
                            "lxc: {e}{}; and the settings could not be rewritten without redirects: {w}",
                            error_lines(&log)
                        ));
                    }
                    settle();
                    if let Err(e) = start() {
                        let config_log = self.config_dir(&name).join("lxc.log");
                        let extra = if config_log == log {
                            String::new()
                        } else {
                            error_lines(&config_log)
                        };
                        crate::guestchan::stop(lab, node);
                        return Err(format!(
                            "lxc: {e}{}{extra} (tried again without redirect_dir)",
                            error_lines(&log)
                        ));
                    }
                    redirect = Some(false);
                } else if fs::read_to_string(&config).is_ok_and(|t| t.contains(REDIRECT_OPTION)) {
                    redirect = Some(true);
                }
                // with `userxattr` there are no redirects to look for, and nothing to warn about
                let userxattr = fs::read_to_string(&config).is_ok_and(|t| t.contains(USERXATTR_OPTION));
                // The mount option can be accepted by LXC and still be dropped by the kernel (userxattr disables redirects), so read what
                // the container really mounted. Also put the friendly host name in place; some images ignore lxc.uts.name.
                if !userxattr && redirect != Some(false) && meta["rootfs"].as_str() != Some("copy") {
                    if let Ok(mounts) = lxc::run(
                        self.runner,
                        &self.lxc_dir,
                        "lxc-attach",
                        &["-n", &name, "--", "cat", "/proc/mounts"],
                    ) {
                        redirect =
                            Some(mounts.lines().any(|l| {
                                l.contains(" / overlay ") && l.contains("redirect_dir=on")
                            }));
                    }
                }
                if let Some(h) = meta["hostname"].as_str().filter(|h| valid_hostname(h)) {
                    let script = format!("hostname {h}; echo {h} > /etc/hostname");
                    let _ = lxc::run(
                        self.runner,
                        &self.lxc_dir,
                        "lxc-attach",
                        &["-n", &name, "--", "sh", "-c", &script],
                    );
                }
                // lxc-user-nic names an unprivileged container's host end `veth…` whatever the config asks for. Rename every port to
                // Nervi's own name, so the wiring, the management bridge and the isolation step can find it.
                let _ = self.rename_veths(lab, node, &name);
            }
            ("off", _) => {
                self.lxc("lxc-stop", &["-n", &name, "-k"])
                    .map_err(|e| format!("lxc: {e}"))?;
                crate::guestchan::stop(lab, node);
            }
            ("shutdown" | "reboot", "running") => {} // done by finish_stop, which waits
            ("reboot", _) => return Err("the container is not running".into()),
            _ => return Err("the action must be on, shutdown, off or reboot".into()),
        }
        if action == "on" {
            // the listener exists already when this start made it; an already-running container gets it back after an agent restart
            let meta: Value = fs::read_to_string(self.paths.node_dir(lab, node).join("node.json"))
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or(Value::Null);
            let owner = (meta["privileged"].as_bool() != Some(true))
                .then(|| meta["id_base"].as_u64().unwrap_or(self.id_base as u64) as u32);
            crate::guestchan::start_ct(&self.paths, lab, node, owner);
        }
        let mut answer = json!({"container": name, "state": self.state_of(&name)?, "elapsed_ms": started.elapsed().as_millis() as u64});
        if let Some(on) = redirect {
            answer["redirect_dir"] = json!(on);
        }
        if let Some(h) = fs::read_to_string(self.paths.node_dir(lab, node).join("node.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v["hostname"].as_str().map(String::from))
        {
            answer["hostname"] = json!(h);
        }
        Ok(answer)
    }

    /// Gives a running container a new CPU share (microseconds per 100 ms) through LXC's monitor, which owns the container's cgroup, so
    /// a lab with fewer devices running can hand the idle share to the others at once (2026-11-24). Never more than its own vCPUs.
    pub fn set_quota(&self, lab: &str, node: &str, quota: u32) -> Result<Value, String> {
        if !(1..=64 * CPU_PERIOD).contains(&quota) {
            return Err("a CPU share must be between 1 and 6400000 microseconds per 100 ms".into());
        }
        let _guard = lock();
        self.require_ct(lab, node)?;
        let name = domain_name(lab, node);
        if self.state_of(&name)? != "running" {
            return Ok(json!({"container": name, "quota": quota, "applied": false}));
        }
        let value = format!("{quota} {CPU_PERIOD}");
        self.lxc("lxc-cgroup", &["-n", &name, "cpu.max", &value])?;
        Ok(json!({"container": name, "quota": quota, "applied": true}))
    }

    /// A clean stop (or restart) that waits up to the grace period and then kills: it blocks, so it runs on its own thread.
    pub fn finish_stop(&self, lab: &str, node: &str, reboot: bool) {
        let name = domain_name(lab, node);
        let grace = STOP_GRACE.to_string();
        let mut args = vec!["-n", name.as_str(), "-t", grace.as_str()];
        if reboot {
            args.push("-r");
        }
        let _ = self.lxc("lxc-stop", &args);
        if !reboot {
            crate::guestchan::stop(lab, node);
        }
        if reboot {
            // `lxc-stop -r` lets LXC start the container again by itself, with new `veth…` ends: until they have Nervi's names the
            // rest of the agent cannot find the ports, and every cable of a rebooted container stayed unplugged.
            for _ in 0..20 {
                match self.rename_veths(lab, node, &name) {
                    Some(false) => std::thread::sleep(std::time::Duration::from_millis(500)),
                    _ => break,
                }
            }
        }
    }

    /// Saves a stopped container as a new container image in `store`: the container's files with the image's files under them, owners put
    /// back to what they are inside the container, packed as a `.tar.gz` master named by its sha256 and unpacked like any other container
    /// image. An overlay root is merged read-only for the copy (so deletions are honoured); a copy root is packed from its own tree. The
    /// container is left as it was.
    pub fn save_template(
        &self,
        lab: &str,
        node: &str,
        store: &crate::images::Store,
        progress: &crate::images::Progress,
    ) -> Result<Value, String> {
        let dir;
        let (lower, upper, id_base, privileged, copy);
        {
            let _guard = lock();
            dir = self.require_ct(lab, node)?;
            let name = domain_name(lab, node);
            if self.state_of(&name)? != "stopped" {
                return Err("the container must be stopped before it is saved".into());
            }
            let meta: Value = fs::read_to_string(dir.join("node.json"))
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .ok_or("there is no such node")?;
            privileged = meta["privileged"] == json!(true);
            id_base = meta["id_base"].as_u64().unwrap_or(self.id_base as u64) as u32;
            let image = meta["image"].as_str().unwrap_or("");
            if !is_sha256(image) {
                return Err("the container has no image".into());
            }
            let image_dir = self.paths.images.join(image);
            lower = if privileged {
                image_dir.join("rootfs")
            } else {
                image_dir.join(format!("rootfs-{id_base}"))
            };
            self.mount_disk(lab, node, &dir)?;
            upper = Self::layers(&dir).0;
            copy = (meta["rootfs"].as_str() == Some("copy")).then(|| copy_root(&dir));
            if let Some(root) = &copy {
                if !root.is_dir() {
                    return Err("the container's files are not there".into());
                }
            } else if !lower.is_dir() || !upper.is_dir() {
                return Err("the container's files are not there".into());
            }
        }
        store.prepare()?;
        let tag = format!("{lab}-{node}");
        let (mnt, tree, part) = (
            store.base.join(format!(".template-{tag}-mnt")),
            store.base.join(format!(".template-{tag}-tree")),
            store.base.join(format!(".template-{tag}.part")),
        );
        let cleanup = |mounted: bool| {
            if mounted {
                let _ = self
                    .runner
                    .run("umount", &[&plain_path(&mnt).unwrap_or_default()]);
            }
            let _ = self.clear(&tree, id_base);
            let _ = self.clear(&mnt, id_base);
            let _ = fs::remove_file(&part);
        };
        cleanup(false);
        let mut mounted = false;
        let result = (|| {
            let size = match &copy {
                Some(root) => tree_bytes(root),
                None => tree_bytes(&upper) + tree_bytes(&lower),
            };
            progress
                .total
                .store(size, std::sync::atomic::Ordering::Relaxed);
            store.room_for(size.saturating_mul(2))?;
            if let Some(root) = &copy {
                // a copy root already holds everything the container sees
                if !privileged && self.euid == 0 {
                    // its owners are the container's mapped ids on the computer: copy, put them back, then pack the copy
                    fs::create_dir_all(&tree).map_err(|e| e.to_string())?;
                    self.runner
                        .run(
                            "cp",
                            &[
                                "-a",
                                &format!("{}/.", plain_path(root)?),
                                &plain_path(&tree)?,
                            ],
                        )
                        .map_err(|e| format!("could not copy the container's files: {e}"))?;
                    if self.shift_owners {
                        unshift_tree(&tree, id_base)?;
                    }
                    self.tar_tree(&tree, &part)?;
                } else if !privileged && self.euid != 0 {
                    // an ordinary account cannot read the tree (its files belong to the mapped ids): pack it under the container's own
                    // map, where those files are root's
                    if !self.runner.installed("lxc-usernsexec") {
                        return Err("saving a container's files as an ordinary account needs lxc-usernsexec, and it is not installed".into());
                    }
                    let (u, g) = (
                        format!("u:0:{id_base}:{ID_COUNT}"),
                        format!("g:0:{id_base}:{ID_COUNT}"),
                    );
                    self.runner
                        .run(
                            "lxc-usernsexec",
                            &[
                                "-m",
                                &u,
                                "-m",
                                &g,
                                "--",
                                "tar",
                                "-C",
                                &plain_path(root)?,
                                "-czpf",
                                &plain_path(&part)?,
                                "--numeric-owner",
                                ".",
                            ],
                        )
                        .map_err(|e| format!("could not pack the files: {e}"))?;
                    crate::userns::give_to_agent(self.runner, id_base, &part)?;
                } else {
                    self.tar_tree(root, &part)?;
                }
            } else if !privileged && self.euid != 0 {
                fs::create_dir_all(&mnt).map_err(|e| e.to_string())?;
                crate::userns::pack_overlay(self.runner, id_base, &upper, &lower, &mnt, &part)?;
            } else {
                fs::create_dir_all(&mnt).map_err(|e| e.to_string())?;
                fs::create_dir_all(&tree).map_err(|e| e.to_string())?;
                let options = format!(
                    "ro,lowerdir={}:{}",
                    plain_path(&upper)?,
                    plain_path(&lower)?
                );
                self.runner
                    .run(
                        "mount",
                        &[
                            "-t",
                            "overlay",
                            "overlay",
                            "-o",
                            &options,
                            &plain_path(&mnt)?,
                        ],
                    )
                    .map_err(|e| format!("could not read the container's files: {e}"))?;
                mounted = true;
                self.runner
                    .run(
                        "cp",
                        &[
                            "-a",
                            &format!("{}/.", plain_path(&mnt)?),
                            &plain_path(&tree)?,
                        ],
                    )
                    .map_err(|e| format!("could not copy the container's files: {e}"))?;
                let _ = self.runner.run("umount", &[&plain_path(&mnt)?]);
                mounted = false;
                if !privileged && self.shift_owners {
                    unshift_tree(&tree, id_base)?;
                }
                self.tar_tree(&tree, &part)?;
            }
            let (sha, bytes) = store.hash(&part, progress)?;
            store.place(&part, &sha, bytes, crate::images::Kind::Rootfs, "tar.gz")
        })();
        cleanup(mounted);
        result
    }

    /// A new writable layer: the container is killed if it runs, and starts again from the image.
    pub fn wipe(&self, lab: &str, node: &str) -> Result<Value, String> {
        let _guard = lock();
        let dir = self.require_ct(lab, node)?;
        let name = domain_name(lab, node);
        crate::guestchan::stop(lab, node);
        // a container LXC cannot find has nothing to stop; the layers are still rebuilt below
        if self.state_of(&name).is_ok_and(|s| s == "running") {
            let _ = self.lxc("lxc-stop", &["-n", &name, "-k"]);
        }
        let meta: Value = fs::read_to_string(dir.join("node.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Value::Null);
        let owner = (meta["privileged"] != json!(true))
            .then(|| meta["id_base"].as_u64().unwrap_or(self.id_base as u64) as u32);
        if self.euid != 0 && meta["disk_gb"].as_u64().is_some() && crate::disk_helper::available() {
            // the agent cannot see the mount its helper made, so it cannot clear the layers itself: the helper formats the image again
            let upper_uid = meta["id_base"].as_u64().unwrap_or(self.id_base as u64) as u32;
            let uid = unsafe { libc::geteuid() };
            let gid = unsafe { libc::getegid() };
            crate::disk_helper::reset(lab, node, uid, gid, upper_uid)?;
            return Ok(json!({"container": name, "state": self.state_of(&name)?}));
        }
        self.mount_disk(lab, node, &dir)?;
        if meta["rootfs"].as_str() == Some("copy") {
            // a copy root holds the changes itself: throw it away and copy the image in again
            let root = copy_root(&dir);
            self.clear(&root, owner.unwrap_or(self.id_base))?;
            self.make_dir(&root, None)?;
            let image = meta["image"].as_str().unwrap_or("");
            if !is_sha256(image) {
                return Err("the container has no image".into());
            }
            let image_dir = self.paths.images.join(image);
            let lower = if meta["privileged"] == json!(true) {
                image_dir.join("rootfs")
            } else {
                image_dir.join(format!(
                    "rootfs-{}",
                    meta["id_base"].as_u64().unwrap_or(self.id_base as u64)
                ))
            };
            self.copy_rootfs(&lower, &root, owner)?;
        }
        let (upper, work) = Self::layers(&dir);
        for layer in [upper, work] {
            self.clear(&layer, owner.unwrap_or(self.id_base))?;
            self.make_dir(&layer, owner)?;
        }
        Ok(json!({"container": name, "state": self.state_of(&name)?}))
    }

    pub fn delete(&self, lab: &str, node: &str) -> Result<Value, String> {
        let _guard = lock();
        if !valid_name(lab) || !valid_name(node) {
            return Err("a lab or node name is not allowed".into());
        }
        Ok(json!({"removed": self.remove_node(lab, node)?}))
    }

    fn is_ct(dir: &Path) -> bool {
        node_kind(dir).as_deref() == Some("ct")
    }

    fn remove_node(&self, lab: &str, node: &str) -> Result<bool, String> {
        let name = domain_name(lab, node);
        let dir = self.paths.node_dir(lab, node);
        crate::guestchan::stop(lab, node);
        if !Self::is_ct(&dir) {
            return Ok(false);
        }
        let mut removed = false;
        if self.config_dir(&name).is_dir() {
            if self.state_of(&name).is_ok_and(|s| s == "running") {
                let _ = self.lxc("lxc-stop", &["-n", &name, "-k"]);
            }
            self.clear(&self.config_dir(&name), self.id_base)?;
            removed = true;
        }
        if dir.is_dir() {
            self.unmount_disk(lab, node, &dir);
            let base = fs::read_to_string(dir.join("node.json"))
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|m| m["id_base"].as_u64())
                .map_or(self.id_base, |b| b as u32);
            self.clear(&dir, base)?;
            removed = true;
        }
        // the old host-side resolver file from a container made before the file moved into its own layer
        let _ = fs::remove_file(
            self.paths
                .labs
                .join(lab)
                .join(format!("{node}.resolv.conf")),
        );
        let _ = fs::remove_dir(self.paths.labs.join(lab));
        Ok(removed)
    }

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
                if valid_name(&node_name) && Self::is_ct(&node.path()) {
                    found.push((lab_name.clone(), node_name));
                }
            }
        }
        found.sort();
        found
    }

    /// The containers Nervi made here: [{lab, node, state, privileged, unfinished}].
    /// The last lines of a container's own log (LXC's, and the console's when there is one), for the page that is waiting for it to
    /// start. Never more than 120 lines and 16 KB, so a large log cannot slow the site.
    pub fn logs(&self, lab: &str, node: &str) -> Result<Value, String> {
        if !valid_name(lab) || !valid_name(node) {
            return Err("that is not a lab or node name".into());
        }
        let dir = self.paths.node_dir(lab, node);
        let name = domain_name(lab, node);
        let mut out = String::new();
        for path in [
            dir.join("lxc.log"),
            self.config_dir(&name).join("lxc.log"),
            dir.join("console.log"),
        ] {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Ok(text) = fs::read_to_string(&path) {
                let tail: Vec<&str> = text.lines().rev().take(80).collect();
                if !tail.is_empty() {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(&format!("— {name} —\n"));
                    for line in tail.into_iter().rev() {
                        out.push_str(line);
                        out.push('\n');
                    }
                }
            }
        }
        out.truncate(16_384);
        if out.is_empty() {
            out = "Nothing has been written yet.".into();
        }
        Ok(json!({ "log": out }))
    }

    pub fn list(&self) -> Result<Value, String> {
        let _guard = lock();
        let nodes: Vec<Value> = self
            .owned_nodes()
            .into_iter()
            .map(|(lab, node)| {
                let dir = self.paths.node_dir(&lab, &node);
                let meta: Value = fs::read_to_string(dir.join("node.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
                let (state, error) = match self.state_of(&domain_name(&lab, &node)) {
                    Ok(state) => (state, Value::Null),
                    Err(e) => ("unknown".to_string(), json!(e)),
                };
                let used = if meta["rootfs"].as_str() == Some("copy") {
                    tree_bytes(&copy_root(&dir))
                } else {
                    tree_bytes(&Self::layers(&dir).0)
                };
                json!({"lab": lab, "node": node, "state": state, "error": error,
                       "privileged": meta["privileged"], "unfinished": dir.join(".building").exists(),
                       "guest": crate::guestchan::status(&lab, &node),
                       "disk_bytes": used,
                       "disk_total_bytes": fs_total_bytes(&dir)})
            })
            .collect();
        Ok(json!({"nodes": nodes}))
    }

    /// Every container node not in `keep`, and every one left half-built, goes (container, layers, files).
    pub fn collect(&self, keep: &[(String, String)]) -> Result<Value, String> {
        let _guard = lock();
        let mut removed = Vec::new();
        for (lab, node) in self.owned_nodes() {
            let wanted = keep.iter().any(|(l, n)| *l == lab && *n == node);
            let dir = self.paths.node_dir(&lab, &node);
            let unfinished = dir.join(".building").exists()
                || !self
                    .config_dir(&domain_name(&lab, &node))
                    .join("config")
                    .is_file();
            if (!wanted || unfinished) && self.remove_node(&lab, &node)? {
                removed.push(format!("{lab}/{node}"));
            }
        }
        Ok(json!({"removed": removed}))
    }
}

/// A failed daemonized start leaves its monitor for a moment; a new `lxc-start` would wait for the old one instead of starting,
/// and the caller would report a timeout. Give it a second to go before trying again.
fn settle() {
    std::thread::sleep(Duration::from_secs(1));
}

/// The container's settings with `lxc.cgroup.relative = 1`, which keeps a container started inside its lab's CPU slice there.
fn with_relative(text: &str) -> String {
    if text
        .lines()
        .any(|l| l.trim_start().starts_with("lxc.cgroup.relative"))
    {
        return text.to_string();
    }
    let mut out = text.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("lxc.cgroup.relative = 1\n");
    out
}

/// The container's settings without the `lxc.cgroup.relative` line an earlier 0.2.82 test wrote: keeping the container inside the
/// start's own cgroup made `lxc-attach` (the probes, Learn and the console) refuse to enter it on LXC 6.
pub fn without_relative(text: &str) -> Option<String> {
    if !text
        .lines()
        .any(|l| l.trim_start().starts_with("lxc.cgroup.relative"))
    {
        return None;
    }
    let mut out: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("lxc.cgroup.relative"))
        .collect::<Vec<_>>()
        .join("\n");
    out.push('\n');
    Some(out)
}

/// The settings without the `redirect_dir=on` line when they have one, `None` when they do not.
pub fn without_redirect(text: &str) -> Option<String> {
    without_line(text, REDIRECT_OPTION)
}

/// The settings without one exact line, `None` when it is not there; every other option stays, whatever it is.
fn without_line(text: &str, unwanted: &str) -> Option<String> {
    let mut found = false;
    let kept: String = text
        .lines()
        .filter(|line| {
            if line.trim() == unwanted {
                found = true;
                false
            } else {
                true
            }
        })
        .map(|line| format!("{line}\n"))
        .collect();
    found.then_some(kept)
}

/// What `lxc-info -s` says, in Nervi's three words (and `other` for anything else).
fn state_name(text: &str) -> String {
    match text.trim() {
        "RUNNING" | "STARTING" | "STOPPING" | "ABORTING" => "running".to_string(),
        "FROZEN" | "FREEZING" => "paused".to_string(),
        "STOPPED" => "stopped".to_string(),
        other => state_word(other).to_string(),
    }
}

/// Whether this account may write in `path` (what `ct_doctor` reports; a folder that is not there cannot be written).
fn writable(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    std::ffi::CString::new(path.to_string_lossy().as_bytes())
        .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 })
}

/// What to say when this account has no line in `lxc-usernet`: LXC will not give an unprivileged container a network device until it has
/// one, and the exact line depends on the account and the bridge, so the message says where it goes rather than guessing it.
fn usernet_note(file_present: bool) -> String {
    let where_ = if file_present {
        "has no line for this account"
    } else {
        "does not exist"
    };
    format!(
        "{USERNET_FILE} {where_}: LXC gives an unprivileged container no network device until it has one. An administrator adds a line \
         `<account> veth <bridge> <count>` for it (see `man lxc-usernet`), then the container is started again."
    )
}

/// The size of the file system that holds `path`: what a container's layer could grow into at most (it has no quota of its own).
fn fs_total_bytes(path: &Path) -> u64 {
    let Ok(c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) else {
        return 0;
    };
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `stat` a properly sized, writable statvfs.
    if unsafe { libc::statvfs(c.as_ptr(), &mut stat) } != 0 {
        return 0;
    }
    stat.f_blocks as u64 * stat.f_frsize as u64
}

/// The bytes the files under `dir` take (what a container's own layer has grown to); symbolic links are not followed.
fn tree_bytes(dir: &Path) -> u64 {
    counted_bytes(dir).0
}

/// The bytes under `dir` that this account can see, and whether some folder was closed to it.
fn counted_bytes(dir: &Path) -> (u64, bool) {
    let mut closed = false;
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(d) = stack.pop() {
        let listing = fs::read_dir(&d);
        closed |= listing.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        for entry in listing.into_iter().flatten().flatten() {
            seen += 1;
            if seen > 200_000 {
                return (total, closed);
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total += meta.len();
            }
        }
    }
    (total, closed)
}

/// The error lines LXC wrote to its log, as a short text to add to a failure (": reason; reason"), or nothing.
pub fn error_lines(log: &Path) -> String {
    let text = fs::read_to_string(log).unwrap_or_default();
    let reasons: Vec<String> = text
        .lines()
        .filter(|l| l.contains(" ERROR "))
        .filter_map(|l| {
            l.splitn(3, " - ")
                .nth(2)
                .or_else(|| l.split(" ERROR ").nth(1))
        })
        .map(|r| r.trim().chars().take(160).collect())
        .collect();
    let mut unique: Vec<String> = Vec::new();
    for r in reasons {
        if !unique.contains(&r) {
            unique.push(r);
        }
    }
    let joined: String = unique
        .iter()
        .take(4)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    if joined.is_empty() {
        return String::new();
    }
    let hint = plain_hint(&joined);
    format!(" ({joined}){hint}")
}

/// EVALUATION D4: the common LXC start failures in plain words, to follow the raw lines (". what it means and what to do"), or nothing.
fn plain_hint(joined: &str) -> &'static str {
    // Ubuntu and Debian map ids through `newuidmap`, which only allows the ranges /etc/subuid lists for root
    if joined.contains("newuidmap") && joined.contains("not allowed") {
        ". Root has no range of ids to give containers: on this computer run `sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 root` (pick a range nobody else uses; see /etc/subuid), then start the container again"
    } else if joined.contains("Failed to exec") && (joined.contains("/sbin/init") || joined.contains("init")) {
        ". The image has no program to start (/sbin/init is missing or not runnable). It is not a bootable system image; use the machine's root file system image"
    } else if joined.contains("Could not get MTU") || joined.contains("lxc-user-nic") {
        ". The network helper could not attach the container's port. Check that the computer's lab bridges exist (restart the agent) and that /etc/lxc/lxc-usernet allows this user"
    } else if joined.contains("Failed to mount") && joined.contains("overlay") {
        ". The computer's kernel refused the layered disk. Start it again once; if it repeats, the image needs a full copy of its disk"
    } else if joined.contains("Permission denied") && joined.contains("cgroup") {
        ". The computer would not let the container use a control group. Run `nervi-agent doctor` and check that cgroup v2 is on"
    } else {
        ""
    }
}

pub struct LongRunner;

/// Item 238 (2026-11-24): a question about a container's state answers in a moment or its monitor is stuck, so it waits 15 s, not the
/// 60 s a start or a copy may need; the engine is never held for long by a status question.
const STATUS_LIMIT: Duration = Duration::from_secs(15);

pub fn limit_for(program: &str) -> Duration {
    if matches!(program, "lxc-info" | "lxc-ls") {
        STATUS_LIMIT
    } else {
        COMMAND_LIMIT
    }
}

/// Is this process (its /proc cmdline, NULs as spaces) the LXC monitor of container `name`? LXC renames it `[lxc monitor] <dir> <name>`.
pub fn is_monitor_of(cmdline: &str, name: &str) -> bool {
    let line = cmdline.trim();
    line.starts_with("[lxc monitor]") && line.split_whitespace().last() == Some(name)
}

/// The cgroup folders a container left behind under this account's user manager (`…/user@<uid>.service/app.slice/lxc-<name>-<n>.scope`
/// and everything in it), removed deepest first. Found 2026-11-24 on NODE1: after a monitor was ended, the next start of that container
/// hung until these were gone. `rmdir` refuses a folder that still holds a process, so a running container is never touched. => removed.
pub fn clear_leftover_cgroups(name: &str) -> usize {
    let uid = unsafe { libc::geteuid() };
    let app = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice"
    ));
    let Ok(entries) = fs::read_dir(&app) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let file = entry.file_name();
        if is_scope_of(&file.to_string_lossy(), name) {
            removed += remove_tree(&entry.path());
        }
    }
    removed
}

/// Is this cgroup folder name a scope LXC made for container `name` (`lxc-<name>-<n>.scope`)?
pub fn is_scope_of(folder: &str, name: &str) -> bool {
    folder
        .strip_prefix("lxc-")
        .and_then(|r| r.strip_prefix(name))
        .and_then(|r| r.strip_prefix('-'))
        .and_then(|r| r.strip_suffix(".scope"))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

fn remove_tree(dir: &Path) -> usize {
    let mut removed = 0;
    if let Ok(children) = fs::read_dir(dir) {
        for child in children.flatten() {
            if child.file_type().is_ok_and(|t| t.is_dir()) {
                removed += remove_tree(&child.path());
            }
        }
    }
    if fs::remove_dir(dir).is_ok() {
        removed += 1;
    }
    removed
}

/// I-237 (2026-11-23): a command that timed out leaves the container's monitor running, and a stuck monitor makes every later question
/// about that container wait too. End it (this account's processes only); LXC then reads the container as stopped. => how many ended.
pub fn end_stuck_monitor(name: &str) -> usize {
    let uid = unsafe { libc::geteuid() };
    let Ok(entries) = fs::read_dir("/proc") else {
        return 0;
    };
    let mut ended = 0;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|p| p.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(meta) = entry.metadata() else { continue };
        if std::os::unix::fs::MetadataExt::uid(&meta) != uid {
            continue;
        }
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let text = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        // SAFETY: kill only sends a signal to the pid given
        if is_monitor_of(&text, name) && unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
            ended += 1;
        }
    }
    if ended > 0 {
        std::thread::sleep(Duration::from_millis(500));
        clear_leftover_cgroups(name);
    }
    ended
}

/// For the work that copies and packs a whole root filesystem: the same programs, a limit of two hours.
pub struct TemplateRunner;

impl Runner for TemplateRunner {
    fn installed(&self, program: &str) -> bool {
        crate::doctor::locate(program).is_some()
    }
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let limit = if matches!(program, "cp" | "tar" | "lxc-usernsexec") {
            Duration::from_secs(2 * 60 * 60)
        } else {
            COMMAND_LIMIT
        };
        run_program(program, args, limit)
    }
}

impl Runner for LongRunner {
    fn installed(&self, program: &str) -> bool {
        crate::doctor::locate(program).is_some()
    }
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        run_program(program, args, limit_for(program))
    }
    fn run_input(&self, program: &str, args: &[&str], input: &str) -> Result<String, String> {
        run_program_input(program, args, limit_for(program), Some(input))
    }
    fn capture(&self, program: &str, args: &[&str]) -> Result<(bool, String), String> {
        capture_program(program, args, limit_for(program), None).map(|(ok, out, _)| (ok, out))
    }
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

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is missing"))
}

/// The account the agent runs as (from /etc/passwd by euid), so an unprivileged agent uses its own subordinate id range.
fn current_account() -> String {
    if unsafe { libc::geteuid() } == 0 {
        return "root".into();
    }
    let uid = unsafe { libc::geteuid() }.to_string();
    fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let f: Vec<&str> = line.split(':').collect();
                (f.len() >= 3 && f[2] == uid).then(|| f[0].to_string())
            })
        })
        .unwrap_or_else(|| crate::setup::account().into())
}

/// Whether the host has AppArmor enabled. A nested container usually does not, and LXC then refuses to start without
/// `lxc.apparmor.allow_incomplete = 1`.
fn apparmor_enabled() -> bool {
    let enabled = fs::read_to_string("/sys/module/apparmor/parameters/enabled")
        .map(|v| v.trim().eq_ignore_ascii_case("Y"))
        .unwrap_or(false);
    // A nested container sees the host's module parameter through /sys but has no securityfs, so LXC cannot load a profile there.
    enabled && fs::read_to_string("/sys/kernel/security/apparmor/profiles").is_ok()
}

/// The start log names AppArmor when it refused to initialise the LSM for this container.
fn log_says_apparmor(log: &Path) -> bool {
    fs::read_to_string(log)
        .map(|text| text.contains("apparmor") || text.contains("Failed to initialize LSM"))
        .unwrap_or(false)
}

/// The guest agent and its unit, copied into a container's writable root by `install_guest` (`$1` the staged files, `$2` the root).
const GUEST_INSTALL_SCRIPT: &str = r#"set -e
src="$1"
dst="$2"
mkdir -p "$dst/usr/local/bin" "$dst/etc/systemd/system/multi-user.target.wants"
cp -f "$src/usr/local/bin/nervi-guest" "$dst/usr/local/bin/nervi-guest"
chmod 0755 "$dst/usr/local/bin/nervi-guest"
cp -f "$src/etc/systemd/system/nervi-guest.service" "$dst/etc/systemd/system/nervi-guest.service"
chmod 0644 "$dst/etc/systemd/system/nervi-guest.service"
ln -sfn /etc/systemd/system/nervi-guest.service "$dst/etc/systemd/system/multi-user.target.wants/nervi-guest.service"
"#;

/// What a host without AppArmor needs in a container config: let the start continue without a profile, and run unconfined.
const APPARMOR_LINES: &str =
    "lxc.apparmor.allow_incomplete = 1\nlxc.apparmor.profile = unconfined\n";

/// The unit that runs the guest agent in a container. The node's guest socket folder is mounted at `/run/nervi`, so the channel is
/// `/var/lib/nervi/guest.sock` (no config file, no token, no enrolment).
pub const CT_GUEST_UNIT: &str = "\
[Unit]
Description=Nervi guest agent (guest channel)
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/nervi-guest run
Environment=NERVI_GUEST_CHANNEL=/var/lib/nervi/guest.sock
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
";

/// Add whichever of the two lines is missing. False when both are there or the config cannot be written.
fn relax_apparmor(config: &Path) -> bool {
    let Ok(text) = fs::read_to_string(config) else {
        return false;
    };
    let mut add = String::new();
    if !text.contains("lxc.apparmor.allow_incomplete") {
        add.push_str("lxc.apparmor.allow_incomplete = 1\n");
    }
    if !text.contains("lxc.apparmor.profile") {
        add.push_str("lxc.apparmor.profile = unconfined\n");
    }
    !add.is_empty() && fs::write(config, format!("{text}{add}")).is_ok()
}

/// The first id of this account's block for containers: `NERVI_CT_ID_BASE`, else `/etc/subuid`, else 100000.
pub fn own_id_base() -> u32 {
    std::env::var("NERVI_CT_ID_BASE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            id_base_for(
                &fs::read_to_string("/etc/subuid").unwrap_or_default(),
                &current_account(),
            )
        })
}

fn real_engine<'a>(runner: &'a LongRunner) -> Engine<'a> {
    real_engine_with(runner)
}

fn real_engine_with<'a>(runner: &'a dyn Runner) -> Engine<'a> {
    let id_base = own_id_base();
    Engine {
        runner,
        paths: Paths::from_env(),
        lxc_dir: lxc::dir(),
        host_arch: crate::vm::host_arch(),
        id_base,
        euid: unsafe { libc::geteuid() },
        shift_owners: true,
    }
}

/// What runs inside the container to make the account: `$1` is the user name. Prints `sudo=yes` when the user may use sudo.
const ACCOUNT_SCRIPT: &str = r#"u="$1"
if id -u "$u" >/dev/null 2>&1; then
  [ "$(id -u "$u")" -ge 1000 ] || exit 3
elif command -v useradd >/dev/null 2>&1; then
  useradd -m -s "$(command -v bash || echo /bin/sh)" "$u" || exit 4
else
  adduser -D -s /bin/sh "$u" || exit 4
fi
for g in sudo wheel; do
  if grep -q "^$g:" /etc/group; then addgroup "$u" "$g" >/dev/null 2>&1 || usermod -aG "$g" "$u" >/dev/null 2>&1; fi
done
home="$(getent passwd "$u" | cut -d: -f6)"; [ -n "$home" ] || home="/home/$u"
if ! grep -q NOOB_HISTORY "$home/.profile" 2>/dev/null; then
  printf '%s\n' '# NOOB_HISTORY: lab steps are checked from this file' 'export HISTFILE="$HOME/.noob_history" HISTSIZE=10000 PROMPT_COMMAND="history -a"' >> "$home/.profile"
  [ -f "$home/.bash_profile" ] && ! grep -q NOOB_HISTORY "$home/.bash_profile" && printf '%s\n' '# NOOB_HISTORY' '. "$HOME/.profile"' >> "$home/.bash_profile"
  chown "$u" "$home/.profile" "$home/.bash_profile" 2>/dev/null
fi
if command -v sudo >/dev/null 2>&1; then
  mkdir -p /etc/sudoers.d
  printf '%s ALL=(ALL:ALL) ALL\n' "$u" > "/etc/sudoers.d/nervi-$u"
  chmod 440 "/etc/sudoers.d/nervi-$u"
  echo sudo=yes
fi
"#;

/// A password that cannot break the `root:password` line and is long enough to be worth setting.
fn check_password(password: &str) -> Result<(), String> {
    if !(8..=128).contains(&password.chars().count()) || password.chars().any(|c| c.is_control()) {
        return Err("the password must be 8 to 128 characters, with no control characters".into());
    }
    Ok(())
}

/// L11: a strict IPv4 CIDR, "10.0.0.10/24". No whitespace, no names, only four octets and a prefix of 0 to 32.
pub fn parse_cidr(text: &str) -> Result<(std::net::Ipv4Addr, u8), String> {
    let (address, bits) = text
        .split_once('/')
        .ok_or("the address must look like 10.0.0.10/24")?;
    let address: std::net::Ipv4Addr = address
        .parse()
        .map_err(|_| "the address is not four IPv4 octets")?;
    let bits: u8 = bits
        .parse()
        .map_err(|_| "the prefix must be a number from 0 to 32")?;
    if bits > 32 {
        return Err("the prefix must be a number from 0 to 32".into());
    }
    Ok((address, bits))
}

/// A user name that is safe in the container and a password that cannot break the `user:password` line.
pub fn check_account(user: &str, password: &str) -> Result<(), String> {
    let mut chars = user.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_');
    if !first_ok
        || user.len() > 32
        || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err("the user name must start with a lower-case letter and use only lower-case letters, digits, _ and - (up to 32)".into());
    }
    if matches!(
        user,
        "root" | "nobody" | "daemon" | "bin" | "sys" | "sync" | "games"
    ) {
        return Err("that user name is reserved".into());
    }
    check_password(password)
}

/// The container requests. Returns None for a method that is not one of them.
/// Looks every few seconds for the sign of a container that restarted by itself: a new interface with the name `lxc-user-nic` gives
/// this account (`veth<uid>_…`). Only then are the containers asked, so a quiet computer costs one folder listing.
pub fn watch_restarted_containers() {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return;
    }
    let prefix = format!("veth{uid}_");
    let mut handled: std::collections::BTreeSet<String> = Default::default();
    let mut tries = 0u32;
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3));
        let strays: std::collections::BTreeSet<String> = fs::read_dir("/sys/class/net")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(&prefix))
            .collect();
        if strays.is_empty() {
            handled.clear();
            tries = 0;
            continue;
        }
        if !strays.is_subset(&handled) {
            tries = 0;
        }
        // a container still coming up shows its ends before it answers: a few more looks, then they are left alone
        if tries >= 5 {
            continue;
        }
        tries += 1;
        handled = strays;
        let runner = LongRunner;
        for lab in real_engine(&runner).heal_restarted() {
            eprintln!("nervi-agent: a container of lab {lab} restarted by itself; its cables are plugged again");
            crate::net::node_started(&lab);
        }
    }
}

pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if !method.starts_with("ct_") {
        return None;
    }
    let method = method.to_string();
    let params = params.clone();
    let work = move || -> Result<Value, String> {
        let runner = LongRunner;
        let engine = real_engine(&runner);
        match method.as_str() {
            "ct_apply" => {
                let mut spec_value = params.get("spec").cloned().unwrap_or(Value::Null);
                // the guest program may travel beside the spec; `spec.guest` is the same payload
                if let (Some(guest), Some(spec)) = (
                    params.get("guest").filter(|g| !g.is_null()),
                    spec_value.as_object_mut(),
                ) {
                    spec.entry("guest").or_insert_with(|| guest.clone());
                }
                let mgmt_port = crate::mgmtnet::option_port(&spec_value, "mgmt_port")?;
                let spec: Spec = serde_json::from_value(spec_value)
                    .map_err(|e| format!("the spec is not valid: {e}"))?;
                engine.apply_with(&spec, mgmt_port)
            }
            "ct_quota" => {
                let (lab, node) = (text(&params, "lab")?, text(&params, "node")?);
                let quota = params.get("quota").and_then(Value::as_u64).unwrap_or(0) as u32;
                engine.set_quota(lab, node, quota)
            }
            "ct_power" => {
                let (lab, node, action) = (
                    text(&params, "lab")?,
                    text(&params, "node")?,
                    text(&params, "action")?,
                );
                let answer = engine.power(lab, node, action)?;
                if action == "on" {
                    crate::net::node_started(lab);
                }
                if matches!(action, "shutdown" | "reboot") && answer["state"] == "running" {
                    let (lab, node, reboot) =
                        (lab.to_string(), node.to_string(), action == "reboot");
                    std::thread::spawn(move || {
                        let runner = LongRunner;
                        real_engine(&runner).finish_stop(&lab, &node, reboot);
                        if reboot {
                            crate::net::node_started(&lab);
                        }
                    });
                }
                Ok(answer)
            }
            "ct_park" => engine.park(
                text(&params, "lab")?,
                text(&params, "node")?,
                params.get("unpark").and_then(Value::as_bool).unwrap_or(false),
            ),
            "ct_template" => {
                let (lab, node) = (
                    text(&params, "lab")?.to_string(),
                    text(&params, "node")?.to_string(),
                );
                // validated now so a bad name is refused at once, then done as a job
                if !valid_name(&lab) || !valid_name(&node) {
                    return Err("a lab or node name is not allowed".into());
                }
                Ok(crate::images::blocking_job(move |progress| {
                    let runner = TemplateRunner;
                    real_engine_with(&runner).save_template(
                        &lab,
                        &node,
                        &crate::images::Store::from_env(),
                        progress,
                    )
                }))
            }
            "ct_account" => engine.account(
                text(&params, "lab")?,
                text(&params, "node")?,
                text(&params, "user")?,
                text(&params, "password")?,
            ),
            "ct_root_password" => engine.root_password(
                text(&params, "lab")?,
                text(&params, "node")?,
                text(&params, "password")?,
            ),
            "ct_bridge" => {
                let ports: Vec<u32> = serde_json::from_value(
                    params
                        .get("ports")
                        .cloned()
                        .unwrap_or(Value::Array(Vec::new())),
                )
                .map_err(|_| "ports must be a list of port numbers".to_string())?;
                engine.bridge(
                    text(&params, "lab")?,
                    text(&params, "node")?,
                    &ports,
                    params.get("dhcp").and_then(Value::as_bool).unwrap_or(false),
                )
            }
            "ct_exec" => engine.exec(
                text(&params, "lab")?,
                text(&params, "node")?,
                text(&params, "command")?,
                params.get("seconds").and_then(Value::as_u64).unwrap_or(30) as u32,
            ),
            "ct_set_address" => engine.set_address(
                text(&params, "lab")?,
                text(&params, "node")?,
                params
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|p| u32::try_from(p).ok())
                    .filter(|p| *p <= 31)
                    .ok_or("the port must be 0 to 31")?,
                params.get("address").and_then(Value::as_str),
            ),
            "ct_learn" => engine.learn(
                text(&params, "lab")?,
                text(&params, "node")?,
                params
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|p| !p.is_empty()),
            ),
            "ct_fetch" => {
                let port = params
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p > 0)
                    .ok_or("the port must be 1 to 65535")?;
                engine.fetch(
                    text(&params, "lab")?,
                    text(&params, "node")?,
                    port,
                    text(&params, "path")?,
                )
            }
            "ct_probe" => engine.probe(
                text(&params, "lab")?,
                text(&params, "node")?,
                params
                    .get("probes")
                    .and_then(Value::as_array)
                    .map(|a| a.as_slice())
                    .unwrap_or(&[]),
            ),
            "ct_doctor" => {
                let target = match (
                    params.get("lab").and_then(Value::as_str),
                    params.get("node").and_then(Value::as_str),
                ) {
                    (Some(lab), Some(node)) => Some((lab, node)),
                    (None, None) => None,
                    _ => return Err("give both lab and node, or neither".into()),
                };
                engine.doctor(target)
            }
            "ct_provision" => {
                let seconds = params.get("timeout").and_then(Value::as_u64).unwrap_or(300);
                let seconds = u32::try_from(seconds)
                    .map_err(|_| "the time limit is 1 to 1800 seconds".to_string())?;
                engine.provision(
                    text(&params, "lab")?,
                    text(&params, "node")?,
                    text(&params, "script")?,
                    seconds,
                )
            }
            "ct_wipe" => engine.wipe(text(&params, "lab")?, text(&params, "node")?),
            "ct_logs" => engine.logs(text(&params, "lab")?, text(&params, "node")?),
            "ct_delete" => engine.delete(text(&params, "lab")?, text(&params, "node")?),
            "ct_list" => engine.list(),
            "ct_gc" => {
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
mod address_tests {
    use super::parse_cidr;

    #[test]
    fn a_valid_address_is_parsed() {
        let (ip, bits) = parse_cidr("10.10.20.10/24").expect("a valid CIDR");
        assert_eq!(ip.to_string(), "10.10.20.10");
        assert_eq!(bits, 24);
        assert_eq!(parse_cidr("0.0.0.0/0").unwrap().1, 0);
        assert_eq!(parse_cidr("255.255.255.255/32").unwrap().1, 32);
    }

    #[test]
    fn anything_that_is_not_a_plain_ipv4_cidr_is_refused() {
        for bad in [
            "", "10.10.20.10", "10.10.20.10/", "/24", "10.10.20.10/33", "10.10.20/24",
            "10.10.20.10/24; rm -rf /", "10.10.20.10 /24", "localhost/24", "::1/128",
        ] {
            assert!(parse_cidr(bad).is_err(), "{bad:?} must be refused");
        }
    }
}

#[cfg(test)]
mod lxc_error_tests {
    use super::*;

    fn log_with(lines: &[&str]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("nervi-lxc-err-{}-{}", std::process::id(), lines.len()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{}.log", lines[0].len()));
        std::fs::write(&path, lines.join("\n")).unwrap();
        path
    }

    #[test]
    fn a_missing_init_is_explained_in_plain_words() {
        let log = log_with(&[
            "lxc x 1 ERROR start - start.c:do_start:1234 - Failed to exec \"/sbin/init\"",
            "lxc x 2 ERROR sync - sync.c:sync_wait:34 - An error occurred in another process",
        ]);
        let text = error_lines(&log);
        assert!(text.contains("Failed to exec"), "{text}");
        assert!(text.contains("no program to start"), "{text}");
    }

    #[test]
    fn the_id_range_hint_is_kept_and_unknown_errors_get_no_hint() {
        assert!(plain_hint("newuidmap: write to uid_map failed: not allowed").contains("usermod --add-subuids"));
        assert_eq!(plain_hint("something unheard of"), "");
    }
}

#[cfg(test)]
mod digest_tests {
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
        let plain = spec_digest(&spec(None, None, None), 100_000);
        let sliced = spec_digest(&spec(Some(2), Some(7), Some(4)), 100_000);
        assert_ne!(
            plain, sliced,
            "a container that gains a slice must be defined again"
        );
    }

    #[test]
    fn a_device_without_a_slice_keeps_the_digest_it_had() {
        let plain = spec_digest(&spec(None, None, None), 100_000);
        let person_only = spec_digest(&spec(None, None, Some(4)), 100_000);
        assert_eq!(
            plain, person_only,
            "an old container must not be redefined by an upgrade"
        );
    }

    #[test]
    fn the_person_quota_is_recorded_once_a_slice_exists() {
        let sliced = spec_digest(&spec(Some(2), Some(7), Some(4)), 100_000);
        let other_person = spec_digest(&spec(Some(2), Some(7), Some(8)), 100_000);
        assert_ne!(sliced, other_person);
    }

    #[test]
    fn a_new_guest_program_is_installed_even_though_the_digest_ignores_it() {
        let base = std::env::temp_dir().join(format!("nervi-ct-guest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("labs/lab1/n1");
        fs::create_dir_all(dir.join("upper/usr/local/bin")).unwrap();
        let bytes = b"#!/bin/sh\necho guest\n";
        fs::write(dir.join("upper/usr/local/bin/nervi-guest"), bytes).unwrap();
        let sha: String = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut with_guest = spec(None, None, None);
        with_guest.guest = Some(crate::vm::Guest {
            sha256: sha.clone(),
            b64: "aGVsbG8=".into(),
        });
        // the digest is the same with or without the payload: the site stops sending it once the guest is online, and that must
        // not redefine (and so unmount) a running container
        assert_eq!(
            spec_digest(&with_guest, 100_000),
            spec_digest(&spec(None, None, None), 100_000)
        );
        assert!(guest_current(&with_guest, &dir));
        with_guest.guest.as_mut().unwrap().sha256 = "b".repeat(64);
        assert!(!guest_current(&with_guest, &dir), "another program is written");
        with_guest.guest = None;
        assert!(guest_current(&with_guest, &dir), "nothing to install");
        assert!(!has_guest_unit(&with_guest, &dir), "the unit is not there yet");
        fs::create_dir_all(dir.join("upper/etc/systemd/system")).unwrap();
        fs::write(
            dir.join("upper/etc/systemd/system/nervi-guest.service"),
            CT_GUEST_UNIT,
        )
        .unwrap();
        assert!(has_guest_unit(&with_guest, &dir), "a later apply keeps the mount");
        let _ = fs::remove_dir_all(&base);
    }

    struct ListFake;
    impl crate::workloads::Runner for ListFake {
        fn installed(&self, _: &str) -> bool {
            true
        }
        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            match program {
                "lxc-info" if args.ends_with(&["-s", "-H"]) => Ok("RUNNING\n".into()),
                _ => Err("unexpected".into()),
            }
        }
    }

    #[test]
    fn the_container_list_says_whether_a_guest_is_online() {
        let base = std::env::temp_dir().join(format!("nervi-ct-list-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let paths = Paths {
            labs: base.join("labs"),
            run: base.join("run"),
            images: base.join("images"),
        };
        let dir = paths.node_dir("labctguest", "n1");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("node.json"), r#"{"kind":"ct"}"#).unwrap();
        let fake = ListFake;
        let engine = Engine {
            runner: &fake,
            paths,
            lxc_dir: base.join("lxc"),
            host_arch: "x86_64".into(),
            id_base: 100_000,
            euid: 0,
            shift_owners: false,
        };
        assert_eq!(
            engine.list().unwrap()["nodes"][0]["guest"],
            json!({"online": false, "version": "", "last_seen": 0}),
            "a node that never had a guest is offline"
        );
        crate::guestchan::record_for_test("labctguest", "n1", "0.2.130", 1_760_000_000);
        assert_eq!(
            engine.list().unwrap()["nodes"][0]["guest"],
            json!({"online": true, "version": "0.2.130", "last_seen": 1_760_000_000u64})
        );
        let _ = fs::remove_dir_all(&base);
    }
}
