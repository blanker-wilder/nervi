//! Host-side checks of a container (course labs are graded with these). Where a check can be answered from the computer, nothing runs
//! inside the container: the agent reads the container's files through `/proc/<init pid>/root` with `openat2(RESOLVE_IN_ROOT)` (a symlink
//! the learner planted cannot lead out to the computer's own files), and its processes and open ports through the host's own `/proc`. A
//! learner's shell, `PATH`, aliases and binaries play no part. `service_active` is the one exception: it asks `systemctl` through
//! `lxc-attach` as root, and only ever with the read-only `is-active` query. `http_ok` makes a short GET from the agent to the container's
//! first address.
//!
//! A probe is a JSON object with a `kind` and its fields; the answer for each is `{"pass": bool, "why": text}`. This list is the agent's
//! side of the `LabTask::PROBES` contract: the site stores a probe exactly as it is written here and shows the answer as it comes back.
//!   file_exists   {path}               file_contains {path, text}      (a literal piece of text, in the first 256 KB)
//!   file_mode     {path, mode}         (octal text such as "644": the permission bits must be exactly these)
//!   user_exists   {user}               user_in_group {user, group}
//!   process_running {name}             (the program name, as in /proc/<pid>/comm)
//!   port_listening {port}              (TCP, IPv4 or IPv6, read from the container's own network table)
//!   package_installed {package}        (the container's package database: Debian's dpkg status or Alpine's apk installed)
//!   package_removed {package}          (the same database: passes only when it does not list the package)
//!   service_active {service}           (the container's init through lxc-attach: systemctl is-active, rc-service status (OpenRC) or /etc/init.d/<service> status (procd))
//!   http_ok {port, path}               (a GET from the agent to the container's first address, 2xx or 3xx passes)

use crate::lxc;
use crate::workloads::Runner;
use serde_json::{json, Value};
use std::ffi::CString;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

const READ_LIMIT: usize = 256 * 1024;
const LEARN_SYSTEMCTL_LIMIT: Duration = Duration::from_secs(10);
/// A package database is read whole (a dpkg status file with a few hundred packages is a few hundred kilobytes; 256 KB is not enough).
const PACKAGE_DB_LIMIT: usize = 8 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
/// A Preview answer (ML21): one GET, at most 64 KB of body, five seconds.
const FETCH_BODY_LIMIT: usize = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_IN_ROOT: u64 = 0x10;
/// The home `lxc-attach` gives root when there is no login; the browser terminal writes `/root/.noob_history`, so a playground must too.
pub const ROOT_HOME: &str = "/root";

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

pub struct Opened {
    pub file: fs::File,
    pub mode: u32,
}

/// Opens `path` (as the container sees it), resolving every link inside `root`. Ok(None): there is no such file.
fn open_at(root: &Path, path: &str, flags: i32) -> Result<Option<OwnedFd>, String> {
    if path.is_empty() || path.len() > 1024 || path.contains('\0') {
        return Err("the path is empty, too long, or has a NUL".into());
    }
    let dir = CString::new(root.as_os_str().as_bytes()).map_err(|_| "bad root".to_string())?;
    let dirfd = unsafe {
        libc::open(
            dir.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dirfd < 0 {
        return Err(format!(
            "the container's root is not readable ({})",
            std::io::Error::last_os_error()
        ));
    }
    let dirfd = unsafe { OwnedFd::from_raw_fd(dirfd) };
    let rel = CString::new(path.trim_start_matches('/')).map_err(|_| "bad path".to_string())?;
    let how = OpenHow {
        flags: flags as u64,
        mode: 0,
        resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd.as_raw_fd(),
            if rel.as_bytes().is_empty() {
                c".".as_ptr()
            } else {
                rel.as_ptr()
            },
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOENT) | Some(libc::ENOTDIR) | Some(libc::ELOOP) | Some(libc::EACCES) => {
                Ok(None)
            }
            _ => Err(format!("could not look for {path} ({e})")),
        };
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd as i32) }))
}

/// Opens `path` (as the container sees it) for reading, resolving every link inside `root`. Ok(None): there is no such file.
/// Only regular files are opened (a FIFO or device the learner made is refused, never waited on).
pub fn open_in_root(root: &Path, path: &str) -> Result<Option<Opened>, String> {
    let Some(fd) = open_at(
        root,
        path,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
    )?
    else {
        return Ok(None);
    };
    let file = fs::File::from(fd);
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Ok(None);
    }
    use std::os::unix::fs::PermissionsExt;
    Ok(Some(Opened {
        file,
        mode: meta.permissions().mode() & 0o7777,
    }))
}

/// Whether `path` is a directory the container can see (the same no-escape resolution as `open_in_root`).
fn dir_in_root(root: &Path, path: &str) -> Result<bool, String> {
    Ok(open_at(
        root,
        path,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )?
    .is_some())
}

/// Whether `path` is a regular file the container can see.
fn file_in_root(root: &Path, path: &str) -> Result<bool, String> {
    Ok(open_in_root(root, path)?.is_some())
}

/// How a container starts its services: what a service probe can ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Init {
    Systemd,
    OpenRc,
    Procd,
    None,
}

impl Init {
    pub fn name(self) -> &'static str {
        match self {
            Init::Systemd => "systemd",
            Init::OpenRc => "openrc",
            Init::Procd => "procd",
            Init::None => "none",
        }
    }
}

/// The container's init, from its first process and the files it has: systemd, OpenRC (Alpine) or procd (OpenWrt).
pub fn init_kind(root: &Path, init_pid: u32) -> Result<Init, String> {
    if fs::read_to_string(format!("/proc/{init_pid}/comm")).is_ok_and(|c| c.trim() == "systemd")
        || dir_in_root(root, "/run/systemd/system")?
    {
        return Ok(Init::Systemd);
    }
    if dir_in_root(root, "/run/openrc")? || file_in_root(root, "/sbin/openrc")? {
        return Ok(Init::OpenRc);
    }
    if file_in_root(root, "/sbin/procd")? || file_in_root(root, "/etc/rc.common")? {
        return Ok(Init::Procd);
    }
    Ok(Init::None)
}

fn read_text_limit(root: &Path, path: &str, limit: usize) -> Result<Option<String>, String> {
    use std::io::Read;
    let Some(opened) = open_in_root(root, path)? else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    opened
        .file
        .take(limit as u64)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn read_text(root: &Path, path: &str) -> Result<Option<String>, String> {
    read_text_limit(root, path, READ_LIMIT)
}

/// Is `port` in LISTEN state (0A) in the text of /proc/net/tcp or tcp6?
pub fn listening_in(table: &str, port: u16) -> bool {
    table.lines().skip(1).any(|line| {
        let mut f = line.split_whitespace();
        let local = f.nth(1).unwrap_or("");
        let state = f.nth(1).unwrap_or("");
        state == "0A"
            && local
                .rsplit(':')
                .next()
                .and_then(|p| u16::from_str_radix(p, 16).ok())
                == Some(port)
    })
}

fn passwd_has(text: &str, user: &str) -> bool {
    text.lines().any(|l| l.split(':').next() == Some(user))
}

fn group_has(text: &str, user: &str, group: &str) -> bool {
    text.lines().any(|l| {
        let f: Vec<&str> = l.split(':').collect();
        f.first() == Some(&group) && f.get(3).is_some_and(|m| m.split(',').any(|u| u == user))
    })
}

/// A package name the agent will look for: lower-case letters, digits, and `+`, `.`, `-`, up to 100 characters.
pub fn valid_package(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
        })
}

/// The `package` field of a package probe, checked before it is used to look in the container's database.
fn package_field(probe: &Value) -> Result<&str, String> {
    let package = field(probe, "package")?;
    if !valid_package(package) {
        return Err("package must be 1 to 100 characters of a-z, 0-9, +, . or -".into());
    }
    Ok(package)
}

/// Whether the container's package database says `package` is installed: Debian's dpkg status file, Alpine's apk database, or OpenWrt's
/// opkg status. Ok(None) means the image has none of them, so the agent cannot answer.
pub fn package_state(root: &Path, package: &str) -> Result<Option<bool>, String> {
    if let Some(status) = read_text_limit(root, "/var/lib/dpkg/status", PACKAGE_DB_LIMIT)? {
        return Ok(Some(dpkg_installed(&status, package)));
    }
    if let Some(index) = read_text_limit(root, "/lib/apk/db/installed", PACKAGE_DB_LIMIT)? {
        return Ok(Some(apk_installed(&index, package)));
    }
    if let Some(status) = read_text_limit(root, "/usr/lib/opkg/status", PACKAGE_DB_LIMIT)? {
        return Ok(Some(opkg_installed(&status, package)));
    }
    Ok(None)
}

/// A systemd unit name the agent will ask about: no leading `-` (it must never read as a systemctl option), no `/` or space.
pub fn valid_service(name: &str) -> bool {
    let mut b = name.bytes();
    !name.is_empty()
        && name.len() <= 100
        && b.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'@' | b':'))
}

/// Is `package` installed according to a dpkg status file (`Package: <name>` in a stanza whose `Status:` is `install ok installed`)?
pub fn dpkg_installed(status: &str, package: &str) -> bool {
    status.split("\n\n").any(|stanza| {
        let mut name: Option<&str> = None;
        let mut installed = false;
        for line in stanza.lines() {
            // a line starting with a space or tab continues the field above it; never read one as a field
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            if let Some(v) = line.strip_prefix("Package:") {
                name = Some(v.trim());
            } else if let Some(v) = line.strip_prefix("Status:") {
                installed = v.trim() == "install ok installed";
            }
        }
        name == Some(package) && installed
    })
}

/// Is `package` installed according to an OpenWrt opkg status file? Its stanzas carry `Package:` and `Status: install user installed`.
pub fn opkg_installed(status: &str, package: &str) -> bool {
    status.split("\n\n").any(|stanza| {
        let mut name: Option<&str> = None;
        let mut installed = false;
        for line in stanza.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            if let Some(v) = line.strip_prefix("Package:") {
                name = Some(v.trim());
            } else if let Some(v) = line.strip_prefix("Status:") {
                installed = v.split_whitespace().last() == Some("installed");
            }
        }
        name == Some(package) && installed
    })
}

/// Is `package` installed according to an Alpine apk database (`P:<name>` lines)?
pub fn apk_installed(index: &str, package: &str) -> bool {
    index.lines().any(|line| {
        line.strip_prefix("P:")
            .is_some_and(|name| name.trim_end() == package)
    })
}

/// Names of the programs running in the container whose first process is `init_pid` (the processes in the same PID namespace).
fn process_names(init_pid: u32) -> Vec<String> {
    let ns = fs::read_link(format!("/proc/{init_pid}/ns/pid")).ok();
    let mut names = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return names;
    };
    for e in entries.flatten() {
        let pid = e.file_name();
        let pid = pid.to_string_lossy();
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if fs::read_link(format!("/proc/{pid}/ns/pid")).ok() != ns {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            names.push(comm.trim().to_string());
        }
    }
    names
}

fn field<'a>(probe: &'a Value, key: &str) -> Result<&'a str, String> {
    probe
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{key} is missing"))
}

fn port_field(probe: &Value) -> Result<u16, String> {
    probe
        .get("port")
        .and_then(Value::as_u64)
        .filter(|p| (1..=65535).contains(p))
        .map(|p| p as u16)
        .ok_or_else(|| "port must be 1 to 65535".to_string())
}

fn answer(pass: bool, why: impl Into<String>) -> Value {
    json!({"pass": pass, "why": why.into()})
}

/// Where a probe looks: the container's files, its first process, and the LXC tools that answer host-side questions about it.
// ---- reading a container's closed files

/// The checks that open a file. A folder only the container's root may enter (`/root`) is closed to the agent account; the agent no
/// longer holds the right that opens every file of the computer, so these run in a child that has joined that one container's user
/// namespace (`userns.rs` explains the same idea for its files).
pub const FILE_KINDS: [&str; 3] = ["file_exists", "file_contains", "file_mode"];

pub fn is_file_probe(probe: &Value) -> bool {
    probe["kind"].as_str().is_some_and(|k| FILE_KINDS.contains(&k))
}

/// Nothing is started for a file check.
struct NoPrograms;

impl Runner for NoPrograms {
    fn installed(&self, _: &str) -> bool {
        false
    }
    fn run(&self, program: &str, _: &[&str]) -> Result<String, String> {
        Err(format!("{program} is not run here"))
    }
}

/// What the child does with `{probes, file}`: the file checks, and the text of one file for Learn, all below `root`.
pub fn read_files(root: &Path, init_pid: u32, request: &Value) -> Value {
    let target = Target {
        runner: &NoPrograms,
        lxc_dir: Path::new("/"),
        name: "",
        root,
        init_pid,
    };
    let results: Vec<Value> = request["probes"]
        .as_array()
        .into_iter()
        .flatten()
        .take(20)
        .map(|p| {
            if is_file_probe(p) {
                run_probe(p, &target)
            } else {
                answer(false, "not a file check".to_string())
            }
        })
        .collect();
    let file = match request["file"].as_str() {
        None => Value::Null,
        Some(path) => match file_text(root, path) {
            Ok(file) => file,
            Err(why) => json!({"path": path, "missing": true, "why": why}),
        },
    };
    json!({"results": results, "file": file})
}

fn file_text(root: &Path, path: &str) -> Result<Value, String> {
    Ok(match read_text(root, path)? {
        Some(text) => json!({"path": path, "text": text}),
        None => json!({"path": path, "missing": true}),
    })
}

/// `nervi-agent ct-read <pid>`: joins the user namespace of the process `pid` (a container's first), then answers the request on
/// standard input. The account may join it because it made it. Must run while this process has one thread.
pub fn ct_read_command(args: &[String]) -> Result<(), String> {
    let pid: u32 = args
        .first()
        .and_then(|a| a.parse().ok())
        .filter(|p| *p > 1)
        .ok_or("give the container's process id")?;
    let mut text = String::new();
    use std::io::Read;
    std::io::stdin()
        .take(256 * 1024)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    let request: Value = serde_json::from_str(&text).map_err(|e| format!("the request is not JSON: {e}"))?;
    let namespace = fs::File::open(format!("/proc/{pid}/ns/user")).map_err(|e| format!("the container is gone: {e}"))?;
    // SAFETY: the descriptor is open; setns with CLONE_NEWUSER changes only this single-threaded process
    if unsafe { libc::setns(std::os::unix::io::AsRawFd::as_raw_fd(&namespace), libc::CLONE_NEWUSER) } != 0 {
        return Err(format!("the container's namespace could not be joined: {}", std::io::Error::last_os_error()));
    }
    println!("{}", read_files(Path::new(&format!("/proc/{pid}/root")), pid, &request));
    Ok(())
}

/// Starts that child and returns its answer.
pub fn read_in_namespace(pid: u32, request: &Value) -> Result<Value, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe)
        .arg("ct-read")
        .arg(pid.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("the reader could not start: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(request.to_string().as_bytes())
            .map_err(|e| e.to_string())?;
    }
    // the files are opened without waiting (regular files only), so the child ends by itself
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().chars().take(200).collect());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("the reader's answer is not JSON: {e}"))
}

pub struct Target<'a> {
    pub runner: &'a dyn Runner,
    pub lxc_dir: &'a Path,
    pub name: &'a str,
    pub root: &'a Path,
    pub init_pid: u32,
}

/// Learn (the owner, 2026-11-23): what a running container holds, read the way the probes read it (its files through its own root, its
/// processes and ports through the host's /proc, its services through the read-only `systemctl list-units`), so a dungeon master can tick
/// what a room is about instead of typing it. With `path`, the text of that file too (the first 256 KB). Nothing is written.
pub fn inventory(target: &Target, path: Option<&str>) -> Result<Value, String> {
    let root = target.root;
    let passwd = read_text(root, "/etc/passwd")?.unwrap_or_default();
    let users: Vec<Value> = passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            Some(json!({"name": f[0], "uid": uid, "shell": f.get(6).copied().unwrap_or("")}))
        })
        .collect();
    let groups: Vec<Value> = read_text(root, "/etc/group")?
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let members: Vec<&str> = f.get(3)?.split(',').filter(|m| !m.is_empty()).collect();
            (!members.is_empty()).then(|| json!({"name": f[0], "members": members}))
        })
        .collect();
    let packages = if let Some(status) = read_text_limit(root, "/var/lib/dpkg/status", PACKAGE_DB_LIMIT)? {
        dpkg_names(&status)
    } else if let Some(index) = read_text_limit(root, "/lib/apk/db/installed", PACKAGE_DB_LIMIT)? {
        apk_names(&index)
    } else if let Some(status) = read_text_limit(root, "/usr/lib/opkg/status", PACKAGE_DB_LIMIT)? {
        opkg_names(&status)
    } else {
        Vec::new()
    };
    let mut ports: Vec<u16> = ["tcp", "tcp6"]
        .iter()
        .filter_map(|t| fs::read_to_string(format!("/proc/{}/net/{t}", target.init_pid)).ok())
        .flat_map(|t| listening_ports(&t))
        .collect();
    ports.sort_unstable();
    ports.dedup();
    let mut processes = process_names(target.init_pid);
    processes.sort();
    processes.dedup();
    let init = init_kind(root, target.init_pid)?;
    let services: Vec<String> = match init {
        Init::Systemd => {
            // a limit of its own: a container whose systemd does not answer must not hold the engine's lock
            let (_, out) = lxc::run_limited(
                target.runner,
                target.lxc_dir,
                "lxc-attach",
                &["-n", target.name, "--", "systemctl", "list-units", "--type=service", "--state=active", "--no-legend", "--plain"],
                None,
                LEARN_SYSTEMCTL_LIMIT,
            )?;
            active_services(&out)
        }
        Init::OpenRc => {
            let (_, out) = lxc::run_limited(
                target.runner,
                target.lxc_dir,
                "lxc-attach",
                &["-n", target.name, "--", "rc-status", "--servicelist"],
                None,
                LEARN_SYSTEMCTL_LIMIT,
            )?;
            openrc_services(&out)
        }
        Init::Procd => init_script_names(root),
        Init::None => Vec::new(),
    };
    let file = match path {
        None => Value::Null,
        Some(p) => match read_text(root, p)? {
            Some(text) => json!({"path": p, "text": text}),
            None => json!({"path": p, "missing": true}),
        },
    };
    Ok(json!({"users": users, "groups": groups, "packages": packages, "ports": ports, "processes": processes,
              "services": services, "init": init.name(), "systemd": init == Init::Systemd, "file": file}))
}

/// The ports in LISTEN state (0A) in the text of /proc/net/tcp or tcp6.
pub fn listening_ports(table: &str) -> Vec<u16> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let local = f.nth(1)?;
            let state = f.nth(1)?;
            (state == "0A").then(|| u16::from_str_radix(local.rsplit(':').next()?, 16).ok())?
        })
        .collect()
}

/// Every package a dpkg status file lists as installed.
pub fn dpkg_names(status: &str) -> Vec<String> {
    let mut names: Vec<String> = status
        .split("\n\n")
        .filter_map(|stanza| {
            let mut name = None;
            let mut installed = false;
            for line in stanza.lines().filter(|l| !l.starts_with(' ') && !l.starts_with('\t')) {
                if let Some(v) = line.strip_prefix("Package:") {
                    name = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("Status:") {
                    installed = v.trim() == "install ok installed";
                }
            }
            name.filter(|_| installed)
        })
        .collect();
    names.sort();
    names
}

/// Every package an OpenWrt opkg status file lists as installed.
pub fn opkg_names(status: &str) -> Vec<String> {
    let mut names: Vec<String> = status
        .split("\n\n")
        .filter_map(|stanza| {
            let mut name = None;
            let mut installed = false;
            for line in stanza.lines().filter(|l| !l.starts_with(' ') && !l.starts_with('\t')) {
                if let Some(v) = line.strip_prefix("Package:") {
                    name = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("Status:") {
                    installed = v.split_whitespace().last() == Some("installed");
                }
            }
            name.filter(|_| installed)
        })
        .collect();
    names.sort();
    names
}

/// Every package an Alpine apk database lists (`P:<name>`).
pub fn apk_names(index: &str) -> Vec<String> {
    let mut names: Vec<String> = index.lines().filter_map(|l| l.strip_prefix("P:").map(|n| n.trim_end().to_string())).collect();
    names.sort();
    names
}

/// The service names (without `.service`) in `systemctl list-units --plain --no-legend` output.
pub fn active_services(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(|unit| unit.strip_suffix(".service"))
        .filter(|name| valid_service(name))
        .map(str::to_string)
        .collect()
}

/// The service names in `rc-status --servicelist` output: one a line, optionally with a status column.
pub fn openrc_services(out: &str) -> Vec<String> {
    let mut names: Vec<String> = out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("Runlevel:"))
        .filter_map(|l| l.split_whitespace().next())
        .filter(|n| valid_service(n))
        .map(str::to_string)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The init scripts of a procd (OpenWrt) container: one file a service under `/etc/init.d`.
pub fn init_script_names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root.join("etc/init.d"))
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.file_type().map(|t| t.is_file() || t.is_symlink()).unwrap_or(false))
                .filter_map(|e| e.file_name().to_str().map(str::to_string))
                .filter(|n| valid_service(n))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names.dedup();
    names
}

/// Runs one probe against a running container (see the module comment).
pub fn run_probe(probe: &Value, target: &Target) -> Value {
    run(probe, target).unwrap_or_else(|e| answer(false, e))
}

fn run(probe: &Value, target: &Target) -> Result<Value, String> {
    let root = target.root;
    let init_pid = target.init_pid;
    let kind = field(probe, "kind")?;
    Ok(match kind {
        "file_exists" => {
            let path = field(probe, "path")?;
            let found = open_in_root(root, path)?.is_some();
            answer(
                found,
                if found {
                    format!("{path} is there")
                } else {
                    format!("{path} is not there")
                },
            )
        }
        "file_contains" => {
            let (path, text) = (field(probe, "path")?, field(probe, "text")?);
            match read_text(root, path)? {
                None => answer(false, format!("{path} is not there")),
                Some(body) if body.contains(text) => answer(true, format!("{path} has it")),
                Some(_) => answer(false, format!("{path} does not have the expected text")),
            }
        }
        "file_mode" => {
            let path = field(probe, "path")?;
            let want = u32::from_str_radix(field(probe, "mode")?, 8)
                .map_err(|_| "mode must be octal, such as 644".to_string())?;
            match open_in_root(root, path)? {
                None => answer(false, format!("{path} is not there")),
                Some(o) => answer(o.mode == want, format!("{path} has mode {:o}", o.mode)),
            }
        }
        "user_exists" => {
            let user = field(probe, "user")?;
            let found = read_text(root, "/etc/passwd")?.is_some_and(|t| passwd_has(&t, user));
            answer(
                found,
                if found {
                    format!("user {user} exists")
                } else {
                    format!("user {user} does not exist")
                },
            )
        }
        "user_in_group" => {
            let (user, group) = (field(probe, "user")?, field(probe, "group")?);
            let found = read_text(root, "/etc/group")?.is_some_and(|t| group_has(&t, user, group));
            answer(
                found,
                if found {
                    format!("{user} is in {group}")
                } else {
                    format!("{user} is not in {group}")
                },
            )
        }
        "process_running" => {
            let name = field(probe, "name")?;
            let found = process_names(init_pid).iter().any(|n| n == name);
            answer(
                found,
                if found {
                    format!("{name} is running")
                } else {
                    format!("{name} is not running")
                },
            )
        }
        "port_listening" => {
            let port = port_field(probe)?;
            let tables = ["tcp", "tcp6"]
                .iter()
                .filter_map(|t| fs::read_to_string(format!("/proc/{init_pid}/net/{t}")).ok());
            let found = tables.into_iter().any(|t| listening_in(&t, port));
            answer(
                found,
                if found {
                    format!("port {port} is listening")
                } else {
                    format!("nothing is listening on port {port}")
                },
            )
        }
        "package_installed" => {
            let package = package_field(probe)?;
            match package_state(root, package)? {
                Some(true) => answer(true, format!("package {package} is installed")),
                Some(false) => answer(false, format!("package {package} is not installed")),
                None => answer(
                    false,
                    "this image has no package database the agent can read",
                ),
            }
        }
        "package_removed" => {
            let package = package_field(probe)?;
            match package_state(root, package)? {
                Some(true) => answer(
                    false,
                    format!("package {package} is still installed; this lab needs it removed"),
                ),
                Some(false) => answer(true, format!("package {package} is not installed")),
                None => answer(
                    false,
                    "this image has no package database the agent can read",
                ),
            }
        }
        "service_active" => {
            let service = field(probe, "service")?;
            if !valid_service(service) {
                return Err(
                    "service must be 1 to 100 characters of letters, digits, -, _, ., @ or :"
                        .into(),
                );
            }
            let init = init_kind(root, init_pid)?;
            let script = format!("/etc/init.d/{service}");
            let args: Vec<&str> = match init {
                Init::Systemd => vec!["systemctl", "is-active", "--quiet", service],
                Init::OpenRc => vec!["rc-service", service, "status"],
                Init::Procd => vec![script.as_str(), "status"],
                Init::None => {
                    return Ok(answer(
                        false,
                        "this container has no systemd, OpenRC or procd; use process_running or port_listening",
                    ));
                }
            };
            let (active, _) = lxc::capture(
                target.runner,
                target.lxc_dir,
                "lxc-attach",
                &[&["-n", target.name, "--"][..], &args].concat(),
            )?;
            answer(
                active,
                if active {
                    format!("service {service} is active")
                } else {
                    format!("service {service} is not active")
                },
            )
        }
        "http_ok" => {
            let port = port_field(probe)?;
            let path = field(probe, "path")?;
            if !valid_http_path(&path) {
                return Err(
                    "path must start with /, be at most 200 characters, and have no CR or LF"
                        .into(),
                );
            }
            let ip = match container_address(target) {
                Ok(ip) => ip,
                Err(e) => return Ok(answer(false, &e)),
            };
            let shown = format!("http://{ip}:{port}{path}");
            match http_status(ip, port, path) {
                Ok(code) => {
                    let pass = (200..400).contains(&code);
                    answer(pass, format!("{shown} answered {code}"))
                }
                Err(e) => answer(false, format!("{shown} could not be reached ({e})")),
            }
        }
        other => return Err(format!("{other} is not a known probe")),
    })
}

/// The first address `lxc-info` gives a running container, without its prefix. An error starts with "the container has no address yet" when
/// it has none, so `http_ok` and Preview say the same thing.
pub fn container_address(target: &Target) -> Result<IpAddr, String> {
    let text = lxc::run(
        target.runner,
        target.lxc_dir,
        "lxc-info",
        &["-n", target.name, "-iH"],
    )?;
    let address = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        // lxc-info reports `10.0.3.5/24`; the address is the part before the prefix
        .map(|l| l.split('/').next().unwrap_or(l).trim().to_string());
    let Some(address) = address else {
        return Err("the container has no address yet".into());
    };
    address
        .parse()
        .map_err(|_| format!("the container's address {address} is not an IP address"))
}

/// A path a Preview may ask for: one that starts at the container's own root and cannot break the request's first line.
pub fn valid_http_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= 200 && path.starts_with('/') && !path.contains(['\r', '\n', '\0'])
}


/// The status code of one GET, read from the first line of the answer. Redirects are not followed: 3xx is an answer, not a path.
fn http_status(ip: IpAddr, port: u16, path: &str) -> Result<u16, String> {
    use std::io::{Read, Write};
    let deadline = Instant::now() + HTTP_TIMEOUT;
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), HTTP_TIMEOUT)
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(HTTP_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let host = if ip.is_ipv6() {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: nervi-agent\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the answer took more than 3 seconds".into());
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if head.len() > MAX_HEADER_BYTES {
            return Err("the answer had no end of headers".into());
        }
    }
    status_line(&head).ok_or_else(|| "the answer was not HTTP".to_string())
}

/// The code in a status line such as `HTTP/1.1 200 OK`.
pub fn status_line(head: &[u8]) -> Option<u16> {
    let end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&head[..end]).ok()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|c| (100..600).contains(c))
}

/// The code and the words after it, from a status line such as `HTTP/1.1 200 OK`.
pub fn status_and_reason(head: &[u8]) -> Option<(u16, String)> {
    let end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&head[..end]).ok()?;
    let mut parts = line.splitn(3, ' ');
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    let code = parts.next()?.parse::<u16>().ok().filter(|c| (100..600).contains(c))?;
    Some((code, parts.next().unwrap_or("").trim().to_string()))
}

struct HttpAnswer {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    truncated: bool,
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn parse_headers(head: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(head);
    text.split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            let key = key.trim().to_ascii_lowercase();
            if key.is_empty() || key.len() > 64 {
                return None;
            }
            Some((key, value.trim().chars().take(300).collect()))
        })
        .take(40)
        .collect()
}

/// The three headers a Preview shows. Cookies and the service's other headers stay on the computer.
fn shown_headers(headers: &[(String, String)]) -> Value {
    let mut shown = serde_json::Map::new();
    for key in ["content-type", "content-length", "location"] {
        if let Some(value) = header_value(headers, key) {
            shown.insert(key.to_string(), json!(value));
        }
    }
    Value::Object(shown)
}

/// A chunked body, decoded. The second value says whether the whole body (the last, empty chunk) was there.
pub fn dechunk(body: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let Some(line_end) = body[at..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| at + p)
        else {
            return (out, false);
        };
        let line = String::from_utf8_lossy(&body[at..line_end]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return (out, false);
        };
        if size == 0 {
            return (out, true);
        }
        let start = line_end + 2;
        let end = start + size;
        if end > body.len() {
            return (out, false);
        }
        out.extend_from_slice(&body[start..end]);
        if body.len() < end + 2 || &body[end..end + 2] != b"\r\n" {
            return (out, false);
        }
        at = end + 2;
    }
}

fn read_more(stream: &mut TcpStream, chunk: &mut [u8], deadline: Instant) -> Result<usize, String> {
    use std::io::Read;
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("the answer took more than 5 seconds".into());
    }
    stream
        .set_read_timeout(Some(left))
        .map_err(|e| e.to_string())?;
    match stream.read(chunk) {
        Ok(n) => Ok(n),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
            Err("the answer took more than 5 seconds".into())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// One GET to a running container's own address: the status, three headers and at most 64 KB of body. Redirects are not followed and
/// cookies are never kept: this is one question, answered once.
fn http_get(ip: IpAddr, port: u16, path: &str) -> Result<HttpAnswer, String> {
    use std::io::Write;
    let deadline = Instant::now() + FETCH_TIMEOUT;
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), FETCH_TIMEOUT)
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(FETCH_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let host = if ip.is_ipv6() {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: nervi-agent\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut end = None;
    while end.is_none() {
        let n = read_more(&mut stream, &mut chunk, deadline)?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
        end = find_header_end(&data);
        if end.is_none() && data.len() > MAX_HEADER_BYTES {
            return Err("the answer had no end of headers".into());
        }
    }
    let Some(end) = end else {
        return Err("the answer was not HTTP".into());
    };
    let (status, reason) =
        status_and_reason(&data[..end]).ok_or_else(|| "the answer was not HTTP".to_string())?;
    let headers = parse_headers(&data[..end]);
    let mut body = data[end + 4..].to_vec();
    let mut truncated = false;
    let chunked = header_value(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().split(',').any(|x| x.trim() == "chunked"))
        .unwrap_or(false);
    if chunked {
        loop {
            let (decoded, complete) = dechunk(&body);
            if complete || body.len() > FETCH_BODY_LIMIT * 2 {
                truncated = !complete || decoded.len() > FETCH_BODY_LIMIT;
                body = decoded;
                break;
            }
            let n = read_more(&mut stream, &mut chunk, deadline)?;
            if n == 0 {
                truncated = true;
                body = decoded;
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        if body.len() > FETCH_BODY_LIMIT {
            truncated = true;
            body.truncate(FETCH_BODY_LIMIT);
        }
    } else if let Some(len) = header_value(&headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        if body.len() > len {
            body.truncate(len);
        }
        while body.len() < len {
            if body.len() >= FETCH_BODY_LIMIT {
                truncated = true;
                break;
            }
            let n = read_more(&mut stream, &mut chunk, deadline)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        if body.len() > FETCH_BODY_LIMIT {
            truncated = true;
            body.truncate(FETCH_BODY_LIMIT);
        }
    } else {
        loop {
            if body.len() > FETCH_BODY_LIMIT {
                truncated = true;
                body.truncate(FETCH_BODY_LIMIT);
                break;
            }
            let n = read_more(&mut stream, &mut chunk, deadline)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        if body.len() > FETCH_BODY_LIMIT {
            truncated = true;
            body.truncate(FETCH_BODY_LIMIT);
        }
    }
    Ok(HttpAnswer {
        status,
        reason,
        headers,
        body,
        truncated,
    })
}

/// Preview (ML21): one GET from the agent to the container's own first address, answered as `{url, status, reason, ms, headers, body,
/// bytes, truncated, binary}`. A body that is not UTF-8 text, or that holds a NUL, is not sent: `binary` says so and `body` is empty.
pub fn http_fetch(target: &Target, port: u16, path: &str) -> Result<Value, String> {
    if port == 0 {
        return Err("the port must be 1 to 65535".into());
    }
    if !valid_http_path(path) {
        return Err(
            "path must start with /, be at most 200 characters, and have no CR or LF".into(),
        );
    }
    let ip = container_address(target)?;
    let started = Instant::now();
    let answer = http_get(ip, port, path)?;
    let bytes = answer.body.len();
    let text = std::str::from_utf8(&answer.body)
        .ok()
        .filter(|t| !t.contains('\0'));
    let host = if ip.is_ipv6() {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    };
    Ok(json!({
        "url": format!("http://{host}{path}"),
        "status": answer.status,
        "reason": answer.reason,
        "ms": started.elapsed().as_millis() as u64,
        "bytes": bytes,
        "truncated": answer.truncated,
        "binary": text.is_none(),
        "headers": shown_headers(&answer.headers),
        "body": text.unwrap_or(""),
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn opkg_status_is_read_for_openwrt() {
        let status = "Package: busybox\nVersion: 1\nStatus: install user installed\n\nPackage: dropbear\nStatus: install user not-installed\n";
        assert!(opkg_installed(status, "busybox"));
        assert!(!opkg_installed(status, "dropbear"));
        assert_eq!(opkg_names(status), vec!["busybox".to_string()]);
    }

    #[test]
    fn learn_reads_ports_packages_and_services() {
        let tcp = "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A 00000000\n   1: 0100007F:1F90 0100007F:9C40 01 00000000\n   2: 00000000:01BB 00000000:0000 0A 00000000\n";
        assert_eq!(listening_ports(tcp), vec![80, 443]);
        let status = "Package: nginx\nStatus: install ok installed\n\nPackage: telnet\nStatus: deinstall ok config-files\n\nPackage: curl\nStatus: install ok installed\n";
        assert_eq!(dpkg_names(status), vec!["curl".to_string(), "nginx".to_string()]);
        assert_eq!(apk_names("C:x\nP:nginx\nV:1\n\nP:busybox\n"), vec!["busybox".to_string(), "nginx".to_string()]);
        let units = "nginx.service loaded active running A high performance web server\nssh.service loaded active running OpenBSD Secure Shell server\n-bad.service x\n";
        assert_eq!(active_services(units), vec!["nginx".to_string(), "ssh".to_string()]);
    }

    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;

    fn tree(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ctprobe-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc")).unwrap();
        d
    }

    /// A runner that says "this test asked me nothing": the file, user and process probes never use it.
    struct Quiet;
    impl Runner for Quiet {
        fn installed(&self, _: &str) -> bool {
            false
        }
        fn run(&self, program: &str, _: &[&str]) -> Result<String, String> {
            Err(format!("{program} was not expected in this test"))
        }
    }
    static QUIET: Quiet = Quiet;

    fn target<'a>(root: &'a Path, init_pid: u32) -> Target<'a> {
        Target {
            runner: &QUIET,
            lxc_dir: Path::new("/lxc"),
            name: "nervi-lab1-c1",
            root,
            init_pid,
        }
    }

    #[test]
    fn reads_files_and_reports_missing_ones() {
        let r = tree("read");
        fs::write(r.join("etc/motd"), "hello nginx").unwrap();
        assert_eq!(
            run_probe(
                &json!({"kind": "file_exists", "path": "/etc/motd"}),
                &target(&r, 1)
            )["pass"],
            true
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "file_exists", "path": "/etc/none"}),
                &target(&r, 1)
            )["pass"],
            false
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "file_contains", "path": "/etc/motd", "text": "nginx"}),
                &target(&r, 1)
            )["pass"],
            true
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "file_contains", "path": "/etc/motd", "text": "apache"}),
                &target(&r, 1)
            )["pass"],
            false
        );
    }

    #[test]
    fn a_planted_symlink_cannot_leave_the_container() {
        let r = tree("link");
        let outside = std::env::temp_dir().join(format!("ctprobe-secret-{}", std::process::id()));
        fs::write(&outside, "host secret").unwrap();
        symlink(&outside, r.join("etc/leak")).unwrap(); // an absolute link: inside the container it means <root>/<same path>
        symlink("../../../../../../etc/passwd", r.join("etc/up")).unwrap();
        let a = run_probe(
            &json!({"kind": "file_contains", "path": "/etc/leak", "text": "host secret"}),
            &target(&r, 1),
        );
        assert_eq!(a["pass"], false, "{a}");
        let b = run_probe(
            &json!({"kind": "file_contains", "path": "/etc/up", "text": "root:"}),
            &target(&r, 1),
        );
        assert_eq!(b["pass"], false, "{b}");
        // the systemd check cannot be tricked either: a link out of the container is not a directory in it
        fs::create_dir_all(r.join("run")).unwrap();
        symlink("/usr", r.join("run/systemd")).unwrap();
        assert!(!dir_in_root(&r, "/run/systemd/system").unwrap());
    }

    #[test]
    fn a_fifo_is_refused_not_waited_on() {
        let r = tree("fifo");
        let p = CString::new(r.join("etc/pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(p.as_ptr(), 0o600) }, 0);
        assert_eq!(
            run_probe(
                &json!({"kind": "file_exists", "path": "/etc/pipe"}),
                &target(&r, 1)
            )["pass"],
            false
        );
    }

    #[test]
    fn mode_users_and_groups() {
        let r = tree("acct");
        fs::write(
            r.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\nana:x:1000:1000::/home/ana:/bin/bash\n",
        )
        .unwrap();
        fs::write(r.join("etc/group"), "sudo:x:27:ana,bo\n").unwrap();
        fs::write(r.join("etc/app.conf"), "x").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(r.join("etc/app.conf"), fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            run_probe(
                &json!({"kind": "user_exists", "user": "ana"}),
                &target(&r, 1)
            )["pass"],
            true
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "user_exists", "user": "ann"}),
                &target(&r, 1)
            )["pass"],
            false
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "user_in_group", "user": "bo", "group": "sudo"}),
                &target(&r, 1)
            )["pass"],
            true
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "user_in_group", "user": "cy", "group": "sudo"}),
                &target(&r, 1)
            )["pass"],
            false
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "file_mode", "path": "/etc/app.conf", "mode": "640"}),
                &target(&r, 1)
            )["pass"],
            true
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "file_mode", "path": "/etc/app.conf", "mode": "644"}),
                &target(&r, 1)
            )["pass"],
            false
        );
    }

    #[test]
    fn listening_ports_come_from_the_network_table() {
        let t = "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A 00000000:00000000\n   1: 0100007F:1F90 0100007F:9C40 01 00000000:00000000\n";
        assert!(listening_in(t, 80));
        assert!(!listening_in(t, 8080)); // connected, not listening
    }

    #[test]
    fn dpkg_and_apk_databases_answer_without_reading_the_host() {
        let r = tree("pkg");
        fs::create_dir_all(r.join("var/lib/dpkg")).unwrap();
        fs::write(
            r.join("var/lib/dpkg/status"),
            "Package: nginx\nStatus: install ok installed\nVersion: 1.24\n\nPackage: apache2\nStatus: deinstall ok config-files\nVersion: 2.4\n\n",
        )
        .unwrap();
        for (package, pass) in [("nginx", true), ("apache2", false), ("curl", false)] {
            let a = run_probe(
                &json!({"kind": "package_installed", "package": package}),
                &target(&r, 1),
            );
            assert_eq!(a["pass"], pass, "{package}: {a}");
        }
        // a field that continues onto the next line is not a package of its own
        assert!(dpkg_installed(
            "Package: a\nConffiles:\n /etc/x\nPackage: b\nStatus: install ok installed\n",
            "b"
        ));
        assert!(!dpkg_installed(
            "Package: a\nConffiles:\n /etc/x\nPackage: b\nStatus: install ok installed\n",
            "a"
        ));

        let apk = tree("apk");
        fs::create_dir_all(apk.join("lib/apk/db")).unwrap();
        fs::write(
            apk.join("lib/apk/db/installed"),
            "P:busybox\nV:1.37\n\nP:nginx\nV:1.24\n",
        )
        .unwrap();
        assert_eq!(
            run_probe(
                &json!({"kind": "package_installed", "package": "nginx"}),
                &target(&apk, 1)
            )["pass"],
            true
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "package_installed", "package": "curl"}),
                &target(&apk, 1)
            )["pass"],
            false
        );

        let empty = tree("nodb");
        let a = run_probe(
            &json!({"kind": "package_installed", "package": "nginx"}),
            &target(&empty, 1),
        );
        assert_eq!(a["pass"], false);
        assert_eq!(
            a["why"],
            "this image has no package database the agent can read"
        );
        for bad in ["", "NGINX", "nginx; rm", "a/b", &"x".repeat(101)] {
            let a = run_probe(
                &json!({"kind": "package_installed", "package": bad}),
                &target(&r, 1),
            );
            assert_eq!(a["pass"], false, "{bad}");
        }
    }

    #[test]
    fn package_removed_passes_only_when_the_database_does_not_list_it() {
        let r = tree("pkg-removed");
        fs::create_dir_all(r.join("var/lib/dpkg")).unwrap();
        fs::write(
            r.join("var/lib/dpkg/status"),
            "Package: nginx\nStatus: install ok installed\nVersion: 1.24\n\nPackage: telnet\nStatus: deinstall ok config-files\nVersion: 0.17\n",
        )
        .unwrap();
        for (package, pass) in [("telnet", true), ("nginx", false), ("tftp", true)] {
            let a = run_probe(
                &json!({"kind": "package_removed", "package": package}),
                &target(&r, 1),
            );
            assert_eq!(a["pass"], pass, "{package}: {a}");
        }
        let a = run_probe(
            &json!({"kind": "package_removed", "package": "nginx"}),
            &target(&r, 1),
        );
        assert!(
            a["why"].as_str().is_some_and(|w| w.contains("nginx")),
            "the why names the package: {a}"
        );

        // Alpine's database answers the same way, and a package that is not there is a pass.
        let apk = tree("apk-removed");
        fs::create_dir_all(apk.join("lib/apk/db")).unwrap();
        fs::write(
            apk.join("lib/apk/db/installed"),
            "P:busybox\nV:1.37\n\nP:nginx\nV:1.24\n",
        )
        .unwrap();
        assert_eq!(
            run_probe(
                &json!({"kind": "package_removed", "package": "telnet"}),
                &target(&apk, 1)
            )["pass"],
            true
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "package_removed", "package": "nginx"}),
                &target(&apk, 1)
            )["pass"],
            false
        );

        // Without a database the agent cannot answer, so it fails and says why (the same as package_installed).
        let empty = tree("nodb-removed");
        let a = run_probe(
            &json!({"kind": "package_removed", "package": "telnet"}),
            &target(&empty, 1),
        );
        assert_eq!(a["pass"], false);
        assert_eq!(
            a["why"],
            "this image has no package database the agent can read"
        );
        for bad in ["", "TELNET", "telnet; rm", "a/b", &"x".repeat(101)] {
            let a = run_probe(
                &json!({"kind": "package_removed", "package": bad}),
                &target(&r, 1),
            );
            assert_eq!(a["pass"], false, "{bad}");
        }
    }

    #[test]
    fn service_active_asks_openrc_and_procd_where_they_are_the_init() {
        struct Host {
            seen: Mutex<Vec<Vec<String>>>,
        }
        impl Runner for Host {
            fn installed(&self, _: &str) -> bool {
                true
            }
            fn run(&self, program: &str, _: &[&str]) -> Result<String, String> {
                Err(format!("{program} was not expected"))
            }
            fn capture(&self, program: &str, args: &[&str]) -> Result<(bool, String), String> {
                let mut entry = vec![program.to_string()];
                entry.extend(args.iter().map(|a| a.to_string()));
                self.seen.lock().unwrap().push(entry);
                Ok((true, String::new()))
            }
        }

        // OpenRC: Alpine has /sbin/openrc.
        let openrc = tree("svc-openrc");
        fs::create_dir_all(openrc.join("sbin")).unwrap();
        fs::write(openrc.join("sbin/openrc"), "").unwrap();
        let host = Host { seen: Mutex::new(Vec::new()) };
        let t = Target { runner: &host, lxc_dir: Path::new("/lxc"), name: "nervi-lab1-c1", root: &openrc, init_pid: 999_999 };
        let a = run_probe(&json!({"kind": "service_active", "service": "nginx"}), &t);
        assert_eq!(a["pass"], true, "{a}");
        assert_eq!(host.seen.lock().unwrap()[0], ["lxc-attach", "-P", "/lxc", "-n", "nervi-lab1-c1", "--", "rc-service", "nginx", "status"]);

        // procd: OpenWrt has /sbin/procd and its scripts under /etc/init.d.
        let procd = tree("svc-procd");
        fs::create_dir_all(procd.join("sbin")).unwrap();
        fs::create_dir_all(procd.join("etc/init.d")).unwrap();
        fs::write(procd.join("sbin/procd"), "").unwrap();
        fs::write(procd.join("etc/init.d/uhttpd"), "").unwrap();
        let host = Host { seen: Mutex::new(Vec::new()) };
        let t = Target { runner: &host, lxc_dir: Path::new("/lxc"), name: "nervi-lab1-c1", root: &procd, init_pid: 999_999 };
        let a = run_probe(&json!({"kind": "service_active", "service": "uhttpd"}), &t);
        assert_eq!(a["pass"], true, "{a}");
        assert_eq!(host.seen.lock().unwrap()[0], ["lxc-attach", "-P", "/lxc", "-n", "nervi-lab1-c1", "--", "/etc/init.d/uhttpd", "status"]);
        // Learn lists the scripts procd has.
        assert_eq!(init_script_names(&procd), vec!["uhttpd".to_string()]);
        assert_eq!(openrc_services("Runlevel: default\n sshd [  started  ]\ncrond [  started  ]\n"), vec!["crond".to_string(), "sshd".to_string()]);
    }

    #[test]
    fn service_active_is_one_read_only_systemctl_query_in_a_systemd_container() {
        struct Host {
            active: bool,
            seen: Mutex<Vec<Vec<String>>>,
        }
        impl Runner for Host {
            fn installed(&self, _: &str) -> bool {
                true
            }
            fn run(&self, program: &str, _: &[&str]) -> Result<String, String> {
                Err(format!("{program} was not expected"))
            }
            fn capture(&self, program: &str, args: &[&str]) -> Result<(bool, String), String> {
                let mut entry = vec![program.to_string()];
                entry.extend(args.iter().map(|a| a.to_string()));
                self.seen.lock().unwrap().push(entry);
                Ok((self.active, String::new()))
            }
        }

        let r = tree("svc");
        fs::create_dir_all(r.join("run/systemd/system")).unwrap();
        let host = Host {
            active: true,
            seen: Mutex::new(Vec::new()),
        };
        let t = Target {
            runner: &host,
            lxc_dir: Path::new("/lxc"),
            name: "nervi-lab1-c1",
            root: &r,
            init_pid: 1,
        };
        let a = run_probe(&json!({"kind": "service_active", "service": "nginx"}), &t);
        assert_eq!(a["pass"], true, "{a}");
        let seen = host.seen.lock().unwrap();
        assert_eq!(
            seen[0],
            [
                "lxc-attach",
                "-P",
                "/lxc",
                "-n",
                "nervi-lab1-c1",
                "--",
                "systemctl",
                "is-active",
                "--quiet",
                "nginx"
            ]
        );

        let host2 = Host {
            active: false,
            seen: Mutex::new(Vec::new()),
        };
        let t2 = Target {
            runner: &host2,
            lxc_dir: Path::new("/lxc"),
            name: "nervi-lab1-c1",
            root: &r,
            init_pid: 1,
        };
        let a = run_probe(&json!({"kind": "service_active", "service": "nginx"}), &t2);
        assert_eq!(a["pass"], false);

        // no systemd: a clear answer, and nothing was run in the container
        let plain = tree("nosvc");
        // a pid that is not there, so this test does not depend on what the host's own first process is
        let a = run_probe(
            &json!({"kind": "service_active", "service": "nginx"}),
            &target(&plain, 999_999),
        );
        assert_eq!(a["pass"], false);
        assert_eq!(
            a["why"],
            "this container has no systemd, OpenRC or procd; use process_running or port_listening"
        );
        for bad in ["", "-n", "nginx; rm", "a/b", "a b", &"x".repeat(101)] {
            let a = run_probe(
                &json!({"kind": "service_active", "service": bad}),
                &target(&r, 1),
            );
            assert_eq!(a["pass"], false, "{bad}");
        }
    }

    #[test]
    fn http_ok_reads_a_status_and_names_a_closed_port() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        struct Address(Option<String>);
        impl Runner for Address {
            fn installed(&self, _: &str) -> bool {
                true
            }
            fn run(&self, program: &str, _: &[&str]) -> Result<String, String> {
                if program == "lxc-info" {
                    // a container with no address yet: lxc-info succeeds and prints nothing
                    Ok(self.0.clone().unwrap_or_default())
                } else {
                    Err("unexpected".into())
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        // lxc-info's own form: an address with its prefix
        let host = Address(Some("127.0.0.1/8\n".to_string()));
        let t = Target {
            runner: &host,
            lxc_dir: Path::new("/lxc"),
            name: "nervi-lab1-c1",
            root: Path::new("/nonexistent"),
            init_pid: 1,
        };
        let a = run_probe(
            &json!({"kind": "http_ok", "port": port, "path": "/health"}),
            &t,
        );
        assert_eq!(a["pass"], true, "{a}");
        assert!(a["why"].as_str().unwrap().contains("204"), "{a}");

        // the same port with nothing on it
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let a = run_probe(
            &json!({"kind": "http_ok", "port": closed_port, "path": "/"}),
            &t,
        );
        assert_eq!(a["pass"], false, "{a}");
        assert!(
            a["why"].as_str().unwrap().contains("could not be reached"),
            "{a}"
        );

        // a container with no address yet
        let none = Address(None);
        let t2 = Target {
            runner: &none,
            lxc_dir: Path::new("/lxc"),
            name: "nervi-lab1-c1",
            root: Path::new("/nonexistent"),
            init_pid: 1,
        };
        let a = run_probe(&json!({"kind": "http_ok", "port": 80, "path": "/"}), &t2);
        assert_eq!(a["pass"], false);
        assert_eq!(a["why"], "the container has no address yet");

        for (port, path) in [
            (0u64, "/"),
            (70000, "/"),
            (80, ""),
            (80, "x"),
            (80, "/a\r\nB"),
        ] {
            let a = run_probe(&json!({"kind": "http_ok", "port": port, "path": path}), &t);
            assert_eq!(a["pass"], false, "{port} {path:?}");
        }
        assert_eq!(status_line(b"HTTP/1.1 301 Moved\r\n"), Some(301));
        assert_eq!(status_line(b"SSH-2.0-x\r\n"), None);
        assert!(valid_package("libssl3") && !valid_package("Libssl3"));
        assert!(valid_service("nginx") && valid_service("docker@1") && !valid_service("-x"));
    }

    #[test]
    fn http_fetch_reads_a_body_and_keeps_only_three_headers() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        struct Address;
        impl Runner for Address {
            fn installed(&self, _: &str) -> bool {
                true
            }
            fn run(&self, program: &str, _: &[&str]) -> Result<String, String> {
                if program == "lxc-info" {
                    Ok("127.0.0.1/8\n".to_string())
                } else {
                    Err("unexpected".into())
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let body = "{\"ok\":true}";
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nSet-Cookie: session=x\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(answer.as_bytes()).unwrap();
        });
        let runner = Address;
        let target = Target {
            runner: &runner,
            lxc_dir: Path::new("/lxc"),
            name: "nervi-lab1-c1",
            root: Path::new("/nonexistent"),
            init_pid: 1,
        };
        let answer = http_fetch(&target, port, "/health").unwrap();
        assert_eq!(answer["status"], 200);
        assert_eq!(answer["reason"], "OK");
        assert_eq!(answer["body"], "{\"ok\":true}");
        assert_eq!(answer["headers"]["content-type"], "application/json");
        assert!(answer["headers"].get("set-cookie").is_none(), "{answer}");
        assert_eq!(answer["binary"], false);
        assert_eq!(answer["truncated"], false);
    }

    #[test]
    fn http_fetch_decodes_a_chunked_body_and_marks_binary_and_truncated_ones() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        struct Address;
        impl Runner for Address {
            fn installed(&self, _: &str) -> bool {
                true
            }
            fn run(&self, program: &str, _: &[&str]) -> Result<String, String> {
                if program == "lxc-info" {
                    Ok("127.0.0.1/8\n".to_string())
                } else {
                    Err("unexpected".into())
                }
            }
        }
        let runner = Address;
        let target = Target {
            runner: &runner,
            lxc_dir: Path::new("/lxc"),
            name: "nervi-lab1-c1",
            root: Path::new("/nonexistent"),
            init_pid: 1,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                )
                .unwrap();
        });
        let answer = http_fetch(&target, port, "/").unwrap();
        assert_eq!(answer["body"], "hello world", "{answer}");
        assert_eq!(answer["truncated"], false);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 3\r\n\r\n\x00\x89P")
                .unwrap();
        });
        let answer = http_fetch(&target, port, "/").unwrap();
        assert_eq!(answer["binary"], true);
        assert_eq!(answer["body"], "");

        let big = vec![b'a'; FETCH_BODY_LIMIT + 100];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let mut answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                big.len()
            )
            .into_bytes();
            answer.extend_from_slice(&big);
            stream.write_all(&answer).unwrap();
        });
        let answer = http_fetch(&target, port, "/").unwrap();
        assert_eq!(answer["truncated"], true);
        assert_eq!(answer["bytes"], FETCH_BODY_LIMIT);
        assert_eq!(answer["body"].as_str().unwrap().len(), FETCH_BODY_LIMIT);
    }

    #[test]
    fn http_fetch_refuses_a_path_that_is_not_one_and_a_zero_port() {
        struct Address;
        impl Runner for Address {
            fn installed(&self, _: &str) -> bool {
                true
            }
            fn run(&self, _: &str, _: &[&str]) -> Result<String, String> {
                Ok("127.0.0.1/8\n".to_string())
            }
        }
        let runner = Address;
        let target = Target {
            runner: &runner,
            lxc_dir: Path::new("/lxc"),
            name: "nervi-lab1-c1",
            root: Path::new("/nonexistent"),
            init_pid: 1,
        };
        assert!(http_fetch(&target, 0, "/").is_err());
        assert!(http_fetch(&target, 80, "health").is_err());
        assert!(http_fetch(&target, 80, "/a\r\nB").is_err());
        assert!(http_fetch(&target, 80, "").is_err());
        assert_eq!(status_and_reason(b"HTTP/1.1 404 Not Found\r\n"), Some((404, "Not Found".to_string())));
        assert_eq!(
            dechunk(b"5\r\nhello\r\n0\r\n\r\n"),
            (b"hello".to_vec(), true)
        );
    }

    #[test]
    fn bad_probes_fail_with_a_reason() {
        let r = tree("bad");
        assert_eq!(
            run_probe(&json!({"kind": "rm_rf"}), &target(&r, 1))["pass"],
            false
        );
        assert_eq!(
            run_probe(&json!({"kind": "file_exists"}), &target(&r, 1))["why"],
            "path is missing"
        );
        assert_eq!(
            run_probe(
                &json!({"kind": "port_listening", "port": 0}),
                &target(&r, 1)
            )["pass"],
            false
        );
    }
}
