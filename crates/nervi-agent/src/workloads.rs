//! The virtual machines and containers on this computer, whoever made them: asked of libvirt (`virsh`) and LXC (`lxc-ls`, `lxc-info`,
//! `lxc-attach`). Every program is started with a fixed list of arguments, never through a shell, and a name is used only when it is plain.
//! The parsers take text, so they are tested on the real output of those commands (`tests/fixtures`).

use crate::doctor;
use crate::lxc;
use nervi_proto::rpc::{Workload, Workloads};
use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long one command may take before it is stopped.
const COMMAND_LIMIT: Duration = Duration::from_secs(8);
/// What is read of a command's output; more than this is cut.
const OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;
/// More machines than this are not listed (a note says so).
const MAX_MACHINES: usize = 200;

/// Where libvirt is asked, always the local system instance (never a network address).

/// A machine's name as it may be used in a command: plain characters, not starting with `-`, so it can never be read as an option.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 64
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

// ---- running programs

/// Starts programs and returns what they print. A trait, so the collector can be tested without libvirt or LXC.
pub trait Runner {
    /// Whether the program is installed.
    fn installed(&self, program: &str) -> bool;
    /// Runs it with these arguments; the output on success, a short reason on failure.
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String>;
    /// Like `run`, with `input` on the program's standard input (never on its command line, so it is not in the process list).
    fn run_input(&self, _program: &str, _args: &[&str], _input: &str) -> Result<String, String> {
        Err("this runner cannot send input".into())
    }
    /// Like `run`, but keeps what the program printed when it fails: (it succeeded, output).
    fn capture(&self, _program: &str, _args: &[&str]) -> Result<(bool, String), String> {
        Err("this runner cannot capture output".into())
    }
    /// Like `run_input`, with a time limit of the caller's choosing and the output kept whatever the exit status: (it succeeded, output).
    fn run_limited(
        &self,
        _program: &str,
        _args: &[&str],
        _input: Option<&str>,
        _limit: Duration,
    ) -> Result<(bool, String), String> {
        Err("this runner cannot run a command with its own time limit".into())
    }
}

pub struct SystemRunner;

impl Runner for SystemRunner {
    fn installed(&self, program: &str) -> bool {
        doctor::locate(program).is_some()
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

/// I-237 (2026-11-23): an unprivileged container needs a cgroup its user owns. The agent runs as a system service, so its own cgroup
/// (`system.slice/nervi-agent.service`) belongs to root; `lxc-start` from there left a monitor that retried forever and blocked every
/// container request on the computer. When that is the case and the account's user manager is there (the installer turns lingering on),
/// that manager starts `lxc-start` itself, in a transient service with a delegated cgroup: a scope would have to move the agent's own
/// process across root's cgroups, which the kernel refuses ("Job failed"). `Type=forking` fits `lxc-start -d` (it returns once the
/// container's monitor runs); the unit lives as long as the container and is collected after. Every other program runs as it is.
pub fn scoped(program: &str, args: &[&str]) -> (String, Vec<String>) {
    let plain = || (program.to_string(), args.iter().map(|a| (*a).to_string()).collect());
    if program != "lxc-start" || owns_its_cgroup() || !user_bus_there() || doctor::locate("systemd-run").is_none() {
        return plain();
    }
    let Some(lxc_start) = doctor::locate("lxc-start") else {
        return plain();
    };
    scope_arguments(&lxc_start.to_string_lossy(), args)
}

/// The `systemd-run` call that has the user's own manager start `lxc_start` with `args` in a delegated transient service, named after
/// the container (`-n NAME`) so a second start of the same container is refused by systemd instead of making a second monitor.
pub fn scope_arguments(lxc_start: &str, args: &[&str]) -> (String, Vec<String>) {
    let name = args.windows(2).find(|w| w[0] == "-n").map(|w| w[1]).unwrap_or("container");
    let unit: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' }).collect();
    let mut list: Vec<String> =
        ["--user", "--quiet", "--collect", "--unit", &format!("nervi-ct-{unit}"), "-p", "Type=forking", "-p", "Delegate=yes", "--"]
            .iter()
            .map(|a| (*a).to_string())
            .collect();
    list.push(lxc_start.to_string());
    list.extend(args.iter().map(|a| (*a).to_string()));
    ("systemd-run".to_string(), list)
}

/// Turns the cpuset controller on down to the account's `app.slice`, where LXC makes the scope of a container it starts. Without this
/// the container's config cannot pin its own vCPUs and `nproc` inside shows the computer's count. Safe to call again.
pub fn enable_cpuset() -> bool {
    let uid = unsafe { libc::geteuid() };
    let Some(manager) = user_manager_cgroup(uid) else {
        return false;
    };
    if !std::fs::read_to_string(manager.join("cgroup.controllers"))
        .map(|c| c.split_whitespace().any(|w| w == "cpuset"))
        .unwrap_or(false)
    {
        return false;
    }
    let mut ok = std::fs::write(manager.join("cgroup.subtree_control"), "+cpuset").is_ok();
    let app = manager.join("app.slice");
    if app.is_dir() {
        ok = std::fs::write(app.join("cgroup.subtree_control"), "+cpuset").is_ok() || ok;
    }
    ok
}

/// The account's own systemd user manager cgroup (`user@<uid>.service`), where the delegated controllers live.
fn user_manager_cgroup(uid: u32) -> Option<PathBuf> {
    let base = PathBuf::from(format!("/sys/fs/cgroup/user.slice/user-{uid}.slice"));
    let direct = base.join(format!("user@{uid}.service"));
    if direct.is_dir() {
        return Some(direct);
    }
    std::fs::read_dir(&base).ok()?.flatten().map(|e| e.path()).find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("user@") && n.ends_with(".service"))
    })
}

/// The CPUs this account's user manager may give a container (cpuset delegated to it), as the numbers it lists. Empty when the
/// controller is not delegated (an older install): the container then keeps the host's count and still starts.
fn delegated_cpus() -> Vec<u32> {
    let uid = unsafe { libc::geteuid() };
    let base = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice");
    let candidates = [
        format!("{base}/user@{uid}.service/cgroup.controllers"),
        format!("{base}/user@{uid}.service"),
    ];
    let controllers = std::fs::read_to_string(&candidates[0]).ok();
    let delegated = controllers.is_some_and(|c| c.split_whitespace().any(|w| w == "cpuset"));
    if !delegated {
        return Vec::new();
    }
    let text = std::fs::read_to_string(format!("{}/cpuset.cpus.effective", candidates[1])).unwrap_or_default();
    parse_cpus(&text)
}

/// "0-3,6" → [0, 1, 2, 3, 6].
pub fn parse_cpus(text: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in text.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                    out.extend(a..=b.min(a + 1024));
                }
            }
            None => {
                if let Ok(n) = part.trim().parse::<u32>() {
                    out.push(n);
                }
            }
        }
    }
    out
}

/// A window of `size` CPUs out of `available`, starting at `start_at` (wrapping), as LXC wants it ("2-5", "6,7,0,1"). None when there is
/// nothing to pin (no controller, or the container may use every CPU anyway).
pub fn cpuset_window(available: &[u32], size: u32, start_at: usize) -> Option<String> {
    let total = available.len();
    let size = (size as usize).min(total);
    if total == 0 || size == 0 || size >= total {
        return None;
    }
    let picked: Vec<u32> = (0..size).map(|i| available[(start_at + i) % total]).collect();
    let mut sorted = picked.clone();
    sorted.sort_unstable();
    sorted.dedup();
    // contiguous runs become a-b, everything else is listed; LXC accepts either
    let mut parts = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let mut j = i;
        while j + 1 < sorted.len() && sorted[j + 1] == sorted[j] + 1 {
            j += 1;
        }
        if j > i {
            parts.push(format!("{}-{}", sorted[i], sorted[j]));
        } else {
            parts.push(sorted[i].to_string());
        }
        i = j + 1;
    }
    Some(parts.join(","))
}

/// The line for a container's config: its own `vcpus` out of what the account may use, rotated per lab and node so containers do not all
/// land on CPU 0. None when the count cannot be pinned.
pub fn cpuset_line(lab: &str, node: &str, vcpus: u32) -> Option<String> {
    let available = delegated_cpus();
    if available.is_empty() {
        return None;
    }
    let seed = lab.bytes().chain(node.bytes()).fold(0usize, |a, b| a.wrapping_mul(31).wrapping_add(b as usize));
    cpuset_window(&available, vcpus, seed % available.len())
}


/// Does this process's own cgroup belong to its user (a delegated cgroup, or a login session)? Ownership, not access(): the agent holds
/// CAP_DAC_OVERRIDE, so access() says yes to root's cgroup, but LXC cannot make its cgroups there. cgroup v2 only; otherwise LXC decides.
fn owns_its_cgroup() -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(text) = std::fs::read_to_string("/proc/self/cgroup") else {
        return true;
    };
    let Some(path) = cgroup_path(&text) else {
        return true;
    };
    match std::fs::metadata(format!("/sys/fs/cgroup{path}")) {
        // SAFETY: geteuid has no arguments and cannot fail
        Ok(meta) => meta.uid() == unsafe { libc::geteuid() },
        Err(_) => true,
    }
}

/// The unified (cgroup v2) path in the text of /proc/self/cgroup: the `0::` line.
pub fn cgroup_path(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix("0::").map(|p| p.trim().to_string())).filter(|p| p.starts_with('/'))
}

fn user_bus_there() -> bool {
    std::env::var("XDG_RUNTIME_DIR").is_ok_and(|dir| !dir.is_empty() && std::path::Path::new(&dir).join("bus").exists())
}

/// Runs a program with an argument list (never a shell), with a clean environment, and gives up after `limit`.
pub fn run_program(program: &str, args: &[&str], limit: Duration) -> Result<String, String> {
    run_program_input(program, args, limit, None)
}

/// `run_program` with text for the program's standard input.
pub fn run_program_input(
    program: &str,
    args: &[&str],
    limit: Duration,
    input: Option<&str>,
) -> Result<String, String> {
    let (ok, stdout, stderr) = capture_program(program, args, limit, input)?;
    if ok {
        Ok(stdout)
    } else {
        Err(complaint(&stderr))
    }
}

/// What a failed program said, on one line: virsh puts "Failed to define domain" first and the reason on the next line, so every line is kept.
pub fn complaint(stderr: &str) -> String {
    let text = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        "it failed".into()
    } else {
        text.chars().take(300).collect()
    }
}

/// What a program printed, with what it complained about after it (the two streams as one text for a log).
pub fn both_outputs(mut output: String, error: String) -> String {
    if !error.trim().is_empty() {
        if !output.is_empty() && !output.ends_with('\n') {
            output.push('\n');
        }
        output.push_str(&error);
    }
    output
}

/// Runs a program and gives back (it succeeded, what it printed, what it complained about), whatever its exit status.
pub fn capture_program(
    program: &str,
    args: &[&str],
    limit: Duration,
    input: Option<&str>,
) -> Result<(bool, String, String), String> {
    // every runner (the system one, the container engine's long one, the install one) starts its programs here (I-237)
    let (scoped_program, scoped_args) = scoped(program, args);
    let program = scoped_program.as_str();
    let args: Vec<&str> = scoped_args.iter().map(String::as_str).collect();
    let args = args.as_slice();
    {
        let path = doctor::locate(program).ok_or_else(|| format!("{program} is not installed"))?;
        let mut command = crate::reserve::ordinary(Command::new(path));
        command
            .args(args)
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("LC_ALL", "C"); // the output is parsed in English
                                 // LXC needs HOME to find its per-user path and to create the lock in ~/.cache. The agent's own environment has it; the child
                                 // environment is cleared for every program, so put it back (the agent runs as navy-agent, not root).
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                command.env("HOME", &home);
                command.env("XDG_CACHE_HOME", format!("{home}/.cache"));
            }
        }
        // LXC needs these to open the user session bus and make a cgroup scope; the agent sets them at startup (lib::ensure_runtime_dir).
        for key in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
            if let Ok(value) = std::env::var(key) {
                if !value.is_empty() {
                    command.env(key, value);
                }
            }
        }
        let mut child = command
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start {program}: {e}"))?;
        if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
            use std::io::Write;
            let _ = stdin.write_all(text.as_bytes());
        }
        let read_all = |stream: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut text = String::new();
                if let Some(s) = stream {
                    let _ = s.take(OUTPUT_LIMIT).read_to_string(&mut text);
                }
                text
            })
        };
        let out = read_all(
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
        );
        let err = read_all(
            child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
        );
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() > limit => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program} took too long"));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(15)),
                Err(e) => return Err(format!("{program}: {e}")),
            }
        };
        let (stdout, stderr) = (
            out.join().unwrap_or_default(),
            err.join().unwrap_or_default(),
        );
        Ok((status.success(), stdout, stderr))
    }
}

// ---- reading libvirt

/// What `virsh domstats --raw` says about one domain.
#[derive(Debug, Default, PartialEq)]
pub struct DomStats {
    pub name: String,
    pub state: Option<u32>,
    pub cpu_ns: Option<u64>,
    pub rss_kib: Option<u64>,
    pub current_kib: Option<u64>,
    pub rx: Option<u64>,
    pub tx: Option<u64>,
}

pub fn parse_domstats(text: &str) -> Vec<DomStats> {
    let mut all: Vec<DomStats> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Domain: '") {
            all.push(DomStats {
                name: rest.trim_end_matches('\'').to_string(),
                ..DomStats::default()
            });
            continue;
        }
        let (Some(current), Some((key, value))) = (all.last_mut(), line.trim().split_once('='))
        else {
            continue;
        };
        let Ok(number) = value.parse::<u64>() else {
            continue;
        };
        match key {
            "state.state" => current.state = Some(number as u32),
            "cpu.time" => current.cpu_ns = Some(number),
            "balloon.rss" => current.rss_kib = Some(number),
            "balloon.current" => current.current_kib = Some(number),
            k if k.starts_with("net.") && k.ends_with(".rx.bytes") => {
                current.rx = Some(current.rx.unwrap_or(0) + number)
            }
            k if k.starts_with("net.") && k.ends_with(".tx.bytes") => {
                current.tx = Some(current.tx.unwrap_or(0) + number)
            }
            _ => {}
        }
    }
    all
}

/// libvirt's domain states: 1 running, 2 blocked (still running), 3 paused, 4 being shut down, 5 shut off, 6 crashed, 7 suspended by the guest.
pub fn vm_state(code: Option<u32>) -> &'static str {
    match code {
        Some(1) | Some(2) => "running",
        Some(3) | Some(7) => "paused",
        Some(4) | Some(5) => "stopped",
        _ => "other",
    }
}

/// An address worth showing: not a loopback or link-local one, and a prefix of 0 (what libvirt's ARP source says when it does not know) removed.
fn tidy_address(address: &str) -> Option<String> {
    let address = address.strip_suffix("/0").unwrap_or(address);
    let host = address.split('/').next()?;
    let lower = host.to_ascii_lowercase();
    let useless = lower.starts_with("127.")
        || lower.starts_with("169.254.")
        || lower == "::1"
        || lower.starts_with("fe80:");
    let plain = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':');
    (plain && !useless).then(|| address.to_string())
}

fn add_unique(list: &mut Vec<String>, address: Option<String>) {
    if let Some(a) = address {
        if !list.contains(&a) {
            list.push(a);
        }
    }
}

/// The addresses of `virsh domifaddr`: the last column of every row whose protocol is ipv4 or ipv6.
pub fn parse_domifaddr(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() == 4 && matches!(columns[2], "ipv4" | "ipv6") {
            add_unique(&mut found, tidy_address(columns[3]));
        }
    }
    found
}

// ---- reading LXC

#[derive(Debug, Default, PartialEq)]
pub struct LxcInfo {
    pub state: String,
    pub pid: Option<u32>,
    pub ips: Vec<String>,
    pub cpu_ns: Option<u64>,
    pub mem_bytes: Option<u64>,
    pub rx: Option<u64>,
    pub tx: Option<u64>,
}

/// `lxc-info -H`: `Key: value` lines. A container with several network links has several `TX bytes` and `RX bytes`; they are added up.
pub fn parse_lxc_info(text: &str) -> LxcInfo {
    let mut info = LxcInfo::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let number = value.parse::<u64>().ok();
        match key {
            "State" => info.state = value.to_string(),
            "PID" => info.pid = value.parse().ok(),
            "IP" => add_unique(&mut info.ips, tidy_address(value)),
            "CPU use" => info.cpu_ns = number,
            "Memory use" => info.mem_bytes = number,
            "TX bytes" => info.tx = number.map(|n| n + info.tx.unwrap_or(0)),
            "RX bytes" => info.rx = number.map(|n| n + info.rx.unwrap_or(0)),
            _ => {}
        }
    }
    info
}

/// The container's own cgroup (`…/lxc.payload.<name>`) in the text of /proc/<pid>/cgroup, cut above whatever its init made inside it.
pub fn payload_cgroup(proc_cgroup: &str, name: &str) -> Option<String> {
    let path = proc_cgroup.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    let mark = format!("/lxc.payload.{name}");
    let at = path.find(&mark)?;
    let end = at + mark.len();
    (path.len() == end || path[end..].starts_with('/')).then(|| path[..end].to_string())
}

/// (CPU time in ns, memory in bytes) from cgroup v2's `cpu.stat` (`usage_usec`) and `memory.current`.
pub fn parse_usage(cpu_stat: &str, memory_current: &str) -> Option<(u64, u64)> {
    let usec: u64 = cpu_stat.lines().find_map(|l| l.strip_prefix("usage_usec "))?.trim().parse().ok()?;
    let mem: u64 = memory_current.trim().parse().ok()?;
    Some((usec.saturating_mul(1000), mem))
}

fn payload_usage(pid: u32, name: &str) -> Option<(u64, u64)> {
    let path = payload_cgroup(&std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?, name)?;
    let dir = format!("/sys/fs/cgroup{path}");
    parse_usage(&std::fs::read_to_string(format!("{dir}/cpu.stat")).ok()?, &std::fs::read_to_string(format!("{dir}/memory.current")).ok()?)
}

/// Unix epoch seconds when the process `pid` started, from `/proc/<pid>/stat` and `/proc/uptime`.
/// Field 22 (1-indexed) of `/proc/<pid>/stat` is `starttime` in clock ticks since boot; USER_HZ is 100 on all supported platforms.
fn proc_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // skip the comm field (may contain spaces) by finding the last ')' in the line
    let after_comm = stat.rfind(')')? + 1;
    let ticks: u64 = stat[after_comm..].split_whitespace().nth(19)?.parse().ok()?;
    let uptime_secs: f64 = std::fs::read_to_string("/proc/uptime").ok()?
        .split_whitespace().next()?.parse().ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    Some(now.saturating_sub(uptime_secs as u64) + ticks / 100)
}

/// Unix epoch seconds when the libvirt domain `name` started, via its QEMU PID file.
fn vm_start_time(name: &str) -> Option<u64> {
    let pid: u32 = std::fs::read_to_string(format!("/run/libvirt/qemu/{name}.pid"))
        .ok()?.trim().parse().ok()?;
    proc_start_time(pid)
}

pub fn lxc_state(state: &str) -> &'static str {
    match state {
        "RUNNING" | "STARTING" | "STOPPING" | "ABORTING" | "THAWED" => "running",
        "FROZEN" | "FREEZING" => "paused",
        "STOPPED" => "stopped",
        _ => "other",
    }
}

/// The IPv4 address in a lab cloud's `dnsmasq.leases` whose MAC is one of `macs`: `expiry mac ip hostname clientid`.
pub fn lease_address(text: &str, macs: &[String]) -> Option<String> {
    for line in text.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 3 || !columns[2].parse::<std::net::Ipv4Addr>().is_ok() {
            continue;
        }
        if macs.iter().any(|mac| mac.eq_ignore_ascii_case(columns[1])) {
            return Some(columns[2].to_string());
        }
    }
    None
}

/// The addresses, with prefix lengths, of `ip -o addr show` run inside a container (BusyBox's and iproute2's one-line form alike).
pub fn parse_ip_oneline(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.get(1) == Some(&"lo") {
            continue;
        }
        if let Some(i) = tokens.iter().position(|t| *t == "inet" || *t == "inet6") {
            add_unique(&mut found, tokens.get(i + 1).and_then(|a| tidy_address(a)));
        }
    }
    found
}

/// What a machine's ports hold: the addresses by port number, and whether that is all of them.
#[derive(Debug, Default, PartialEq)]
pub struct PortAddresses {
    pub ports: std::collections::BTreeMap<String, Vec<String>>,
    pub complete: bool,
}

impl PortAddresses {
    fn add(&mut self, port: u32, address: Option<String>) {
        if let Some(a) = address {
            add_unique(self.ports.entry(port.to_string()).or_default(), Some(a));
        }
    }
}

const PORTS: u32 = 32;

/// A container's port N is its `ethN` (a VLAN on it, `ethN.20`, belongs to the same port). An address on any other interface (a
/// switch's bridge, a bond) cannot be put on a port, so the reading is then not complete.
pub fn parse_ip_ports(text: &str) -> PortAddresses {
    let mut found = PortAddresses {
        complete: true,
        ..Default::default()
    };
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(name) = tokens.get(1).map(|n| n.trim_end_matches(':')) else {
            continue;
        };
        let name = name.split('@').next().unwrap_or("");
        let Some(i) = tokens.iter().position(|t| *t == "inet" || *t == "inet6") else {
            continue;
        };
        let address = tokens.get(i + 1).and_then(|a| tidy_address(a));
        if name == "lo" || address.is_none() {
            continue;
        }
        let port = name
            .strip_prefix("eth")
            .and_then(|rest| rest.split('.').next())
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|n| *n < PORTS);
        match port {
            Some(port) => found.add(port, address),
            None => found.complete = false,
        }
    }
    found
}

/// EVALUATION D10 layer 1 (groundwork, not wired to a live sniffer yet): the (MAC, address) pairs a port announced in `tcpdump -nn -e arp`
/// text. The sender of every ARP request or reply tells its own MAC and IP, which is how an address a learner set inside a device is learnt
/// from outside, for every operating system, with nothing running in the guest. `0.0.0.0` (a probe before an address is taken) is skipped.
pub fn parse_arp_senders(text: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        // "12:00:00.1 02:00:00:aa:bb:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.0.0.9 tell 10.0.0.1, length 28"
        let Some((head, rest)) = line.split_once(" > ") else { continue };
        let Some(mac) = head.split_whitespace().last().filter(|m| m.len() == 17 && m.matches(':').count() == 5) else { continue };
        let ip = if let Some(i) = rest.find(" tell ") {
            rest[i + 6..].split(|c: char| c == ',' || c.is_whitespace()).next()
        } else if let Some(i) = rest.find("Reply ") {
            rest[i + 6..].split_whitespace().next()
        } else {
            None
        };
        let Some(ip) = ip.filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok_and(|a| !a.is_unspecified())) else { continue };
        let pair = (mac.to_ascii_lowercase(), ip.to_string());
        if !found.contains(&pair) {
            found.push(pair);
        }
    }
    found
}

/// `virsh domifaddr` rows as (MAC, address). The guest agent prints an interface's further addresses with `-` in place of the MAC.
pub fn parse_domifaddr_rows(text: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    let mut mac = String::new();
    for line in text.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() != 4 || !matches!(columns[2], "ipv4" | "ipv6") {
            continue;
        }
        if columns[1] != "-" {
            mac = columns[1].to_ascii_lowercase();
        }
        if let Some(address) = tidy_address(columns[3]) {
            rows.push((mac.clone(), address));
        }
    }
    rows
}

/// What comes first in the list: what is running, then paused, then the rest, then what is off.
fn state_rank(state: &str) -> u8 {
    match state {
        "running" => 0,
        "paused" => 1,
        "stopped" => 3,
        _ => 2,
    }
}

/// The first line of text, cut short, for a note.
fn brief(reason: &str) -> String {
    reason
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(80)
        .collect()
}

// ---- putting it together

/// Takes readings and turns the CPU time counters (nanoseconds used since the machine started) into a percentage between two readings.
pub struct Collector<R: Runner> {
    runner: R,
    before: HashMap<String, (u64, Instant)>,
    /// Where LXC keeps its containers on this computer (see `lxc`); passed to every `lxc-*` command as `-P`.
    lxc_dir: PathBuf,
    /// Where the labs keep their cloud DHCP leases (`<labs>/<lab>/dnsmasq.leases`).
    labs_dir: PathBuf,
}

impl Collector<SystemRunner> {
    pub fn new() -> Self {
        Self::with_runner(SystemRunner)
    }
}

impl Default for Collector<SystemRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: Runner> Collector<R> {
    pub fn with_runner(runner: R) -> Self {
        Self {
            runner,
            before: HashMap::new(),
            lxc_dir: lxc::dir(),
            labs_dir: crate::vm::Paths::from_env().labs,
        }
    }

    /// The folder LXC's containers are in (a test points it at a pretend one).
    pub fn with_lxc_dir(mut self, dir: PathBuf) -> Self {
        self.lxc_dir = dir;
        self
    }

    /// The folder the labs are in (a test points it at a pretend one).
    pub fn with_labs_dir(mut self, dir: PathBuf) -> Self {
        self.labs_dir = dir;
        self
    }

    pub fn collect(&mut self) -> Workloads {
        let now = Instant::now();
        let mut out = Workloads::default();
        let mut seen: HashMap<String, (u64, Instant)> = HashMap::new();
        self.virtual_machines(&mut out, &mut seen, now);
        self.containers(&mut out, &mut seen, now);
        self.before = seen;
        out.machines.sort_by(|a, b| {
            (state_rank(&a.state), &a.kind, &a.name).cmp(&(state_rank(&b.state), &b.kind, &b.name))
        });
        if out.machines.len() > MAX_MACHINES {
            out.machines.truncate(MAX_MACHINES);
            out.notes
                .push(format!("only the first {MAX_MACHINES} machines are listed"));
        }
        out
    }

    /// CPU used between the earlier reading of this machine and now, like `top`: 100 is one core. None when there is no earlier reading.
    fn cpu_percent(
        &self,
        key: &str,
        cpu_ns: Option<u64>,
        now: Instant,
        seen: &mut HashMap<String, (u64, Instant)>,
    ) -> Option<f64> {
        let cpu_ns = cpu_ns?;
        seen.insert(key.to_string(), (cpu_ns, now));
        let (before_ns, before_at) = self.before.get(key)?;
        let elapsed = now.duration_since(*before_at).as_nanos() as f64;
        if elapsed <= 0.0 || cpu_ns < *before_ns {
            return None;
        }
        Some(((cpu_ns - before_ns) as f64 / elapsed * 100.0).clamp(0.0, 100_000.0))
    }

    fn virtual_machines(
        &self,
        out: &mut Workloads,
        seen: &mut HashMap<String, (u64, Instant)>,
        now: Instant,
    ) {
        if !self.runner.installed("virsh") {
            out.notes.push(
                "libvirt (virsh) is not installed, so virtual machines are not listed".into(),
            );
            return;
        }
        let args = [
            "domstats",
            "--raw",
            "--list-active",
            "--list-inactive",
            "--state",
            "--cpu-total",
            "--balloon",
            "--interface",
        ];
        let text = match self.virsh(&args) {
            Ok(text) => text,
            Err(why) => {
                out.notes
                    .push(format!("libvirt did not answer: {}", brief(&why)));
                return;
            }
        };
        let mut skipped = 0;
        for d in parse_domstats(&text) {
            if !valid_name(&d.name) {
                skipped += 1;
                continue;
            }
            let state = vm_state(d.state);
            let live = matches!(state, "running" | "paused");
            let cpu_pct = if state == "running" {
                self.cpu_percent(&format!("vm:{}", d.name), d.cpu_ns, now, seen)
            } else {
                None
            };
            let (addresses, ports) = if state == "running" {
                (self.vm_addresses(&d.name), self.vm_port_addresses(&d.name))
            } else {
                (Vec::new(), None)
            };
            out.machines.push(Workload {
                started_at: if live { vm_start_time(&d.name) } else { None },
                name: d.name,
                kind: "vm".into(),
                state: state.into(),
                cpu_pct,
                mem_bytes: if live {
                    d.rss_kib.or(d.current_kib).map(|k| k * 1024)
                } else {
                    None
                },
                rx_bytes: if live { d.rx } else { None },
                tx_bytes: if live { d.tx } else { None },
                addresses,
                ports_complete: ports.as_ref().is_some_and(|p| p.complete),
                port_addresses: ports.map(|p| p.ports),
            });
        }
        if skipped > 0 {
            out.notes.push(format!(
                "{skipped} virtual machine(s) with unusual names are not listed"
            ));
        }
    }

    /// `virsh` against the system's libvirt, read-only or through the root helper for an agent outside the libvirt group.
    fn virsh(&self, args: &[&str]) -> Result<String, String> {
        crate::vmbroker::virsh(&self.runner, args)
    }

    /// Where the guest says it is, else what libvirt has leased it, else what it was seen at on the network, else the
    /// lab cloud's own dnsmasq lease. A VM on a cloud bridge gets its address from that dnsmasq, which libvirt does not
    /// know about, so without the last source the page says "no IP" even when DHCP worked.
    fn vm_addresses(&self, name: &str) -> Vec<String> {
        for source in ["agent", "lease", "arp"] {
            if let Ok(text) = self.virsh(&["domifaddr", name, "--source", source]) {
                let found = parse_domifaddr(&text);
                if !found.is_empty() {
                    return found;
                }
            }
        }
        self.cloud_lease_address(name).into_iter().collect()
    }

    /// A lab VM's addresses by port, matched by the MAC the lab gave each port. The guest agent knows them all; without it only
    /// what libvirt or the host has seen is known (leases and ARP), so a missing port means "not known".
    fn vm_port_addresses(&self, domain: &str) -> Option<PortAddresses> {
        let (lab, node) = domain.strip_prefix("nervi-")?.rsplit_once('-')?;
        if !valid_name(lab) || !valid_name(node) {
            return None;
        }
        let macs: Vec<String> = (0..PORTS).map(|port| crate::vm::mac_for(lab, node, port)).collect();
        let port_of = |mac: &str| macs.iter().position(|m| m.eq_ignore_ascii_case(mac)).map(|i| i as u32);
        let mut found = PortAddresses::default();
        for source in ["agent", "lease", "arp"] {
            let Ok(text) = self.virsh(&["domifaddr", domain, "--source", source]) else {
                continue;
            };
            for (mac, address) in parse_domifaddr_rows(&text) {
                if let Some(port) = port_of(&mac) {
                    found.add(port, Some(address));
                }
            }
            if source == "agent" && !found.ports.is_empty() {
                found.complete = true;
                return Some(found);
            }
        }
        if let Some(text) = self.leases_of(lab) {
            for (port, mac) in macs.iter().enumerate() {
                let port = port as u32;
                if found.ports.contains_key(&port.to_string()) {
                    continue;
                }
                if let Some(ip) = lease_address(&text, std::slice::from_ref(mac)) {
                    found.add(port, Some(format!("{ip}/24")));
                }
            }
        }
        (!found.ports.is_empty()).then_some(found)
    }

    /// The lab cloud's DHCP leases. dnsmasq writes them in the lab's run folder (`net.rs`); the labs folder is looked at too, where
    /// this used to look and nowhere else, so a VM's address showed only while the computer's ARP table still held it.
    fn leases_of(&self, lab: &str) -> Option<String> {
        [crate::vm::Paths::from_env().run, self.labs_dir.clone()]
            .iter()
            .find_map(|dir| std::fs::read_to_string(dir.join(lab).join("dnsmasq.leases")).ok())
    }

    /// The VM's address in its lab cloud's dnsmasq leases, matched by the MACs the lab gave its ports.
    fn cloud_lease_address(&self, domain: &str) -> Option<String> {
        let rest = domain.strip_prefix("nervi-")?;
        let (lab, node) = rest.rsplit_once('-')?;
        if !valid_name(lab) || !valid_name(node) {
            return None;
        }
        let text = self.leases_of(lab)?;
        let macs: Vec<String> = (0..8).map(|port| crate::vm::mac_for(lab, node, port)).collect();
        lease_address(&text, &macs).map(|ip| format!("{ip}/24"))
    }

    fn containers(
        &self,
        out: &mut Workloads,
        seen: &mut HashMap<String, (u64, Instant)>,
        now: Instant,
    ) {
        if !self.runner.installed("lxc-ls") || !self.runner.installed("lxc-info") {
            out.notes
                .push("LXC is not installed, so containers are not listed".into());
            return;
        }
        let names = match lxc::run(&self.runner, &self.lxc_dir, "lxc-ls", &["-1"]) {
            Ok(text) => text,
            Err(why) => {
                out.notes
                    .push(format!("LXC did not answer: {}", brief(&why)));
                return;
            }
        };
        let mut skipped = 0;
        for name in names.lines().map(str::trim).filter(|n| !n.is_empty()) {
            if !valid_name(name) {
                skipped += 1;
                continue;
            }
            let Ok(text) = lxc::run(
                &self.runner,
                &self.lxc_dir,
                "lxc-info",
                &["-n", name, "-H", "-s", "-i", "-p", "-S"],
            ) else {
                continue;
            };
            let mut info = parse_lxc_info(&text);
            // LXC 6 leaves out CPU and memory for a container whose cgroups live under the user manager (I-237's fix put them there):
            // read them from the container's own cgroup, found through its first process
            if info.cpu_ns.is_none() || info.mem_bytes.is_none() {
                if let Some((cpu_ns, mem)) = info.pid.and_then(|pid| payload_usage(pid, name)) {
                    info.cpu_ns = info.cpu_ns.or(Some(cpu_ns));
                    info.mem_bytes = info.mem_bytes.or(Some(mem));
                }
            }
            let state = lxc_state(&info.state);
            let running = state == "running";
            let cpu_pct = if running {
                self.cpu_percent(&format!("ct:{name}"), info.cpu_ns, now, seen)
            } else {
                None
            };
            let mut addresses = Vec::new();
            let mut ports = None;
            if running {
                // the prefix length is only known from inside the container
                if let Ok(inside) = lxc::run(
                    &self.runner,
                    &self.lxc_dir,
                    "lxc-attach",
                    &["-n", name, "--", "ip", "-o", "addr", "show"],
                ) {
                    addresses = parse_ip_oneline(&inside);
                    ports = Some(parse_ip_ports(&inside));
                }
                if addresses.is_empty() {
                    addresses = info.ips.clone();
                }
            }
            out.machines.push(Workload {
                started_at: if running { info.pid.and_then(proc_start_time) } else { None },
                name: name.to_string(),
                kind: "container".into(),
                state: state.into(),
                cpu_pct,
                mem_bytes: if running { info.mem_bytes } else { None },
                rx_bytes: if running { info.rx } else { None },
                tx_bytes: if running { info.tx } else { None },
                addresses,
                ports_complete: ports.as_ref().is_some_and(|p| p.complete),
                port_addresses: ports.map(|p| p.ports),
            });
        }
        if skipped > 0 {
            out.notes.push(format!(
                "{skipped} container(s) with unusual names are not listed"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const DOMSTATS: &str = include_str!("../tests/fixtures/domstats.txt");
    const LXC_RUNNING: &str = include_str!("../tests/fixtures/lxc-info-running.txt");
    const LXC_STOPPED: &str = include_str!("../tests/fixtures/lxc-info-stopped.txt");
    const LXC_LS: &str = include_str!("../tests/fixtures/lxc-ls.txt");
    const LXC_IP: &str = include_str!("../tests/fixtures/lxc-attach-ip.txt");
    const LEASE: &str = include_str!("../tests/fixtures/domifaddr-lease.txt");
    const ARP: &str = include_str!("../tests/fixtures/domifaddr-arp.txt");
    const LEASE_REAL: &str = include_str!("../tests/fixtures/domifaddr-lease-real.txt");
    const ARP_REAL: &str = include_str!("../tests/fixtures/domifaddr-arp-real.txt");

    #[test]
    fn a_cpu_window_is_the_container_s_own_vcpus_rotated() {
        assert_eq!(cpuset_window(&[0, 1, 2, 3], 2, 0).as_deref(), Some("0-1"));
        assert_eq!(cpuset_window(&[0, 1, 2, 3], 2, 2).as_deref(), Some("2-3"));
        assert_eq!(cpuset_window(&[0, 1, 2, 3], 2, 4).as_deref(), Some("0-1"));
        // a window that wraps is listed as its runs
        assert_eq!(cpuset_window(&[0, 1, 2, 3], 2, 7).as_deref(), Some("0,3"));
        assert_eq!(cpuset_window(&[0, 1, 2, 3], 2, 5).as_deref(), Some("1-2"));
        // every CPU, none, or more than there are: nothing to pin
        assert_eq!(cpuset_window(&[0, 1], 2, 0), None);
        assert_eq!(cpuset_window(&[0, 1], 4, 0), None);
        assert_eq!(cpuset_window(&[], 1, 0), None);
    }

    #[test]
    fn cpus_are_parsed_from_the_kernel_s_list() {
        assert_eq!(parse_cpus("0-3,6,8-9"), vec![0, 1, 2, 3, 6, 8, 9]);
        assert_eq!(parse_cpus(" 4 "), vec![4]);
        assert_eq!(parse_cpus(""), Vec::<u32>::new());
        assert_eq!(parse_cpus("x-2"), Vec::<u32>::new());
    }

    #[test]
    fn a_scope_names_the_unit_after_the_container() {
        let (program, args) = scope_arguments("/usr/bin/lxc-start", &["-P", "/x", "-n", "nervi-l136-n2", "-d"]);
        assert_eq!(program, "systemd-run");
        let unit = args.iter().position(|a| a == "--unit").expect("a unit");
        assert_eq!(args[unit + 1], "nervi-ct-nervi-l136-n2");
        assert!(args.iter().any(|a| a == "/usr/bin/lxc-start"));
    }

    #[test]
    fn a_complaint_keeps_the_reason_libvirt_gives_on_its_second_line() {
        let virsh = "error: Failed to define domain from /var/lib/nervi/labs/install/i2/domain.xml\nerror: XML error: The PCI controller with index='0' must be model='pcie-root'\n\n";
        assert_eq!(
            complaint(virsh),
            "error: Failed to define domain from /var/lib/nervi/labs/install/i2/domain.xml error: XML error: The PCI controller with index='0' must be model='pcie-root'"
        );
        assert_eq!(complaint("\n  \n"), "it failed");
        assert_eq!(complaint(&"x".repeat(1000)).len(), 300);
    }

    #[test]
    fn only_plain_names_are_used_in_commands() {
        for ok in ["vm-run", "nervi-lab7-r1", "a", "Web_1.test"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "-rf",
            "--help",
            "a b",
            "a;b",
            "a/b",
            "$(id)",
            "a\nb",
            "é",
            &"x".repeat(65),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn domstats_of_the_real_machines() {
        let all = parse_domstats(DOMSTATS);
        let names: Vec<&str> = all.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["nervi-lab7-r1", "vm-run", "vm-stop", "vm-pause"]);
        let run = &all[1];
        assert_eq!(
            (run.state, run.rss_kib, run.current_kib),
            (Some(1), Some(50488), Some(131072))
        );
        assert_eq!((run.rx, run.tx), (Some(2824), Some(1756)));
        assert!(run.cpu_ns.unwrap() > 1_000_000_000);
        assert_eq!(all[2].state, Some(5), "shut off");
        assert_eq!(all[3].state, Some(3), "paused");
        assert_eq!(
            all[2].rx, None,
            "a machine that is off has no traffic figure"
        );
    }

    #[test]
    fn network_cards_are_added_up() {
        let text = "Domain: 'x'\n  state.state=1\n  net.count=2\n  net.0.rx.bytes=100\n  net.0.tx.bytes=10\n  net.1.rx.bytes=50\n  net.1.tx.bytes=5\n";
        let d = &parse_domstats(text)[0];
        assert_eq!((d.rx, d.tx), (Some(150), Some(15)));
    }

    #[test]
    fn libvirt_states_map_to_three_words() {
        assert_eq!(
            [1, 2, 3, 4, 5, 6, 7].map(|c| vm_state(Some(c))),
            ["running", "running", "paused", "stopped", "stopped", "other", "paused"]
        );
        assert_eq!(vm_state(None), "other");
    }

    #[test]
    fn a_vm_finds_its_cloud_lease_by_mac() {
        let text = "1750000000 52:54:00:aa:bb:00 10.200.2.50 h1 *\n1750000001 52:54:00:cc:dd:00 10.200.2.51 h2 *\n";
        assert_eq!(
            Some("10.200.2.50".to_string()),
            lease_address(text, &[ "52:54:00:AA:BB:00".to_string() ])
        );
        assert_eq!(
            None,
            lease_address(text, &[ "52:54:00:00:00:00".to_string() ])
        );
        assert_eq!(
            None,
            lease_address("not a lease\n", &[ "52:54:00:aa:bb:00".to_string() ])
        );
    }

    #[test]
    fn addresses_from_libvirt_keep_the_prefix_and_drop_the_useless() {
        assert_eq!(
            parse_domifaddr(LEASE),
            ["192.168.122.205/24", "fd00:1::205/64"],
            "the link-local one is dropped"
        );
        assert_eq!(
            parse_domifaddr(ARP),
            ["10.99.0.50"],
            "a /0 from the ARP source means the prefix is not known"
        );
        assert!(parse_domifaddr(" Name   MAC address   Protocol   Address\n------\n").is_empty());
    }

    #[test]
    fn addresses_of_a_real_guest_on_libvirts_default_network() {
        assert_eq!(
            parse_domifaddr(LEASE_REAL),
            ["192.168.122.145/24"],
            "the lease knows the prefix"
        );
        assert_eq!(
            parse_domifaddr(ARP_REAL),
            ["192.168.122.145"],
            "the ARP source says /0, which means not known"
        );
    }

    #[test]
    fn lxc_info_of_the_real_containers() {
        let up = parse_lxc_info(LXC_RUNNING);
        assert_eq!(
            (up.state.as_str(), up.ips.as_slice()),
            ("RUNNING", ["10.99.0.11".to_string()].as_slice())
        );
        assert_eq!(
            (up.cpu_ns, up.mem_bytes, up.tx, up.rx),
            (Some(482_850_000), Some(1_540_096), Some(2344), Some(3872))
        );
        let down = parse_lxc_info(LXC_STOPPED);
        assert_eq!(
            down,
            LxcInfo {
                state: "STOPPED".into(),
                ..LxcInfo::default()
            }
        );
    }

    #[test]
    fn several_links_add_up() {
        let text = "State: RUNNING\nLink: veth1\n TX bytes: 10\n RX bytes: 20\nLink: veth2\n TX bytes: 1\n RX bytes: 2\n";
        let info = parse_lxc_info(text);
        assert_eq!((info.tx, info.rx), (Some(11), Some(22)));
    }

    #[test]
    fn lxc_states_map_to_three_words() {
        assert_eq!(
            ["RUNNING", "STOPPED", "FROZEN", "WEIRD"].map(lxc_state),
            ["running", "stopped", "paused", "other"]
        );
    }

    #[test]
    fn the_address_inside_a_container_has_its_prefix() {
        assert_eq!(
            parse_ip_oneline(LXC_IP),
            ["10.99.0.11/24"],
            "loopback and link-local addresses are left out"
        );
        let iproute2 = "2: eth0    inet 192.168.1.5/24 brd 192.168.1.255 scope global eth0\\       valid_lft forever\n2: eth0    inet6 2001:db8::5/64 scope global \\       valid_lft forever\n";
        assert_eq!(
            parse_ip_oneline(iproute2),
            ["192.168.1.5/24", "2001:db8::5/64"]
        );
    }

    // ---- the collector, with the real outputs behind a fake runner

    /// The real domstats with `extra` nanoseconds added to every `cpu.time` line, as if the machines had run a little more.
    fn bump_cpu_time(text: &str, extra: u64) -> String {
        text.lines()
            .map(|l| {
                match l
                    .trim()
                    .strip_prefix("cpu.time=")
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    Some(n) => format!("  cpu.time={}", n + extra),
                    None => l.to_string(),
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    struct Fake {
        installed: Vec<&'static str>,
        calls: RefCell<Vec<String>>,
        cpu_bump: RefCell<u64>,
    }

    /// The argument list without the `-P <folder>` every LXC command starts with, which the fake answers on.
    fn without_path<'a, 'b>(args: &'a [&'b str]) -> &'a [&'b str] {
        if args.first() == Some(&"-P") && args.len() >= 2 {
            &args[2..]
        } else {
            args
        }
    }

    impl Fake {
        fn all() -> Self {
            Self {
                installed: vec!["virsh", "lxc-ls", "lxc-info", "lxc-attach"],
                calls: RefCell::new(vec![]),
                cpu_bump: RefCell::new(0),
            }
        }
    }

    impl Runner for Fake {
        fn installed(&self, program: &str) -> bool {
            self.installed.contains(&program)
        }

        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            self.calls
                .borrow_mut()
                .push(format!("{program} {}", args.join(" ")));
            let bump = *self.cpu_bump.borrow();
            let args = without_path(args);
            match (program, args) {
                ("virsh", a) if a.contains(&"domstats") => Ok(bump_cpu_time(DOMSTATS, bump)),
                ("virsh", a)
                    if a.contains(&"domifaddr")
                        && a.contains(&"vm-run")
                        && a.contains(&"lease") =>
                {
                    Ok(LEASE.to_string())
                }
                ("virsh", a) if a.contains(&"domifaddr") => Err("nothing".into()),
                ("lxc-ls", _) => Ok(LXC_LS.to_string()),
                ("lxc-info", a) if a.contains(&"c-web") => {
                    Ok(LXC_RUNNING.replace("482850000", &(482_850_000 + bump).to_string()))
                }
                ("lxc-info", _) => Ok(LXC_STOPPED.to_string()),
                ("lxc-attach", _) => Ok(LXC_IP.to_string()),
                _ => Err("unexpected".into()),
            }
        }
    }

    #[test]
    fn everything_on_the_computer_is_listed_running_machines_first() {
        let mut c = Collector::with_runner(Fake::all());
        let w = c.collect();
        assert!(w.notes.is_empty(), "{:?}", w.notes);
        let rows: Vec<(&str, &str, &str)> = w
            .machines
            .iter()
            .map(|m| (m.name.as_str(), m.kind.as_str(), m.state.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("c-web", "container", "running"),
                ("nervi-lab7-r1", "vm", "running"),
                ("vm-run", "vm", "running"),
                ("vm-pause", "vm", "paused"),
                ("c-old", "container", "stopped"),
                ("vm-stop", "vm", "stopped")
            ]
        );
        let vm = w.machines.iter().find(|m| m.name == "vm-run").unwrap();
        assert_eq!(
            (vm.mem_bytes, vm.rx_bytes, vm.tx_bytes),
            (Some(50488 * 1024), Some(2824), Some(1756))
        );
        assert_eq!(vm.addresses, ["192.168.122.205/24", "fd00:1::205/64"]);
        let ct = w.machines.iter().find(|m| m.name == "c-web").unwrap();
        assert_eq!(
            (ct.mem_bytes, ct.addresses.as_slice()),
            (Some(1_540_096), ["10.99.0.11/24".to_string()].as_slice())
        );
        let stopped = w.machines.iter().find(|m| m.name == "vm-stop").unwrap();
        assert_eq!(
            (
                stopped.cpu_pct,
                stopped.mem_bytes,
                stopped.rx_bytes,
                stopped.addresses.len()
            ),
            (None, None, None, 0)
        );
        assert!(
            w.machines.iter().all(|m| m.cpu_pct.is_none()),
            "the first reading has nothing to compare with"
        );
    }

    #[test]
    fn cpu_is_the_difference_between_two_readings_like_top() {
        let mut c = Collector::with_runner(Fake::all());
        c.collect();
        std::thread::sleep(Duration::from_millis(100));
        *c.runner.cpu_bump.borrow_mut() = 50_000_000; // 50 ms of CPU in about 100 ms
        let w = c.collect();
        let pct = w
            .machines
            .iter()
            .find(|m| m.name == "vm-run")
            .unwrap()
            .cpu_pct
            .unwrap();
        assert!(
            (25.0..=60.0).contains(&pct),
            "about 50% of one core, got {pct}"
        );
        assert!(w
            .machines
            .iter()
            .find(|m| m.name == "c-web")
            .unwrap()
            .cpu_pct
            .is_some());
        assert!(
            w.machines
                .iter()
                .find(|m| m.name == "vm-pause")
                .unwrap()
                .cpu_pct
                .is_none(),
            "a paused machine uses none"
        );
    }

    #[test]
    fn every_lxc_command_says_which_folder_to_look_in() {
        let mut c = Collector::with_runner(Fake::all()).with_lxc_dir("/srv/lxc".into());
        c.collect();
        let calls = c.runner.calls.borrow();
        let lxc_calls: Vec<&String> = calls.iter().filter(|c| c.starts_with("lxc-")).collect();
        assert!(lxc_calls.len() >= 3, "{calls:?}");
        for call in lxc_calls {
            assert!(call.contains(" -P /srv/lxc -"), "{call}");
        }
    }

    #[test]
    fn a_missing_tool_is_a_note_not_an_empty_list() {
        let fake = Fake {
            installed: vec![],
            ..Fake::all()
        };
        let w = Collector::with_runner(fake).collect();
        assert!(w.machines.is_empty());
        assert_eq!(w.notes.len(), 2);
        assert!(w.notes[0].contains("libvirt") && w.notes[1].contains("LXC"));
    }

    #[test]
    fn a_command_that_fails_is_a_note() {
        struct Failing;
        impl Runner for Failing {
            fn installed(&self, _: &str) -> bool {
                true
            }
            fn run(&self, _: &str, _: &[&str]) -> Result<String, String> {
                Err("failed to connect to the hypervisor".into())
            }
        }
        let w = Collector::with_runner(Failing).collect();
        assert!(w.machines.is_empty());
        assert!(w
            .notes
            .iter()
            .any(|n| n.contains("libvirt did not answer: failed to connect")));
        assert!(w.notes.iter().any(|n| n.contains("LXC did not answer")));
    }

    #[test]
    fn unusual_names_are_never_put_in_a_command() {
        struct Names;
        impl Runner for Names {
            fn installed(&self, _: &str) -> bool {
                true
            }
            fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
                let args = without_path(args);
                match program {
                    "lxc-ls" => Ok("good\n--help\nbad name\n$(id)\n".into()),
                    "lxc-info" => {
                        assert_eq!(args[1], "good", "only the plain name reaches lxc-info");
                        Ok("State: STOPPED\n".into())
                    }
                    "virsh" => Ok(
                        "Domain: '-evil'\n  state.state=5\n\nDomain: 'fine'\n  state.state=5\n"
                            .into(),
                    ),
                    _ => Err("no".into()),
                }
            }
        }
        let w = Collector::with_runner(Names).collect();
        let names: Vec<&str> = w.machines.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            ["good", "fine"]
                .iter()
                .copied()
                .filter(|n| names.contains(n))
                .collect::<Vec<_>>()
        );
        assert!(names.contains(&"good") && names.contains(&"fine") && names.len() == 2);
        assert!(
            w.notes.iter().any(|n| n.contains("3 container(s)"))
                && w.notes.iter().any(|n| n.contains("1 virtual machine(s)"))
        );
    }

    #[test]
    fn the_list_is_capped() {
        struct Many;
        impl Runner for Many {
            fn installed(&self, p: &str) -> bool {
                p == "lxc-ls" || p == "lxc-info"
            }
            fn run(&self, program: &str, _: &[&str]) -> Result<String, String> {
                if program == "lxc-ls" {
                    Ok((0..250).map(|i| format!("c{i}\n")).collect())
                } else {
                    Ok("State: STOPPED\n".into())
                }
            }
        }
        let w = Collector::with_runner(Many).collect();
        assert_eq!(w.machines.len(), MAX_MACHINES);
        assert!(w.notes.iter().any(|n| n.contains("first 200")));
    }

    #[test]
    fn the_real_runner_runs_a_program_with_arguments_and_reports_failure() {
        assert_eq!(
            SystemRunner
                .run("echo", &["hello", "$(id)"])
                .unwrap()
                .trim(),
            "hello $(id)",
            "arguments are not interpreted"
        );
        assert!(SystemRunner.run("false", &[]).is_err());
        assert!(SystemRunner
            .run("definitely-not-a-program", &[])
            .unwrap_err()
            .contains("not installed"));
        let started = Instant::now();
        assert!(SystemRunner.installed("sleep"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    #[test]
    fn lxc_start_goes_through_a_delegated_user_service() {
        let (program, args) = scope_arguments("/usr/bin/lxc-start", &["-P", "/x", "-n", "nervi-l1-n2", "-d"]);
        assert_eq!(program, "systemd-run");
        assert_eq!(
            args,
            [
                "--user", "--quiet", "--collect", "--unit", "nervi-ct-nervi-l1-n2", "-p", "Type=forking", "-p", "Delegate=yes", "--",
                "/usr/bin/lxc-start", "-P", "/x", "-n", "nervi-l1-n2", "-d"
            ]
        );
        assert_eq!(scoped("lxc-info", &["-n", "c"]), ("lxc-info".to_string(), vec!["-n".to_string(), "c".to_string()]));
    }

    #[test]
    fn a_containers_usage_comes_from_its_own_cgroup() {
        let text = "0::/user.slice/user-997.slice/user@997.service/app.slice/lxc-nervi-l1-n2-0.scope/lxc.payload.nervi-l1-n2/init.scope\n";
        assert_eq!(
            payload_cgroup(text, "nervi-l1-n2").as_deref(),
            Some("/user.slice/user-997.slice/user@997.service/app.slice/lxc-nervi-l1-n2-0.scope/lxc.payload.nervi-l1-n2")
        );
        assert_eq!(payload_cgroup(text, "nervi-l1-n"), None);
        assert_eq!(parse_usage("usage_usec 1649116\nuser_usec 732940\n", "26017792\n"), Some((1_649_116_000, 26_017_792)));
    }

    #[test]
    fn reads_the_unified_cgroup() {
        assert_eq!(cgroup_path("0::/system.slice/nervi-agent.service\n").as_deref(), Some("/system.slice/nervi-agent.service"));
        assert_eq!(cgroup_path("12:pids:/x\n"), None);
    }

    #[test]
    fn a_container_s_addresses_are_put_on_their_ports() {
        let text = "1: lo    inet 127.0.0.1/8 scope host lo\n\
                    2: eth0@if9    inet 10.10.1.1/24 brd 10.10.1.255 scope global eth0\n\
                    2: eth0    inet6 fe80::1/64 scope link\n\
                    3: eth1    inet 10.10.12.1/30 scope global eth1\n\
                    4: eth2.20    inet 10.20.0.1/24 scope global eth2.20\n";
        let found = parse_ip_ports(text);
        assert!(found.complete);
        assert_eq!(found.ports["0"], ["10.10.1.1/24"]);
        assert_eq!(found.ports["1"], ["10.10.12.1/30"]);
        assert_eq!(found.ports["2"], ["10.20.0.1/24"]);
        let bridged = parse_ip_ports("5: br0    inet 10.0.0.2/24 scope global br0\n");
        assert!(!bridged.complete && bridged.ports.is_empty());
    }

    #[test]
    fn a_vm_s_rows_keep_their_mac_through_the_dashes() {
        let text = " vnet0   52:54:00:AA:bb:00   ipv4   10.200.2.201/24\n -       -                   ipv4   10.200.2.202/24\n";
        assert_eq!(
            parse_domifaddr_rows(text),
            [
                ("52:54:00:aa:bb:00".to_string(), "10.200.2.201/24".to_string()),
                ("52:54:00:aa:bb:00".to_string(), "10.200.2.202/24".to_string())
            ]
        );
    }
}

#[cfg(test)]
mod arp_learning_tests {
    use super::*;

    #[test]
    fn the_sender_of_an_arp_frame_tells_its_mac_and_address() {
        let text = "12:00:00.1 02:00:00:AA:BB:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.0.0.9 tell 10.0.0.1, length 28\n\
                    12:00:00.2 02:00:00:aa:bb:09 > 02:00:00:aa:bb:01, ethertype ARP (0x0806), length 42: Reply 10.0.0.9 is-at 02:00:00:aa:bb:09, length 28\n\
                    12:00:00.3 02:00:00:aa:bb:05 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.0.0.5 tell 0.0.0.0, length 28\n\
                    garbage";
        assert_eq!(
            parse_arp_senders(text),
            vec![("02:00:00:aa:bb:01".to_string(), "10.0.0.1".to_string()), ("02:00:00:aa:bb:09".to_string(), "10.0.0.9".to_string())]
        );
    }
}
