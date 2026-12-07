//! Cisco devices (PROMPT.md §10.2 item 76): IOS routers run by Dynamips and IOU/IOL devices, as processes on the computer, one per device.
//!
//! * **Ports.** Every port of a device is a tap on the host, named like any other port (`net::port_dev`), made when the device starts; the
//!   lab's wiring plugs them into the cables' bridges exactly as it does for containers (`kind` `cisco` in `node.json`), so a cable can be
//!   moved while the router runs, with nothing to tell Dynamips.
//! * **Dynamips** runs in hypervisor mode (a TCP port on 127.0.0.1) and the agent builds the router with the hypervisor's commands, which is
//!   also how the idle-pc value is found and set while the router runs.
//! * **IOU/IOL** runs under Nervi's own NETIO bridge (`iou_bridge.rs`), which joins its ports to the taps: no iouyap, UBridge, GNS3 or EVE-NG
//!   program is needed. The IOL binary checks a licence against the computer's name: it runs in a name space of its own with the name from the
//!   owner's `iourc` (`/var/lib/nervi/iourc`, kept on the computer, never sent to the site).
//! * **Console.** `nervi-agent console-bridge` (a copy of this program, kept running on its own) makes the console reachable on the unix
//!   socket the console code already knows (`<run>/<lab>/<node>.serial`): for Dynamips it takes the telnet bytes out of the router's console
//!   port, for IOU it runs the device on a terminal.
//! * **Idle-pc.** A Dynamips router keeps a processor core busy unless it has an idle-pc value. It is found once for each image, a while
//!   after the router first started (the candidates are tried on the running router, the one with the least processor use is kept) and stored
//!   with the image; every later router of that image starts with it. A value the owner gives wins.
//!
//! Nothing here has run on a real computer with a real image: the commands follow Dynamips' and iouyap's documentation and the old Nivi
//! implementation (PROMPT.md item 76).

use crate::net::port_dev;
use crate::vm::{valid_name, Paths};
use crate::workloads::run_program;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const COMMAND_LIMIT: Duration = Duration::from_secs(30);
const HV_LIMIT: Duration = Duration::from_secs(20);
/// How long a router is left to boot before its idle-pc is looked for.
const BOOT_WAIT: Duration = Duration::from_secs(100);
const SAMPLE: Duration = Duration::from_secs(3);
const MAX_CANDIDATES: usize = 8;
const VM: &str = "r0";
/// A configuration typed in while the device was off: the next start loads it as the startup configuration (and it is forgotten after).
const PENDING_CONFIG: &str = "pending-config.txt";
pub const IOURC: &str = "/var/lib/nervi/iourc";
const MAX_RAM_MB: u32 = 4096;
/// The largest file a configuration export takes or an import writes: NVRAM and startup configurations are far smaller.
const MAX_CONFIG_FILE: u64 = 2 * 1024 * 1024;

/// The files that make up a Cisco device's configuration (what `wipe` forgets and what export/import moves). Never a path: a bare name.
pub fn is_config_file(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name != "node.json"
        && name != "run.json"
        && (name.contains("startup")
            || name.contains("nvram")
            || name.contains("private")
            || name.contains("_ssa")
            || name.ends_with("_rommon_vars")
            || name.ends_with(".cfg"))
}

// ---- the cards and ports of a Dynamips router ----

/// Dynamips network cards: name, port prefix, number of ports.
const ADAPTERS: [(&str, &str, u32); 27] = [
    ("NM-1FE-TX", "Fa", 1),
    ("NM-1E", "Et", 1),
    ("NM-4E", "Et", 4),
    ("NM-4T", "Se", 4),
    ("NM-16ESW", "Fa", 16),
    ("GT96100-FE", "Fa", 2),
    ("Leopard-2FE", "Fa", 2),
    ("C7200-IO-FE", "Fa", 1),
    ("C7200-IO-2FE", "Fa", 2),
    ("C7200-IO-GE-E", "Gi", 1),
    ("C2600-MB-1E", "Et", 1),
    ("C2600-MB-2E", "Et", 2),
    ("C2600-MB-1FE", "Fa", 1),
    ("C2600-MB-2FE", "Fa", 2),
    ("C1700-MB-1FE", "Fa", 1),
    ("C1700-MB-WIC1", "Fa", 0),
    ("PA-FE-TX", "Fa", 1),
    ("PA-2FE-TX", "Fa", 2),
    ("PA-GE", "Gi", 1),
    ("PA-4E", "Et", 4),
    ("PA-8E", "Et", 8),
    ("PA-4T+", "Se", 4),
    ("PA-8T", "Se", 8),
    ("PA-A1", "ATM", 1),
    ("PA-POS-OC3", "POS", 1),
    ("NM-4T+", "Se", 4),
    ("NM-1GE", "Gi", 1),
];

/// The platforms Dynamips runs.
pub const PLATFORMS: [&str; 7] = ["1700", "2600", "2691", "3600", "3725", "3745", "7200"];

/// The card a chassis has built in (slot 0) when the profile names none.
fn built_in(model: &str) -> Option<&'static str> {
    Some(match model {
        "3725" | "3745" | "2691" => "GT96100-FE",
        "3660" => "Leopard-2FE",
        "2610" | "2610XM" => "C2600-MB-1FE",
        "2611" | "2611XM" => "C2600-MB-2FE",
        "2620" | "2620XM" => "C2600-MB-1FE",
        "2621" | "2621XM" => "C2600-MB-2FE",
        "2650XM" => "C2600-MB-1FE",
        "2651XM" => "C2600-MB-2FE",
        "1720" | "1721" | "1750" | "1751" | "1760" => "C1700-MB-1FE",
        "7200" => "C7200-IO-FE",
        _ => return None,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub slot: u32,
    pub port: u32,
    pub name: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Profile {
    /// Dynamips: 1700, 2600, 2691, 3600, 3725, 3745 or 7200.
    #[serde(default)]
    pub platform: String,
    /// The router's model within a platform (3640, 2621XM...).
    #[serde(default)]
    pub chassis: String,
    #[serde(default)]
    pub npe: String,
    #[serde(default)]
    pub ram: u32,
    #[serde(default)]
    pub nvram: u32,
    #[serde(default)]
    pub idlepc: String,
    /// `{"1": "NM-4T"}`: the card in each slot.
    #[serde(default)]
    pub slots: BTreeMap<String, String>,
    /// IOU: adapters of four ports each.
    #[serde(default)]
    pub ethernet_adapters: u32,
    #[serde(default)]
    pub serial_adapters: u32,
}

fn adapter(card: &str) -> Option<(&'static str, u32)> {
    ADAPTERS
        .iter()
        .find(|(n, _, _)| *n == card)
        .map(|(_, p, c)| (*p, *c))
}

/// The cards of a Dynamips router, by slot: the chassis' built-in card, then the profile's.
pub fn cards(profile: &Profile) -> Result<BTreeMap<u32, String>, String> {
    let mut out = BTreeMap::new();
    let model = if profile.chassis.is_empty() {
        profile.platform.as_str()
    } else {
        profile.chassis.as_str()
    };
    if let Some(card) = built_in(model).or_else(|| built_in(&profile.platform)) {
        out.insert(0, card.to_string());
    }
    for (slot, card) in &profile.slots {
        let n: u32 = slot
            .parse()
            .map_err(|_| format!("slot {slot} is not a number"))?;
        if n > 6 {
            return Err(format!("slot {n} does not exist (0 to 6)"));
        }
        if adapter(card).is_none() {
            return Err(format!("{card} is not a card Dynamips knows"));
        }
        out.insert(n, card.clone());
    }
    Ok(out)
}

/// The ports of a device in the order they are numbered for the wiring: every port of every card, by slot.
pub fn ports(runtime: &str, profile: &Profile) -> Result<Vec<Port>, String> {
    match runtime {
        "dynamips" => {
            if !PLATFORMS.contains(&profile.platform.as_str()) {
                return Err(format!("{} is not a Dynamips platform", profile.platform));
            }
            let mut list = Vec::new();
            for (slot, card) in cards(profile)? {
                let (prefix, count) = adapter(&card).ok_or("unknown card")?;
                for port in 0..count {
                    list.push(Port {
                        slot,
                        port,
                        name: format!("{prefix}{slot}/{port}"),
                    });
                }
            }
            if list.is_empty() {
                return Err("this router has no network card: name one for slot 0".into());
            }
            Ok(list)
        }
        "iou" => {
            let (eth, ser) = (
                profile.ethernet_adapters.clamp(1, 8),
                profile.serial_adapters.min(8),
            );
            let mut list = Vec::new();
            for slot in 0..eth {
                for port in 0..4 {
                    list.push(Port {
                        slot,
                        port,
                        name: format!("Ethernet{slot}/{port}"),
                    });
                }
            }
            for k in 0..ser {
                for port in 0..4 {
                    list.push(Port {
                        slot: eth + k,
                        port,
                        name: format!("Serial{}/{port}", eth + k),
                    });
                }
            }
            Ok(list)
        }
        other => Err(format!("{other} is not a Cisco runtime")),
    }
}

// ---- Dynamips: the hypervisor's commands ----

fn is_idlepc(text: &str) -> bool {
    text.strip_prefix("0x")
        .is_some_and(|h| !h.is_empty() && h.len() <= 8 && h.chars().all(|c| c.is_ascii_hexdigit()))
}

fn is_mac(text: &str) -> bool {
    text.len() == 17
        && text.split(':').count() == 6
        && text
            .split(':')
            .all(|b| b.len() == 2 && b.chars().all(|c| c.is_ascii_hexdigit()))
}

/// The commands that build one router in a hypervisor and start it, one per line.
#[allow(clippy::too_many_arguments)]
pub fn hypervisor_commands(
    profile: &Profile,
    image: &Path,
    ports: &[Port],
    devs: &[String],
    mac: &str,
    console_port: u16,
    idlepc: Option<&str>,
    dir: &Path,
) -> Result<Vec<String>, String> {
    if !is_mac(mac) {
        return Err("that is not a MAC address".into());
    }
    let platform = profile.platform.as_str();
    if !PLATFORMS.contains(&platform) {
        return Err(format!("{platform} is not a Dynamips platform"));
    }
    let family = format!("c{platform}");
    let mut list = vec![
        format!("hypervisor working_dir {}", dir.display()),
        format!("vm create {VM} 0 {family}"),
    ];
    if matches!(platform, "1700" | "2600" | "3600") && !profile.chassis.is_empty() {
        list.push(format!("{family} set_chassis {VM} {}", profile.chassis));
    }
    if platform == "7200" {
        let npe = if profile.npe.is_empty() {
            "npe-400"
        } else {
            profile.npe.as_str()
        };
        list.push(format!("c7200 set_npe {VM} {npe}"));
    }
    list.push(format!("vm set_ios {VM} {}", image.display()));
    let ram = if profile.ram == 0 {
        128
    } else {
        profile.ram.min(MAX_RAM_MB)
    };
    list.push(format!("vm set_ram {VM} {ram}"));
    if profile.nvram > 0 {
        list.push(format!(
            "vm set_nvram {VM} {}",
            profile.nvram.min(MAX_RAM_MB)
        ));
    }
    if let Some(pc) = idlepc.filter(|p| is_idlepc(p)) {
        list.push(format!("vm set_idle_pc {VM} {pc}"));
    }
    list.push(format!("{family} set_mac_addr {VM} {mac}"));
    list.push(format!("vm set_con_tcp_port {VM} {console_port}"));
    for (slot, card) in cards(profile)? {
        list.push(format!("vm slot_add_binding {VM} {slot} 0 {card}"));
    }
    for (port, dev) in ports.iter().zip(devs) {
        let nio = format!("nio_{dev}");
        list.push(format!("nio create_tap {nio} {dev}"));
        list.push(format!(
            "vm slot_add_nio_binding {VM} {} {} {nio}",
            port.slot, port.port
        ));
    }
    if dir.join(PENDING_CONFIG).is_file() {
        list.push(format!(
            "vm set_config {VM} {}",
            dir.join(PENDING_CONFIG).display()
        ));
    }
    list.push(format!("vm start {VM}"));
    // No `vm slot_enable_nio` here: Dynamips enables every binding itself when the VM starts (vm_slot_init_all ->
    // vm_slot_enable_all_nio). Calling it before the start fails with 205 for the I/O card and the serial cards, which used to
    // abort the whole start even though the router was fine.
    Ok(list)
}

/// A hypervisor's answer: every line but the last is `NNN-text`, the last `NNN text`; a code starting with 1 is success. Returns the texts.
pub fn parse_reply(lines: &[String]) -> Result<Vec<String>, String> {
    let mut texts = Vec::new();
    for line in lines {
        let code = line
            .get(..3)
            .filter(|c| c.chars().all(|ch| ch.is_ascii_digit()));
        let Some(code) = code else { continue };
        let text = line.get(4..).unwrap_or("").trim().to_string();
        if !code.starts_with('1') {
            return Err(format!("dynamips: {text}"));
        }
        texts.push(text);
    }
    Ok(texts)
}

/// What to tell a person when the Dynamips program itself stopped while the router was being made (a crash is the program's, not the lab's).
fn dynamips_died(program: &Path, dir: &Path) -> String {
    let version = std::process::Command::new(program)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(str::to_string)
        })
        .unwrap_or_default();
    let log = fs::read_to_string(dir.join("dynamips.log")).unwrap_or_default();
    let tail: String = log
        .trim()
        .chars()
        .rev()
        .take(200)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!(
        "dynamips stopped by itself while the router was being made ({version}). A crash this early is the program's own, not the lab's. {tail}"
    )
}

/// One command to a hypervisor.
fn hypervisor(port: u16, command: &str, limit: Duration) -> Result<Vec<String>, String> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("dynamips does not answer: {e}"))?;
    stream
        .set_read_timeout(Some(limit))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(format!("{command}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if reader
            .read_line(&mut line)
            .map_err(|e| format!("dynamips did not finish {command:?}: {e}"))?
            == 0
        {
            break;
        }
        let line = line.trim_end().to_string();
        // Dynamips writes "%3d%s…": the last line of an answer has a dash (100-OK), the lines before it a space
        // (101 …). Reading until the dash is what makes a command return at once instead of waiting for the socket timeout.
        let last = line.get(3..4) == Some("-");
        lines.push(line);
        if last {
            break;
        }
    }
    parse_reply(&lines)
}

/// The idle-pc candidates in a hypervisor's answer to `vm get_idle_pc_prop`.
pub fn idlepc_candidates(texts: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for text in texts {
        for word in text.split(|c: char| !c.is_ascii_alphanumeric()) {
            if is_idlepc(word) && !out.iter().any(|w| w == word) {
                out.push(word.to_string());
            }
        }
    }
    out.truncate(MAX_CANDIDATES);
    out
}

/// The candidate with the least processor use (the process's clock ticks over the sample), when at least one was measured.
pub fn best_candidate(measured: &[(String, u64)]) -> Option<String> {
    measured
        .iter()
        .min_by_key(|(_, ticks)| *ticks)
        .map(|(pc, _)| pc.clone())
}

fn cpu_ticks(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // the fields after the command's closing parenthesis: state is 1st, utime the 12th, stime the 13th
    let rest = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

/// The parent of a process, from `/proc/<pid>/stat`.
fn parent_of(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// The resident memory of one process, from `/proc/<pid>/status` (VmRSS).
fn memory_of(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// A process and every process below it (a Cisco device is more than one: Dynamips and its console bridge, or the IOU
/// bridge and the IOL binary it started).
fn process_family(roots: &[u32]) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry.file_name().to_string_lossy().parse::<u32>().ok() else {
            continue;
        };
        if let Some(parent) = parent_of(pid) {
            children.entry(parent).or_default().push(pid);
        }
    }
    let mut family = Vec::new();
    let mut queue: Vec<u32> = roots.iter().copied().filter(|p| *p > 1).collect();
    while let Some(pid) = queue.pop() {
        if family.contains(&pid) || !Path::new(&format!("/proc/{pid}")).exists() {
            continue;
        }
        family.push(pid);
        if let Some(list) = children.get(&pid) {
            queue.extend(list);
        }
    }
    family
}

/// The clock ticks of the computer's kernel per second (usually 100).
fn clock_ticks() -> f64 {
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz > 0 {
        hz as f64
    } else {
        100.0
    }
}

/// The last CPU reading of each device, for the difference that makes a percentage.
static USAGE: OnceLock<Mutex<HashMap<String, (u64, Instant)>>> = OnceLock::new();

/// The CPU (percent of one core) and memory (bytes) of a running Cisco device: every process of its tree added up. CPU is the
/// difference from the last time the site asked (nil on the first reading); memory is read now.
fn usage_of(lab: &str, node: &str, run: &Value) -> (Option<f64>, Option<u64>) {
    let mut roots = Vec::new();
    for key in ["pid", "bridge_pid", "yap_pid"] {
        if let Some(pid) = run[key].as_u64().and_then(|p| u32::try_from(p).ok()) {
            if pid > 1 && !roots.contains(&pid) {
                roots.push(pid);
            }
        }
    }
    let family = process_family(&roots);
    if family.is_empty() {
        return (None, None);
    }
    let ticks: u64 = family.iter().filter_map(|p| cpu_ticks(*p)).sum();
    let memory: u64 = family.iter().filter_map(|p| memory_of(*p)).sum();
    let key = format!("{lab}/{node}");
    let now = Instant::now();
    let mut readings = USAGE.get_or_init(Default::default).lock().unwrap();
    let cpu = readings.insert(key, (ticks, now)).and_then(|(before, at)| {
        let seconds = now.duration_since(at).as_secs_f64();
        if seconds < 0.1 {
            return None;
        }
        Some((ticks.saturating_sub(before)) as f64 / clock_ticks() / seconds * 100.0)
    });
    (cpu.map(|p| p.clamp(0.0, 6400.0)), Some(memory))
}

fn forget_usage(lab: &str, node: &str) {
    if let Some(readings) = USAGE.get() {
        readings.lock().unwrap().remove(&format!("{lab}/{node}"));
    }
}

// ---- IOU ----

/// IOU's arguments: `-e` and `-s` are the numbers of four-port Ethernet and serial adapters, `-n` NVRAM (KB), `-m` RAM (MB), then the id.
pub fn iou_args(profile: &Profile, app_id: u32) -> Vec<String> {
    let eth = profile.ethernet_adapters.clamp(1, 8);
    let mut args = vec![
        "-e".to_string(),
        eth.to_string(),
        "-s".to_string(),
        profile.serial_adapters.min(8).to_string(),
    ];
    if profile.nvram > 0 {
        args.extend(["-n".to_string(), profile.nvram.to_string()]);
    }
    if profile.ram > 0 {
        args.extend(["-m".to_string(), profile.ram.min(MAX_RAM_MB).to_string()]);
    }
    args.push(app_id.to_string());
    args
}

/// iouyap's file: every port of the device joined to its tap. The device is `app_id`, iouyap `512 + app_id`.
pub fn iouyap_ini(app_id: u32, ports: &[Port], devs: &[String]) -> String {
    let mut ini = String::from("[default]\nbase_port = 49000\nnetmap = NETMAP\n");
    for (port, dev) in ports.iter().zip(devs) {
        ini.push_str(&format!(
            "\n[{}:{}/{}]\ntap_dev = {dev}\n",
            512 + app_id,
            port.slot,
            port.port
        ));
    }
    ini
}

/// The NETMAP file: each iouyap port to the same port of the device.
pub fn netmap(app_id: u32, ports: &[Port]) -> String {
    ports
        .iter()
        .map(|p| {
            format!(
                "{}:{}/{} {app_id}:{}/{}\n",
                512 + app_id,
                p.slot,
                p.port,
                p.slot,
                p.port
            )
        })
        .collect()
}

/// The largest `iourc` accepted: the real one is a few lines.
pub const MAX_LICENCE_BYTES: usize = 8 * 1024;

/// Writes the IOU/IOL `iourc` for this computer (mode 0600) and says whether its name matches the computer's. IOU checks the name,
/// so a licence made for another machine is reported rather than hidden; the text is never logged or sent back.
pub fn write_licence(path: &Path, text: &str, hostname: &str) -> Result<Value, String> {
    let text = text.replace("\r\n", "\n");
    if text.trim().is_empty() {
        return Err("the licence file is empty.".into());
    }
    if text.len() > MAX_LICENCE_BYTES {
        return Err("that licence file is larger than 8 KB.".into());
    }
    let name = licence_name(&text)
        .ok_or("the licence has no [license] line with a name = key; entry.")?;
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("cannot make {}: {e}", parent.display()))?;
    let temp = path.with_file_name(format!(
        "{}.new",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("iourc")
    ));
    fs::write(&temp, &text).map_err(|e| format!("cannot write {}: {e}", temp.display()))?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot protect {}: {e}", temp.display()))?;
    fs::rename(&temp, path).map_err(|e| format!("cannot put {} in place: {e}", path.display()))?;
    Ok(json!({
        "name": name,
        "path": path.display().to_string(),
        "hostname": hostname,
        "matches": name.eq_ignore_ascii_case(hostname.trim()),
    }))
}

/// The host name an `iourc` licence is for: the first `name = key;` line under `[license]`.
pub fn licence_name(iourc: &str) -> Option<String> {
    let mut in_licence = false;
    for line in iourc.lines().map(str::trim) {
        if line.starts_with('[') {
            in_licence = line.eq_ignore_ascii_case("[license]");
        } else if in_licence {
            let name = line.split('=').next()?.trim();
            if !name.is_empty()
                && name.len() <= 63
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            {
                return Some(name.to_string());
            }
        }
    }
    None
}

// ---- the telnet bytes of a Dynamips console ----

/// Takes the telnet commands out of what the router's console sends (the page's terminal would print them), keeping the text. `state` carries
/// a command split between two reads.
#[derive(Default)]
pub struct TelnetFilter {
    state: u8, // 0 text, 1 after IAC, 2 after IAC WILL/WONT/DO/DONT, 3 inside a sub-negotiation, 4 inside it after IAC
}

impl TelnetFilter {
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        for &b in bytes {
            match self.state {
                0 if b == 255 => self.state = 1,
                0 => out.push(b),
                1 => match b {
                    255 => {
                        out.push(255);
                        self.state = 0;
                    }
                    251..=254 => self.state = 2,
                    250 => self.state = 3,
                    _ => self.state = 0,
                },
                2 => self.state = 0,
                3 if b == 255 => self.state = 4,
                3 => {}
                _ => self.state = if b == 240 { 0 } else { 3 },
            }
        }
        out
    }
}

// ---- the engine ----

#[derive(Deserialize, Debug)]
pub struct Spec {
    pub lab: String,
    pub node: String,
    /// "dynamips" or "iou"
    pub runtime: String,
    /// The image's sha256 (its master is `<images>/<sha>.ios` or `.iol`).
    pub image: String,
    #[serde(default)]
    pub profile: Profile,
}

pub fn check_spec(spec: &Spec) -> Result<(), String> {
    if !valid_name(&spec.lab) || !valid_name(&spec.node) {
        return Err("that is not a lab or device name".into());
    }
    if spec.image.len() != 64 || !spec.image.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("the image is not a sha256".into());
    }
    if spec.runtime == "dynamips" && !is_idlepc_or_empty(&spec.profile.idlepc) {
        return Err("the idle-pc value looks like 0x60630a2c".into());
    }
    if spec.profile.ram > MAX_RAM_MB || spec.profile.nvram > MAX_RAM_MB {
        return Err(format!("RAM and NVRAM are at most {MAX_RAM_MB} MB"));
    }
    ports(&spec.runtime, &spec.profile).map(|_| ())
}

fn is_idlepc_or_empty(text: &str) -> bool {
    text.is_empty() || is_idlepc(text)
}

pub struct Engine {
    pub paths: Paths,
}

fn alive(pid: u32) -> bool {
    pid > 1
        && Path::new(&format!("/proc/{pid}")).exists()
        && fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z "))
}

/// The program that carries a device's console on its own (`console-bridge`). It is this program; a test or a
/// package whose executable is not the agent can name it with `NERVI_AGENT_BIN`.
fn helper_binary() -> Result<std::path::PathBuf, String> {
    if let Ok(path) = std::env::var("NERVI_AGENT_BIN") {
        return Ok(path.into());
    }
    std::env::current_exe().map_err(|e| e.to_string())
}

fn stop_group(pid: u32) {
    if pid <= 1 {
        return;
    }
    // SAFETY: kill takes plain numbers; a negative pid is the process group the agent made with setsid
    unsafe {
        libc::kill(-(pid as i32), libc::SIGTERM);
    }
    for _ in 0..30 {
        if !alive(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
    }
}

fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| e.to_string())
}

fn mac_of(lab: &str, node: &str) -> String {
    // locally administered, the last byte 00 (a router adds its port number to it)
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(format!("{lab}/{node}").as_bytes());
    format!("ca:{:02x}:{:02x}:{:02x}:{:02x}:00", d[0], d[1], d[2], d[3])
}

impl Engine {
    fn dir(&self, lab: &str, node: &str) -> PathBuf {
        self.paths.node_dir(lab, node)
    }

    fn master(&self, spec_runtime: &str, sha: &str) -> PathBuf {
        let ext = if spec_runtime == "iou" { "iol" } else { "ios" };
        self.paths.images.join(format!("{sha}.{ext}"))
    }

    fn run_state(&self, lab: &str, node: &str) -> Value {
        fs::read_to_string(self.dir(lab, node).join("run.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Value::Null)
    }

    pub fn is_running(&self, lab: &str, node: &str) -> bool {
        self.running(lab, node)
    }

    fn running(&self, lab: &str, node: &str) -> bool {
        self.run_state(lab, node)["pid"]
            .as_u64()
            .is_some_and(|p| alive(p as u32))
    }

    fn spec_of(&self, lab: &str, node: &str) -> Result<Value, String> {
        let text = fs::read_to_string(self.dir(lab, node).join("cisco.json"))
            .map_err(|_| "this device is not made yet".to_string())?;
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    fn app_id(&self, lab: &str, node: &str) -> u32 {
        // a number between 1 and 1000 no other device on this computer uses
        let mut taken = Vec::new();
        for lab_dir in fs::read_dir(&self.paths.labs)
            .into_iter()
            .flatten()
            .flatten()
        {
            for node_dir in fs::read_dir(lab_dir.path()).into_iter().flatten().flatten() {
                if let Ok(t) = fs::read_to_string(node_dir.path().join("cisco.json")) {
                    if let Some(id) = serde_json::from_str::<Value>(&t)
                        .ok()
                        .and_then(|v| v["app_id"].as_u64())
                    {
                        if node_dir.file_name().to_string_lossy() != node
                            || lab_dir.file_name().to_string_lossy() != lab
                        {
                            taken.push(id as u32);
                        }
                    }
                }
            }
        }
        (1..=1000).find(|n| !taken.contains(n)).unwrap_or(1)
    }

    /// Makes the device (or makes it again): its folder, its settings, its ports.
    pub fn apply(&self, spec: &Spec) -> Result<Value, String> {
        check_spec(spec)?;
        let port_list = ports(&spec.runtime, &spec.profile)?;
        if !self.master(&spec.runtime, &spec.image).is_file() {
            return Err("the computer does not have that image".into());
        }
        if self.running(&spec.lab, &spec.node) {
            // a running device is not changed: the site asks again after it is switched off
            return Ok(self.answer(spec, &port_list, false));
        }
        let dir = self.dir(&spec.lab, &spec.node);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let app_id = self.app_id(&spec.lab, &spec.node);
        let cisco = json!({"runtime": spec.runtime, "image": spec.image, "app_id": app_id, "mac": mac_of(&spec.lab, &spec.node),
            "profile": {"platform": spec.profile.platform, "chassis": spec.profile.chassis, "npe": spec.profile.npe, "ram": spec.profile.ram,
                "nvram": spec.profile.nvram, "idlepc": spec.profile.idlepc, "slots": spec.profile.slots,
                "ethernet_adapters": spec.profile.ethernet_adapters, "serial_adapters": spec.profile.serial_adapters}});
        fs::write(dir.join("cisco.json"), cisco.to_string()).map_err(|e| e.to_string())?;
        let marker = json!({"kind": "cisco", "lab": spec.lab, "node": spec.node, "image": spec.image,
            "nics": {"count": port_list.len(), "mode": "ports_at_boot", "model": "tap"}});
        fs::write(dir.join("node.json"), marker.to_string()).map_err(|e| e.to_string())?;
        Ok(self.answer(spec, &port_list, true))
    }

    fn answer(&self, spec: &Spec, list: &[Port], changed: bool) -> Value {
        json!({"lab": spec.lab, "node": spec.node, "changed": changed,
            "ports": list.iter().map(|p| json!({"slot": p.slot, "port": p.port, "name": p.name})).collect::<Vec<_>>()})
    }

    fn devs(&self, lab: &str, node: &str, count: usize) -> Vec<String> {
        (0..count as u32).map(|p| port_dev(lab, node, p)).collect()
    }

    fn make_taps(&self, devs: &[String]) -> Result<(), String> {
        for dev in devs {
            if fs::metadata(format!("/sys/class/net/{dev}")).is_err() {
                run_program(
                    "ip",
                    &["tuntap", "add", "dev", dev, "mode", "tap"],
                    COMMAND_LIMIT,
                )?;
            }
            run_program("ip", &["link", "set", "dev", dev, "up"], COMMAND_LIMIT)?;
        }
        Ok(())
    }

    fn remove_taps(&self, devs: &[String]) {
        for dev in devs {
            let _ = run_program("ip", &["link", "delete", dev], COMMAND_LIMIT);
        }
    }

    pub fn power(&self, lab: &str, node: &str, action: &str) -> Result<Value, String> {
        if !valid_name(lab) || !valid_name(node) {
            return Err("that is not a lab or device name".into());
        }
        let started = Instant::now();
        let running = self.running(lab, node);
        match (action, running) {
            ("on", false) => self.start(lab, node)?,
            ("on", true) | ("off" | "shutdown", false) => {}
            ("off" | "shutdown", true) => self.stop(lab, node),
            ("reboot", _) => {
                if running {
                    self.stop(lab, node);
                }
                self.start(lab, node)?;
            }
            _ => return Err("the action must be on, shutdown, off or reboot".into()),
        }
        Ok(
            json!({"state": if self.running(lab, node) { "running" } else { "stopped" }, "elapsed_ms": started.elapsed().as_millis() as u64}),
        )
    }

    fn stop(&self, lab: &str, node: &str) {
        let state = self.run_state(lab, node);
        for key in ["bridge_pid", "pid", "yap_pid"] {
            if let Some(pid) = state[key].as_u64() {
                stop_group(pid as u32);
            }
        }
        let _ = fs::remove_file(self.dir(lab, node).join("run.json"));
        let _ = fs::remove_file(self.paths.run.join(lab).join(format!("{node}.serial")));
        if let Ok(spec) = self.spec_of(lab, node) {
            if let Ok(profile) = serde_json::from_value::<Profile>(spec["profile"].clone()) {
                if let Ok(list) = ports(spec["runtime"].as_str().unwrap_or("dynamips"), &profile) {
                    self.remove_taps(&self.devs(lab, node, list.len()));
                }
            }
        }
    }

    fn start(&self, lab: &str, node: &str) -> Result<(), String> {
        let spec = self.spec_of(lab, node)?;
        let runtime = spec["runtime"].as_str().unwrap_or("dynamips").to_string();
        let profile: Profile =
            serde_json::from_value(spec["profile"].clone()).map_err(|e| e.to_string())?;
        let sha = spec["image"].as_str().unwrap_or("").to_string();
        let list = ports(&runtime, &profile)?;
        let devs = self.devs(lab, node, list.len());
        let dir = self.dir(lab, node);
        let master = self.master(&runtime, &sha);
        if !master.is_file() {
            return Err("the computer does not have that image".into());
        }
        fs::create_dir_all(self.paths.run.join(lab)).map_err(|e| e.to_string())?;
        let socket = self.paths.run.join(lab).join(format!("{node}.serial"));
        let _ = fs::remove_file(&socket);
        self.make_taps(&devs)?;
        let result = if runtime == "iou" {
            self.start_iou(
                lab, node, &spec, &profile, &master, &list, &devs, &dir, &socket,
            )
        } else {
            self.start_dynamips(
                lab, node, &spec, &profile, &sha, &master, &list, &devs, &dir, &socket,
            )
        };
        if result.is_err() {
            self.stop(lab, node);
        } else {
            crate::net::node_started(lab);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn start_dynamips(
        &self,
        _lab: &str,
        _node: &str,
        spec: &Value,
        profile: &Profile,
        sha: &str,
        master: &Path,
        list: &[Port],
        devs: &[String],
        dir: &Path,
        socket: &Path,
    ) -> Result<(), String> {
        let (hv, console) = (free_port()?, free_port()?);
        let idlepc = if is_idlepc_or_empty(&profile.idlepc) && !profile.idlepc.is_empty() {
            Some(profile.idlepc.clone())
        } else {
            fs::read_to_string(self.paths.images.join(format!("{sha}.idlepc")))
                .ok()
                .map(|t| t.trim().to_string())
                .filter(|t| is_idlepc(t))
        };
        let mac = spec["mac"].as_str().unwrap_or("ca:00:00:00:00:00");
        let commands = hypervisor_commands(
            profile,
            master,
            list,
            devs,
            mac,
            console,
            idlepc.as_deref(),
            dir,
        )?;
        let program = crate::bundled::dynamips()
            .or_else(|| crate::doctor::locate("dynamips"))
            .ok_or("dynamips is not installed on this computer")?;
        let log = fs::File::create(dir.join("dynamips.log")).map_err(|e| e.to_string())?;
        let child = spawn_detached(
            program.to_string_lossy().as_ref(),
            &["-H", &format!("127.0.0.1:{hv}")],
            dir,
            log,
            &[],
        )?;
        let pid = child;
        for _ in 0..50 {
            if hypervisor(hv, "hypervisor version", Duration::from_secs(2)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let built_in = format!("vm slot_add_binding {VM} 0 0 ");
        for command in &commands {
            let result = hypervisor(hv, command, HV_LIMIT);
            // a chassis that has its own board (a 3660's Leopard-2FE, among others) binds it itself when it is made: adding it again is refused,
            // and the board is the one wanted, so that refusal is not a failure
            if result.is_err() && command.starts_with(&built_in) && alive(pid) {
                continue;
            }
            result.map_err(|e| {
                if alive(pid) {
                    format!("{e} (while sending {command:?})")
                } else {
                    dynamips_died(&program, dir)
                }
            })?;
        }
        // `vm start` has loaded it into the NVRAM: it is not loaded again at the next start over what the person saved since
        let _ = fs::remove_file(dir.join(PENDING_CONFIG));
        let me = helper_binary()?;
        let bridge = spawn_detached(
            me.to_string_lossy().as_ref(),
            &[
                "console-bridge",
                "--unix",
                socket.to_string_lossy().as_ref(),
                "--tcp",
                &format!("127.0.0.1:{console}"),
            ],
            dir,
            fs::File::create(dir.join("console.log")).map_err(|e| e.to_string())?,
            &[],
        )?;
        let state =
            json!({"pid": pid, "bridge_pid": bridge, "hv_port": hv, "console_port": console});
        fs::write(dir.join("run.json"), state.to_string()).map_err(|e| e.to_string())?;
        if idlepc.is_none() {
            let (sha, images) = (sha.to_string(), self.paths.images.clone());
            std::thread::spawn(move || find_idlepc(hv, pid, &sha, &images));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn start_iou(
        &self,
        _lab: &str,
        _node: &str,
        spec: &Value,
        profile: &Profile,
        master: &Path,
        list: &[Port],
        devs: &[String],
        dir: &Path,
        socket: &Path,
    ) -> Result<(), String> {
        let app_id = spec["app_id"].as_u64().unwrap_or(1) as u32;
        let iourc_path = crate::iourc_path();
        let iourc = fs::read_to_string(&iourc_path)
            .map_err(|_| format!("IOU needs your licence file on this computer: {} (the iourc you were given; it is kept here and never sent to the site)", iourc_path.display()))?;
        let host =
            licence_name(&iourc).ok_or("the iourc has no [license] line with a name and a key")?;
        // the image is checked here as well as when it was added: a file can be replaced on disk, and a wrong file must be named, not run
        crate::iou_bridge::check_image(master)?;
        fs::write(dir.join("hosts"), format!("127.0.0.1 localhost {host}\n"))
            .map_err(|e| e.to_string())?;
        // the image is the program: it must be allowed to run (it is the agent's own copy in its store)
        let _ = fs::set_permissions(master, std::os::unix::fs::PermissionsExt::from_mode(0o755));
        let iol = master.to_string_lossy().to_string();
        // Nervi's own NETIO bridge: the device's ports are taps the agent made, and no iouyap or other GNS3 program is needed
        let mut bridge_args = vec![
            "iou-bridge".to_string(),
            "--app-id".to_string(),
            app_id.to_string(),
        ];
        for (port, dev) in list.iter().zip(devs) {
            bridge_args.push("--port".into());
            bridge_args.push(format!(
                "{}={dev}",
                crate::iou_bridge::port_byte(port.slot, port.port)
            ));
        }
        let me = helper_binary()?;
        let refs: Vec<&str> = bridge_args.iter().map(String::as_str).collect();
        let yap = spawn_detached(
            me.to_string_lossy().as_ref(),
            &refs,
            dir,
            fs::File::create(dir.join("iouyap.log")).map_err(|e| e.to_string())?,
            &[],
        )?;
        let mut args = iou_args(profile, app_id);
        // a configuration typed in while the device was off: IOU loads the file named by -c into a new NVRAM (GNS3 does the same)
        if dir.join(PENDING_CONFIG).is_file() {
            let id = args.pop().unwrap_or_default();
            args.extend(["-c".to_string(), PENDING_CONFIG.to_string(), id]);
            let pending = dir.join(PENDING_CONFIG);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(30));
                let _ = fs::remove_file(pending);
            });
        }
        // The console bridge sets up the name space itself (unshare + the bind mount + the host name) and then execs the image:
        // `mount(8)` refuses a non-root uid even with CAP_SYS_ADMIN, which left every IOU device stopped at once.
        let mut console_args = vec![
            "console-bridge".to_string(),
            "--unix".into(),
            socket.to_string_lossy().to_string(),
            "--log".into(),
            dir.join("console.log").to_string_lossy().to_string(),
            "--host".into(),
            host.clone(),
            "--hosts".into(),
            dir.join("hosts").to_string_lossy().to_string(),
            "--".into(),
            iol,
        ];
        console_args.extend(args);
        let refs: Vec<&str> = console_args.iter().map(String::as_str).collect();
        let bridge = spawn_detached(
            me.to_string_lossy().as_ref(),
            &refs,
            dir,
            fs::File::create(dir.join("console-bridge.log")).map_err(|e| e.to_string())?,
            &[("IOURC", iourc_path.to_string_lossy().as_ref())],
        )?;
        let state = json!({"pid": bridge, "bridge_pid": bridge, "yap_pid": yap});
        fs::write(dir.join("run.json"), state.to_string()).map_err(|e| e.to_string())?;
        // A licence error, a missing loader or an image the kernel refuses ends the device at once; say what it printed instead of
        // leaving a "stopped" device with no reason.
        std::thread::sleep(Duration::from_millis(800));
        if !alive(bridge) {
            let _ = crate::reserve::ordinary(std::process::Command::new("kill"))
                .args(["-TERM", &yap.to_string()])
                .status();
            let text = fs::read_to_string(dir.join("console.log")).unwrap_or_default();
            let text: String = text.chars().rev().take(600).collect::<String>().chars().rev().collect();
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            return Err(if text.is_empty() {
                "IOU stopped at once and printed nothing (check its licence and the 32-bit C library).".to_string()
            } else {
                format!("IOU stopped at once: {text}")
            });
        }
        Ok(())
    }

    /// The device's startup configuration and NVRAM are forgotten (it starts as new).
    pub fn wipe(&self, lab: &str, node: &str) -> Result<Value, String> {
        if self.running(lab, node) {
            return Err("switch the device off first".into());
        }
        let dir = self.dir(lab, node);
        let mut removed = 0;
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains("nvram")
                || name.ends_with("_rommon_vars")
                || name.contains("_ssa")
                || name.ends_with(".nvram")
                || name.contains("startup")
                || name == PENDING_CONFIG
            {
                let _ = fs::remove_file(entry.path());
                removed += 1;
            }
        }
        Ok(json!({"removed": removed}))
    }

    /// A configuration as text for a device that is switched off: kept for its next start. Ok(false) when the device is running (the text
    /// is then typed into its console instead, `devconfig`).
    pub fn stage_config(&self, lab: &str, node: &str, text: &str) -> Result<bool, String> {
        if !valid_name(lab) || !valid_name(node) {
            return Err("that is not a lab or device name".into());
        }
        let dir = self.dir(lab, node);
        let marker = fs::read_to_string(dir.join("node.json"))
            .map_err(|_| "there is no such device".to_string())?;
        if !marker.contains("\"cisco\"") {
            return Err("this is not a Cisco device".into());
        }
        if self.running(lab, node) {
            return Ok(false);
        }
        crate::devconfig::check_text(text)?;
        // IOU reads the file only into a new NVRAM; a Dynamips router takes it over whatever is there
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains("nvram") {
                let _ = fs::remove_file(entry.path());
            }
        }
        fs::write(dir.join(PENDING_CONFIG), text.replace("\r\n", "\n"))
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub fn delete(&self, lab: &str, node: &str) -> Result<Value, String> {
        if !valid_name(lab) || !valid_name(node) {
            return Err("that is not a lab or device name".into());
        }
        self.stop(lab, node);
        let dir = self.dir(lab, node);
        let ours = fs::read_to_string(dir.join("node.json")).is_ok_and(|t| t.contains("\"cisco\""));
        if ours {
            fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        }
        Ok(json!({"removed": ours}))
    }

    /// The device's configuration files, for a download a person can import into another device or another lab: its startup configuration,
    /// private configuration and NVRAM (base64). Only files a Cisco device writes are taken; never an image, a disk or a log.
    pub fn config_export(&self, lab: &str, node: &str) -> Result<Value, String> {
        if !valid_name(lab) || !valid_name(node) {
            return Err("that is not a lab or device name".into());
        }
        let dir = self.dir(lab, node);
        let marker = fs::read_to_string(dir.join("node.json"))
            .map_err(|_| "there is no such device".to_string())?;
        if !marker.contains("\"cisco\"") {
            return Err("only Cisco devices can export and import their configuration".into());
        }
        let mut files = serde_json::Map::new();
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !is_config_file(&name) || entry.path().is_dir() {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if size > MAX_CONFIG_FILE {
                continue;
            }
            if let Ok(bytes) = fs::read(entry.path()) {
                use base64::Engine as _;
                files.insert(
                    name,
                    Value::String(base64::engine::general_purpose::STANDARD.encode(bytes)),
                );
            }
        }
        let cisco: Value = serde_json::from_str(&marker).unwrap_or(Value::Null);
        Ok(json!({
            "format": "noob-foundry.cisco-config",
            "version": 1,
            "runtime": cisco["runtime"],
            "image": cisco["image"],
            "files": files,
        }))
    }

    /// Writes configuration files from an export into a stopped device. Names are checked and never taken as a path; an unknown or too
    /// large file refuses the whole import, so a device is never left half-configured.
    pub fn config_import(&self, lab: &str, node: &str, files: &Value) -> Result<Value, String> {
        if !valid_name(lab) || !valid_name(node) {
            return Err("that is not a lab or device name".into());
        }
        if self.running(lab, node) {
            return Err("switch the device off before importing a configuration".into());
        }
        let dir = self.dir(lab, node);
        let marker = fs::read_to_string(dir.join("node.json"))
            .map_err(|_| "there is no such device".to_string())?;
        if !marker.contains("\"cisco\"") {
            return Err("only Cisco devices can export and import their configuration".into());
        }
        use base64::Engine as _;
        let files = files.as_object().ok_or("the configuration has no files")?;
        let mut written = Vec::new();
        for (name, value) in files {
            if !is_config_file(name) {
                return Err(format!("{name} is not a configuration file name"));
            }
            let text = value
                .as_str()
                .ok_or("a file in the configuration is not text")?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|_| format!("{name} is not base64"))?;
            if bytes.len() as u64 > MAX_CONFIG_FILE {
                return Err(format!("{name} is too large to be a configuration"));
            }
            written.push((name.clone(), bytes));
        }
        if written.is_empty() {
            return Err("the configuration has no files".into());
        }
        // all checked first: a bad file never leaves a half-imported configuration
        for (name, bytes) in &written {
            fs::write(dir.join(name), bytes).map_err(|e| format!("{name}: {e}"))?;
        }
        Ok(json!({ "written": written.iter().map(|(name, _)| name).collect::<Vec<_>>() }))
    }

    fn all(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for lab in fs::read_dir(&self.paths.labs)
            .into_iter()
            .flatten()
            .flatten()
        {
            for node in fs::read_dir(lab.path()).into_iter().flatten().flatten() {
                if fs::read_to_string(node.path().join("node.json"))
                    .is_ok_and(|t| t.contains("\"cisco\""))
                {
                    out.push((
                        lab.file_name().to_string_lossy().to_string(),
                        node.file_name().to_string_lossy().to_string(),
                    ));
                }
            }
        }
        out.sort();
        out
    }

    pub fn list(&self) -> Result<Value, String> {
        let nodes: Vec<Value> = self
            .all()
            .into_iter()
            .map(|(lab, node)| {
                let running = self.running(&lab, &node);
                let state = if running { "running" } else { "stopped" };
                let disk: u64 = fs::read_dir(self.dir(&lab, &node)).into_iter().flatten().flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum();
                let (cpu, memory) = if running {
                    usage_of(&lab, &node, &self.run_state(&lab, &node))
                } else {
                    forget_usage(&lab, &node);
                    (None, None)
                };
                json!({"lab": lab, "node": node, "state": state, "disk_bytes": disk, "disk_total_bytes": disk,
                    "cpu_pct": cpu, "mem_bytes": memory})
            })
            .collect();
        Ok(json!({"nodes": nodes}))
    }

    /// Removes what no lab keeps: every device not in `keep`.
    pub fn collect(&self, keep: &[(String, String)]) -> Result<Value, String> {
        let mut removed = Vec::new();
        for (lab, node) in self.all() {
            if !keep.iter().any(|(l, n)| *l == lab && *n == node) {
                self.delete(&lab, &node)?;
                removed.push(format!("{lab}/{node}"));
            }
        }
        Ok(json!({"removed": removed}))
    }
}

/// Starts a program on its own (a process group of its own, ordinary priority), so it keeps running when the agent restarts.
fn spawn_detached(
    program: &str,
    args: &[&str],
    dir: &Path,
    log: fs::File,
    env: &[(&str, &str)],
) -> Result<u32, String> {
    use std::os::unix::process::CommandExt;
    let mut command = crate::reserve::ordinary(std::process::Command::new(program));
    command
        .args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null());
    command
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log);
    for (k, v) in env {
        command.env(k, v);
    }
    // SAFETY: setsid is safe between fork and exec; nice 10 so a router never takes the processor from the agent or the host
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            libc::setpriority(libc::PRIO_PROCESS, 0, 10);
            Ok(())
        });
    }
    command
        .spawn()
        .map(|c| c.id())
        .map_err(|e| format!("{program} could not start: {e}"))
}

/// Writes one of the `/proc/self` map files with system calls only (it runs between fork and exec).
///
/// # Safety
/// Call only where async-signal-safe functions are allowed; it allocates nothing.
unsafe fn write_proc(path: &std::ffi::CStr, bytes: &[u8]) -> std::io::Result<()> {
    let fd = libc::open(path.as_ptr(), libc::O_WRONLY);
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let written = libc::write(fd, bytes.as_ptr().cast(), bytes.len());
    let error = std::io::Error::last_os_error();
    libc::close(fd);
    if written == bytes.len() as isize {
        Ok(())
    } else {
        Err(error)
    }
}

/// After a router has booted: tries the idle-pc candidates on it, keeps the one that uses the least processor, and stores it with the image.
fn find_idlepc(hv: u16, pid: u32, sha: &str, images: &Path) {
    std::thread::sleep(BOOT_WAIT);
    let Ok(texts) = hypervisor(
        hv,
        &format!("vm get_idle_pc_prop {VM} 0"),
        Duration::from_secs(60),
    ) else {
        return;
    };
    let mut measured = Vec::new();
    for pc in idlepc_candidates(&texts) {
        if hypervisor(hv, &format!("vm set_idle_pc_online {VM} 0 {pc}"), HV_LIMIT).is_err() {
            continue;
        }
        let Some(before) = cpu_ticks(pid) else { return };
        std::thread::sleep(SAMPLE);
        let Some(after) = cpu_ticks(pid) else { return };
        measured.push((pc, after.saturating_sub(before)));
    }
    if let Some(best) = best_candidate(&measured) {
        let _ = hypervisor(
            hv,
            &format!("vm set_idle_pc_online {VM} 0 {best}"),
            HV_LIMIT,
        );
        let _ = fs::write(images.join(format!("{sha}.idlepc")), format!("{best}\n"));
    }
}

/// [`Engine::stage_config`] for the configuration import (`devconfig`).
pub fn stage_config(lab: &str, node: &str, text: &str) -> Result<bool, String> {
    Engine {
        paths: Paths::from_env(),
    }
    .stage_config(lab, node, text)
}

/// Whether the Cisco device's process is running, for `devconfig` to choose between a live merge and a staged replacement.
pub fn is_running(lab: &str, node: &str) -> bool {
    Engine {
        paths: Paths::from_env(),
    }
    .running(lab, node)
}

/// The requests for Cisco devices. Returns None for a method that is not one of them.
pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if !method.starts_with("cisco_") {
        return None;
    }
    let method = method.to_string();
    let params = params.clone();
    let work = move || -> Result<Value, String> {
        let engine = Engine {
            paths: Paths::from_env(),
        };
        let text = |key: &str| {
            params
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{key} is missing"))
        };
        match method.as_str() {
            "cisco_iou_license" => write_licence(
                &crate::iourc_path(),
                text("text")?,
                &crate::hostname(),
            ),
            "cisco_apply" => {
                let spec: Spec =
                    serde_json::from_value(params.get("spec").cloned().unwrap_or(Value::Null))
                        .map_err(|e| format!("the spec is not valid: {e}"))?;
                engine.apply(&spec)
            }
            "cisco_power" => engine.power(text("lab")?, text("node")?, text("action")?),
            "cisco_wipe" => engine.wipe(text("lab")?, text("node")?),
            "cisco_config_export" => engine.config_export(text("lab")?, text("node")?),
            "cisco_config_import" => engine.config_import(
                text("lab")?,
                text("node")?,
                params.get("files").ok_or("files is missing")?,
            ),
            "cisco_delete" => engine.delete(text("lab")?, text("node")?),
            "cisco_list" => engine.list(),
            "cisco_gc" => {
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

// ---- the console bridge: `nervi-agent console-bridge --unix PATH (--tcp HOST:PORT | -- COMMAND...)` ----

/// Runs until it is killed: listens on a unix socket and passes each client's bytes to the device's console, either a telnet port of Dynamips
/// (the telnet commands taken out of what comes back) or a terminal the device itself runs on (IOU).
pub async fn console_bridge(args: &[String]) -> i32 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let pick = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let Some(unix) = pick("--unix") else {
        eprintln!("console-bridge needs --unix <path>");
        return 2;
    };
    let _ = fs::remove_file(&unix);
    let listener = match tokio::net::UnixListener::bind(&unix) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("console-bridge: could not listen on {unix}: {e}");
            return 1;
        }
    };
    let _ = fs::set_permissions(&unix, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    let log = pick("--log").and_then(|path| {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()
    });
    if let Some(tcp) = pick("--tcp") {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                continue;
            };
            let tcp = tcp.clone();
            tokio::spawn(async move {
                let Ok(router) = tokio::net::TcpStream::connect(&tcp).await else {
                    return;
                };
                let (mut router_read, mut router_write) = router.into_split();
                let (mut client_read, mut client_write) = client.split();
                let to_client = async {
                    let (mut filter, mut buf) = (TelnetFilter::default(), [0u8; 4096]);
                    loop {
                        match router_read.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let clean = filter.feed(&buf[..n]);
                                if !clean.is_empty()
                                    && client_write.write_all(&clean).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                };
                let to_router = async {
                    let mut buf = [0u8; 4096];
                    loop {
                        match client_read.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                // a byte 255 in what is typed is sent doubled, as telnet wants
                                let mut out = Vec::with_capacity(n);
                                for &b in &buf[..n] {
                                    out.push(b);
                                    if b == 255 {
                                        out.push(255);
                                    }
                                }
                                if router_write.write_all(&out).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                };
                tokio::select! { _ = to_client => {}, _ = to_router => {} }
            });
        }
    }
    // the device on a terminal of its own, which stays when no one is connected
    let Some(split) = args.iter().position(|a| a == "--") else {
        eprintln!("console-bridge needs --tcp <host:port> or -- <command>");
        return 2;
    };
    let command = &args[split + 1..];
    let Some((program, rest)) = command.split_first() else {
        return 2;
    };
    let (master, slave) = match crate::console::open_pty() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("console-bridge: no terminal: {e}");
            return 1;
        }
    };
    let stdio = |fd: &std::os::fd::OwnedFd| fd.try_clone().map(std::process::Stdio::from);
    let mut child = tokio::process::Command::new(program);
    child
        .args(rest)
        .stdin(stdio(&slave).unwrap())
        .stdout(stdio(&slave).unwrap())
        .stderr(stdio(&slave).unwrap());
    let host = pick("--host");
    let hosts = pick("--hosts");
    // made before the fork: nothing may allocate between fork and exec
    // SAFETY: both only return numbers
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let root = uid == 0;
    let (uid_map, gid_map) = (format!("{uid} {uid} 1"), format!("{gid} {gid} 1"));
    // SAFETY: only setsid, ioctl, unshare, sethostname, mount, open, write and close between fork and exec (async-signal-safe)
    unsafe {
        child.pre_exec(move || {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY, 0);
            if let (Some(host), Some(hosts)) = (&host, &hosts) {
                let host = std::ffi::CString::new(host.as_str())
                    .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
                let hosts = std::ffi::CString::new(hosts.as_str())
                    .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
                // an ordinary account may make these namespaces only inside a user namespace of its own, where it keeps its ids
                let own_ids = (!root).then(|| (libc::geteuid(), libc::getegid()));
                let flags = libc::CLONE_NEWUTS | libc::CLONE_NEWNS | if own_ids.is_some() { libc::CLONE_NEWUSER } else { 0 };
                if libc::unshare(flags) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if own_ids.is_some() {
                    write_proc(c"/proc/self/setgroups", b"deny")?;
                    write_proc(c"/proc/self/uid_map", uid_map.as_bytes())?;
                    write_proc(c"/proc/self/gid_map", gid_map.as_bytes())?;
                }
                if libc::sethostname(host.as_ptr(), host.as_bytes().len()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // the bind mount must stay in this name space, not spread to the computer
                let _ = libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                );
                if libc::mount(
                    hosts.as_ptr(),
                    c"/etc/hosts".as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = match child.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("console-bridge: {program} could not start: {e}");
            return 1;
        }
    };
    drop(slave);
    let master: std::sync::Arc<std::fs::File> = std::sync::Arc::new(std::fs::File::from(master));
    let clients: std::sync::Arc<
        tokio::sync::Mutex<Vec<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>,
    > = Default::default();
    // what the device prints goes to every connected client
    let rt = tokio::runtime::Handle::current();
    let (reader, fan) = (
        std::sync::Arc::clone(&master),
        std::sync::Arc::clone(&clients),
    );
    let _log_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = [0u8; 4096];
        let mut file: &std::fs::File = &reader;
        let mut log = log;
        while let Ok(n) = file.read(&mut buf) {
            if n == 0 {
                break;
            }
            let data = buf[..n].to_vec();
            if let Some(out) = log.as_mut() {
                let _ = out.write_all(&data);
                let _ = out.flush();
            }
            let fan = fan.clone();
            rt.block_on(async move { fan.lock().await.retain(|c| c.send(data.clone()).is_ok()) });
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                continue;
            };
            let (mut read, mut write) = client.into_split();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            clients.lock().await.push(tx);
            tokio::spawn(async move {
                while let Some(data) = rx.recv().await {
                    if write.write_all(&data).await.is_err() {
                        break;
                    }
                }
            });
            let writer = std::sync::Arc::clone(&master);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = read.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    use std::io::Write as _;
                    let mut file: &std::fs::File = &writer;
                    if file.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    // the bridge ends with the device; a short grace lets the reader take its last words (the thread is detached on purpose: a
    // blocking read on a closed terminal would otherwise hold the process open)
    let _ = child.wait().await;
    std::thread::sleep(Duration::from_millis(250));
    0
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_iou_licence_is_written_private_and_says_whether_the_name_matches() {
        let dir = std::env::temp_dir().join(format!("nervi-iourc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iourc");
        let text = "[license]\nlabhost = ABC123;\n";

        let answer = write_licence(&path, text, "labhost").unwrap();
        assert_eq!(answer["name"], "labhost");
        assert_eq!(answer["matches"], true);
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let mismatch = write_licence(&path, "[license]\nother = K;\n", "labhost").unwrap();
        assert_eq!(mismatch["matches"], false);
        assert!(write_licence(&path, "no licence here", "labhost").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
    use super::*;

    fn router() -> Profile {
        Profile {
            platform: "3600".into(),
            chassis: "3640".into(),
            ram: 192,
            nvram: 256,
            slots: BTreeMap::from([
                ("0".to_string(), "NM-4E".to_string()),
                ("1".to_string(), "NM-4T".to_string()),
            ]),
            ..Default::default()
        }
    }

    #[test]
    fn a_routers_ports_are_named_by_slot_and_card_in_wiring_order() {
        let list = ports("dynamips", &router()).unwrap();
        let names: Vec<&str> = list.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            ["Et0/0", "Et0/1", "Et0/2", "Et0/3", "Se1/0", "Se1/1", "Se1/2", "Se1/3"]
        );
        let built_in = Profile {
            platform: "3725".into(),
            ..Default::default()
        };
        assert_eq!(
            ports("dynamips", &built_in)
                .unwrap()
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["Fa0/0", "Fa0/1"]
        );
        let seven = Profile {
            platform: "7200".into(),
            slots: BTreeMap::from([("1".to_string(), "PA-GE".to_string())]),
            ..Default::default()
        };
        assert_eq!(
            ports("dynamips", &seven)
                .unwrap()
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["Fa0/0", "Gi1/0"]
        );
    }

    #[test]
    fn a_card_or_slot_nobody_knows_is_refused_with_the_reason() {
        let mut p = router();
        p.slots.insert("9".into(), "NM-4E".into());
        assert!(ports("dynamips", &p).unwrap_err().contains("slot 9"));
        let mut p = router();
        p.slots.insert("2".into(), "NM-MAGIC".into());
        assert!(ports("dynamips", &p).unwrap_err().contains("NM-MAGIC"));
        let none = Profile {
            platform: "3600".into(),
            ..Default::default()
        };
        assert!(ports("dynamips", &none)
            .unwrap_err()
            .contains("no network card"));
        assert!(ports(
            "dynamips",
            &Profile {
                platform: "9999".into(),
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn iou_ports_are_ethernet_adapters_then_serial_adapters_of_four_ports() {
        let p = Profile {
            ethernet_adapters: 2,
            serial_adapters: 1,
            ..Default::default()
        };
        let list = ports("iou", &p).unwrap();
        assert_eq!(list.len(), 12);
        assert_eq!(
            (
                list[0].name.as_str(),
                list[7].name.as_str(),
                list[8].name.as_str()
            ),
            ("Ethernet0/0", "Ethernet1/3", "Serial2/0")
        );
        assert_eq!((list[8].slot, list[8].port), (2, 0));
    }

    #[test]
    fn a_configuration_typed_in_while_the_router_was_off_is_loaded_by_the_start() {
        let dir = std::env::temp_dir().join(format!("nervi-pending-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let build = |dir: &Path| {
            let list = ports("dynamips", &router()).unwrap();
            let devs: Vec<String> = (0..list.len()).map(|n| format!("nvtabcdefp{n}")).collect();
            hypervisor_commands(
                &router(),
                Path::new("/images/x.ios"),
                &list,
                &devs,
                "ca:01:02:03:04:00",
                5000,
                None,
                dir,
            )
            .unwrap()
        };
        assert!(!build(&dir).iter().any(|c| c.contains("set_config")));
        std::fs::write(dir.join(PENDING_CONFIG), "hostname R1\n").unwrap();
        let cmds = build(&dir);
        let at = cmds
            .iter()
            .position(|c| c.starts_with("vm set_config r0 "))
            .unwrap();
        assert!(cmds[at].ends_with("pending-config.txt"));
        assert_eq!(cmds.last().unwrap(), "vm start r0");
        assert!(at < cmds.len() - 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_hypervisor_builds_the_router_then_binds_every_port_to_its_tap_and_starts_it() {
        let list = ports("dynamips", &router()).unwrap();
        let devs: Vec<String> = (0..list.len()).map(|n| format!("nvtabcdefp{n}")).collect();
        let cmds = hypervisor_commands(
            &router(),
            Path::new("/images/x.ios"),
            &list,
            &devs,
            "ca:01:02:03:04:00",
            5000,
            Some("0x60630a2c"),
            Path::new("/labs/l/n"),
        )
        .unwrap();
        assert_eq!(cmds[1], "vm create r0 0 c3600");
        assert!(cmds.contains(&"c3600 set_chassis r0 3640".to_string()));
        assert!(cmds.contains(&"vm set_ios r0 /images/x.ios".to_string()));
        assert!(cmds.contains(&"vm set_idle_pc r0 0x60630a2c".to_string()));
        assert!(cmds.contains(&"c3600 set_mac_addr r0 ca:01:02:03:04:00".to_string()));
        assert!(cmds.contains(&"vm slot_add_binding r0 1 0 NM-4T".to_string()));
        assert!(cmds.contains(&"nio create_tap nio_nvtabcdefp4 nvtabcdefp4".to_string()));
        assert!(cmds.contains(&"vm slot_add_nio_binding r0 1 0 nio_nvtabcdefp4".to_string()));
        // Dynamips enables the bindings itself at start; an explicit enable before start fails on the I/O and serial cards
        assert!(!cmds.iter().any(|c| c.contains("slot_enable_nio")));
        assert_eq!(cmds.last().unwrap(), "vm start r0");
        // the cards are in place before any port is bound, and the router starts last
        let card = cmds
            .iter()
            .position(|c| c.starts_with("vm slot_add_binding"))
            .unwrap();
        let nio = cmds
            .iter()
            .position(|c| c.starts_with("nio create_tap"))
            .unwrap();
        assert!(card < nio);
        // a 7200 names its NPE; a bad idle-pc or MAC never reaches the hypervisor
        let seven = Profile {
            platform: "7200".into(),
            ..Default::default()
        };
        let l7 = ports("dynamips", &seven).unwrap();
        let c7 = hypervisor_commands(
            &seven,
            Path::new("/i"),
            &l7,
            &["d0".to_string()],
            "ca:01:02:03:04:00",
            5001,
            Some("nonsense"),
            Path::new("/d"),
        )
        .unwrap();
        assert!(c7.contains(&"c7200 set_npe r0 npe-400".to_string()));
        assert!(!c7.iter().any(|c| c.contains("set_idle_pc")));
        assert!(hypervisor_commands(
            &seven,
            Path::new("/i"),
            &l7,
            &["d0".to_string()],
            "oops",
            5001,
            None,
            Path::new("/d")
        )
        .is_err());
    }

    #[test]
    fn a_hypervisors_answer_is_read_line_by_line_and_an_error_code_is_an_error() {
        let ok = vec!["100-first".to_string(), "100 OK".to_string()];
        assert_eq!(parse_reply(&ok).unwrap(), ["first", "OK"]);
        let bad = vec![
            "206-unable to create the VM".to_string(),
            "206 done".to_string(),
        ];
        assert!(parse_reply(&bad).unwrap_err().contains("unable to create"));
    }

    #[test]
    fn idle_pc_candidates_are_taken_from_the_answer_once_each_and_the_quietest_wins() {
        let texts = vec![
            "Potential idling PC:".to_string(),
            "0x60630a2c [4]".to_string(),
            "0x60630a2c [4]".to_string(),
            "0x6063b114 [11]".to_string(),
            "0xzz [1]".to_string(),
        ];
        assert_eq!(idlepc_candidates(&texts), ["0x60630a2c", "0x6063b114"]);
        assert_eq!(
            best_candidate(&[("0xa".into(), 40), ("0xb".into(), 3), ("0xc".into(), 9)]).as_deref(),
            Some("0xb")
        );
        assert_eq!(best_candidate(&[]), None);
    }

    #[test]
    fn iou_is_started_with_its_adapters_memory_and_id_and_every_port_is_joined_to_its_tap() {
        let p = Profile {
            ethernet_adapters: 2,
            serial_adapters: 1,
            nvram: 128,
            ram: 256,
            ..Default::default()
        };
        assert_eq!(
            iou_args(&p, 7),
            ["-e", "2", "-s", "1", "-n", "128", "-m", "256", "7"]
        );
        let list = ports("iou", &p).unwrap();
        let devs: Vec<String> = (0..list.len()).map(|n| format!("tap{n}")).collect();
        let ini = iouyap_ini(7, &list, &devs);
        assert!(
            ini.contains("[519:0/0]\ntap_dev = tap0\n")
                && ini.contains("[519:2/3]\ntap_dev = tap11\n")
        );
        assert!(netmap(7, &list).starts_with("519:0/0 7:0/0\n"));
    }

    #[test]
    fn the_licence_name_is_the_first_entry_under_license_and_nothing_odd_is_taken() {
        assert_eq!(
            licence_name("[license]\nmyhost = 0123456789abcdef;\n").as_deref(),
            Some("myhost")
        );
        assert_eq!(
            licence_name("[other]\nx = 1\n[License]\nlab-1.example = 00ff;\n").as_deref(),
            Some("lab-1.example")
        );
        assert_eq!(licence_name("[license]\nbad name = 1;\n"), None);
        assert_eq!(licence_name("nothing"), None);
    }

    #[test]
    fn the_telnet_commands_of_a_console_are_taken_out_and_the_text_stays() {
        let mut f = TelnetFilter::default();
        // IAC WILL ECHO, text, IAC DO 3, IAC SB ... IAC SE, text with an escaped 255
        let out = f.feed(&[
            255, 251, 1, b'h', b'i', 255, 253, 3, 255, 250, 24, 1, 255, 240, b'!', 255, 255,
        ]);
        assert_eq!(out, [b'h', b'i', b'!', 255]);
        // a command split between two reads
        let mut g = TelnetFilter::default();
        let (a, b) = (g.feed(&[b'a', 255]), g.feed(&[251, 1, b'b']));
        assert_eq!((a, b), (vec![b'a'], vec![b'b']));
    }

    #[test]
    fn a_device_is_checked_before_anything_is_made() {
        let spec = |name: &str, image: &str, idlepc: &str| Spec {
            lab: "lab".into(),
            node: name.into(),
            runtime: "dynamips".into(),
            image: image.into(),
            profile: Profile {
                idlepc: idlepc.into(),
                ..router()
            },
        };
        let sha = "a".repeat(64);
        assert!(check_spec(&spec("r1", &sha, "")).is_ok());
        assert!(check_spec(&spec("r1", "short", "")).is_err());
        assert!(check_spec(&spec("r1", &sha, "60630a2c")).is_err());
        assert!(check_spec(&spec("../r1", &sha, "")).is_err());
    }

    #[test]
    fn the_hypervisor_client_reads_a_many_line_answer_and_a_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                // the real format: intermediate lines "101 text", the last "100-text"
                let reply = if line.starts_with("good") {
                    "101 one\r\n101- two\r\n"
                } else {
                    "206 no way\r\n"
                };
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });
        assert_eq!(
            hypervisor(port, "good", Duration::from_secs(2)).unwrap(),
            ["one", "two"]
        );
        assert!(hypervisor(port, "bad", Duration::from_secs(2))
            .unwrap_err()
            .contains("no way"));
    }

    #[test]
    fn a_reply_ends_at_the_line_with_a_dash_not_at_the_socket_timeout() {
        use std::io::{BufRead, BufReader, Write};
        // Dynamips ends a reply with "100-OK" (a dash); lines before it use a space. The old reader waited for the
        // space, so every command took the whole read timeout: a lab start timed out although Dynamips was fine.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            stream.write_all(b"101 0: nio_x\r\n100-OK\r\n").unwrap();
        });
        let started = Instant::now();
        let texts = hypervisor(port, "vm slot_nio_bindings r0 1", Duration::from_secs(5)).unwrap();
        assert_eq!(texts, ["0: nio_x", "OK"]);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the reply returns at once, not at the timeout"
        );
    }

    #[test]
    fn a_running_processes_tree_gives_its_memory_and_a_cpu_percentage() {
        let me = std::process::id();
        let run = json!({"pid": me});
        let (first, memory) = usage_of("l", "n", &run);
        assert!(first.is_none(), "the first reading has no difference yet");
        assert!(memory.unwrap() > 0, "the process has resident memory");
        std::thread::sleep(Duration::from_millis(220));
        let (second, again) = usage_of("l", "n", &run);
        assert!(second.is_some(), "the second reading is a percentage");
        assert!(second.unwrap() >= 0.0);
        assert!(again.unwrap() > 0);
        forget_usage("l", "n");
    }

    #[test]
    fn the_cpu_time_of_a_process_is_read_from_its_stat_line() {
        assert!(cpu_ticks(std::process::id()).is_some());
        assert!(cpu_ticks(4_000_000).is_none());
    }

    #[test]
    fn only_a_devices_own_configuration_files_are_exported_or_imported() {
        for name in [
            "startup-config",
            "private-config",
            "nvram",
            "c3725_nvram",
            "router.cfg",
            "r1_rommon_vars",
        ] {
            assert!(is_config_file(name), "{name} is configuration");
        }
        for name in [
            "node.json",
            "run.json",
            "../startup-config",
            "run/startup-config",
            "console.log",
            "",
            "c3725.image",
        ] {
            assert!(!is_config_file(name), "{name} is not");
        }
    }
}
