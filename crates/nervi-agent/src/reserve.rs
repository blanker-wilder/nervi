//! The agent comes first on its own computer. A lab can fill a machine's memory and every core, and the agent, which keeps the computer
//! connected and does what the site asks, must neither be killed nor starved. Three things, all done by the agent itself when it starts
//! (and again before a machine is switched on), none of them kept after a reboot, and none touching the computer's own files:
//!
//! 1. **Never killed.** `oom_score_adj` -1000 (the kernel's out-of-memory killer skips it) and the highest CPU priority (nice -20) on every
//!    thread. What the agent starts (`virsh`, `lxc-start`, `tar`, a console's shell) is put back to the ordinary values first
//!    (`ordinary`): otherwise the machines would inherit "never killed" and the kernel could no longer free memory from them.
//! 2. **A reserve of memory.** The machines run by libvirt (`machine.slice`) are limited together to the computer's memory minus the
//!    reserve (1 GB; 512 MB on a small computer): they are slowed at that point (`MemoryHigh`) and, as a last stop, one of them is killed at
//!    reserve/2 below it (`MemoryMax`), and never the host or the agent.
//! 3. **A reserve of one core.** On a computer with four or more cores the machines may not use core 0 (`AllowedCPUs`), so the host and
//!    the agent always have a core nobody else wants. A smaller computer cannot spare one and keeps all of them.
//!
//! Containers (LXC) are not in `machine.slice`: each has its own memory and CPU limit already, and the site refuses a lab that would leave
//! less than the reserve free. `NERVI_RESERVE=off` switches 2 and 3 off; `NERVI_RESERVE_MB=<n>` sets the memory reserve.

use std::os::unix::process::CommandExt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
/// How often the limits on the machines are set again (the slice may have been dropped by systemd while it was empty).
const AGAIN: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub memory_high: u64,
    pub memory_max: u64,
    /// `AllowedCPUs` for the machines, e.g. `1-23`, or None when there is no core to spare.
    pub cpus: Option<String>,
}

/// What to give the machines on a computer with `total` bytes of memory and `cores` cores, leaving `reserve` bytes for everyone else.
pub fn plan(total: u64, cores: usize, reserve: u64) -> Option<Plan> {
    // a computer too small to give anything up (the machines would have nothing) is left alone
    if reserve == 0 || total < reserve * 3 {
        return None;
    }
    Some(Plan {
        memory_high: total - reserve,
        memory_max: total - reserve / 2,
        cpus: (cores >= 4).then(|| format!("1-{}", cores - 1)),
    })
}

/// The reserve for a computer with `total` bytes: 1 GB, or 512 MB under 4 GB; `NERVI_RESERVE_MB` wins. 0 means "off".
pub fn reserve_for(total: u64, setting: Option<&str>, off: bool) -> u64 {
    if off {
        return 0;
    }
    match setting.and_then(|s| s.trim().parse::<u64>().ok()) {
        Some(mb) => mb.min(65_536) * MIB,
        None if total < 4 * GIB => 512 * MIB,
        None => GIB,
    }
}

/// The unit the agent runs in, from `/proc/self/cgroup` (`0::/system.slice/nervi-agent.service`).
pub fn own_unit(cgroup: &str) -> Option<String> {
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::"))?;
    let unit = path.rsplit('/').find(|part| part.ends_with(".service"))?;
    let ok = unit.len() < 100
        && unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c));
    ok.then(|| unit.to_string())
}

/// Called once when the agent starts: never killed, first in line for the CPU, and the machines limited.
pub fn start() {
    protect_self();
    std::thread::spawn(|| {
        protect_unit();
        limit_guests();
    });
}

/// The kernel's OOM killer skips this process, and its threads are the first in line for the CPU. Best effort: without root nothing changes.
fn protect_self() {
    let _ = std::fs::write("/proc/self/oom_score_adj", "-1000");
    // nice is per thread on Linux; a thread made later inherits it from the one that makes it
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        for task in tasks.flatten() {
            if let Some(tid) = task
                .file_name()
                .to_str()
                .and_then(|t| t.parse::<libc::id_t>().ok())
            {
                // SAFETY: setpriority takes plain numbers
                unsafe { libc::setpriority(libc::PRIO_PROCESS, tid, -20) };
            }
        }
    }
}

/// Under systemd, the agent's own unit gets the largest CPU share and keeps its memory in RAM (until the next boot).
fn protect_unit() {
    if !systemd_cgroups() {
        return;
    }
    let Some(unit) = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|c| own_unit(&c))
    else {
        return;
    };
    let _ = crate::workloads::run_program(
        "systemctl",
        &[
            "set-property",
            "--runtime",
            &unit,
            "CPUWeight=10000",
            "MemoryLow=512M",
            "OOMScoreAdjust=-1000",
        ],
        Duration::from_secs(20),
    );
}

fn systemd_cgroups() -> bool {
    std::path::Path::new("/run/systemd/system").exists()
        && std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
}

static LAST: Mutex<Option<Instant>> = Mutex::new(None);

/// Limits the machines libvirt runs (see the module note). Cheap to call before every power-on: it only acts once a minute.
pub fn limit_guests() {
    {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < AGAIN) {
            return;
        }
        *last = Some(Instant::now());
    }
    if !systemd_cgroups() {
        return;
    }
    let off = std::env::var("NERVI_RESERVE").is_ok_and(|v| v.eq_ignore_ascii_case("off"));
    let total = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| crate::sysinfo::parse_meminfo(&t))
        .map_or(0, |(total, _)| total);
    let setting = std::env::var("NERVI_RESERVE_MB").ok();
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let Some(plan) = plan(total, cores, reserve_for(total, setting.as_deref(), off)) else {
        return;
    };
    let mut args = vec![
        "set-property".to_string(),
        "--runtime".into(),
        "machine.slice".into(),
        format!("MemoryHigh={}", plan.memory_high),
        format!("MemoryMax={}", plan.memory_max),
    ];
    if let Some(cpus) = &plan.cpus {
        args.push(format!("AllowedCPUs={cpus}"));
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(why) = crate::workloads::run_program("systemctl", &args, Duration::from_secs(20)) {
        eprintln!("nervi-agent: could not set the reserve for the machines: {why}");
    }
}

/// Puts what a program the agent starts back to ordinary: the agent is never killed and has the first call on the CPU, and a machine, a shell
/// or a download that inherited that would be neither killable nor fair.
fn reset_child() {
    // only calls that are safe between fork and exec
    unsafe {
        let fd = libc::open(c"/proc/self/oom_score_adj".as_ptr(), libc::O_WRONLY);
        if fd >= 0 {
            libc::write(fd, b"0".as_ptr().cast(), 1);
            libc::close(fd);
        }
        libc::setpriority(libc::PRIO_PROCESS, 0, 0);
    }
}

/// `command`, set to start as an ordinary process (see `reset_child`).
pub fn ordinary(mut command: std::process::Command) -> std::process::Command {
    // SAFETY: reset_child only makes system calls that are safe in a forked child
    unsafe {
        command.pre_exec(|| {
            reset_child();
            Ok(())
        })
    };
    command
}

/// The same for a command run with tokio.
pub fn ordinary_tokio(mut command: tokio::process::Command) -> tokio::process::Command {
    // SAFETY: as above
    unsafe {
        command.pre_exec(|| {
            reset_child();
            Ok(())
        })
    };
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_machines_get_the_memory_less_the_reserve_and_every_core_but_the_first() {
        let p = plan(64 * GIB, 24, GIB).unwrap();
        assert_eq!(p.memory_high, 63 * GIB);
        assert_eq!(p.memory_max, 64 * GIB - 512 * MIB);
        assert_eq!(p.cpus.as_deref(), Some("1-23"));
    }

    #[test]
    fn a_small_computer_keeps_all_its_cores_and_a_tiny_one_is_left_alone() {
        assert_eq!(plan(16 * GIB, 2, GIB).unwrap().cpus, None);
        assert_eq!(plan(16 * GIB, 3, GIB).unwrap().cpus, None);
        assert_eq!(plan(16 * GIB, 4, GIB).unwrap().cpus.as_deref(), Some("1-3"));
        assert_eq!(plan(2 * GIB, 8, GIB), None);
        assert_eq!(plan(8 * GIB, 8, 0), None);
    }

    #[test]
    fn the_reserve_is_one_gigabyte_unless_the_computer_is_small_or_the_owner_says_otherwise() {
        assert_eq!(reserve_for(64 * GIB, None, false), GIB);
        assert_eq!(reserve_for(3 * GIB, None, false), 512 * MIB);
        assert_eq!(reserve_for(64 * GIB, Some("2048"), false), 2 * GIB);
        assert_eq!(reserve_for(64 * GIB, Some("lots"), false), GIB);
        assert_eq!(reserve_for(64 * GIB, Some("2048"), true), 0);
        assert_eq!(reserve_for(64 * GIB, Some("99999999"), false), 65_536 * MIB);
    }

    #[test]
    fn the_agents_own_unit_is_read_from_its_cgroup_and_nothing_odd_is_taken() {
        assert_eq!(
            own_unit("0::/system.slice/nervi-agent.service\n").as_deref(),
            Some("nervi-agent.service")
        );
        assert_eq!(
            own_unit("0::/user.slice/user-0.slice/session-3.scope\n"),
            None
        );
        assert_eq!(own_unit("0::/system.slice/we ird.service\n"), None);
        assert_eq!(own_unit("12:cpu:/x\n"), None);
    }

    #[test]
    fn a_program_started_by_the_agent_is_ordinary_again() {
        // this test process stands for the agent: make it "never killed", start a program, and read what the program has
        let before = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap();
        if std::fs::write("/proc/self/oom_score_adj", "-500").is_err() {
            return; // not allowed to lower it without root: the part under test cannot be seen
        }
        let out = ordinary(std::process::Command::new("cat"))
            .arg("/proc/self/oom_score_adj")
            .output()
            .unwrap();
        let _ = std::fs::write("/proc/self/oom_score_adj", before.trim());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0");
    }
}
