//! Erase everything this agent made on the computer (the owner, 2026-11-24: "forcefully remove the node … send a signal to the agent to
//! remove itself"). It runs when the hub says "revoked, delete data": the lab VMs and containers are stopped and deleted, the processes
//! the account left behind are ended, the lab network devices and the `inet nervi` table go, and the labs, images and LXC folders are
//! removed. Every command has a time limit, so one stuck container monitor (I-237) cannot stop the rest. The account and the service file
//! need root: `nervi-agent uninstall --delete-data` (or script/nervi_wipe_node.sh) finishes the job.

use crate::workloads::run_program;
use std::path::{Path, PathBuf};
use std::time::Duration;

const STEP: Duration = Duration::from_secs(30);

/// Erases everything and says, line by line, what it did.
pub fn everything() -> Vec<String> {
    let mut done = Vec::new();

    // 1. lab VMs (system libvirt, named nervi-<lab>-<node>)
    let libvirt = |args: &[&str]| crate::vmbroker::virsh(&crate::workloads::SystemRunner, args);
    if let Ok(list) = libvirt(&["list", "--all", "--name"]) {
        for vm in ours(&list) {
            let _ = libvirt(&["destroy", vm]);
            let gone = libvirt(&["undefine", vm, "--nvram", "--managed-save", "--snapshots-metadata"])
                .or_else(|_| libvirt(&["undefine", vm]))
                .is_ok();
            done.push(format!("VM {vm} {}", if gone { "removed" } else { "could not be removed" }));
        }
    }

    // 2. containers: a clean stop first; whatever is stuck is ended below
    let lxc_dir = crate::lxc::dir();
    let dir = lxc_dir.to_string_lossy().to_string();
    let containers: Vec<String> = run_program("lxc-ls", &["-P", &dir, "-1"], STEP)
        .map(|list| ours(&list).into_iter().map(str::to_string).collect())
        .unwrap_or_default();
    for ct in &containers {
        let _ = run_program("lxc-stop", &["-P", &dir, "-n", ct, "-k"], Duration::from_secs(15));
    }

    // 3. every process left by this account or running under its subordinate ids (monitors, dnsmasq, consoles, container inits)
    let ended = end_processes();
    if ended > 0 {
        done.push(format!("{ended} leftover processes ended"));
    }
    for ct in &containers {
        let gone = run_program("lxc-destroy", &["-P", &dir, "-n", ct, "-f"], STEP).is_ok();
        done.push(format!("container {ct} {}", if gone { "removed" } else { "left for its folder to be removed" }));
    }

    // 4. network devices and the firewall table
    if let Ok(text) = run_program("ip", &["-o", "link", "show"], STEP) {
        for link in lab_links(&text) {
            if run_program("ip", &["link", "delete", &link], STEP).is_ok() {
                done.push(format!("network device {link} removed"));
            }
        }
    }
    if run_program("nft", &["delete", "table", "inet", "nervi"], STEP).is_ok() {
        done.push("firewall table inet nervi removed".into());
    }

    // 5. the folders: labs, images, run state, the data root and the LXC folder
    let paths = crate::vm::Paths::from_env();
    for folder in [paths.labs, paths.images, paths.run, crate::data_root(), lxc_dir] {
        if safe_to_remove(&folder) && folder.exists() {
            // containers' files are theirs, not the agent's: what a plain removal may not touch goes from the namespace
            let base = crate::ct::own_id_base();
            match crate::userns::remove_tree(&crate::workloads::SystemRunner, base, &folder).map_err(std::io::Error::other) {
                Ok(()) => done.push(format!("{} removed", folder.display())),
                Err(e) => done.push(format!("{} not fully removed: {e}", folder.display())),
            }
        }
    }
    done
}

/// The names in a listing that are Nervi's (`nervi-…`).
pub fn ours(list: &str) -> Vec<&str> {
    list.lines().map(str::trim).filter(|n| n.starts_with("nervi-")).collect()
}

/// The lab's network devices in `ip -o link show` output: `nv…` (ports, bridges) and `nervi-…` (management bridges).
pub fn lab_links(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.split(": ").nth(1))
        .map(|name| name.split('@').next().unwrap_or(name).to_string())
        .filter(|name| is_lab_link(name))
        .collect()
}

/// The shapes net.rs and vm.rs give their devices: `nvparked`, a port `nvt` + 6 + `p<n>`, a cable `nv` + 4 + `l<n>`, a cloud `nv` + 4 + `c`,
/// and the management bridges `nervi-…`. Nothing else, so another program's `nv…` device is left alone.
pub fn is_lab_link(name: &str) -> bool {
    let tag = |s: &str| s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let number = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    if name == crate::vm::PARKED_BRIDGE || name.starts_with("nervi-") {
        return true;
    }
    let Some(rest) = name.strip_prefix("nv") else { return false };
    if let Some(port) = rest.strip_prefix('t').filter(|r| r.len() > 7) {
        if tag(&port[..6]) && port[6..].starts_with('p') && number(&port[7..]) {
            return true;
        }
    }
    if rest.len() >= 5 && tag(&rest[..4]) {
        let tail = &rest[4..];
        return tail == "c" || tail.strip_prefix('l').is_some_and(number);
    }
    false
}

/// Never a root folder or the home folder itself: only a path at least two levels down.
pub fn safe_to_remove(path: &Path) -> bool {
    let home = std::env::var("HOME").map(PathBuf::from).ok();
    path.is_absolute() && path.components().count() > 2 && home.as_deref() != Some(path)
}

/// Ends (SIGKILL) every process of this account and of its subordinate id ranges, except this one.
fn end_processes() -> usize {
    let me = std::process::id();
    let uid = unsafe { libc::geteuid() };
    let ranges = subordinate_ranges(uid);
    let mut ended = 0;
    for _ in 0..3 {
        let Ok(entries) = std::fs::read_dir("/proc") else { break };
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|p| p.parse::<u32>().ok()) else { continue };
            if pid == me || pid <= 1 {
                continue;
            }
            let Some(owner) = std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s| status_uid(&s)) else { continue };
            if owner == uid || ranges.iter().any(|(start, count)| owner >= *start && owner < start + count) {
                // SAFETY: kill only sends a signal to the pid given
                if unsafe { libc::kill(pid as i32, libc::SIGKILL) } == 0 {
                    ended += 1;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    ended
}

/// The real uid on the `Uid:` line of /proc/<pid>/status.
pub fn status_uid(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next()).and_then(|u| u.parse().ok())
}

fn subordinate_ranges(uid: u32) -> Vec<(u32, u32)> {
    if uid == 0 {
        return Vec::new(); // a root install's containers are not told apart by uid; lxc-stop handled them
    }
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let Some(name) = crate::lxc::user_name(uid, &passwd) else { return Vec::new() };
    let text = std::fs::read_to_string("/etc/subuid").unwrap_or_default();
    crate::lxc::subid_ranges(&text, &name)
        .iter()
        .filter_map(|r| {
            let (a, b) = r.split_once('-')?;
            let (a, b): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
            Some((a, b - a + 1))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_only_nervis_machines_and_links() {
        assert_eq!(ours("nervi-l1-n2\nother\n nervi-pg1-c1 \n"), vec!["nervi-l1-n2", "nervi-pg1-c1"]);
        let links = "1: lo: <LOOPBACK>\n7: nvtrg70u5p0@if6: <BROADCAST>\n8: nervi-l137-mgmt: <UP>\n9: nvidia0: x\n10: eno1: <UP>\n11: nvparked: <UP>\n12: nvtftdc: <UP>\n13: nvab12l3: <UP>\n";
        assert_eq!(lab_links(links), vec!["nvtrg70u5p0", "nervi-l137-mgmt", "nvparked", "nvtftdc", "nvab12l3"]);
    }

    #[test]
    fn never_removes_a_root_or_the_home_folder() {
        assert!(!safe_to_remove(Path::new("/")));
        assert!(!safe_to_remove(Path::new("/home")));
        assert!(safe_to_remove(Path::new("/home/nervi-agent/nervi")));
        assert!(!safe_to_remove(Path::new("relative/path/x")));
        assert_eq!(status_uid("Name:\tx\nUid:\t997\t997\t997\t997\n"), Some(997));
    }
}
