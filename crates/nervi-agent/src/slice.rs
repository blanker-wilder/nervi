//! One CPU slice per person on a computer, and one child slice per lab (the owner, 2026-11-24: a 1-vCPU budget must carry any number of
//! devices, and an idle device lends its share). Every machine of a lab — containers and QEMU guests alike — runs under the lab's
//! child slice, and the child is under the person's slice, so:
//!
//!   * one busy device gets that lab's whole budget, and the lab's other devices lend their share;
//!   * a person's labs lend to each other as well, while the person's own vCPU quota, which is a quota per computer, stays the total;
//!   * a lab's own cap (a prebuilt lab's `max_vcpus`) still caps that lab alone.
//!
//! systemd names slices by nesting, so `nervi-u161-l147.slice` is a child of `nervi-u161.slice`, itself a child of `nervi.slice`. The
//! person named is the lab's owner: the owner's usage already counts every device of the lab, whoever started it, so the owner's quota is
//! the lab's total (PROMPT §10.2 item 309, settled 2026-11-25). A computer's owner with no quota gets a person slice with no `CPUQuota`
//! (a structural parent), and the lab cap alone.
//!
//! Two pieces of plumbing make it work, both learned on NODE1 (docs/nervi/CPU-SLICE-SPIKE.md):
//!   * a container is started by a short `systemd-run --user` unit inside the lab slice, with the session bus blocked so LXC does not
//!     create a scope of its own under app.slice and walk out of the slice, and with `lxc.cgroup.relative = 1` in its config so LXC
//!     makes `lxc.payload.<name>` under that unit instead of at the root of the hierarchy;
//!   * a QEMU guest is started by libvirt, which puts it in its own scope; the helper moves it into a leaf cgroup under the lab slice.
//!     That move needs root, so the disk helper does it (`disk_helper::move_vm`).
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The highest account number a person slice may name (the site's user ids).
const OWNER_MAX: u64 = 9_999_999_999;

/// The account's own user units (systemd reads them from `~/.config/systemd/user`).
fn unit_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/home/{}", crate::setup::account())));
    home.join(".config/systemd/user")
}

/// The slice that holds everything one person runs on this computer.
pub fn person_name(owner: u64) -> String {
    format!("nervi-u{owner}.slice")
}

/// The slice a lab's machines run in (a child of the person's slice). `lab` is the agent's lab name (`l147`).
pub fn lab_name(owner: u64, lab: &str) -> String {
    format!("nervi-u{owner}-{lab}.slice")
}

/// The budget a machine of a lab starts under: whose person slice, that person's quota (None: none) and the lab's own budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LabBudget {
    pub owner: u64,
    pub person: Option<u32>,
    pub vcpus: u32,
}

/// A budget the kernel can enforce: 1 to 64 whole vCPUs.
pub fn valid_budget(vcpus: u32) -> bool {
    (1..=64).contains(&vcpus)
}

pub fn valid_owner(owner: u64) -> bool {
    (1..=OWNER_MAX).contains(&owner)
}

/// Where systemd puts the slices: they nest by their name, so the lab lives under the person, which lives under `nervi.slice`. Public
/// because the root helper moves a guest into it and must compute the same path for the account that owns the socket, not for root.
pub fn cgroup_dir_for(uid: u32, owner: u64, lab: &str) -> PathBuf {
    base_dir(uid)
        .join("nervi.slice")
        .join(person_name(owner))
        .join(lab_name(owner, lab))
}

fn base_dir(uid: u32) -> PathBuf {
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"
    ))
}

/// The account's user manager, whether or not the caller's environment names its bus (a manual `nervi-agent` run has none).
fn userctl() -> Command {
    let uid = unsafe { libc::geteuid() };
    let mut cmd = Command::new("systemctl");
    cmd.arg("--user")
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{uid}/bus"),
        );
    cmd
}

fn ctl(args: &[&str]) -> Result<(), String> {
    let out = userctl()
        .args(args)
        .output()
        .map_err(|e| format!("could not run systemctl --user: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl --user {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Writes `text` to `path` when it differs; true when it wrote (the caller then reloads systemd once).
fn write_unit(path: &Path, text: &str) -> Result<bool, String> {
    if fs::read_to_string(path).ok().as_deref() == Some(text) {
        return Ok(false);
    }
    fs::write(path, text).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    Ok(true)
}

/// Makes (or updates) the person's slice and the lab's slice, and starts them. Idempotent: the same budgets rewrite nothing.
/// `person` is the owner's vCPU quota on this computer (None: no quota, the parent only groups); `budget` is the lab's whole budget.
pub fn ensure(
    owner: u64,
    lab: &str,
    person: Option<u32>,
    budget: u32,
) -> Result<(), String> {
    if !valid_owner(owner) {
        return Err("that is not a person on this site".into());
    }
    if !crate::vm::valid_name(lab) {
        return Err("a lab name is not allowed".into());
    }
    if !valid_budget(budget) {
        return Err("a CPU budget must be between 1 and 64 vCPUs".into());
    }
    if let Some(person) = person {
        if !valid_budget(person) {
            return Err("a person's CPU budget must be between 1 and 64 vCPUs".into());
        }
    }
    // a lab never gets more than the person's whole budget
    let budget = person.map_or(budget, |p| budget.min(p));
    let dir = unit_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("could not make {}: {e}", dir.display()))?;
    let mut changed = false;
    let parent_text = match person {
        Some(p) => format!(
            "# made by nervi-agent: everything this person runs on this computer shares one CPU budget\n[Slice]\nCPUQuota={}%\n",
            p * 100
        ),
        // no quota: the parent only groups the person's labs, so they can be seen (and moved) as one
        None => "# made by nervi-agent: this person has no CPU quota; the parent only groups the labs\n[Slice]\n".to_string(),
    };
    changed |= write_unit(&dir.join(person_name(owner)), &parent_text)?;
    let lab_text = format!(
        "# made by nervi-agent: this lab's machines share one CPU budget (docs/nervi/CPU-SLICE-SPIKE.md)\n[Slice]\nCPUQuota={}%\n",
        budget * 100
    );
    changed |= write_unit(&dir.join(lab_name(owner, lab)), &lab_text)?;
    if changed {
        ctl(&["daemon-reload"])?;
    }
    // the parent first: a child slice cannot start before its parent exists
    ctl(&["start", &person_name(owner)])?;
    ctl(&["start", &lab_name(owner, lab)])?;
    // LXC pins each container to its own vCPUs with `cpuset.cpus`; the controller has to be enabled in every slice above it or the
    // file does not exist inside the lab slice (systemd enables only the controllers a unit uses). The subtree is delegated to this
    // account, so the agent turns it on itself, down the chain.
    let uid = unsafe { libc::geteuid() };
    let base = base_dir(uid);
    for dir in [
        base.join("nervi.slice"),
        base.join("nervi.slice").join(person_name(owner)),
        cgroup_dir_for(uid, owner, lab),
    ] {
        if dir.is_dir() {
            let _ = fs::write(dir.join("cgroup.subtree_control"), "+cpuset");
        }
    }
    Ok(())
}

/// Takes a lab's slice away (a lab with no budget any more, or one being deleted). A slice that still holds running machines is only
/// forgotten, never stopped: losing a budget must not kill the devices that are running; they leave when they stop. The person's slice is
/// removed too once it has no lab left, and only when it is empty.
pub fn remove(owner: u64, lab: &str) -> Result<(), String> {
    if !valid_owner(owner) {
        return Err("that is not a person on this site".into());
    }
    if !crate::vm::valid_name(lab) {
        return Err("a lab name is not allowed".into());
    }
    let uid = unsafe { libc::geteuid() };
    let dir = unit_dir();
    let _ = fs::remove_file(dir.join(lab_name(owner, lab)));
    let person_has_labs = fs::read_dir(&dir).ok().is_some_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            name.starts_with(&format!("nervi-u{owner}-l")) && name.ends_with(".slice")
        })
    });
    if !person_has_labs {
        let _ = fs::remove_file(dir.join(person_name(owner)));
    }
    let _ = ctl(&["daemon-reload"]);
    if !populated(&cgroup_dir_for(uid, owner, lab)) {
        let _ = ctl(&["stop", &lab_name(owner, lab)]);
    }
    if !person_has_labs {
        let person_dir = base_dir(uid).join("nervi.slice").join(person_name(owner));
        if !populated(&person_dir) {
            let _ = ctl(&["stop", &person_name(owner)]);
        }
    }
    Ok(())
}

/// Whether any process is still in this cgroup (`cgroup.events`' `populated 1`).
fn populated(dir: &Path) -> bool {
    fs::read_to_string(dir.join("cgroup.events"))
        .map(|text| text.lines().any(|line| line.trim() == "populated 1"))
        .unwrap_or(false)
}

/// Starts a container inside its lab's slice. The unit lives only as long as the container: LXC daemonises, and systemd keeps the unit
/// (and so the cgroup) while the payload is in it.
pub fn start_container(
    owner: u64,
    lab: &str,
    node: &str,
    lxc_dir: &Path,
    log: &Path,
) -> Result<(), String> {
    if !valid_owner(owner) {
        return Err("that is not a person on this site".into());
    }
    let lxc_start =
        crate::doctor::locate("lxc-start").ok_or_else(|| "lxc-start is not installed".to_string())?;
    let unit = format!("nervi-ct-{lab}-{node}");
    let log = log.to_string_lossy().to_string();
    let uid = unsafe { libc::geteuid() };
    let out = Command::new("systemd-run")
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{uid}/bus"),
        )
        .args([
            "--user",
            "--quiet",
            // a unit that has finished is collected, so the next start can take the same name
            "--collect",
            &format!("--unit={unit}"),
            // lxc-start daemonises; the unit stays active while the container's processes are in its cgroup
            "--property=Type=forking",
            "--property=Delegate=yes",
            &format!("--slice={}", lab_name(owner, lab)),
            // LXC creates a systemd scope of its own through the session bus and that scope lives under app.slice; with the bus out of
            // reach it stays in the cgroup it was started in, which is the lab's slice
            "--setenv=DBUS_SESSION_BUS_ADDRESS=/nonexistent",
            "--",
        ])
        .arg(lxc_start)
        .arg("-P")
        .arg(lxc_dir)
        .args([
            "-n",
            &format!("nervi-{lab}-{node}"),
            "-d",
            "-o",
            &log,
            "-l",
            "ERROR",
        ])
        .output()
        .map_err(|e| format!("could not run systemd-run: {e}"))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if why.is_empty() {
            "the container could not be started in its CPU slice".into()
        } else {
            why
        });
    }
    Ok(())
}

/// The lab slice's `cpu.max` as the kernel reads it (`"max 100000"` when there is no quota), for the answer and the doctor.
pub fn quota_of(owner: u64, lab: &str) -> Option<String> {
    let uid = unsafe { libc::geteuid() };
    fs::read_to_string(cgroup_dir_for(uid, owner, lab).join("cpu.max"))
        .ok()
        .map(|t| t.trim().to_string())
}

/// The `lab_cpu` request: the site tells the agent whose budget a lab runs on (`owner`, a person's id), that person's quota on this
/// computer (`person`, 0 = none) and the lab's own budget (`budget`, 0 = the lab has none, so its slice goes). Sent before a lab starts,
/// and when a device is switched on in a lab that was already running.
pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if method != "lab_cpu" {
        return None;
    }
    let params = params.clone();
    let work = move || -> Result<Value, String> {
        let lab = params.get("lab").and_then(Value::as_str).unwrap_or("");
        let owner = params.get("owner").and_then(Value::as_u64).unwrap_or(0);
        let person = params.get("person").and_then(Value::as_u64).unwrap_or(0) as u32;
        let budget = params.get("budget").and_then(Value::as_u64).unwrap_or(0) as u32;
        if budget == 0 {
            remove(owner, lab)?;
            return Ok(serde_json::json!({"lab": lab, "owner": owner, "budget": 0}));
        }
        let person = (person > 0).then_some(person);
        ensure(owner, lab, person, budget)?;
        Ok(serde_json::json!({
            "lab": lab,
            "owner": owner,
            "person": person,
            "budget": budget.min(person.unwrap_or(budget)),
            "slice": lab_name(owner, lab),
            "cpu_max": quota_of(owner, lab),
        }))
    };
    Some(
        tokio::task::spawn_blocking(work)
            .await
            .unwrap_or_else(|e| Err(e.to_string())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lab_slice_is_a_child_of_the_persons() {
        let person = person_name(161);
        let lab = lab_name(161, "l147");
        assert_eq!(person, "nervi-u161.slice");
        assert_eq!(lab, "nervi-u161-l147.slice");
        // systemd nests by name: the lab's parent is the person's slice, so one budget covers every lab they run
        let stem = lab.trim_end_matches(".slice");
        let parent = &stem[..stem.rfind('-').expect("a lab slice has a dash")];
        assert_eq!(parent, person.trim_end_matches(".slice"));
    }

    #[test]
    fn the_cgroup_path_nests_person_then_lab() {
        let path = cgroup_dir_for(997, 161, "l147");
        assert!(path.ends_with("nervi.slice/nervi-u161.slice/nervi-u161-l147.slice"), "{path:?}");
    }

    #[test]
    fn budgets_are_whole_vcpus_and_owners_are_positive() {
        assert!(valid_budget(1) && valid_budget(64));
        assert!(!valid_budget(0) && !valid_budget(65));
        assert!(valid_owner(1) && valid_owner(161));
        assert!(!valid_owner(0));
    }
}
