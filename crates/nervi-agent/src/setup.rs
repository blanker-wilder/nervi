//! `nervi-agent install`: the one-time setup of a lab computer (PROMPT.md item 78).
//!
//! The agent used to be installed as root, from `/usr/local/bin`, running as root. The owner asked for the opposite: a dedicated system
//! account, **navy-agent**, that owns everything the agent needs and can do nothing else. This module, run once as root, sets that up:
//!
//! * makes the system user `navy-agent` (no password, no login shell);
//! * copies the program into the user's own folder (`~/bin/nervi-agent`), so the agent can update itself and cannot touch a system program;
//! * keeps every image, lab and state file under the user's home (the data directories default to the home folder for a non-root user);
//! * gives the account user-level virtualisation rights: membership of `kvm` (never `libvirt`, see vmbroker.rs), and its own subuid/subgid range for
//!   unprivileged LXC containers;
//! * writes a systemd unit that runs as `navy-agent`, with only the Linux capabilities the bridges, taps, nftables and namespaces need
//!   (so it can run labs, and still cannot install packages, change system files or become root);
//! * optionally enrols the computer and starts the service.
//!
//! Nothing here is a package install: the agent itself never asks apt for anything. `doctor --install-deps` prints the command for an
//! administrator instead of running it when the agent is not root.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const USER: &str = "nervi-agent";
/// The account's name before 2026-11-24 (the owner: "why is the account called navy-agent, it's nervi-agent").
pub const OLD_USER: &str = "navy-agent";

/// The account this computer's agent uses: `nervi-agent`, or `navy-agent` on a computer installed before the rename, which keeps its
/// account and with it its images, labs and identity.
pub fn account() -> &'static str {
    if user_id(USER).is_none() && user_id(OLD_USER).is_some() {
        OLD_USER
    } else {
        USER
    }
}
pub const SERVICE: &str = "nervi-agent";
const SERVICE_FILE: &str = "/etc/systemd/system/nervi-agent.service";
/// The root helper that makes and mounts a container's sized disk (disk_helper.rs); one narrow job, its own service.
const DISK_UNIT: &str = "/etc/systemd/system/nervi-disk.service";
/// Gives the account's systemd user manager the cpuset controller, so a container can be pinned to its own vCPUs (`nproc` inside).
const CPUSET_DROPIN: &str = "/etc/systemd/system/user@.service.d/nervi-cpuset.conf";
const TAP_GROUP: &str = "kvm";

fn option(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// The administrator's programs (useradd, usermod, sysctl) live in the sbin folders, which `su` without "-" leaves off PATH on Debian;
/// look there too, so `install` works however root was reached (the owner, 2026-11-23: "useradd: No such file or directory").
fn find_program(program: &str) -> std::path::PathBuf {
    if program.contains('/') {
        return program.into();
    }
    let path = std::env::var("PATH").unwrap_or_default();
    let found = path
        .split(':')
        .filter(|dir| !dir.is_empty())
        .chain(["/usr/local/sbin", "/usr/sbin", "/sbin", "/usr/bin", "/bin"])
        .map(|dir| Path::new(dir).join(program))
        .find(|candidate| candidate.is_file());
    found.unwrap_or_else(|| program.into())
}

/// Runs a program and says what happened; stdout is kept short.
fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(find_program(program))
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn user_id(name: &str) -> Option<(u32, u32, PathBuf)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first() != Some(&name) || fields.len() < 6 {
            return None;
        }
        let uid = fields[2].parse().ok()?;
        let gid = fields[3].parse().ok()?;
        Some((uid, gid, PathBuf::from(fields[5])))
    })
}

fn group_exists(name: &str) -> bool {
    fs::read_to_string("/etc/group")
        .map(|text| {
            text.lines()
                .any(|line| line.split(':').next() == Some(name))
        })
        .unwrap_or(false)
}

/// The rights the agent process holds (`nervi-agent.service`). `AgentRights` on the site lists the same.
pub const AMBIENT: &str = "CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE";

/// An existing service file with the agent's rights brought down to `AMBIENT`, `None` when they already are (or the line is not there).
fn with_fewer_rights(unit: &str) -> Option<String> {
    let want = format!("AmbientCapabilities={AMBIENT}");
    let mut changed = false;
    let mut out = String::new();
    for line in unit.lines() {
        if line.starts_with("AmbientCapabilities=") && line != want {
            changed = true;
            out.push_str(&want);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    changed.then_some(out)
}

fn unit(home: &Path, insecure: bool, uid: u32) -> String {
    let exe = home.join("bin/nervi-agent");
    let extra = if insecure { " --insecure" } else { "" };
    format!(
        "[Unit]
Description=Nervi agent: runs this computer's lab machines for the site
After=network-online.target libvirtd.service user@{uid}.service
Wants=network-online.target user@{uid}.service

[Service]
Type=simple
# A dedicated account, never root. It owns its images and labs under {home}; it cannot install a package or edit a system file.
User={USER}
Group={USER}
WorkingDirectory={home}
# Keep the data outside ~/.local: Debian/Ubuntu AppArmor denies hidden home paths to libvirt's helper, so a VM there cannot start.
Environment=NERVI_DATA_DIR={home}/nervi XDG_RUNTIME_DIR=/run/user/{uid} DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus
ExecStart={exe} run{extra}
Restart=always
RestartSec=3
# 3 means the owner revoked this computer: do not start it again
RestartPreventExitStatus=3
# A session libvirtd started from here must be allowed a core dump limit; with RLIMIT_CORE=0 it refuses to start a guest. The guest
# itself runs under the account's user manager, whose drop-in sets the same (see install_helpers).
LimitCORE=infinity
# restarting or updating the agent must not stop the machines it started
KillMode=process
# What the agent itself holds: the networking rights for bridges, taps, nftables, DHCP and captures, and nothing else. Containers'
# files are reached inside their own user namespace (userns.rs), not with rights over the computer's files (AGENT_BOUNDARY.md).
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
# The bounding set is wider: it holds nothing for the agent, and only limits what the setuid programs LXC needs (newuidmap,
# newgidmap, lxc-user-nic) may use when they start.
# CAP_SYS_PTRACE is not for the agent: lxc-user-nic (setuid root, started by lxc-start) opens the container's netns and needs it to
# pass the ptrace check, and a bounding set is inherited across that exec.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID CAP_MKNOD CAP_CHOWN CAP_FOWNER CAP_KILL CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_SYS_PTRACE
# An unprivileged container's veth is made by lxc-user-nic, which is setuid root; NoNewPrivileges stops it from gaining that uid and
# every container start then fails to open the container network namespace. The account is a nologin system user with no sudo.
NoNewPrivileges=false
# keep the images and labs in the account's home; /run/user holds LXC's locks and the user session bus, which ProtectHome makes read-only
# LXC's folder for this account (its containers) is {home}/.local/share/lxc; every lxc command is given it as -P.
ReadWritePaths={home} /run/user/{uid}
ProtectSystem=full
ProtectHome=read-only
PrivateTmp=false

[Install]
WantedBy=multi-user.target
",
        home = home.display(),
        exe = exe.display(),
        USER = account(),
    )
}

/// The disk helper's unit: root, a socket only the account may open, and only its own folders writable.
fn disk_unit() -> String {
    let exe = crate::helper_copy::program();
    format!(
        "[Unit]
Description=Nervi disk helper: makes and mounts a container's sized disk
After=local-fs.target
Before=nervi-agent.service

[Service]
Type=simple
# The helper runs as root, so it runs its own copy, in a folder only root can write: never the program in the agent's home, which
# the agent account can replace. It follows the agent's updates itself, and only for a release signed with the key kept beside it.
ExecStart={exe} disk-helper
RuntimeDirectory=nervi
RuntimeDirectoryMode=0755
Restart=always
RestartSec=3
# No mount namespace of its own: a namespace (ProtectSystem, ProtectHome, PrivateTmp) would keep the mount it makes invisible to the
# containers, which start from the host's. The helper's own path checks and the socket's owner are the boundary; it accepts only a lab and
# a node of this account, never a path.
ProtectSystem=no
ProtectHome=no
PrivateTmp=false
NoNewPrivileges=true
RestrictAddressFamilies=AF_UNIX
# The disk needs SYS_ADMIN, CHOWN, FOWNER, MKNOD, DAC_OVERRIDE and DAC_READ_SEARCH. CAP_SYS_PTRACE is for `lxc-attach` into a container
# that sits in a lab's CPU slice (it must open the container's user namespace); CAP_SETFCAP is for writing that attach's uid map, which
# the kernel allows only to a process that may set file capabilities; SETUID/SETGID, SYS_CHROOT and KILL are for entering the container as
# root. Nothing here can load a module, mount over a system path, or reboot the computer.
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_FOWNER CAP_MKNOD CAP_SETUID CAP_SETGID CAP_SETFCAP CAP_SYS_CHROOT CAP_KILL

[Install]
WantedBy=multi-user.target
",
        exe = exe.display(),
    )
}

/// `Delegate=`: the account's own user manager gets `cpuset` (and the rest) so LXC can pin a container to the vCPUs it was given, which
/// is also where the lab's CPU slice lives. `LimitCORE=infinity`: a session libvirtd refuses to run a guest when the core limit is 0
/// (the user manager starts with RLIMIT_CORE=0), and a guest would then fail to start for every lab on this computer.
fn cpuset_dropin() -> String {
    "# made by nervi-agent install: lets this computer's user managers give a container its own vCPUs and run a guest\n[Service]\nDelegate=cpu cpuset io memory pids\nLimitCORE=infinity\n"
        .to_string()
}

/// Writes the two root helpers and reloads systemd; called once by `install`.
fn install_helpers(home: &Path, release_key: Option<&str>) {
    if let Err(e) = set_up_helper(home, release_key) {
        eprintln!("nervi-agent install: the helper's own copy was not made: {e}");
    }
    if let Err(e) = fs::write(DISK_UNIT, disk_unit()) {
        eprintln!("nervi-agent install: could not write {DISK_UNIT}: {e}");
    }
    let _ = fs::set_permissions(DISK_UNIT, fs::Permissions::from_mode(0o644));
    if let Some(dir) = Path::new(CPUSET_DROPIN).parent() {
        let _ = fs::create_dir_all(dir);
    }
    if let Err(e) = fs::write(CPUSET_DROPIN, cpuset_dropin()) {
        eprintln!("nervi-agent install: could not write {CPUSET_DROPIN}: {e}");
    }
    let _ = fs::set_permissions(CPUSET_DROPIN, fs::Permissions::from_mode(0o644));
    let _ = run("systemctl", &["daemon-reload"]);
    if let Err(e) = run("systemctl", &["enable", "--now", "nervi-disk"]) {
        eprintln!("nervi-agent install: the disk helper did not start: {e} (the agent still runs; a container's disk then has no hard size)");
    }
}

/// The helper's copy of the program and the release key it trusts from now on: `--release-key` when given, else the key compiled
/// into this program, else the one this computer's agent pinned at its first update. Returns the key.
fn set_up_helper(home: &Path, given: Option<&str>) -> Result<Option<String>, String> {
    let key = given.map(String::from).or_else(|| crate::update::trusted_key(&home.join("nervi/agent")));
    let source = home.join("bin/nervi-agent");
    crate::helper_copy::set_up(Path::new(crate::helper_copy::DIR), &source, key.as_deref())?;
    Ok(key)
}

/// `nervi-agent helper-install [--release-key KEY]`, once, as root, on a computer installed before the helper had a copy of its own.
/// It changes the root helper only; the agent and the machines keep running.
pub fn helper_install(args: &[String]) -> i32 {
    if !root() {
        eprintln!("nervi-agent helper-install: run it as root (sudo ... helper-install)");
        return 1;
    }
    let Some((_, _, home)) = user_id(account()) else {
        eprintln!("nervi-agent helper-install: there is no {} account on this computer", account());
        return 1;
    };
    let key = match set_up_helper(&home, option(args, "--release-key").as_deref()) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("nervi-agent helper-install: {e}");
            return 1;
        }
    };
    if let Err(e) = fs::write(DISK_UNIT, disk_unit()) {
        eprintln!("nervi-agent helper-install: could not write {DISK_UNIT}: {e}");
        return 1;
    }
    let _ = fs::set_permissions(DISK_UNIT, fs::Permissions::from_mode(0o644));
    for step in [&["daemon-reload"][..], &["enable", "nervi-disk"], &["restart", "nervi-disk"]] {
        if let Err(e) = run("systemctl", step) {
            eprintln!("nervi-agent helper-install: {e}");
            return 1;
        }
    }
    println!("The root helper now runs its own copy, {}.", crate::helper_copy::program().display());
    match tighten_agent(&home) {
        Ok(true) => println!("The agent now holds only {AMBIENT}, and is out of the libvirt group. It was restarted; the lab machines kept running."),
        Ok(false) => {}
        Err(e) => {
            eprintln!("nervi-agent helper-install: the agent's rights were not changed: {e}");
            return 1;
        }
    }
    // processes started earlier (containers' monitors, the user session) keep the group's number until they end. It gives them
    // nothing: libvirt's rule asks whether the ACCOUNT is in the group (tested: boundary_probe.sh, routes 7 and 8)
    match key {
        Some(key) => println!("It follows agent updates signed with this release key (compare it with the one the site signs with):\n  {key}"),
        None => println!("This computer trusts no release key yet, so the helper will not follow updates. Update the agent once from the site, then run this again."),
    }
    0
}

/// `chmod g+rwX` on `path` and, if it is a plain directory, everything under it — never descending through a symlink, and never
/// touching what one points at. (A link's own permission bits are not a real thing on Linux, so a link is simply left alone.)
fn chmod_tree_no_symlinks(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    let mode = meta.permissions().mode();
    // "X": only add group execute when it is a directory, or something could already execute it
    let add_x = meta.is_dir() || mode & 0o111 != 0;
    let wanted = mode | 0o060 | if add_x { 0o010 } else { 0 };
    if wanted != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(wanted))
            .map_err(|e| format!("cannot chmod {}: {e}", path.display()))?;
    }
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?.flatten() {
        chmod_tree_no_symlinks(&entry.path())?;
    }
    Ok(())
}

/// Takes the rights the agent no longer needs off an installed service, and gives back to the agent what it made over to QEMU's user
/// while it could still reach anything: its run folder and the files beside each virtual machine's disk. QEMU keeps its access
/// through the `kvm` group. Safe to repeat. `Ok(true)` when the service was changed (and restarted).
fn tighten_agent(home: &Path) -> Result<bool, String> {
    let owner = format!("{}:kvm", account());
    let mut theirs = vec![home.join(".local/state/nervi/run")];
    // only what sits directly in a node's folder: a container's own files, one level further down, are not touched
    for lab in fs::read_dir(home.join("nervi/labs")).into_iter().flatten().flatten() {
        for node in fs::read_dir(lab.path()).into_iter().flatten().flatten() {
            for file in fs::read_dir(node.path()).into_iter().flatten().flatten() {
                if file.file_type().is_ok_and(|t| t.is_file()) {
                    theirs.push(file.path());
                }
            }
        }
    }
    for path in theirs.iter().filter(|p| p.exists()) {
        // -h and no -L: a link is changed itself, never what it points at
        let recursive = if path.is_dir() { "-R" } else { "-h" };
        run("chown", &[recursive, "-h", &owner, &path.to_string_lossy()])?;
    }
    let run_dir = home.join(".local/state/nervi/run");
    if run_dir.is_dir() {
        // QEMU makes its console sockets in the lab's run folder. Not a plain `chmod -R`: that follows a directory symlink it walks
        // through, and the agent owns this whole tree — a link planted in it before this one-time step runs would let `-R` reach
        // outside it (I-271). `chmod_tree_no_symlinks` never descends through one.
        chmod_tree_no_symlinks(&run_dir)?;
    }
    let mut changed = false;
    // out of the `libvirt` group: from now on the root helper does what needed it
    if in_group(&fs::read_to_string("/etc/group").unwrap_or_default(), "libvirt", account()) {
        run("gpasswd", &["-d", account(), "libvirt"])?;
        changed = true;
    }
    let text = fs::read_to_string(SERVICE_FILE).map_err(|e| format!("cannot read {SERVICE_FILE}: {e}"))?;
    if let Some(text) = with_fewer_rights(&text) {
        fs::write(SERVICE_FILE, text).map_err(|e| format!("cannot write {SERVICE_FILE}: {e}"))?;
        run("systemctl", &["daemon-reload"])?;
        changed = true;
    }
    if changed {
        run("systemctl", &["restart", SERVICE])?;
    }
    Ok(changed)
}

/// Whether `/etc/group` lists `user` as a member of `group`.
fn in_group(groups: &str, group: &str, user: &str) -> bool {
    groups.lines().any(|line| {
        let f: Vec<&str> = line.split(':').collect();
        f.first() == Some(&group) && f.get(3).is_some_and(|members| members.split(',').any(|m| m.trim() == user))
    })
}

/// An unprivileged container may only make a veth on a bridge named in `/etc/lxc/lxc-usernet`, and the list has no wildcard. Every
/// arena veth starts on the parked bridge (the agent moves its host end afterwards), so one constant line is enough. Missing it is
/// what makes `lxc-start` fail with "lxc-user-nic ... Quota reached".
fn allow_parked_veths() {
    let user = account();
    let path = Path::new("/etc/lxc/lxc-usernet");
    let line = format!("{user} veth {} 100", crate::vm::PARKED_BRIDGE);
    let text = fs::read_to_string(path).unwrap_or_default();
    if text.lines().any(|have| have.trim() == line) {
        return;
    }
    if fs::create_dir_all("/etc/lxc").is_err() {
        return;
    }
    let mut out = text;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&line);
    out.push('\n');
    let _ = fs::write(path, out);
}

/// The program the service file starts: the first word of its `ExecStart=`.
fn service_program(text: &str) -> Option<PathBuf> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("ExecStart="))
        .and_then(|command| command.split_whitespace().next())
        .map(PathBuf::from)
}

/// The program the running service actually is (`/proc/PID/exe`), or None when it is not running. An agent that updated itself
/// while running shows its old file as "… (deleted)"; that is still the same program path.
fn running_program() -> Option<PathBuf> {
    let pid = run("systemctl", &["show", "-p", "MainPID", "--value", SERVICE]).ok()?;
    let pid: u32 = pid.trim().parse().ok().filter(|pid| *pid > 0)?;
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let text = exe.to_string_lossy();
    Some(PathBuf::from(
        text.strip_suffix(" (deleted)").unwrap_or(&text),
    ))
}

/// Is the running agent a different program from the one the service file starts? Then the file was rewritten under it (an install
/// for another site on a computer that already ran an agent; PROMPT §10.3 I-234), and stopping the service would stop that other agent.
fn running_differs(running: Option<&Path>, service: Option<&Path>) -> bool {
    matches!((running, service), (Some(running), Some(service)) if running != service)
}

/// The `uninstall` subcommand: takes off what `install` put on, as root. Returns a process exit code.
///   --print        say what it would do and change nothing
///   --delete-data  also remove the navy-agent account and its home (images, labs, identity); otherwise they stay
///   --force        go on even when the running agent is not the program the service file starts
pub fn uninstall(args: &[String]) -> i32 {
    let user = account();
    let print = flag(args, "--print");
    let delete_data = flag(args, "--delete-data");
    let force = flag(args, "--force");
    if !print && !root() {
        eprintln!("nervi-agent uninstall: run it as root (sudo nervi-agent uninstall)");
        return 1;
    }
    let service_text = fs::read_to_string(SERVICE_FILE).ok();
    let service = service_text.as_deref().and_then(service_program);
    let running = running_program();
    if running_differs(running.as_deref(), service.as_deref()) && !force {
        eprintln!(
            "nervi-agent uninstall: stopped, nothing changed. The agent running now is {}, but {SERVICE_FILE} starts {}.",
            running.as_deref().map_or_else(String::new, |p| p.display().to_string()),
            service.as_deref().map_or_else(String::new, |p| p.display().to_string()),
        );
        eprintln!("  The service file was rewritten while another agent kept running (often an install for a second site). Stopping");
        eprintln!("  the service would stop that agent. Put its service file back first, or add --force if you mean to remove it.");
        return 2;
    }
    let home = user_id(user).map(|(_, _, home)| home);
    let mut steps = vec![];
    if service_text.is_some() {
        steps.push(format!(
            "stop and disable the {SERVICE} service, and remove {SERVICE_FILE}"
        ));
    }
    if Path::new(DISK_UNIT).exists() {
        steps.push(format!(
            "stop and remove the nervi-disk helper ({DISK_UNIT})"
        ));
    }
    if Path::new(CPUSET_DROPIN).exists() {
        steps.push(format!("remove the cpuset drop-in ({CPUSET_DROPIN})"));
    }
    if home.is_some() {
        steps.push(format!(
            "end the {user} account's lingering session and its line in /etc/lxc/lxc-usernet"
        ));
        if delete_data {
            steps.push(format!(
                "remove the {user} account and {} (images, labs and this computer's identity)",
                home.as_deref()
                    .map_or_else(String::new, |p| p.display().to_string())
            ));
        }
    }
    if steps.is_empty() {
        println!("nervi-agent uninstall: there is nothing to remove (no {SERVICE} service and no {user} account).");
        return 0;
    }
    if print {
        println!("Would remove nervi-agent from this computer:");
        for (n, step) in steps.iter().enumerate() {
            println!("  {}. {step}", n + 1);
        }
        println!("No change was made.");
        return 0;
    }

    if service_text.is_some() {
        let _ = run("systemctl", &["disable", "--now", "nervi-disk"]);
        let _ = fs::remove_file(DISK_UNIT);
        let _ = fs::remove_dir_all(crate::helper_copy::DIR);
        let _ = fs::remove_file(CPUSET_DROPIN);
        let _ = run("systemctl", &["daemon-reload"]);
        if let Err(e) = run("systemctl", &["disable", "--now", SERVICE]) {
            eprintln!("nervi-agent uninstall: could not stop the service: {e}");
            return 1;
        }
        if let Err(e) = fs::remove_file(SERVICE_FILE) {
            eprintln!("nervi-agent uninstall: could not remove {SERVICE_FILE}: {e}");
            return 1;
        }
        let _ = run("systemctl", &["daemon-reload"]);
        println!("Stopped and removed the {SERVICE} service.");
    }
    if let Some(home) = home {
        let _ = run("loginctl", &["disable-linger", user]);
        let path = Path::new("/etc/lxc/lxc-usernet");
        if let Ok(text) = fs::read_to_string(path) {
            let kept: Vec<&str> = text
                .lines()
                .filter(|line| !line.trim_start().starts_with(&format!("{user} ")))
                .collect();
            let mut out = kept.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            let _ = fs::write(path, out);
        }
        if delete_data {
            if let Err(e) = run("userdel", &["--remove", user]) {
                eprintln!("nervi-agent uninstall: could not remove the {user} account: {e}");
                return 1;
            }
            println!("Removed the {user} account and {}.", home.display());
        } else {
            println!("Kept the {user} account and {} (images, labs, identity). Remove them with: nervi-agent uninstall --delete-data", home.display());
        }
    }
    println!("Lab machines that were already running keep running until you stop or delete them. Revoke this computer on the site");
    println!("(its machine page) so it is no longer listed there.");
    0
}

/// The `install` subcommand. Returns a process exit code.
pub fn install(args: &[String]) -> i32 {
    let user = account();
    if !root() {
        eprintln!("nervi-agent install: run this once as root (sudo nervi-agent install)");
        return 1;
    }
    let insecure = flag(args, "--insecure");
    // 1. the account
    let mut home = user_id(user).map(|(_, _, home)| home);
    if home.is_none() {
        match run(
            "useradd",
            &[
                "--system",
                "--create-home",
                "--home-dir",
                &format!("/home/{user}"),
                "--shell",
                "/usr/sbin/nologin",
                user,
            ],
        ) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("nervi-agent install: could not make the {user} account: {e}");
                return 1;
            }
        }
        home = user_id(user).map(|(_, _, home)| home);
    }
    let Some(home) = home else {
        eprintln!("nervi-agent install: the {user} account exists but has no home folder");
        return 1;
    };
    allow_parked_veths();
    let (uid, gid) = match user_id(user) {
        Some((uid, gid, _)) => (uid, gid),
        None => return 1,
    };

    // 2. the program, in the account's own folder: this is what lets it update itself without root
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("nervi-agent install: cannot find its own program: {e}");
            return 1;
        }
    };
    let bin_dir = home.join("bin");
    let target = bin_dir.join("nervi-agent");
    if let Err(e) = (|| -> Result<(), String> {
        fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
        fs::copy(&exe, &target).map_err(|e| e.to_string())?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        Ok(())
    })() {
        eprintln!(
            "nervi-agent install: could not put the program in {}: {e}",
            target.display()
        );
        return 1;
    }

    // 3. directories the agent writes: images, labs, state, run files, and LXC's own folder for this account (a non-root LXC keeps its
    // containers in ~/.local/share/lxc, and every lxc command is given it, so the agent never looks in root's /var/lib/lxc)
    for dir in [
        home.join("nervi"),
        home.join("nervi/images"),
        home.join("nervi/images/incoming"),
        home.join("nervi/labs"),
        home.join(".local/share/lxc"),
        home.join(".local/state/nervi"),
        home.join("logs"),
    ] {
        if let Err(e) = fs::create_dir_all(&dir) {
            eprintln!("nervi-agent install: could not make {}: {e}", dir.display());
            return 1;
        }
    }

    // 4. the licence file, if an older install has one, and the folders' owner
    let old_licence = Path::new("/var/lib/nervi/iourc");
    if old_licence.is_file() {
        let _ = fs::copy(old_licence, home.join("iourc"));
        let _ = fs::set_permissions(home.join("iourc"), fs::Permissions::from_mode(0o600));
    }
    let _ = run(
        "chown",
        &["-R", &format!("{user}:{user}"), &home.to_string_lossy()],
    );
    // LXC's container root (a mapped high uid) must walk through the home to the image and lab folders; the home itself needs x for
    // others, not read.
    let _ = run("chmod", &["0755", &home.to_string_lossy()]);

    // 5. user-level virtualisation: the groups and the id range unprivileged containers use
    // `kvm` only. The `libvirt` group would let the agent do anything root can: the root helper does the machines' work (vmbroker.rs)
    for group in [TAP_GROUP] {
        if group_exists(group) {
            let _ = run("usermod", &["-aG", group, user]);
        }
    }
    let subuid = fs::read_to_string("/etc/subuid").unwrap_or_default();
    if !subuid
        .lines()
        .any(|line| line.starts_with(&format!("{user}:")))
    {
        let _ = run(
            "usermod",
            &[
                "--add-subuids",
                "100000-165535",
                "--add-subgids",
                "100000-165535",
                user,
            ],
        );
    }
    // the picker for containers with no root: a normal user may use user namespaces
    let _ = run("sysctl", &["-w", "kernel.unprivileged_userns_clone=1"]);

    // A lingering user session gives LXC its runtime folder and session bus; it starts again after a reboot.
    if let Err(e) = run("loginctl", &["enable-linger", user]) {
        eprintln!("nervi-agent install: could not enable the user session for {user}: {e}");
    }

    // 6. the service
    let text = unit(&home, insecure, uid);
    if let Err(e) = fs::write(SERVICE_FILE, text) {
        eprintln!("nervi-agent install: could not write {SERVICE_FILE}: {e}");
        return 1;
    }
    let _ = fs::set_permissions(SERVICE_FILE, fs::Permissions::from_mode(0o644));
    let _ = run("systemctl", &["daemon-reload"]);

    // 6b. the two root helpers: the disk helper service, and cpuset delegation for the account's user manager
    install_helpers(&home, option(args, "--release-key").as_deref());

    // 7. enrol, as navy-agent (its identity goes in its own home)
    if let (Some(hub), Some(code)) = (option(args, "--hub"), option(args, "--code")) {
        let mut command = Command::new(&target);
        command
            .args(["enroll", "--hub", &hub, "--code", &code])
            .env("HOME", &home)
            // the same data folder the service gives the agent (unit(): NERVI_DATA_DIR), or the identity is saved where `run` never looks
            // and the service exits at once (the owner, 2026-11-23, L3-ABJ-SVR04: ~/.local/share/nervi/agent vs ~/nervi/agent)
            .env("NERVI_DATA_DIR", home.join("nervi"))
            .uid(uid)
            .gid(gid);
        if insecure {
            command.arg("--insecure");
        }
        match command.status() {
            Ok(status) if status.success() => {
                if let Err(e) = run("systemctl", &["enable", "--now", SERVICE]) {
                    eprintln!("nervi-agent install: enrolled, but the service did not start: {e}");
                    return 1;
                }
            }
            Ok(_) => {
                eprintln!("nervi-agent install: the program was installed, but enrolment failed");
                return 1;
            }
            Err(e) => {
                eprintln!("nervi-agent install: could not run enrolment as {user}: {e}");
                return 1;
            }
        }
    } else {
        println!("Installed for the {user} account in {}.", home.display());
        println!("Next:");
        println!("  1. Give it a one-time code: sudo -u {user} NERVI_DATA_DIR={} {} enroll --hub wss://YOUR-SITE/nervi/ws --code CODE", home.join("nervi").display(), target.display());
        println!("  2. Start it:              sudo systemctl enable --now {SERVICE}");
        println!("  3. Watch it:              sudo journalctl -u {SERVICE} -f");
    }
    println!(
        "The agent runs as {user}: no root, no package installs, images and labs only in {}.",
        home.display()
    );
    println!(
        "To remove it later: sudo {} uninstall (add --print to see what it would do first).",
        target.display()
    );
    0
}

#[cfg(test)]
mod uninstall_tests {
    #[test]
    fn an_installed_service_loses_only_the_rights_line() {
        let old = "[Service]\nUser=nervi-agent\nAmbientCapabilities=CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SETUID\nCapabilityBoundingSet=CAP_SYS_ADMIN\n";
        let new = super::with_fewer_rights(old).unwrap();
        assert_eq!(new, format!("[Service]\nUser=nervi-agent\nAmbientCapabilities={}\nCapabilityBoundingSet=CAP_SYS_ADMIN\n", super::AMBIENT));
        assert!(super::with_fewer_rights(&new).is_none());
        let fresh = super::unit(std::path::Path::new("/home/nervi-agent"), false, 997);
        assert!(super::with_fewer_rights(&fresh).is_none(), "a new install already has only these");
    }

    use super::*;

    #[test]
    fn the_service_files_program_is_the_first_word_of_execstart() {
        let ours = "[Service]\nUser=navy-agent\nExecStart=/home/navy-agent/bin/nervi-agent run --insecure\n";
        assert_eq!(
            service_program(ours),
            Some(PathBuf::from("/home/navy-agent/bin/nervi-agent"))
        );
        let old = "[Service]\nUser=root\nExecStart=/usr/local/bin/nervi-agent run\n";
        assert_eq!(
            service_program(old),
            Some(PathBuf::from("/usr/local/bin/nervi-agent"))
        );
        assert_eq!(service_program("[Unit]\n"), None);
    }

    #[test]
    fn enrolment_and_the_service_use_the_same_data_folder() {
        let unit_text = unit(Path::new("/home/navy-agent"), false, 999);
        assert!(
            unit_text.contains("NERVI_DATA_DIR=/home/navy-agent/nervi "),
            "{unit_text}"
        );
        let source = include_str!("setup.rs");
        assert!(source.contains(".env(\"NERVI_DATA_DIR\", home.join(\"nervi\"))"));
    }

    #[test]
    fn uninstall_refuses_when_another_agent_runs_under_a_rewritten_service_file() {
        let ours = Path::new("/home/navy-agent/bin/nervi-agent");
        let old = Path::new("/usr/local/bin/nervi-agent");
        assert!(running_differs(Some(old), Some(ours)));
        assert!(!running_differs(Some(ours), Some(ours)));
        assert!(!running_differs(None, Some(ours)));
        assert!(!running_differs(Some(ours), None));
    }

    #[test]
    fn tightening_never_follows_a_link_planted_in_the_run_folder() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("nervi-setup-chmod-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let run = base.join("run");
        fs::create_dir_all(run.join("l1")).unwrap();
        fs::set_permissions(run.join("l1"), fs::Permissions::from_mode(0o700)).unwrap();
        // a link in the run folder, standing in for one the agent planted before this one-time step; its target must stay untouched
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&outside, run.join("l2")).unwrap();
        chmod_tree_no_symlinks(&run).unwrap();
        assert_eq!(fs::metadata(run.join("l1")).unwrap().permissions().mode() & 0o777, 0o770, "a real folder gets g+rwX");
        assert_eq!(fs::metadata(&outside).unwrap().permissions().mode() & 0o777, 0o700, "the link's target is untouched");
        let _ = fs::remove_dir_all(&base);
    }
}
