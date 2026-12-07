//! `nervi-agent`: runs on each host and does the work there. Milestone M1 is the tunnel: enrolling with a one-time code, signing in
//! to the hub, heartbeats, and the software check (`doctor`).

pub mod bootwatch;
pub mod bundled;
pub mod cisco;
pub mod config_disk;
pub mod config_iso;
pub mod console;
pub mod ct;
pub mod ctprobe;
pub mod devconfig;
pub mod direct;
pub mod disk_helper;
pub mod guestchan;
pub mod doctor;
pub mod helper_copy;
pub mod http;
pub mod identity;
pub mod images;
pub mod install;
pub mod iou_bridge;
pub mod lxc;
pub mod mgmt;
pub mod mgmtnet;
pub mod net;
pub mod purge;
pub mod relay;
pub mod reserve;
pub mod rtc;
pub mod session;
pub mod setup;
pub mod slice;
pub mod streams;
pub mod sysinfo;
pub mod trace;
pub mod update;
pub mod userns;
pub mod vm;
pub mod vmbroker;
pub mod vpc;
pub mod workloads;

/// The agent's version, sent to the hub.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// This user's home, from the password database (falling back to `$HOME`).
pub fn home() -> std::path::PathBuf {
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/"))
}

/// Where the agent keeps its state, labs and images. Running as root (an older install) it is `/var/lib/nervi`; running as a normal user
/// (the `navy-agent` account the installer makes) it is under that user's home, which is the only place it may write.
pub fn data_root() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("NERVI_DATA_DIR") {
        return dir.into();
    }
    if unsafe { libc::geteuid() } == 0 {
        "/var/lib/nervi".into()
    } else {
        home().join(".local/share/nervi")
    }
}

/// Where the runtime files of running machines go (their sockets and dnsmasq files). Root keeps `/run/nervi`; a normal user gets a folder
/// of its own, so two agents on one computer never share it.
pub fn run_root() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("NERVI_RUN_DIR") {
        return dir.into();
    }
    if unsafe { libc::geteuid() } == 0 {
        "/run/nervi".into()
    } else {
        home().join(".local/state/nervi/run")
    }
}

/// The IOU licence file: `NERVI_IOURC`, then the old root location, then the user's home (the installer puts it there for `navy-agent`).
pub fn iourc_path() -> std::path::PathBuf {
    if let Ok(path) = std::env::var("NERVI_IOURC") {
        return path.into();
    }
    let old: std::path::PathBuf = "/var/lib/nervi/iourc".into();
    if unsafe { libc::geteuid() } == 0 || old.is_file() {
        old
    } else {
        home().join("iourc")
    }
}

/// This machine's name, as the hub and the owner see it.
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// Stage 5: LXC keeps its per-user locks under XDG_RUNTIME_DIR. In a systemd service there is no login session, so the variable can
/// be unset or point at another user's `/run/user/<uid>`; `lxc-start` then fails with "Permission denied - Failed to create directory".
/// Put it in the agent's own state folder when the current value is missing or not writable by this account.
pub fn ensure_runtime_dir() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));
    let uid = unsafe { libc::getuid() };
    let user_runtime = std::path::PathBuf::from(format!("/run/user/{uid}"));
    let current = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
    // A lingering systemd user session gives LXC both its runtime folder and the session bus it uses to make a cgroup scope.
    let chosen = if writable(&user_runtime) {
        user_runtime
    } else {
        choose_runtime_dir(current, &home)
    };
    // Edition 2021: main has not started any thread yet, so setting the process environment here is safe.
    std::env::set_var("XDG_RUNTIME_DIR", &chosen);
    let bus = chosen.join("bus");
    if bus.exists() && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        std::env::set_var(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", bus.display()),
        );
    }
    Some(chosen)
}

fn choose_runtime_dir(
    current: Option<std::path::PathBuf>,
    home: &std::path::Path,
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = current {
        if writable(&dir) {
            return dir;
        }
    }
    let fallback = home.join(".local/state/nervi/run");
    let _ = std::fs::create_dir_all(&fallback);
    let _ = std::fs::set_permissions(&fallback, std::fs::Permissions::from_mode(0o700));
    fallback
}

fn writable(dir: &std::path::Path) -> bool {
    dir.is_dir()
        && std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(".nervi-write-check"))
            .is_ok()
}

#[cfg(test)]
mod runtime_dir_tests {
    use super::*;

    #[test]
    fn an_unwritable_runtime_dir_falls_back_to_the_agents_own_folder() {
        let home = std::env::temp_dir().join(format!("nervi-runtime-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let chosen = choose_runtime_dir(Some(std::path::PathBuf::from("/proc/1")), &home);
        assert!(chosen.ends_with(".local/state/nervi/run"));
        assert!(chosen.is_dir());
        assert!(writable(&chosen));
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn a_writable_runtime_dir_is_kept() {
        let dir =
            std::env::temp_dir().join(format!("nervi-runtime-writable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let chosen = choose_runtime_dir(Some(dir.clone()), &std::env::temp_dir());
        assert_eq!(chosen, dir);
        std::fs::remove_dir_all(&dir).ok();
    }
}
