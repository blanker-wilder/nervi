//! `nervi-agent doctor`: is the software Nervi needs on this host? No hardware checks (decision in docs/nervi/PROMPT.md §2); the only
//! thing looked at besides programs is `/dev/kvm`, and without it the host still runs containers.

use nervi_proto::rpc::DoctorCheck;
use std::path::{Path, PathBuf};

/// Where programs are looked for, besides `PATH`: the sbin directories are often missing from a normal user's `PATH`.
const EXTRA_DIRS: [&str; 4] = ["/usr/local/sbin", "/usr/sbin", "/sbin", "/bin"];

struct Need {
    name: &'static str,
    programs: &'static [&'static str],
    required: bool,
    package: &'static str,
    note: &'static str,
}

fn needs(arch: &str) -> Vec<Need> {
    let (qemu, qemu_package) = if arch == "aarch64" {
        (&["qemu-system-aarch64"][..], "qemu-system-arm")
    } else {
        (&["qemu-system-x86_64"][..], "qemu-system-x86")
    };
    vec![
        Need {
            name: "libvirt",
            programs: &["libvirtd", "virtqemud"],
            required: true,
            package: "libvirt-daemon-system",
            note: "runs the virtual machines",
        },
        Need {
            name: "QEMU",
            programs: qemu,
            required: true,
            package: qemu_package,
            note: "the virtual machine emulator",
        },
        Need {
            name: "qemu-img",
            programs: &["qemu-img"],
            required: true,
            package: "qemu-utils",
            note: "makes the instant disk clones",
        },
        Need {
            name: "wget",
            programs: &["wget"],
            required: false,
            package: "wget",
            note: "downloads an image from a web address (Add image); without it only upload and folder imports work",
        },
        Need {
            name: "LXC",
            programs: &["lxc-start"],
            required: true,
            package: "lxc",
            note: "runs the containers",
        },
        Need {
            name: "iproute2",
            programs: &["ip"],
            required: true,
            package: "iproute2",
            note: "bridges and cables",
        },
        Need {
            name: "nftables",
            programs: &["nft"],
            required: true,
            package: "nftables",
            note: "isolation between labs",
        },
        Need {
            name: "tcpdump",
            programs: &["tcpdump"],
            required: true,
            package: "tcpdump",
            note: "packet captures",
        },
        Need {
            name: "Dynamips",
            programs: &["dynamips"],
            required: false,
            package: "dynamips",
            note: "runs Cisco IOS routers (only needed for Cisco IOS devices)",
        },
        Need {
            name: "unshare",
            programs: &["unshare"],
            required: false,
            package: "util-linux",
            note: "gives each Cisco IOU device its own host name for its licence (only needed for IOU)",
        },
        Need {
            name: "dnsmasq",
            programs: &["dnsmasq"],
            required: true,
            package: "dnsmasq-base",
            note: "DHCP for a lab's internet",
        },
    ]
}

fn find_program(name: &str, path_dirs: &[PathBuf]) -> bool {
    locate_in(name, path_dirs).is_some()
}

/// The full path of a program, looked for in `dirs`.
fn locate_in(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter().map(|dir| dir.join(name)).find(|candidate| {
        std::fs::metadata(candidate)
            .map(|m| {
                m.is_file()
                    && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0
            })
            .unwrap_or(false)
    })
}

/// Where a program is on this machine (`PATH` and the sbin directories), if it is installed.
pub fn locate(name: &str) -> Option<PathBuf> {
    locate_in(name, &search_dirs())
}

fn search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend(EXTRA_DIRS.iter().map(PathBuf::from));
    dirs
}

/// The checks for this machine.
pub fn run_checks() -> Vec<DoctorCheck> {
    let mut checks = check(
        std::env::consts::ARCH,
        &search_dirs(),
        Path::new("/dev/kvm"),
    );
    checks.extend(system_checks(
        Path::new("/sys/fs/cgroup"),
        Path::new("/etc/subuid"),
        Path::new("/etc/subgid"),
        &account_name(),
    ));
    checks
}

/// Whose id range unprivileged containers use: root when the agent is root, else the account the agent runs as (from /etc/passwd).
fn account_name() -> String {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return "root".into();
    }
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let f: Vec<&str> = line.split(':').collect();
                (f.len() >= 3 && f[2] == uid.to_string()).then(|| f[0].to_string())
            })
        })
        .unwrap_or_else(|| "root".into())
}

/// Does this `/etc/subuid` or `/etc/subgid` text give `user` a range? A line is `user:first:count` with a count above zero.
pub fn subid_has_range(text: &str, user: &str) -> bool {
    text.lines().any(|line| {
        let mut f = line.split(':');
        f.next() == Some(user)
            && f.next().is_some_and(|first| first.parse::<u64>().is_ok())
            && f.next().and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) > 0
    })
}

/// Checks about the system itself rather than a program (EVALUATION D1, D3). Neither is required: a computer used with privileged
/// containers works without them, but the first makes unprivileged containers fail ("newuidmap ... not allowed") and the second
/// makes memory and CPU limits silently not apply.
pub fn system_checks(cgroup_root: &Path, subuid: &Path, subgid: &Path, user: &str) -> Vec<DoctorCheck> {
    let has = |path: &Path| {
        std::fs::read_to_string(path)
            .map(|t| subid_has_range(&t, user))
            .unwrap_or(false)
    };
    vec![
        DoctorCheck {
            name: "id range".into(),
            ok: has(subuid) && has(subgid),
            required: false,
            package: String::new(),
            note: format!("unprivileged containers need a subuid and subgid range for {user}: sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 {user}"),
        },
        DoctorCheck {
            name: "cgroup v2".into(),
            ok: cgroup_root.join("cgroup.controllers").exists(),
            required: false,
            package: String::new(),
            note: "on cgroup v1 the memory and CPU limits of containers are not enforced; boot with systemd.unified_cgroup_hierarchy=1".into(),
        },
    ]
}

/// The checks, with the program directories and the KVM device given (so tests can use their own).
pub fn check(arch: &str, path_dirs: &[PathBuf], kvm: &Path) -> Vec<DoctorCheck> {
    let mut checks: Vec<DoctorCheck> = needs(arch)
        .into_iter()
        .map(|n| DoctorCheck {
            ok: n.programs.iter().any(|p| find_program(p, path_dirs))
                || (n.name == "Dynamips" && crate::bundled::available()),
            name: n.name.into(),
            required: n.required,
            package: n.package.into(),
            note: n.note.into(),
        })
        .collect();
    checks.push(DoctorCheck {
        name: "/dev/kvm".into(),
        ok: kvm.exists(),
        required: false,
        package: String::new(),
        note: "without it virtual machines run in slow software emulation".into(),
    });
    checks
}

/// The packages to install for what is missing (required or not, when a package is known), without repeats.
pub fn missing_packages(checks: &[DoctorCheck]) -> Vec<String> {
    let mut packages: Vec<String> = Vec::new();
    for c in checks.iter().filter(|c| !c.ok && !c.package.is_empty()) {
        if !packages.contains(&c.package) {
            packages.push(c.package.clone());
        }
    }
    packages
}

/// Debian, Ubuntu and Raspberry Pi OS (the systems `--install-deps` knows how to help on).
pub fn is_debian_like(os_release: &str) -> bool {
    os_release
        .lines()
        .filter(|l| l.starts_with("ID=") || l.starts_with("ID_LIKE="))
        .any(|l| {
            l.split_once('=')
                .map(|(_, v)| {
                    v.trim_matches('"')
                        .split_whitespace()
                        .any(|w| matches!(w, "debian" | "ubuntu" | "raspbian"))
                })
                .unwrap_or(false)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fake_bin_dir(name: &str, programs: &[&str]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("nervi-doctor-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for p in programs {
            let file = dir.join(p);
            std::fs::write(&file, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    #[test]
    fn everything_present_means_every_check_passes() {
        let dir = fake_bin_dir(
            "all",
            &[
                "libvirtd",
                "qemu-system-x86_64",
                "qemu-img",
                "wget",
                "lxc-start",
                "ip",
                "nft",
                "tcpdump",
                "dnsmasq",
                "dynamips",
                "unshare",
            ],
        );
        let kvm = dir.join("kvm");
        std::fs::write(&kvm, "").unwrap();
        let checks = check("x86_64", std::slice::from_ref(&dir), &kvm);
        assert_eq!(checks.len(), 12);
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_pieces_are_named_with_their_package() {
        let dir = fake_bin_dir("some", &["ip", "qemu-img"]);
        let checks = check("x86_64", std::slice::from_ref(&dir), &dir.join("no-kvm"));
        let missing: Vec<&str> = checks
            .iter()
            .filter(|c| !c.ok)
            .map(|c| c.name.as_str())
            .collect();
        assert!(
            missing.contains(&"libvirt")
                && missing.contains(&"/dev/kvm")
                && !missing.contains(&"iproute2")
        );
        let packages = missing_packages(&checks);
        assert!(
            packages.contains(&"libvirt-daemon-system".to_string())
                && packages.contains(&"qemu-system-x86".to_string())
        );
        assert!(!packages.contains(&"iproute2".to_string()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn kvm_is_optional_and_a_directory_is_not_a_program() {
        let dir = fake_bin_dir("dir", &[]);
        std::fs::create_dir(dir.join("ip")).unwrap();
        let checks = check("x86_64", std::slice::from_ref(&dir), &dir.join("no-kvm"));
        assert!(
            !checks
                .iter()
                .find(|c| c.name == "/dev/kvm")
                .unwrap()
                .required
        );
        assert!(!checks.iter().find(|c| c.name == "iproute2").unwrap().ok);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_raspberry_pi_needs_the_arm_qemu() {
        assert!(check("aarch64", &[], Path::new("/nonexistent"))
            .iter()
            .any(|c| c.package == "qemu-system-arm"));
    }

    #[test]
    fn debian_family_is_recognised() {
        assert!(is_debian_like(
            "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n"
        ));
        assert!(is_debian_like("ID=raspbian\nID_LIKE=debian"));
        assert!(is_debian_like("ID=linuxmint\nID_LIKE=\"ubuntu debian\""));
        assert!(!is_debian_like("ID=alpine\n"));
        assert!(!is_debian_like("ID=fedora\nID_LIKE=\"rhel fedora\""));
    }

    #[test]
    fn an_id_range_needs_a_line_for_the_user_with_a_count() {
        assert!(subid_has_range("root:200000:65536\nnervi:300000:65536\n", "root"));
        assert!(!subid_has_range("nervi:300000:65536\n", "root"));
        assert!(!subid_has_range("root:200000:0\n", "root"));
        assert!(!subid_has_range("rootless:200000:65536\n", "root"));
        assert!(!subid_has_range("", "root"));
    }

    #[test]
    fn system_checks_flag_a_missing_range_and_cgroup_v1() {
        let dir = fake_bin_dir("sys", &[]);
        std::fs::write(dir.join("subuid"), "root:200000:65536\n").unwrap();
        let checks = system_checks(&dir, &dir.join("subuid"), &dir.join("subgid"), "root");
        let range = checks.iter().find(|c| c.name == "id range").unwrap();
        assert!(!range.ok && !range.required && range.note.contains("usermod"));
        assert!(!checks.iter().find(|c| c.name == "cgroup v2").unwrap().ok);
        std::fs::write(dir.join("subgid"), "root:200000:65536\n").unwrap();
        std::fs::write(dir.join("cgroup.controllers"), "cpu memory\n").unwrap();
        let checks = system_checks(&dir, &dir.join("subuid"), &dir.join("subgid"), "root");
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
