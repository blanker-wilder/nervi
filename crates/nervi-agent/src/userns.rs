//! Work on containers' files without any administrator right (2026-11-26, docs/nervi/AGENT_BOUNDARY.md).
//!
//! The files of an unprivileged container belong to a block of ids on the computer (`/etc/subuid`, 100000 and up) that is the agent
//! account's own. The agent used to reach them with `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER` and `CAP_SYS_ADMIN`, rights that
//! work on **every** file of the computer, and with which code inside the agent's service could become root. Linux lets the account
//! do the same work inside a user namespace made of that block (`lxc-usernsexec`): root there, nobody outside. In it the agent's own
//! account is mapped too, as id 65536, so files can be handed back and forth.
//!
//! Every program here is started with an argument list; the one `sh -c` has a fixed script and takes the paths as its arguments.

use crate::workloads::Runner;
use std::fs;
use std::path::Path;

pub const ID_COUNT: u32 = 65_536;
/// The agent's own account, as the namespace sees it.
const SELF_ID: u32 = ID_COUNT;

/// The `-m` arguments: the container's block as 0…65535, and this account as 65536.
pub fn maps(id_base: u32, uid: u32, gid: u32) -> Vec<String> {
    [
        format!("u:0:{id_base}:{ID_COUNT}"),
        format!("g:0:{id_base}:{ID_COUNT}"),
        format!("u:{SELF_ID}:{uid}:1"),
        format!("g:{SELF_ID}:{gid}:1"),
    ]
    .into_iter()
    .flat_map(|m| ["-m".to_string(), m])
    .collect()
}

/// Runs `command` as root of the namespace.
pub fn run(runner: &dyn Runner, id_base: u32, command: &[&str]) -> Result<String, String> {
    if !runner.installed("lxc-usernsexec") {
        return Err("working on a container's files needs lxc-usernsexec, and it is not installed".into());
    }
    // SAFETY: both only return numbers
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let maps = maps(id_base, uid, gid);
    let mut args: Vec<&str> = maps.iter().map(String::as_str).collect();
    args.push("--");
    args.extend_from_slice(command);
    runner.run("lxc-usernsexec", &args)
}

fn text(path: &Path) -> Result<String, String> {
    path.to_str()
        .filter(|p| p.starts_with('/'))
        .map(String::from)
        .ok_or_else(|| format!("{} is not a full path", path.display()))
}

/// Gives `path` to the container's root (its first id); with `whole`, everything under it. A link is changed itself, never what it
/// points at.
pub fn give_to_container(runner: &dyn Runner, id_base: u32, path: &Path, whole: bool) -> Result<(), String> {
    let path = text(path)?;
    let mut command = vec!["chown", "-h"];
    if whole {
        command.push("-R");
    }
    command.extend(["0:0", "--", &path]);
    run(runner, id_base, &command)
        .map(|_| ())
        .map_err(|e| format!("cannot give {path} to the container: {e}"))
}

/// Gives a file made in the namespace back to the agent account.
pub fn give_to_agent(runner: &dyn Runner, id_base: u32, path: &Path) -> Result<(), String> {
    let path = text(path)?;
    let owner = format!("{SELF_ID}:{SELF_ID}");
    run(runner, id_base, &["chown", "-h", &owner, "--", &path])
        .map(|_| ())
        .map_err(|e| format!("cannot take {path} back: {e}"))
}

/// Removes a folder that may hold a container's files: plainly first, and from the namespace when some of them are not the agent's.
/// Nothing there is no error. It never crosses into another file system (a disk still mounted is left alone).
pub fn remove_tree(runner: &dyn Runner, id_base: u32, path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() != std::io::ErrorKind::PermissionDenied => {
            return Err(format!("cannot remove {}: {e}", path.display()))
        }
        Err(_) => {}
    }
    let name = text(path)?;
    run(runner, id_base, &["rm", "-rf", "--one-file-system", "--", &name])
        .map_err(|e| format!("cannot remove {name}: {e}"))?;
    if fs::symlink_metadata(path).is_ok() {
        return Err(format!("{name} could not be removed completely"));
    }
    Ok(())
}

/// The first id of a container's block, from the folder name `rootfs-<id>` an image keeps its shifted copy in.
pub fn shifted_base(name: &str) -> Option<u32> {
    name.strip_prefix("rootfs-")?.parse().ok().filter(|b| *b >= ID_COUNT)
}

/// Packs a stopped container's files into `part`: the writable layer over the image, read only, mounted in a mount namespace that
/// exists only while `tar` runs.
pub fn pack_overlay(runner: &dyn Runner, id_base: u32, upper: &Path, lower: &Path, mountpoint: &Path, part: &Path) -> Result<(), String> {
    let (upper, lower, mountpoint, packed) = (text(upper)?, text(lower)?, text(mountpoint)?, text(part)?);
    // a ':' or ',' would change the meaning of the mount's options
    if [&upper, &lower].iter().any(|p| p.contains([':', ','])) {
        return Err("a layer's folder has a ':' or ',' in its name".into());
    }
    const SCRIPT: &str = r#"mount -t overlay overlay -o "ro,userxattr,lowerdir=$1:$2" "$3" && exec tar -C "$3" -czpf "$4" --numeric-owner ."#;
    run(runner, id_base, &["unshare", "-m", "--", "sh", "-c", SCRIPT, "pack", &upper, &lower, &mountpoint, &packed])
        .map_err(|e| format!("could not pack the files: {e}"))?;
    give_to_agent(runner, id_base, part)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_namespace_is_the_containers_block_and_the_agent_itself() {
        assert_eq!(
            maps(100_000, 997, 989),
            ["-m", "u:0:100000:65536", "-m", "g:0:100000:65536", "-m", "u:65536:997:1", "-m", "g:65536:989:1"]
        );
    }

    #[test]
    fn only_a_shifted_copy_names_a_block() {
        assert_eq!(shifted_base("rootfs-100000"), Some(100_000));
        for name in ["rootfs", "rootfs-0", "rootfs-1000", "rootfs-abc", "upper-100000"] {
            assert_eq!(shifted_base(name), None, "{name}");
        }
    }

    #[test]
    fn a_folder_the_agent_owns_is_removed_without_a_namespace_and_a_missing_one_is_fine() {
        struct Never;
        impl Runner for Never {
            fn installed(&self, _: &str) -> bool {
                panic!("no namespace is needed")
            }
            fn run(&self, _: &str, _: &[&str]) -> Result<String, String> {
                panic!("nothing is started")
            }
        }
        let dir = std::env::temp_dir().join(format!("nervi-userns-{}", std::process::id()));
        fs::create_dir_all(dir.join("a/b")).unwrap();
        remove_tree(&Never, 100_000, &dir).unwrap();
        assert!(!dir.exists());
        remove_tree(&Never, 100_000, &dir).unwrap();
    }
}
