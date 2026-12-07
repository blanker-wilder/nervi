//! The root helper that makes a container's disk real, and the client the agent uses to ask it (the owner, 2026-11-24: the 4 vCPU
//! budget "should be utilised by more than any amount of devices"; the disk half is review item 241).
//!
//! An unprivileged agent cannot make, format or mount a loop-backed ext4 image, so it runs in its own mount namespace and a mount it
//! makes is invisible to the container. This helper is one small root service (`nervi-disk.service`, `nervi-agent disk-helper`) whose
//! only job is that disk. It speaks over `/run/nervi/disk.sock`, which is owned by the agent account (0600) and whose peer uid is checked
//! again on every request. A request names a lab and a node, never a path: the helper resolves them under that account's home and refuses
//! anything else, so the socket cannot be used to touch another folder.
//!
//! Requests and answers are one JSON object per line:
//!
//!   {"action":"prepare","lab":"l136","node":"n2","gb":2,"uid":997,"gid":997,"upper_uid":100000}
//!   {"action":"status","lab":"l136","node":"n2"}
//!   {"action":"release","lab":"l136","node":"n2"}
//!   → {"ok":true,"mounted":true,"path":"/home/nervi-agent/nervi/labs/l136/n2/disk"}

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Where the helper listens. The unit makes `/run/nervi`; the helper makes the socket and gives it to the account.
pub const SOCKET: &str = "/run/nervi/disk.sock";
/// The largest disk a container may be given (same range as the site's device size).
pub const MAX_GB: u32 = 4096;
/// How long one request may take: formatting a large image on a slow disk is the slow part.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);

fn account(name: &str) -> Option<(u32, u32, PathBuf)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        if f.first() != Some(&name) || f.len() < 6 {
            return None;
        }
        Some((f[2].parse().ok()?, f[3].parse().ok()?, PathBuf::from(f[5])))
    })
}

/// The account the helper works for: the new name, or the older one a computer kept.
fn agent_account() -> Option<(u32, u32, PathBuf)> {
    account("nervi-agent").or_else(|| account("navy-agent"))
}

/// A lab ("l136") and a node ("n2") as LXC names them: plain letters and digits only.
fn safe_name(text: &str, prefix: char) -> Option<&str> {
    let rest = text.strip_prefix(prefix)?;
    (!rest.is_empty() && rest.len() <= 9 && rest.bytes().all(|b| b.is_ascii_digit()))
        .then_some(text)
}

/// The node's folder, resolved under the account's home: `<home>/nervi/labs/l136/n2`. Refuses a symlink at any step.
fn node_dir(home: &Path, lab: &str, node: &str, uid: u32) -> Result<PathBuf, String> {
    let Some(_) = safe_name(lab, 'l') else {
        return Err("the lab is not one of the computer's labs".into());
    };
    let Some(_) = safe_name(node, 'n') else {
        return Err("the node is not one of the lab's devices".into());
    };
    let dir = home.join("nervi/labs").join(lab).join(node);
    let mut walk = home.to_path_buf();
    for part in ["nervi", "labs", lab, node] {
        walk.push(part);
        match std::fs::symlink_metadata(&walk) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("{} is a link, not a folder", walk.display()))
            }
            Ok(_) => {}
            Err(_) if walk == dir => return Err(format!("{} is not there", dir.display())),
            Err(e) => return Err(format!("{} cannot be read: {e}", walk.display())),
        }
    }
    let meta =
        std::fs::metadata(&dir).map_err(|e| format!("{} cannot be read: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a folder", dir.display()));
    }
    if meta.uid() != uid {
        return Err(format!("{} belongs to another account", dir.display()));
    }
    Ok(dir)
}

fn is_mounted(path: &Path) -> bool {
    let want = path.to_string_lossy();
    std::fs::read_to_string("/proc/mounts")
        .map(|text| {
            text.lines()
                .any(|l| l.split(' ').nth(1) == Some(want.as_ref()))
        })
        .unwrap_or(false)
}

/// Refuses a link at `path`: it being there is fine, since the agent owns everything under the node's own folder, but it must be a
/// plain file or folder, never a link the agent could point at something it does not own (I-269).
fn not_a_link(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("{} is a link, not a folder or file", path.display()))
        }
        _ => Ok(()),
    }
}

/// Mounts the image at the node's mount point and makes the overlay's folders on it: the mount point belongs to the agent account (LXC
/// creates the layers there), the two folders to the container's mapped root.
///
/// `nosuid,nodev`: without them, a setuid-root file already *inside* the image the agent authored (an ext4 image is a plain file the
/// agent writes bytes to; its own inodes can be marked `uid=0` and the setuid bit without any special right, no mount or chown needed
/// to do it) would run as root the moment it is mounted and the agent executes it. Found and proven on NODE1 as the plain account
/// (I-269): a crafted image's `/id`, `mode 04755`, `uid 0`, ran as `euid=0`.
fn mount_and_folders(
    image: &Path,
    mount: &Path,
    uid: u32,
    gid: u32,
    upper_uid: u32,
) -> Result<(), String> {
    not_a_link(image)?;
    not_a_link(mount)?;
    if !is_mounted(mount) {
        std::fs::create_dir_all(mount)
            .map_err(|e| format!("the mount point could not be made: {e}"))?;
        not_a_link(mount)?;
        let (image_s, mount_s) = (
            image.to_string_lossy().to_string(),
            mount.to_string_lossy().to_string(),
        );
        run("mount", &["-o", "loop,noatime,nosuid,nodev", &image_s, &mount_s])
            .map_err(|e| format!("the disk could not be mounted: {e}"))?;
    }
    let mount_s = mount.to_string_lossy().to_string();
    let owner = format!("{uid}:{gid}");
    run("chown", &[&owner, &mount_s])
        .map_err(|e| format!("the mount point could not be given to the account: {e}"))?;
    for folder in ["upper", "work"] {
        let path = mount.join(folder);
        not_a_link(&path)?;
        std::fs::create_dir_all(&path)
            .map_err(|e| format!("{} could not be made: {e}", path.display()))?;
        not_a_link(&path)?;
        let owner = format!("{upper_uid}:{upper_uid}");
        let path_s = path.to_string_lossy().to_string();
        run("chown", &[&owner, &path_s]).map_err(|e| {
            format!(
                "{} could not be given to the container: {e}",
                path.display()
            )
        })?;
    }
    Ok(())
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new(program)
        .args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| format!("{program} could not run: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let why: String = String::from_utf8_lossy(&out.stderr)
        .lines()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    Err(format!(
        "{program}: {}",
        if why.trim().is_empty() {
            "it failed"
        } else {
            why.trim()
        }
    ))
}

/// The account that owns the socket, with its home (looked up by uid).
fn peer_app(uid: u32) -> Option<(u32, u32, PathBuf)> {
    let home = home_of(uid)?;
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 6 || f[2].parse::<u32>().ok() != Some(uid) {
            return None;
        }
        Some((uid, f[3].parse().ok()?, home.clone()))
    })
}

/// The home of the account that owns the socket (looked up by uid), so a request never travels outside it.
fn home_of(uid: u32) -> Option<PathBuf> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 6 || f[2].parse::<u32>().ok() != Some(uid) {
            return None;
        }
        let home = PathBuf::from(f[5]);
        (home.starts_with("/") && home != Path::new("/")).then_some(home)
    })
}

/// The owning id a request may ask for on the overlay's `upper`/`work` folders: an unprivileged container's own mapped block
/// (`ct::DEFAULT_ID_BASE` and up, documented in `userns.rs`), never 0 or the account's own id. The request is the only source for
/// this (it is not in `/etc/passwd`), so it is bounded rather than trusted outright.
const MIN_UPPER_UID: u32 = 100_000;

fn handle(request: &Value, socket_uid: u32, peer_uid: u32) -> Value {
    if peer_uid != socket_uid {
        return json!({"ok": false, "error": "this socket is for the agent account only"});
    }
    // the gid comes from the account's own record, never the request: a request's "gid" used to be trusted outright, and could
    // name any group, including 0 (I-269)
    let Some((_, trusted_gid, home)) = peer_app(peer_uid) else {
        return json!({"ok": false, "error": "the caller is not the agent account"});
    };
    let action = request["action"].as_str().unwrap_or("");
    let lab = request["lab"].as_str().unwrap_or("");
    let node = request["node"].as_str().unwrap_or("");
    let dir = match node_dir(&home, lab, node, peer_uid) {
        Ok(dir) => dir,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let mount = dir.join("disk");
    let upper_uid = || -> Result<u32, Value> {
        match request["upper_uid"].as_u64() {
            None => Ok(peer_uid),
            Some(id) if (MIN_UPPER_UID as u64..1 << 32).contains(&id) => Ok(id as u32),
            Some(_) => Err(json!({"ok": false, "error": "the owning id is not one of this computer's containers"})),
        }
    };
    match action {
        "status" => {
            json!({"ok": true, "mounted": is_mounted(&mount), "path": mount.to_string_lossy()})
        }
        "release" => {
            if is_mounted(&mount) {
                if let Err(e) = run("umount", &[&mount.to_string_lossy()]) {
                    if let Err(e2) = run("umount", &["-l", &mount.to_string_lossy()]) {
                        return json!({"ok": false, "error": format!("{e}; {e2}")});
                    }
                }
            }
            json!({"ok": true, "mounted": false, "path": mount.to_string_lossy()})
        }
        "prepare" => {
            let upper_uid = match upper_uid() {
                Ok(id) => id,
                Err(e) => return e,
            };
            let gid = trusted_gid;
            let image = dir.join("disk.img");
            if let Err(e) = not_a_link(&image) {
                return json!({"ok": false, "error": e});
            }
            if !image.exists() {
                let Some(gb) = request["gb"]
                    .as_u64()
                    .filter(|g| (1..=MAX_GB as u64).contains(g))
                else {
                    return json!({"ok": false, "error": "a new disk needs its size in GB"});
                };
                if let Err(e) = std::fs::File::create(&image)
                    .and_then(|file| file.set_len(gb * 1024 * 1024 * 1024))
                {
                    return json!({"ok": false, "error": format!("the disk file could not be made: {e}")});
                }
                let image_s = image.to_string_lossy().to_string();
                let owner = format!("{peer_uid}:{gid}");
                if let Err(e) = run("chown", &[&owner, &image_s]) {
                    let _ = std::fs::remove_file(&image);
                    return json!({"ok": false, "error": format!("the disk file could not be given to the account: {e}")});
                }
                if let Err(e) = run(
                    "mkfs.ext4",
                    &[
                        "-q",
                        "-F",
                        "-m",
                        "0",
                        "-E",
                        "lazy_itable_init=1,nodiscard",
                        &image_s,
                    ],
                ) {
                    let _ = std::fs::remove_file(&image);
                    return json!({"ok": false, "error": format!("the disk could not be formatted: {e}")});
                }
            }
            if let Err(e) = mount_and_folders(&image, &mount, peer_uid, gid, upper_uid) {
                return json!({"ok": false, "error": e});
            }
            json!({"ok": true, "mounted": true, "path": mount.to_string_lossy()})
        }
        "reset" => {
            // a wipe: throw away what is on the sized disk, keep its size
            let image = dir.join("disk.img");
            if let Err(e) = not_a_link(&image) {
                return json!({"ok": false, "error": e});
            }
            if !image.is_file() {
                return json!({"ok": false, "error": "the container has no disk"});
            }
            if is_mounted(&mount) {
                if let Err(e) = run("umount", &[&mount.to_string_lossy()]) {
                    if let Err(e2) = run("umount", &["-l", &mount.to_string_lossy()]) {
                        return json!({"ok": false, "error": format!("the disk could not be unmounted: {e}; {e2}")});
                    }
                }
            }
            let upper_uid = match upper_uid() {
                Ok(id) => id,
                Err(e) => return e,
            };
            let gid = trusted_gid;
            let image_s = image.to_string_lossy().to_string();
            if let Err(e) = run(
                "mkfs.ext4",
                &[
                    "-q",
                    "-F",
                    "-m",
                    "0",
                    "-E",
                    "lazy_itable_init=1,nodiscard",
                    &image_s,
                ],
            ) {
                return json!({"ok": false, "error": format!("the disk could not be formatted: {e}")});
            }
            if let Err(e) = mount_and_folders(&image, &mount, peer_uid, gid, upper_uid) {
                return json!({"ok": false, "error": e});
            }
            json!({"ok": true, "mounted": true, "path": mount.to_string_lossy()})
        }
        _ => json!({"ok": false, "error": "the action must be prepare, reset, status or release"}),
    }
}

/// The helper's whole life: one socket, one request at a time, the account that owns it and no one else.
pub fn serve() -> Result<(), String> {
    let Some((uid, gid, _)) = agent_account() else {
        return Err(
            "the nervi-agent account is not on this computer; the helper is not needed".into(),
        );
    };
    if let Some(dir) = Path::new(SOCKET).parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("could not make {}: {e}", dir.display()))?;
    }
    let _ = std::fs::remove_file(SOCKET);
    let listener =
        UnixListener::bind(SOCKET).map_err(|e| format!("could not listen on {SOCKET}: {e}"))?;
    // only the agent account may connect; the peer uid is checked again for every request
    let _ = std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600));
    let owner = format!("{uid}:{gid}");
    let _ = run("chown", &[&owner, SOCKET]);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        // One request at a time: lxc-attach creates a user namespace for the attach, and a request handled on a spawned thread of a
        // multi-threaded process was refused the uid map (Operation not permitted on /proc/<pid>/uid_map). An attach shell returns at
        // once (its child runs on), so a console does not hold the disk or exec requests behind it.
        let _ = answer(stream, uid);
    }
    Ok(())
}

/// The uid on the other end of the socket (SO_PEERCRED), the check that only the agent account may ask for anything.
fn peer_uid(stream: &UnixStream) -> u32 {
    use std::os::unix::io::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ok = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ok == 0 {
        cred.uid
    } else {
        u32::MAX
    }
}

fn answer(stream: UnixStream, socket_uid: u32) -> Result<(), String> {
    let peer_uid = peer_uid(&stream);
    stream.set_read_timeout(Some(ANSWER_TIMEOUT)).ok();
    stream.set_write_timeout(Some(ANSWER_TIMEOUT)).ok();
    let (line, fd) = receive(&stream)?;
    let request: Value =
        serde_json::from_str(&line).map_err(|e| format!("the request is not JSON: {e}"))?;
    if request["action"] == "vm" {
        // a start or a definition can take a while: it must not hold up a console or a disk. (Only an attach needs the one thread.)
        let allowed = peer_uid == socket_uid;
        let home = home_of(peer_uid);
        std::thread::spawn(move || {
            let reply = match home.filter(|_| allowed) {
                Some(home) => crate::vmbroker::serve(&request["vm"], &home),
                None => json!({"ok": false, "error": "this socket is for the agent account only"}),
            };
            let mut out = stream;
            let _ = writeln!(out, "{reply}");
        });
        return Ok(());
    }
    let mut restart = false;
    let reply = match request["action"].as_str().unwrap_or("") {
        "version" => version_request(socket_uid, peer_uid),
        "update" => {
            let reply = update_request(&request, socket_uid, peer_uid);
            restart = reply["restarting"] == json!(true);
            reply
        }
        "attach" => attach_exec(&request, socket_uid, peer_uid),
        "attach_shell" => attach_shell_request(&request, socket_uid, peer_uid, fd),
        "move_vm" => move_vm_request(&request, socket_uid, peer_uid),
        _ => handle(&request, socket_uid, peer_uid),
    };
    let mut out = stream;
    let sent = writeln!(out, "{reply}").map_err(|e| e.to_string());
    if restart {
        // the new copy is in place: systemd (`Restart=always`) starts it. Attached shells are units of their own and stay.
        eprintln!("nervi-disk: its program was updated; starting the new one");
        std::process::exit(0);
    }
    sent
}

/// `version`: what the helper is, and whether it can follow the agent's updates by itself (its own copy and a key to check them).
fn version_request(socket_uid: u32, peer_uid: u32) -> Value {
    if peer_uid != socket_uid {
        return json!({"ok": false, "error": "this socket is for the agent account only"});
    }
    let own_copy = std::fs::read_link("/proc/self/exe").is_ok_and(|exe| {
        exe.to_string_lossy().starts_with(crate::helper_copy::DIR)
    });
    json!({"ok": true, "version": crate::VERSION, "own_copy": own_copy,
           "keyed": crate::helper_copy::trusted_key(Path::new(crate::helper_copy::DIR)).is_some()})
}

/// `update {manifest, signature}`: follow the agent's release (`helper_copy::follow`, which trusts only the signature).
fn update_request(request: &Value, socket_uid: u32, peer_uid: u32) -> Value {
    if peer_uid != socket_uid {
        return json!({"ok": false, "error": "this socket is for the agent account only"});
    }
    let Some(home) = home_of(peer_uid) else {
        return json!({"ok": false, "error": "the caller is not the agent account"});
    };
    match crate::helper_copy::follow(
        Path::new(crate::helper_copy::DIR),
        &home.join("bin/nervi-agent"),
        request["manifest"].as_str().unwrap_or(""),
        request["signature"].as_str().unwrap_or(""),
        &crate::vm::host_arch(),
        crate::VERSION,
    ) {
        Ok(changed) => json!({"ok": true, "restarting": changed}),
        Err(e) => json!({"ok": false, "error": e}),
    }
}

/// Reads the request line and any file descriptor sent with it (SCM_RIGHTS). A request is one small line.
fn receive(stream: &UnixStream) -> Result<(String, Option<OwnedFd>), String> {
    let mut buf = [0u8; 65_536];
    let mut control = [0u8; 128];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len() as _;
    let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, 0) };
    if n <= 0 {
        return Err("the request could not be read".into());
    }
    let mut fd = None;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if !cmsg.is_null()
            && (*cmsg).cmsg_level == libc::SOL_SOCKET
            && (*cmsg).cmsg_type == libc::SCM_RIGHTS
        {
            let data = libc::CMSG_DATA(cmsg) as *const RawFd;
            fd = Some(OwnedFd::from_raw_fd(*data));
        }
    }
    // the first chunk may be only part of the line (a writer that sends it in pieces): read on until the newline or the cap, so a
    // request is never cut in half. The descriptor, if any, came with the first chunk.
    let mut all = buf[..n as usize].to_vec();
    while !all.contains(&b'\n') && all.len() < 65_536 {
        let mut more = [0u8; 8192];
        let read = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                more.as_mut_ptr() as *mut libc::c_void,
                more.len(),
                0,
            )
        };
        if read <= 0 {
            break;
        }
        all.extend_from_slice(&more[..read as usize]);
    }
    let line = String::from_utf8_lossy(&all)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    Ok((line, fd))
}

/// The container's LXC name from a lab and a node, each plain (`l136`, `n2`).
fn container_name(lab: &str, node: &str) -> Result<String, String> {
    if safe_name(lab, 'l').is_none() || safe_name(node, 'n').is_none() {
        return Err("the lab or node is not one of this computer's".into());
    }
    Ok(format!("nervi-{lab}-{node}"))
}

/// The root `lxc-attach` command for a running container of this account, with the arguments the agent asked for after `--`.
/// The real, kernel-placed init pid of a container, found by its cgroup rather than by asking LXC's own lookup: whoever can bind
/// `@<lxc_dir>/<name>/command` (an abstract socket, which has no access control at all — proven on NODE1, I-271) before a real
/// container of that name exists controls what `lxc-attach`'s own "is it running, what is its pid" query answers. `lxc.payload.<name>`
/// is a cgroup path component the kernel only has once `lxc-start` has genuinely placed the container's processes there (confirmed on
/// NODE1: a running container's own `/proc/<pid>/cgroup` ends `…/lxc.payload.nervi-<lab>-<node>/init.scope`), so it cannot be faked
/// without actually running a real container under that name.
fn real_container_pid(name: &str) -> Option<u32> {
    let marker = format!("/lxc.payload.{name}/");
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(cgroup) = std::fs::read_to_string(entry.path().join("cgroup")) else {
            continue;
        };
        // a running container is usually many processes (init and everything it started), every one of them under this same cgroup
        // path and sharing the same user namespace as its init: any one of them is equally good proof that this container is real
        if cgroup.contains(&marker) {
            return Some(pid);
        }
    }
    None
}

/// Whether `pid`'s user namespace differs from the host's own (`/proc/1`): the one sanity check that an *unprivileged* container is
/// not, somehow, running in the host's own namespaces. A genuinely privileged container (the owner's own choice, PROMPT §5) is meant
/// to have none of its own, so this is skipped for one.
fn genuinely_namespaced(pid: u32) -> bool {
    let host = std::fs::read_link("/proc/1/ns/user");
    let target = std::fs::read_link(format!("/proc/{pid}/ns/user"));
    matches!((host, target), (Ok(h), Ok(t)) if h != t)
}

fn attach_command(
    home: &Path,
    lab: &str,
    node: &str,
    uid: u32,
    argv: &[String],
    shell: bool,
) -> Result<Command, String> {
    let name = container_name(lab, node)?;
    // the node must be one of this account's own (never a symlink standing in for it), and not a privileged one
    let dir = node_dir(home, lab, node, uid)?;
    let meta = std::fs::read_to_string(dir.join("node.json"))
        .map_err(|e| format!("there is no such container: {e}"))?;
    let node_json: Value = serde_json::from_str(&meta)
        .map_err(|e| format!("the container's record is not valid: {e}"))?;
    if node_json["kind"] != json!("ct") {
        return Err("that is not a container".into());
    }
    // ground truth from the kernel, not from lxc-attach's own (forgeable) lookup of this name (I-271)
    let privileged = node_json["privileged"] == json!(true);
    match real_container_pid(&name) {
        Some(pid) if privileged || genuinely_namespaced(pid) => {}
        Some(_) => return Err("that container is not confined; refusing to attach".into()),
        None => return Err("there is no running container of that name".into()),
    }
    let lxc_attach = crate::doctor::locate("lxc-attach")
        .ok_or_else(|| "lxc-attach is not installed".to_string())?;
    let lxc_dir = home.join(".local/share/lxc");
    let mut cmd = Command::new(lxc_attach);
    cmd.arg("-P").arg(&lxc_dir).arg("-n").arg(&name);
    // a console gets the same empty environment a login shell had when the agent started it itself (console.rs)
    if shell {
        cmd.arg("--clear-env")
            .args(["-v", "TERM=xterm-256color", "-v", "HOME=/root"])
            .args([
                "-v",
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ]);
    }
    cmd.arg("--");
    cmd.args(argv);
    cmd.env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LC_ALL", "C")
        .env("HOME", "/root");
    Ok(cmd)
}

fn check_argv(request: &Value) -> Result<Vec<String>, String> {
    let list = request["argv"]
        .as_array()
        .ok_or_else(|| "the command is missing".to_string())?;
    if list.is_empty() || list.len() > 64 {
        return Err("the command is empty or too long".into());
    }
    let mut argv = Vec::with_capacity(list.len());
    for arg in list {
        let text = arg
            .as_str()
            .ok_or_else(|| "a command part is not text".to_string())?;
        if text.len() > 4096 || text.contains('\0') {
            return Err("a command part is too long".into());
        }
        argv.push(text.to_string());
    }
    Ok(argv)
}

/// Starts `command` as a transient systemd unit of its own. This helper is sandboxed (`NoNewPrivileges`, `RestrictAddressFamilies`),
/// both are inherited by every child and cannot be taken off again: a shell attached from here had no network at all ("Address family
/// not supported by protocol" for ping, ip and DNS) and `sudo` could not work. systemd starts the unit clean; the helper keeps its sandbox.
/// The argument list is passed through as it is: no shell reads it.
fn in_clean_unit(command: &Command, options: &[String]) -> Command {
    let mut run = Command::new(
        crate::doctor::locate("systemd-run").unwrap_or_else(|| PathBuf::from("systemd-run")),
    );
    run.args(["--quiet", "--collect", "--service-type=exec"]);
    run.args(options);
    for (key, value) in command.get_envs() {
        if let Some(value) = value {
            let mut pair = std::ffi::OsString::from("--setenv=");
            pair.push(key);
            pair.push("=");
            pair.push(value);
            run.arg(pair);
        }
    }
    run.arg("--").arg(command.get_program()).args(command.get_args());
    run.env_clear().env(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );
    run
}

/// The path of the terminal behind a descriptor, only when it is a pseudo-terminal (`/dev/pts/<number>`).
fn pts_path(fd: RawFd) -> Result<String, String> {
    let path = std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .map_err(|e| format!("the terminal has no name: {e}"))?;
    let text = path.to_string_lossy().into_owned();
    match text.strip_prefix("/dev/pts/") {
        Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => Ok(text),
        _ => Err("that is not a terminal".into()),
    }
}

/// `attach`: run one command in the container and return what it printed, as root (the agent cannot enter a sliced container's cgroup).
fn attach_exec(request: &Value, socket_uid: u32, peer_uid: u32) -> Value {
    if peer_uid != socket_uid {
        return json!({"ok": false, "error": "this socket is for the agent account only"});
    }
    let Some((_, _, home)) = peer_app(peer_uid) else {
        return json!({"ok": false, "error": "the caller is not the agent account"});
    };
    let (lab, node) = (
        request["lab"].as_str().unwrap_or(""),
        request["node"].as_str().unwrap_or(""),
    );
    let argv = match check_argv(request) {
        Ok(v) => v,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let cmd = match attach_command(&home, lab, node, peer_uid, &argv, false) {
        Ok(c) => c,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let input = request["input"].as_str().map(|s| s.to_string());
    let timeout = request["timeout"].as_u64().unwrap_or(60).clamp(1, 120);
    let mut cmd = in_clean_unit(
        &cmd,
        &[
            "--wait".into(),
            "--pipe".into(),
            "-p".into(),
            // killing systemd-run does not stop the unit it started: the unit has its own limit
            format!("RuntimeMaxSec={}", timeout + 1),
        ],
    );
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return json!({"ok": false, "error": format!("lxc-attach could not start: {e}")}),
    };
    if let Some(text) = input {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
    }
    let Finished { status, out, err } = match finish(child, Duration::from_secs(timeout), 1 << 20) {
        Ok(done) => done,
        Err(e) => return json!({"ok": false, "error": format!("lxc-attach could not be waited for: {e}")}),
    };
    match status {
        Some(s) => json!({"ok": s.success(), "out": out, "err": err, "status": s.code()}),
        None => {
            json!({"ok": false, "out": out, "err": err, "error": format!("the command did not finish in {timeout} s")})
        }
    }
}

/// What a program printed and how it ended (`status` None: it was ended for taking too long).
pub(crate) struct Finished {
    pub status: Option<std::process::ExitStatus>,
    pub out: String,
    pub err: String,
}

/// Waits for a child while reading what it prints. Reading only after it has ended would stop it for good once a pipe is full
/// (about 64 KB): a command with a long answer never ended and was reported as too slow. At most `keep` bytes of each are kept.
pub(crate) fn finish(mut child: std::process::Child, limit: Duration, keep: u64) -> std::io::Result<Finished> {
    fn reader(pipe: Option<impl Read + Send + 'static>, keep: u64) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = (&mut pipe).take(keep).read_to_end(&mut kept);
                // the rest is read and dropped, so the program is never left waiting
                let _ = std::io::copy(&mut pipe, &mut std::io::sink());
            }
            String::from_utf8_lossy(&kept).into_owned()
        })
    }
    let out = reader(child.stdout.take(), keep);
    let err = reader(child.stderr.take(), keep);
    let started = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None if started.elapsed() < limit => std::thread::sleep(Duration::from_millis(25)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // a program that left a child holding the pipe open must not hold the answer back for ever
    let wait_for = |handle: std::thread::JoinHandle<String>| {
        let until = Instant::now() + Duration::from_secs(2);
        while !handle.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        if handle.is_finished() { handle.join().unwrap_or_default() } else { String::new() }
    };
    Ok(Finished { status, out: wait_for(out), err: wait_for(err) })
}

/// `attach_shell`: run a shell in the container on the pty slave the agent sent, so its console works inside the slice.
fn attach_shell_request(
    request: &Value,
    socket_uid: u32,
    peer_uid: u32,
    fd: Option<OwnedFd>,
) -> Value {
    if peer_uid != socket_uid {
        return json!({"ok": false, "error": "this socket is for the agent account only"});
    }
    let Some((_, _, home)) = peer_app(peer_uid) else {
        return json!({"ok": false, "error": "the caller is not the agent account"});
    };
    let Some(fd) = fd else {
        return json!({"ok": false, "error": "the terminal was not sent"});
    };
    // only a pty slave: a host file or socket here would make root write where it must not
    let valid = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(fd.as_raw_fd(), &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFCHR
            && libc::major(st.st_rdev) == 136
            && libc::isatty(fd.as_raw_fd()) == 1
    };
    if !valid {
        return json!({"ok": false, "error": "that is not a terminal"});
    }
    let (lab, node) = (
        request["lab"].as_str().unwrap_or(""),
        request["node"].as_str().unwrap_or(""),
    );
    let argv = match check_argv(request) {
        Ok(v) => v,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let cmd = match attach_command(&home, lab, node, peer_uid, &argv, true) {
        Ok(c) => c,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let tty = match pts_path(fd.as_raw_fd()) {
        Ok(t) => t,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    // systemd opens the pseudo-terminal itself and makes it the unit's controlling terminal, so a resize still reaches the shell
    let mut options: Vec<String> = Vec::new();
    for property in ["StandardInput=tty", "StandardOutput=tty", "StandardError=tty"] {
        options.extend(["-p".into(), property.into()]);
    }
    options.extend(["-p".into(), format!("TTYPath={tty}")]);
    let mut run = in_clean_unit(&cmd, &options);
    run.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // `--service-type=exec`: systemd-run answers once the shell has started, or says why it did not
    match run.output() {
        Ok(out) if out.status.success() => {
            drop(fd);
            json!({"ok": true})
        }
        Ok(out) => {
            json!({"ok": false, "error": format!("the shell could not start: {}", String::from_utf8_lossy(&out.stderr).trim())})
        }
        Err(e) => json!({"ok": false, "error": format!("the shell could not start: {e}")}),
    }
}

// ---- the agent's side

fn ask(request: &Value) -> Result<Value, String> {
    accepted(exchange(request)?)
}

/// Asks the helper and returns its answer as it is.
fn exchange(request: &Value) -> Result<Value, String> {
    let mut stream = connect()?;
    // One write for the whole request: the helper frames a request by its newline, and `writeln!` would send a `Value` in several
    // pieces, so it could read a prefix of the JSON and close the connection (the agent then saw a broken pipe).
    let mut line = request.to_string();
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("the helper could not be asked: {e}"))?;
    read_line_answer(stream)
}

fn read_answer_stream(stream: UnixStream) -> Result<Value, String> {
    accepted(read_line_answer(stream)?)
}

fn read_line_answer(stream: UnixStream) -> Result<Value, String> {
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|e| format!("the helper did not answer: {e}"))?;
    serde_json::from_str(&line).map_err(|e| format!("the helper's answer is not JSON: {e}"))
}

fn accepted(answer: Value) -> Result<Value, String> {
    if answer["ok"] == json!(true) {
        Ok(answer)
    } else {
        Err(answer["error"]
            .as_str()
            .unwrap_or("the helper refused")
            .to_string())
    }
}

/// What a computer's owner must run once when the helper is from before it had a copy of its own, in a few words for the machine page.
pub fn needs_setup() -> Option<String> {
    if !available() {
        return None;
    }
    let program = || std::env::current_exe().map_or_else(|_| "nervi-agent".to_string(), |p| p.display().to_string());
    let own = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    // CAP_SYS_ADMIN (bit 21) still held: a service file from before the agent could do without it
    if holds(&own, 21) {
        return Some(format!("Run once: sudo {} helper-install (takes rights off the agent)", program()));
    }
    if let Some(gid) = crate::vmbroker::libvirt_gid() {
        if crate::vmbroker::status_holds_group(&own, gid) {
            return Some(format!("Run once: sudo {} helper-install (takes the libvirt group off)", program()));
        }
    }
    let current = ask(&json!({"action": "version"}))
        .is_ok_and(|v| v["own_copy"] == json!(true) && v["keyed"] == json!(true));
    (!current).then(|| format!("Run once: sudo {} helper-install (the root helper is old)", program()))
}

/// Whether the `CapEff` line of a `/proc/<pid>/status` has capability number `bit`.
fn holds(status: &str, bit: u32) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|v| v & (1 << bit) != 0)
}

/// After the agent has connected: the helper is asked to follow the release the agent runs. Nothing to do for a computer that has
/// not been updated since the helper got its own copy, and an older helper only says it does not know the request.
pub fn ask_to_follow(state_dir: &Path) {
    if !available() {
        return;
    }
    let Some((manifest, signature)) = crate::helper_copy::kept_release(state_dir) else {
        return;
    };
    let ours = crate::update::parse_manifest(&manifest, &crate::vm::host_arch())
        .is_ok_and(|m| m.version == crate::VERSION);
    if !ours {
        return;
    }
    match ask(&json!({"action": "update", "manifest": manifest, "signature": signature})) {
        Ok(answer) if answer["restarting"] == json!(true) => {
            eprintln!("nervi-agent: the root helper is following this update");
        }
        Ok(_) => {}
        Err(why) => eprintln!("nervi-agent: the root helper did not follow this update: {why}"),
    }
}

/// One request about a virtual machine (`vmbroker.rs`): what libvirt printed, or why not.
pub fn vm(request: Value) -> Result<String, String> {
    Ok(ask(&json!({"action": "vm", "vm": request}))?["out"].as_str().unwrap_or("").to_string())
}

/// Is the helper installed and listening? (An older install has none, and the container then keeps the computer's disk, as before.)
pub fn available() -> bool {
    Path::new(SOCKET).exists()
}

/// Makes (when `gb` is given and the image is new), formats and mounts the node's disk, and makes the overlay's folders on it.
pub fn prepare(
    lab: &str,
    node: &str,
    gb: Option<u32>,
    uid: u32,
    gid: u32,
    upper_uid: u32,
) -> Result<(), String> {
    let mut request = json!({"action": "prepare", "lab": lab, "node": node, "uid": uid, "gid": gid, "upper_uid": upper_uid});
    if let Some(gb) = gb {
        request["gb"] = json!(gb);
    }
    ask(&request).map(|_| ())
}

/// Formats the node's disk again and mounts it, for a wipe (the size stays).
pub fn reset(lab: &str, node: &str, uid: u32, gid: u32, upper_uid: u32) -> Result<(), String> {
    ask(&json!({"action": "reset", "lab": lab, "node": node, "uid": uid, "gid": gid, "upper_uid": upper_uid})).map(|_| ())
}

/// Unmounts the node's disk (before the image is removed or the container is wiped).
pub fn release(lab: &str, node: &str) -> Result<(), String> {
    ask(&json!({"action": "release", "lab": lab, "node": node})).map(|_| ())
}

/// The node's own `cpu_owner`, from its `node.json` (written by the agent itself when the guest started): the only source `move_vm`
/// trusts for who the guest's CPU slice belongs to.
fn trusted_owner(dir: &Path) -> Result<u64, String> {
    let text = std::fs::read_to_string(dir.join("node.json"))
        .map_err(|e| format!("there is no such node: {e}"))?;
    let node_json: Value = serde_json::from_str(&text).map_err(|_| "the node's record is not valid".to_string())?;
    node_json["cpu_owner"]
        .as_u64()
        .filter(|o| crate::slice::valid_owner(*o))
        .ok_or_else(|| "this node has no CPU owner recorded".to_string())
}

/// `move_vm`: puts a lab's QEMU guest into a leaf cgroup under the lab's CPU slice. libvirt starts a guest in a scope of its own and
/// only root may move a running process between cgroups, so the helper does it; the guest's slice was made by the agent first.
///
/// Neither the lab/node nor the owner used to be checked against anything of the caller's own: `safe_name` only checked their shape
/// (plain letters and digits), and the request's "owner" was trusted outright. Proven on NODE1 (I-270): as the plain `nervi-agent`
/// account, a process with no connection to any real guest — a crafted command line naming an arbitrary `lab`/`node` — was moved by
/// root into the cgroup of a *different* `owner`/`lab` than anything this account's own files record for that node, which on a
/// computer shared between people is another person's CPU slice. The lab and node must now be one of this account's own (`node_dir`,
/// the same check `prepare` and `attach` use), and the owner comes only from that node's own `node.json` (`cpu_owner`, written by the
/// agent itself when the guest started), never from the request.
fn move_vm_request(request: &Value, socket_uid: u32, peer_uid: u32) -> Value {
    if peer_uid != socket_uid {
        return json!({"ok": false, "error": "this socket is for the agent account only"});
    }
    let Some((_, _, home)) = peer_app(peer_uid) else {
        return json!({"ok": false, "error": "the caller is not the agent account"});
    };
    let (lab, node) = (
        request["lab"].as_str().unwrap_or(""),
        request["node"].as_str().unwrap_or(""),
    );
    let dir = match node_dir(&home, lab, node, peer_uid) {
        Ok(dir) => dir,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let owner = match trusted_owner(&dir) {
        Ok(owner) => owner,
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let domain = format!("nervi-{lab}-{node}");
    // the same nested path systemd made for the agent (slice.rs), for the account that owns this socket, never for root
    let slice = crate::slice::cgroup_dir_for(peer_uid, owner, lab);
    let leaf = slice.join("qemu");
    if !slice.join("cpu.max").is_file() {
        return json!({"ok": false, "error": format!("the CPU slice for lab {lab} is not there yet ({})", slice.display())});
    }
    // a guest takes a moment to appear after `virsh start`: look for it, and for its threads, for a short while
    let mut moved = Vec::new();
    for _ in 0..40 {
        let pids = qemu_pids(&domain);
        if !pids.is_empty() {
            if let Err(e) = std::fs::create_dir_all(&leaf) {
                return json!({"ok": false, "error": format!("could not make {}: {e}", leaf.display())});
            }
            let procs = leaf.join("cgroup.procs");
            let mut all = true;
            for pid in pids {
                if std::fs::write(&procs, format!("{pid}")).is_err() {
                    all = false;
                } else {
                    moved.push(pid);
                }
            }
            if all {
                return json!({"ok": true, "moved": moved, "slice": slice.to_string_lossy()});
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    json!({"ok": false, "error": format!("no QEMU process for {domain} could be moved into its CPU slice")})
}

/// The pids whose command line names this libvirt domain (`-name guest=<domain>,debug-threads=on`), whatever their parent.
fn qemu_pids(domain: &str) -> Vec<u32> {
    let marker = format!("guest={domain},");
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let text = String::from_utf8_lossy(&cmdline);
        if text.contains("qemu-system") && text.contains(&marker) {
            found.push(pid);
        }
    }
    found
}

/// The result of one command run in a container by the root helper.
pub struct Attached {
    pub ok: bool,
    pub out: String,
    pub err: String,
}

/// Runs one command in the container as root (the agent cannot enter a sliced container's cgroup itself).
pub fn attach(
    lab: &str,
    node: &str,
    argv: &[String],
    input: Option<&str>,
    timeout: u32,
) -> Result<Attached, String> {
    let request = json!({"action": "attach", "lab": lab, "node": node, "argv": argv, "input": input, "timeout": timeout});
    attached(exchange(&request)?)
}

/// A command that ran and exited with an error is an answer (its status and what it printed), not a refusal: a probe that asks
/// whether a service is active, or a ping nobody answers, used to come back as "the helper refused" with nothing else.
fn attached(answer: Value) -> Result<Attached, String> {
    if answer["ok"] != json!(true) && !answer["status"].is_number() {
        return Err(answer["error"]
            .as_str()
            .unwrap_or("the helper refused")
            .to_string());
    }
    Ok(Attached {
        ok: answer["ok"] == json!(true),
        out: answer["out"].as_str().unwrap_or("").to_string(),
        err: answer["err"].as_str().unwrap_or("").to_string(),
    })
}

/// Runs a shell in the container on the pty `slave` the agent opened; the console then uses the pty master as it always did.
pub fn attach_shell(lab: &str, node: &str, argv: &[String], slave: RawFd) -> Result<(), String> {
    let request = json!({"action": "attach_shell", "lab": lab, "node": node, "argv": argv});
    let mut line = serde_json::to_string(&request).map_err(|e| e.to_string())?;
    line.push('\n');
    // `send_with_fd` reads the helper's answer on the same connection; a second, empty request here would simply wait (I-244)
    send_with_fd(&line, slave)
}

/// A request with a file descriptor attached (SCM_RIGHTS), then the answer.
fn send_with_fd(line: &str, fd: RawFd) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    let stream = connect()?;
    let mut iov = libc::iovec {
        iov_base: line.as_ptr() as *mut libc::c_void,
        iov_len: line.len(),
    };
    let mut control = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(&fd as *const RawFd, libc::CMSG_DATA(cmsg) as *mut RawFd, 1);
    }
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, 0) };
    if sent < 0 {
        return Err(format!(
            "the shell request could not be sent: {}",
            std::io::Error::last_os_error()
        ));
    }
    // keep the connection open for the answer
    let answer = read_answer_stream(stream)?;
    if answer["ok"] == json!(true) {
        Ok(())
    } else {
        Err(answer["error"]
            .as_str()
            .unwrap_or("the helper refused the shell")
            .to_string())
    }
}

fn connect() -> Result<UnixStream, String> {
    let stream = UnixStream::connect(SOCKET)
        .map_err(|e| format!("the helper is not running ({SOCKET}: {e})"))?;
    stream.set_read_timeout(Some(ANSWER_TIMEOUT)).ok();
    stream.set_write_timeout(Some(ANSWER_TIMEOUT)).ok();
    Ok(stream)
}

/// Takes a lab's QEMU guest into the lab's CPU slice (see `slice.rs`); root only, so it goes through the helper.
pub fn move_vm(lab: &str, node: &str, owner: u64) -> Result<u32, String> {
    let answer = ask(&json!({"action": "move_vm", "lab": lab, "node": node, "owner": owner}))?;
    Ok(answer["moved"].as_array().map(|a| a.len()).unwrap_or(0) as u32)
}

/// Whether the node's disk is mounted (the agent's own mount namespace cannot see it).
pub fn mounted(lab: &str, node: &str) -> Result<bool, String> {
    ask(&json!({"action": "status", "lab": lab, "node": node})).map(|a| a["mounted"] == json!(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_plain_numbers_after_their_letter() {
        assert_eq!(safe_name("l136", 'l'), Some("l136"));
        assert_eq!(safe_name("n2", 'n'), Some("n2"));
        assert_eq!(safe_name("l1x", 'l'), None);
        assert_eq!(safe_name("../etc", 'l'), None);
        assert_eq!(safe_name("", 'l'), None);
    }

    #[test]
    fn attach_trusts_the_kernels_cgroup_not_a_forgeable_lookup() {
        // no real container of this name has ever existed on this computer, so there is no cgroup marker for it, however an
        // attacker's own squatted abstract socket at the same name might answer lxc-attach's own lookup (I-271)
        assert!(real_container_pid("nervi-l999999-n999999").is_none());
    }

    #[test]
    fn an_ordinary_process_shares_the_hosts_own_user_namespace() {
        // this test process itself is not inside any container's user namespace, so it must read as unconfined: the same thing a
        // genuinely unprivileged container's init must NOT read as
        assert!(!genuinely_namespaced(std::process::id()));
    }

    #[test]
    fn move_vm_trusts_only_the_nodes_own_record_of_its_owner() {
        let base = std::env::temp_dir().join(format!("nervi-helper-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // no node.json at all
        assert!(trusted_owner(&base).unwrap_err().contains("no such node"));
        // not JSON
        std::fs::write(base.join("node.json"), "not json").unwrap();
        assert!(trusted_owner(&base).unwrap_err().contains("not valid"));
        // no cpu_owner recorded (an un-sliced node)
        std::fs::write(base.join("node.json"), r#"{"kind":"vm"}"#).unwrap();
        assert!(trusted_owner(&base).unwrap_err().contains("no CPU owner"));
        // 0 is never a real owner (I-270: the request used to default to it)
        std::fs::write(base.join("node.json"), r#"{"kind":"vm","cpu_owner":0}"#).unwrap();
        assert!(trusted_owner(&base).is_err());
        // the node's own record is the only source that is trusted
        std::fs::write(base.join("node.json"), r#"{"kind":"vm","cpu_owner":161}"#).unwrap();
        assert_eq!(trusted_owner(&base), Ok(161));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_symlinked_folder_is_refused() {
        let base = std::env::temp_dir().join(format!("nervi-helper-{}", std::process::id()));
        let home = base.join("home");
        std::fs::create_dir_all(home.join("nervi/labs")).unwrap();
        let target = base.join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, home.join("nervi/labs/l1")).unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(node_dir(&home, "l1", "n2", uid).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_command_that_failed_is_an_answer_and_a_refusal_is_not() {
        let failed = attached(json!({"ok": false, "status": 1, "out": "1 packets transmitted, 0 received", "err": ""})).unwrap();
        assert!(!failed.ok && failed.out.contains("0 received"));
        assert_eq!(attached(json!({"ok": false, "error": "that is not a container"})).err().unwrap(), "that is not a container");
    }

    #[test]
    fn a_link_at_the_disk_or_its_folders_is_refused() {
        let base = std::env::temp_dir().join(format!("nervi-helper-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // nothing there at all is fine (a new disk, a folder not yet made)
        assert!(not_a_link(&base.join("missing")).is_ok());
        let plain = base.join("disk.img");
        std::fs::write(&plain, "not a link").unwrap();
        assert!(not_a_link(&plain).is_ok());
        let elsewhere = base.join("elsewhere");
        std::fs::write(&elsewhere, "x").unwrap();
        let link = base.join("disk.img.link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        assert!(not_a_link(&link).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mount_and_folders_refuses_a_linked_image_or_mount_point() {
        let base = std::env::temp_dir().join(format!("nervi-helper-mountlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let real_image = base.join("real.img");
        std::fs::write(&real_image, "x").unwrap();
        let image_link = base.join("disk.img");
        std::os::unix::fs::symlink(&real_image, &image_link).unwrap();
        let mount = base.join("disk");
        let err = mount_and_folders(&image_link, &mount, 1000, 1000, 100_000).unwrap_err();
        assert!(err.contains("link"), "{err}");

        let real_dir = base.join("real-mount");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &mount).unwrap();
        let err = mount_and_folders(&real_image, &mount, 1000, 1000, 100_000).unwrap_err();
        assert!(err.contains("link"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_long_answer_does_not_stop_the_program() {
        let child = Command::new("sh")
            .args(["-c", "head -c 400000 /dev/zero | tr '\\0' 'a'; echo done >&2"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let done = finish(child, Duration::from_secs(20), 300_000).unwrap();
        assert!(done.status.unwrap().success());
        assert_eq!((done.out.len(), done.err.trim()), (300_000, "done"));
    }
}
