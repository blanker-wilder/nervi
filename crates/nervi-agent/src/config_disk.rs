//! A small FAT volume we make ourselves, for appliances that read their configuration from a config disk. It is not a GNS3 image or
//! format: the files are written by the agent and attached as an ordinary QEMU disk. Only models that opt in and whose image has been
//! tested with it use one.
//!
//! Two layouts share the same disk name:
//! * `files` — the files as the site names them, at the root of a 16 MB FAT volume.
//! * `junos_vmm` — the layout Juniper's `make-config.sh` makes for vJunos/vMX: 1 MB, label `vmm-data`, and one `vmm-config.tgz` whose
//!   `config/<file>` is the initial configuration. It is built here with `flate2`, not by mounting a loop device or running the script.

use fatfs::{FileSystem, FormatVolumeOptions, FsOptions};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const NAME: &str = "config.img";
pub const SIZE: u64 = 16 * 1024 * 1024;
const MAX_FILE: usize = 512 * 1024;

/// The Juniper layout: one 1 MB FAT volume labelled `vmm-data`, with a single `vmm-config.tgz` in its root.
pub const JUNIPER_SIZE: u64 = 1024 * 1024;
pub const JUNIPER_VOLUME: [u8; 11] = *b"vmm-data   ";
pub const JUNIPER_TGZ: &str = "vmm-config.tgz";
const MAX_JUNIPER_FILE: usize = 512 * 1024;

/// The disk beside the node's own disk. It is made once (empty) so QEMU can attach it even before a configuration is imported.
pub fn ensure(dir: &Path) -> Result<(), String> {
    let path = dir.join(NAME);
    if path.is_file() {
        hand_to_guest(&path);
        return Ok(());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("could not make the config disk folder: {e}"))?;
    write(dir, &BTreeMap::new())
}

/// Makes the empty disk in the layout this model uses. `files` is the old generic volume; `junos_vmm` is the Juniper one.
pub fn ensure_format(dir: &Path, format: &str) -> Result<(), String> {
    if format != "junos_vmm" {
        return ensure(dir);
    }
    let path = dir.join(NAME);
    if path.is_file() {
        hand_to_guest(&path);
        return Ok(());
    }
    write_juniper(dir, None)
}

/// Replaces every file on the disk. The new volume is written to a temporary file and moved into place, so an interrupted import never
/// leaves a half-written disk attached to a machine.
pub fn write(dir: &Path, files: &BTreeMap<String, String>) -> Result<(), String> {
    for (name, body) in files {
        if !valid_name(name) {
            return Err(format!("{name} is not a file name for the config disk"));
        }
        if body.len() > MAX_FILE {
            return Err(format!("{name} is too large for the config disk"));
        }
    }
    let encoded = files
        .iter()
        .map(|(name, body)| (name.clone(), body.as_bytes().to_vec()))
        .collect();
    write_volume(dir, SIZE, None, &encoded)
}

/// Writes the Juniper `vmm-config.tgz` disk. `file` is the name inside `config/` (usually `juniper.conf`); `None` writes a disk with an
/// empty `config/` folder, for a device that has already used its initial configuration.
pub fn write_juniper(dir: &Path, file: Option<(&str, &str)>) -> Result<(), String> {
    let mut entries: Vec<(String, u8, Vec<u8>)> =
        vec![("./".into(), b'5', Vec::new()), ("./config/".into(), b'5', Vec::new())];
    if let Some((name, text)) = file {
        if !valid_name(name) {
            return Err(format!("{name} is not a file name for the config disk"));
        }
        if text.len() > MAX_JUNIPER_FILE {
            return Err(format!("{name} is too large for the config disk"));
        }
        entries.push((format!("./config/{name}"), b'0', text.as_bytes().to_vec()));
    }
    let tgz = tar_gz(&entries)?;
    if tgz.len() as u64 > JUNIPER_SIZE / 2 {
        return Err("The configuration is too large for the Juniper config disk.".into());
    }
    let mut files = BTreeMap::new();
    files.insert(JUNIPER_TGZ.to_string(), tgz);
    write_volume(dir, JUNIPER_SIZE, Some(JUNIPER_VOLUME), &files)
}

pub fn read(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = dir.join(NAME);
    let file = File::open(&path).map_err(|_| "there is no config disk for this device yet".to_string())?;
    let fs = FileSystem::new(file, FsOptions::new()).map_err(|e| format!("could not read the config disk: {e}"))?;
    let mut out = BTreeMap::new();
    for entry in fs.root_dir().iter().flatten() {
        if entry.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if !valid_name(&name) {
            continue;
        }
        let mut body = String::new();
        entry
            .to_file()
            .take(MAX_FILE as u64)
            .read_to_string(&mut body)
            .map_err(|e| format!("could not read {name} from the config disk: {e}"))?;
        out.insert(name, body);
    }
    Ok(out)
}

/// The file and text on a Juniper disk, or a refusal when the disk has no `config/` file.
pub fn read_juniper(dir: &Path) -> Result<(String, String), String> {
    let path = dir.join(NAME);
    let mut file = File::open(&path).map_err(|_| "there is no config disk for this device yet".to_string())?;
    let fs = FileSystem::new(&mut file, FsOptions::new()).map_err(|e| format!("could not read the config disk: {e}"))?;
    let entry = fs
        .root_dir()
        .iter()
        .flatten()
        .find(|entry| !entry.is_dir() && entry.file_name() == JUNIPER_TGZ)
        .ok_or_else(|| "the config disk has no vmm-config.tgz".to_string())?;
    let mut bytes = Vec::new();
    entry
        .to_file()
        .take(JUNIPER_SIZE)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("could not read {JUNIPER_TGZ}: {e}"))?;
    let files = untar_gz(&bytes)?;
    files
        .into_iter()
        .find(|(name, _)| name.starts_with("./config/") && !name.ends_with('/'))
        .map(|(name, body)| {
            let name = name.trim_start_matches("./config/").to_string();
            let text = String::from_utf8(body).map_err(|_| format!("{name} on the config disk is not text"))?;
            Ok((name, text))
        })
        .unwrap_or_else(|| Err("the config disk has no configuration file".into()))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && name.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

fn write_volume(dir: &Path, size: u64, label: Option<[u8; 11]>, files: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("could not make the config disk folder: {e}"))?;
    let final_path = dir.join(NAME);
    let tmp_path = dir.join(format!("{NAME}.new"));
    let _ = std::fs::remove_file(&tmp_path);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("could not make the config disk: {e}"))?;
    file.set_len(size).map_err(|e| format!("could not size the config disk: {e}"))?;
    let mut options = FormatVolumeOptions::new();
    if let Some(label) = label {
        options = options.volume_label(label);
    }
    fatfs::format_volume(&mut file, options).map_err(|e| format!("could not format the config disk: {e}"))?;
    {
        let fs = FileSystem::new(file, FsOptions::new()).map_err(|e| format!("could not open the config disk: {e}"))?;
        let root = fs.root_dir();
        for (name, body) in files {
            let mut out = root
                .create_file(name)
                .map_err(|e| format!("could not write {name} on the config disk: {e}"))?;
            out.write_all(body).map_err(|e| format!("could not write {name} on the config disk: {e}"))?;
            out.flush().map_err(|e| format!("could not finish {name} on the config disk: {e}"))?;
        }
    }
    std::fs::rename(&tmp_path, &final_path).map_err(|e| format!("could not replace the config disk: {e}"))?;
    hand_to_guest(&final_path);
    Ok(())
}

/// QEMU opens the config disk read-write as its own user (`libvirt-qemu` on Debian and Ubuntu, `qemu` elsewhere), and libvirt is told
/// not to change owners (`seclabel dac none` in the machine's XML), so a file left 0644 for the agent is refused at start with
/// `Could not open '…/config.img': Permission denied` (incident I-132). The group is handed to that user and the mode is 0660, the same
/// rule the main disk gets; the owner stays the agent, which reads the disk to show and compare the configuration.
fn hand_to_guest(path: &Path) {
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    if let Some((_, gid)) = crate::vm::guest_owner() {
        if let Ok(c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
            unsafe {
                libc::chown(c.as_ptr(), !0, gid);
            }
        }
    }
}

/// A gzipped ustar archive. The entries are exactly the ones Juniper's script puts in `vmm-config.tgz`: `./`, `./config/` and the file.
fn tar_gz(entries: &[(String, u8, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut tar = Vec::new();
    for (name, kind, body) in entries {
        if name.len() > 100 {
            return Err(format!("{name} is too long for the config disk"));
        }
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        put_octal(&mut header[100..108], if *kind == b'5' { 0o755 } else { 0o644 });
        put_octal(&mut header[108..116], 0);
        put_octal(&mut header[116..124], 0);
        put_octal(&mut header[124..136], body.len() as u64);
        put_octal(&mut header[136..148], 0);
        header[156] = *kind;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[265..269].copy_from_slice(b"root");
        header[297..301].copy_from_slice(b"root");
        header[148..156].fill(b' ');
        let sum: u64 = header.iter().map(|b| *b as u64).sum();
        let check = format!("{sum:06o}");
        header[148..148 + check.len()].copy_from_slice(check.as_bytes());
        header[154] = 0;
        header[155] = b' ';
        tar.extend_from_slice(&header);
        tar.extend_from_slice(body);
        let pad = (512 - body.len() % 512) % 512;
        tar.extend(std::iter::repeat_n(0, pad));
    }
    tar.extend(std::iter::repeat_n(0, 1024));
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar).map_err(|e| format!("could not compress the config disk: {e}"))?;
    encoder.finish().map_err(|e| format!("could not finish the config disk: {e}"))
}

fn put_octal(field: &mut [u8], value: u64) {
    let text = format!("{value:0width$o}", width = field.len() - 1);
    let bytes = text.as_bytes();
    let take = bytes.len().min(field.len() - 1);
    field[..take].copy_from_slice(&bytes[bytes.len() - take..]);
    field[field.len() - 1] = 0;
}

fn untar_gz(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut decoder = GzDecoder::new(bytes);
    let mut tar = Vec::new();
    decoder.read_to_end(&mut tar).map_err(|e| format!("could not open {JUNIPER_TGZ}: {e}"))?;
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 512 <= tar.len() {
        let header = &tar[at..at + 512];
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let name = String::from_utf8_lossy(&header[..100]).trim_end_matches('\0').to_string();
        let size = parse_octal(&header[124..136]).unwrap_or(0) as usize;
        let kind = header[156];
        at += 512;
        if (kind == b'0' || kind == 0) && at + size <= tar.len() {
            out.push((name, tar[at..at + size].to_vec()));
        }
        at += size;
        at = (at + 511) & !511;
    }
    Ok(out)
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let text: String = field
        .iter()
        .take_while(|b| **b != 0 && **b != b' ')
        .map(|b| *b as char)
        .collect();
    u64::from_str_radix(text.trim(), 8).ok()
}

pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    let get = |key: &str| params.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    let (lab, node) = (get("lab"), get("node"));
    if !crate::vm::valid_name(&lab) || !crate::vm::valid_name(&node) {
        return Some(Err("that is not a lab or device name".into()));
    }
    let dir = crate::vm::Paths::from_env().node_dir(&lab, &node);
    match method {
        "configdisk_read" => Some(read(&dir).map(|files| json!({ "files": files }))),
        "configdisk_write" => {
            let files = params.get("files").and_then(Value::as_object).cloned().unwrap_or_default();
            let mut clean = BTreeMap::new();
            for (name, body) in files {
                let Some(body) = body.as_str() else {
                    return Some(Err(format!("{name} is not text")));
                };
                clean.insert(name, body.to_string());
            }
            Some(write(&dir, &clean).map(|_| json!({ "written": clean.keys().collect::<Vec<_>>() })))
        }
        "configdisk_ensure" => Some(ensure(&dir).map(|_| json!({ "ok": true }))),
        "configdisk_juniper_write" => {
            let file = get("file");
            let text = get("text");
            Some(write_juniper(&dir, Some((&file, &text))).map(|_| json!({ "written": [JUNIPER_TGZ, format!("config/{file}")] })))
        }
        "configdisk_juniper_read" => Some(read_juniper(&dir).map(|(file, text)| json!({ "file": file, "text": text }))),
        "configdisk_juniper_clear" => Some(write_juniper(&dir, None).map(|_| json!({ "ok": true }))),
        _ => None,
    }
}

#[allow(dead_code)]
fn path_for(dir: &Path) -> PathBuf {
    dir.join(NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("nervi-cfgdisk-{name}-{}", std::process::id()))
    }

    #[test]
    fn it_writes_and_reads_config_files() {
        let dir = temp("files");
        let _ = std::fs::remove_dir_all(&dir);
        let mut files = BTreeMap::new();
        files.insert("startup-config.cfg".to_string(), "hostname R1\n".to_string());
        files.insert("juniper.conf".to_string(), "set system host-name r1\n".to_string());
        write(&dir, &files).unwrap();
        assert_eq!(read(&dir).unwrap(), files);
        assert!(std::fs::metadata(dir.join(NAME)).unwrap().len() >= SIZE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_path_is_refused() {
        let dir = temp("bad");
        let mut files = BTreeMap::new();
        files.insert("../host".to_string(), "x".to_string());
        assert!(write(&dir, &files).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_juniper_disk_has_the_label_and_the_tarball() {
        let dir = temp("junos");
        let _ = std::fs::remove_dir_all(&dir);
        write_juniper(&dir, Some(("juniper.conf", "set system host-name r1\n"))).unwrap();
        let file = File::open(dir.join(NAME)).unwrap();
        assert_eq!(std::fs::metadata(dir.join(NAME)).unwrap().len(), JUNIPER_SIZE);
        let fs = FileSystem::new(file, FsOptions::new()).unwrap();
        assert_eq!(fs.volume_label(), "vmm-data");
        let mut bytes = Vec::new();
        fs.root_dir()
            .open_file(JUNIPER_TGZ)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        let files = untar_gz(&bytes).unwrap();
        assert!(files.iter().any(|(name, _)| name == "./config/juniper.conf"));
        assert_eq!(
            files.iter().find(|(name, _)| name == "./config/juniper.conf").map(|(_, body)| body.as_slice()),
            Some(b"set system host-name r1\n".as_slice())
        );
        assert_eq!(read_juniper(&dir).unwrap(), ("juniper.conf".into(), "set system host-name r1\n".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_juniper_disk_has_no_configuration_file() {
        let dir = temp("junos-empty");
        let _ = std::fs::remove_dir_all(&dir);
        write_juniper(&dir, None).unwrap();
        assert!(read_juniper(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_juniper_file_name_is_checked() {
        let dir = temp("junos-bad");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(write_juniper(&dir, Some(("../host", "x"))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Incident I-132: a config disk left 0644 for the agent was refused by QEMU ("Could not open ...: Permission denied") on a real
    /// host, so every start of a device whose image reads a config disk failed. The disk is now given to the guest's group, and a disk
    /// made by an older agent is repaired when the machine is applied again.
    #[test]
    fn the_config_disk_is_writable_by_the_guest() {
        let dir = temp("perms");
        let _ = std::fs::remove_dir_all(&dir);
        write_juniper(&dir, Some(("juniper.conf", "set system host-name r1\n"))).unwrap();
        let disk = dir.join(NAME);
        assert_eq!(std::fs::metadata(&disk).unwrap().permissions().mode() & 0o777, 0o660);

        // an old disk: 0644, made before the fix
        std::fs::set_permissions(&disk, std::fs::Permissions::from_mode(0o644)).unwrap();
        ensure_format(&dir, "junos_vmm").unwrap();
        assert_eq!(std::fs::metadata(&disk).unwrap().permissions().mode() & 0o777, 0o660);

        // the generic layout and the empty path hold to the same rule
        let generic = temp("perms-files");
        let _ = std::fs::remove_dir_all(&generic);
        write(&generic, &BTreeMap::new()).unwrap();
        assert_eq!(std::fs::metadata(generic.join(NAME)).unwrap().permissions().mode() & 0o777, 0o660);
        ensure(&generic).unwrap();
        assert_eq!(std::fs::metadata(generic.join(NAME)).unwrap().permissions().mode() & 0o777, 0o660);

        // the disk is still readable by the agent that wrote it
        assert_eq!(read_juniper(&dir).unwrap().0, "juniper.conf");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&generic);
    }
}
