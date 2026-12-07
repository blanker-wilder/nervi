//! The image store on this computer (PROMPT §4.2). Images live in `/var/lib/nervi/images` (`NERVI_IMAGES_DIR` changes it):
//!
//!   incoming/            files dropped by the owner (GNS3 style); scanned, never used as they are
//!   <sha256>.<ext>       the masters: read-only (mode 0444), named by the sha256 of their content, so one image is stored once
//!   <sha256>/rootfs/     a container image unpacked once, the read-only lower layer for every container made from it
//!
//! A file gets into the store three ways, all ending in the same master: adopted from `incoming/`, copied from a path inside an allowed
//! folder, or downloaded (from a web address, or from the site, which also checks the sha256 it promised).
//! Hashing and downloading take long, so they run as jobs: the request returns a job number at once and `image_job` reports how it is going.
//! Nothing here runs a shell; the one program started (`tar`, to unpack a container image) gets an argument list.

use crate::http::{self, Get};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const DEFAULT_DIR: &str = "/var/lib/nervi/images";

/// The image store, unless `NERVI_IMAGES_DIR` names another: `/var/lib/nervi/images` for a root install, the user's own folder otherwise.
pub fn default_dir() -> std::path::PathBuf {
    std::env::var("NERVI_IMAGES_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| crate::data_root().join("images"))
}
/// The most one download may be (a bigger image is refused).
pub const MAX_BYTES: u64 = 64 * 1024 * 1024 * 1024;

static PART_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Deletes a partial download when it goes out of scope, however the download ended (finished ones were moved away by then).
struct Partial(PathBuf);
impl Drop for Partial {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
/// Jobs kept to ask about; older finished ones are forgotten.
const KEEP_JOBS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Qcow2,
    Iso,
    Rootfs,
    /// A Cisco IOS image for Dynamips (an unpacked ELF for a big-endian MIPS processor).
    Ios,
    /// A Cisco IOU/IOL image (an ELF program for an Intel 386 processor).
    Iol,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Qcow2 => "qcow2",
            Kind::Iso => "iso",
            Kind::Rootfs => "rootfs",
            Kind::Ios => "ios",
            Kind::Iol => "iol",
        }
    }
}

/// What a file is, from its first bytes (never from its name): a qcow2 disk, an ISO installer, or a compressed tar for a container. Returns the
/// kind and the extension the master gets.
pub fn detect(path: &Path) -> Option<(Kind, &'static str)> {
    let mut file = File::open(path).ok()?;
    // Cisco images carry identifying text a little way in (and 64-bit IOU images need it to be told apart from other programs),
    // so a little more than the first twenty bytes is read. Nothing here reads the whole file: a disk image can be huge.
    let mut head = vec![0u8; 65_536];
    let n = file.read(&mut head).ok()?;
    let head = &head[..n];
    if let Some(found) = elf_kind(head) {
        return Some(found);
    }
    if head.starts_with(b"QFI\xfb") {
        return Some((Kind::Qcow2, "qcow2"));
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        return Some((Kind::Rootfs, "tar.gz"));
    }
    if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        return Some((Kind::Rootfs, "tar.xz"));
    }
    if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Some((Kind::Rootfs, "tar.zst"));
    }
    let mut iso = [0u8; 5];
    if file.seek(SeekFrom::Start(0x8001)).is_ok()
        && file.read_exact(&mut iso).is_ok()
        && &iso == b"CD001"
    {
        return Some((Kind::Iso, "iso"));
    }
    None
}

/// Text that every IOU/IOL image carries near its start, used together with the ELF header to tell an IOU image from any other Linux program.
/// The old validator only accepted a 32-bit Intel 386 ELF, so the 64-bit IOU images Cisco has published since IOS 15.6 (and some 32-bit builds
/// with another processor number) were refused as "a program that is not a Cisco image".
const IOU_MARKERS: [&[u8]; 8] = [
    b"i86bi",
    b"IOU",
    b"IOUS",
    b"iourc",
    b"IOURC",
    b"Cisco IOS Software",
    b"NETIO",
    b"iosd",
];

/// Is one of IOU's own strings in the first bytes of the file?
pub fn iou_signature(head: &[u8]) -> bool {
    IOU_MARKERS.iter().any(|marker| {
        head.windows(marker.len())
            .any(|window| window.eq_ignore_ascii_case(marker))
    })
}

/// A Cisco image is an ELF file: Dynamips runs a big-endian one (any processor number), IOU an Intel/AMD little-endian one (32-bit Intel 386,
/// or a 64-bit x86-64 image — Cisco publishes both, and the 64-bit ones are the ones in current use). A little-endian program that merely calls
/// itself an ELF program is not accepted unless it also carries IOU's own text.
pub fn elf_kind(head: &[u8]) -> Option<(Kind, &'static str)> {
    if head.len() < 20 || !head.starts_with(b"\x7fELF") {
        return None;
    }
    let machine = match head[5] {
        1 => u16::from_le_bytes([head[18], head[19]]),
        2 => u16::from_be_bytes([head[18], head[19]]),
        _ => return None,
    };
    // IOS images are big-endian ELF files for several processors (MIPS is 8, but images carry others, such as 97 or PowerPC 20): any is accepted
    if head[5] == 2 {
        return Some((Kind::Ios, "ios"));
    }
    if head[5] == 1 {
        // classic 32-bit IOU: Intel 386 (and the 486, which reports the same number)
        if machine == 3 {
            return Some((Kind::Iol, "iol"));
        }
        // current 64-bit IOU: x86-64, and older 32-bit builds whose processor number is not 3
        if iou_signature(head) {
            return Some((Kind::Iol, "iol"));
        }
    }
    None
}

const NOT_AN_IMAGE: &str = "not a qcow2 disk, an ISO, a container root (tar.gz, tar.xz, tar.zst) or a Cisco IOS or IOU image (an unpacked ELF file)";

/// Why `detect` found nothing: the file could not be opened (and why), or its first bytes are not those of an image Nervi knows.
fn not_recognised(path: &Path) -> String {
    match File::open(path) {
        Err(e) => format!("the file {} cannot be opened: {e}", path.display()),
        Ok(mut file) => {
            let mut head = [0u8; 20];
            let n = file.read(&mut head).unwrap_or(0);
            if n == 0 {
                return format!("the file {} is empty", path.display());
            }
            format!(
                "the file {} is {NOT_AN_IMAGE}; it seems to be {}",
                path.display(),
                what_it_seems(&head[..n])
            )
        }
    }
}

/// What a file that is not an image seems to be, from its first bytes, in words a person can act on (shown when an import is refused).
pub fn what_it_seems(head: &[u8]) -> String {
    let shown = hex(&head[..head.len().min(16)]);
    let text = String::from_utf8_lossy(&head[..head.len().min(16)]).to_lowercase();
    let guess = if head.starts_with(b"PK") {
        "a zip file: a packed Cisco .bin must be unzipped first (the image inside is what is needed)".to_string()
    } else if text.trim_start().starts_with("<!doctype")
        || text.trim_start().starts_with("<html")
        || text.trim_start().starts_with("<?xml")
    {
        "a web page, not the file: the address gave a page (a download page or an error), not the image itself".to_string()
    } else if head.starts_with(b"\x7fELF") && head.len() >= 20 {
        let (class, data) = (
            if head[4] == 2 { "64-bit" } else { "32-bit" },
            if head[5] == 2 {
                "big-endian"
            } else {
                "little-endian"
            },
        );
        let machine = if head[5] == 2 {
            u16::from_be_bytes([head[18], head[19]])
        } else {
            u16::from_le_bytes([head[18], head[19]])
        };
        format!("a program ({class}, {data}, processor number {machine}) that is not a Cisco IOS image (big-endian) or IOU image (Intel/AMD, little-endian)")
    } else if head.starts_with(b"BZh") {
        "a bzip2 file: unpack it first".to_string()
    } else {
        "not a kind of file Nervi knows".to_string()
    };
    format!("{guess} (it starts with {shown})")
}

fn first_bytes(path: &Path) -> Vec<u8> {
    let mut head = vec![0u8; 20];
    let n = File::open(path)
        .and_then(|mut f| f.read(&mut head))
        .unwrap_or(0);
    head.truncate(n);
    head
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A file name in `incoming/`: one plain name, no path.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('.')
        && !name.contains(['/', '\\', '\0'])
        && !name.chars().any(char::is_control)
}

/// How far a job is. `total` is 0 until it is known.
#[derive(Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
}

#[derive(Clone, Debug, PartialEq)]
enum State {
    Running,
    Done(Value),
    Failed(String),
}

struct Job {
    state: State,
    progress: Arc<Progress>,
}

#[derive(Default)]
struct Jobs {
    next: u64,
    map: HashMap<u64, Job>,
}

fn jobs() -> &'static Mutex<Jobs> {
    static JOBS: OnceLock<Mutex<Jobs>> = OnceLock::new();
    JOBS.get_or_init(Mutex::default)
}

fn start_job() -> (u64, Arc<Progress>) {
    let mut jobs = jobs().lock().unwrap();
    jobs.next += 1;
    let id = jobs.next;
    let progress = Arc::new(Progress::default());
    jobs.map.insert(
        id,
        Job {
            state: State::Running,
            progress: Arc::clone(&progress),
        },
    );
    if jobs.map.len() > KEEP_JOBS {
        let mut finished: Vec<u64> = jobs
            .map
            .iter()
            .filter(|(_, j)| j.state != State::Running)
            .map(|(id, _)| *id)
            .collect();
        finished.sort_unstable();
        for old in finished.into_iter().take(jobs.map.len() - KEEP_JOBS) {
            jobs.map.remove(&old);
        }
    }
    (id, progress)
}

fn finish_job(id: u64, result: Result<Value, String>) {
    if let Some(job) = jobs().lock().unwrap().map.get_mut(&id) {
        job.state = match result {
            Ok(value) => State::Done(value),
            Err(why) => State::Failed(why),
        };
    }
}

/// `{state: running|done|failed, done, total, result?, error?}` for a job, or None when there is no such job.
pub fn job_status(id: u64) -> Option<Value> {
    let jobs = jobs().lock().unwrap();
    let job = jobs.map.get(&id)?;
    let mut out = json!({
        "job": id,
        "done": job.progress.done.load(Ordering::Relaxed),
        "total": job.progress.total.load(Ordering::Relaxed),
    });
    match &job.state {
        State::Running => out["state"] = json!("running"),
        State::Done(result) => {
            out["state"] = json!("done");
            out["result"] = result.clone();
        }
        State::Failed(why) => {
            out["state"] = json!("failed");
            out["error"] = json!(why);
        }
    }
    Some(out)
}

type HashKey = (PathBuf, u64, i64);

/// The sha256 of files already hashed, by name, size and modification time, so asking again does not read them again.
fn hash_cache() -> &'static Mutex<HashMap<HashKey, String>> {
    static CACHE: OnceLock<Mutex<HashMap<HashKey, String>>> = OnceLock::new();
    CACHE.get_or_init(Mutex::default)
}

#[derive(Clone, Debug)]
pub struct Store {
    pub(crate) base: PathBuf,
    import_dirs: Vec<PathBuf>,
}

impl Store {
    pub fn new(base: impl Into<PathBuf>, import_dirs: Vec<PathBuf>) -> Self {
        Self {
            base: base.into(),
            import_dirs,
        }
    }

    /// `NERVI_IMAGES_DIR` and `NERVI_IMPORT_DIRS` (a colon-separated list of extra folders a path import may read from).
    pub fn from_env() -> Self {
        let base = default_dir();
        let extra = std::env::var("NERVI_IMPORT_DIRS").unwrap_or_default();
        Self::new(
            base,
            extra
                .split(':')
                .filter(|d| d.starts_with('/'))
                .map(PathBuf::from)
                .collect(),
        )
    }

    pub fn incoming(&self) -> PathBuf {
        self.base.join("incoming")
    }

    /// Makes the folders. They are readable by anyone but written by root only.
    pub fn prepare(&self) -> Result<(), String> {
        for dir in [&self.base, &self.incoming()] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(dir)
                .map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
        }
        self.remove_stale_downloads();
        Ok(())
    }

    pub(crate) fn master_path(&self, sha: &str, ext: &str) -> PathBuf {
        self.base.join(format!("{sha}.{ext}"))
    }

    /// sha256 and size of a file, read once (see `hash_cache`).
    pub(crate) fn hash(&self, path: &Path, progress: &Progress) -> Result<(String, u64), String> {
        let meta =
            fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let key = (path.to_path_buf(), meta.len(), meta.mtime());
        if let Some(sha) = hash_cache().lock().unwrap().get(&key) {
            return Ok((sha.clone(), meta.len()));
        }
        progress.total.store(meta.len(), Ordering::Relaxed);
        progress.done.store(0, Ordering::Relaxed);
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = file.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            progress.done.fetch_add(n as u64, Ordering::Relaxed);
        }
        let sha = hex(&hasher.finalize());
        hash_cache().lock().unwrap().insert(key, sha.clone());
        Ok((sha, meta.len()))
    }

    /// Files in `incoming/`, each with its kind (None when it is not an image Nervi knows) and sha256.
    pub fn scan(&self, progress: &Progress) -> Result<Value, String> {
        self.prepare()?;
        let mut files = Vec::new();
        let mut entries: Vec<_> = fs::read_dir(self.incoming())
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if !meta.is_file() || !safe_name(&name) {
                continue;
            }
            let kind = detect(&entry.path()).map(|(k, _)| k.name());
            let sha = match kind {
                Some(_) => Some(self.hash(&entry.path(), progress)?.0),
                None => None,
            };
            files.push(json!({"name": name, "size": meta.len(), "kind": kind, "sha256": sha}));
        }
        Ok(json!({"files": files}))
    }

    /// Moves a file of `incoming/` into the store.
    pub fn adopt(&self, name: &str, progress: &Progress) -> Result<Value, String> {
        if !safe_name(name) {
            return Err(format!(
                "\"{name}\" is not a file name Nervi accepts (one plain name, no path, not starting with a dot, at most 200 characters)"
            ));
        }
        self.prepare()?;
        let path = self.incoming().join(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "there is no file named \"{name}\" in {}. {}",
                    self.incoming().display(),
                    self.folder_hint()
                ))
            }
            Err(e) => return Err(format!("{} cannot be read: {e}", path.display())),
        };
        if meta.file_type().is_symlink() {
            return Err(format!(
                "{} is a link; put the file itself in the folder",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!("{} is a folder, not a file", path.display()));
        }
        let (kind, ext) = detect(&path).ok_or_else(|| not_recognised(&path))?;
        let (sha, size) = self.hash(&path, progress)?;
        self.place(&path, &sha, size, kind, ext)
    }

    /// What is in the incoming folder, for an error that says a file is not there.
    fn folder_hint(&self) -> String {
        let mut names: Vec<String> = fs::read_dir(self.incoming())
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        if names.is_empty() {
            return "The folder is empty.".into();
        }
        let more = names.len().saturating_sub(8);
        names.truncate(8);
        format!(
            "Files there: {}{}. Names must match exactly (capitals, spaces).",
            names.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        )
    }

    /// Copies a file from an allowed folder into the store. The original stays.
    pub fn import_path(&self, path: &str, progress: &Progress) -> Result<Value, String> {
        self.prepare()?;
        let real = fs::canonicalize(path)
            .map_err(|e| format!("there is no file at {path} on this computer ({e})"))?;
        let mut allowed = vec![self.incoming()];
        allowed.extend(self.import_dirs.iter().cloned());
        let inside = allowed
            .iter()
            .filter_map(|d| fs::canonicalize(d).ok())
            .any(|d| real.starts_with(&d));
        if !inside {
            return Err(format!(
                "{} is not in a folder Nervi may read from. It reads from: {}",
                real.display(),
                allowed
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let meta =
            fs::metadata(&real).map_err(|e| format!("{} cannot be read: {e}", real.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is a folder, not a file", real.display()));
        }
        let (kind, ext) = detect(&real).ok_or_else(|| not_recognised(&real))?;
        let (sha, size) = self.hash(&real, progress)?;
        let tmp = self.base.join(format!(".copy-{sha}.part"));
        let result = (|| {
            self.room_for(size)?;
            let mut from = File::open(&real).map_err(|e| e.to_string())?;
            let mut to = File::create(&tmp).map_err(|e| e.to_string())?;
            std::io::copy(&mut from, &mut to).map_err(|e| e.to_string())?;
            to.sync_all().map_err(|e| e.to_string())?;
            self.place(&tmp, &sha, size, kind, ext)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// Makes `file` the master `<sha>.<ext>`. When the store already has it, `file` is dropped and `already` says so.
    pub(crate) fn place(
        &self,
        file: &Path,
        sha: &str,
        size: u64,
        kind: Kind,
        ext: &str,
    ) -> Result<Value, String> {
        let master = self.master_path(sha, ext);
        let already = master.exists();
        if already {
            let _ = fs::remove_file(file);
        } else {
            fs::set_permissions(file, fs::Permissions::from_mode(0o444))
                .map_err(|e| e.to_string())?;
            fs::rename(file, &master).map_err(|e| format!("cannot store the image: {e}"))?;
        }
        if kind == Kind::Rootfs {
            self.unpack(sha, &master)?;
        }
        Ok(
            json!({"sha256": sha, "size": size, "kind": kind.name(), "ext": ext, "already": already}),
        )
    }

    /// Unpacks a container image once into `<sha>/rootfs`.
    fn unpack(&self, sha: &str, master: &Path) -> Result<(), String> {
        let dir = self.base.join(sha);
        if dir.join("rootfs").is_dir() {
            return Ok(());
        }
        let work = self.base.join(format!(".unpack-{sha}"));
        let _ = fs::remove_dir_all(&work);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(work.join("rootfs"))
            .map_err(|e| e.to_string())?;
        let status = crate::reserve::ordinary(Command::new("tar"))
            .arg("-xpf")
            .arg(master)
            .arg("-C")
            .arg(work.join("rootfs"))
            .arg("--numeric-owner")
            .status();
        match status {
            Ok(s) if s.success() => {
                let _ = fs::remove_dir_all(&dir);
                fs::rename(&work, &dir).map_err(|e| e.to_string())
            }
            Ok(s) => {
                let _ = fs::remove_dir_all(&work);
                Err(format!("tar could not unpack the container image ({s})"))
            }
            Err(e) => {
                let _ = fs::remove_dir_all(&work);
                Err(format!("tar is not available: {e}"))
            }
        }
    }

    /// Fails when the disk holding the store has less than `size` bytes (and a little more) free.
    pub(crate) fn room_for(&self, size: u64) -> Result<(), String> {
        match free_bytes(&self.base) {
            Some(free) if free < size.saturating_add(256 * 1024 * 1024) => Err(format!(
                "not enough room: the image is {size} bytes and {free} are free"
            )),
            _ => Ok(()),
        }
    }

    /// Downloads into a partial file and makes the result a master. `expect` is the sha256 a download from the site promises: a different one
    /// fails and nothing is kept. With `resume`, a partial file from an earlier try is continued.
    pub async fn download(
        &self,
        get: Get,
        expect: Option<String>,
        resume: Option<&str>,
        progress: Arc<Progress>,
    ) -> Result<Value, String> {
        self.prepare()?;
        let part = self.base.join(match resume {
            Some(sha) => format!(".fetch-{sha}.part"),
            None => format!(".download-{}.part", std::process::id()),
        });
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&part)
            .map_err(|e| format!("cannot write {}: {e}", part.display()))?;
        let mut hasher = Sha256::new();
        let have = if resume.is_some() {
            file.metadata().map_err(|e| e.to_string())?.len()
        } else {
            0
        };
        if resume.is_none() {
            file.set_len(0).map_err(|e| e.to_string())?;
        } else {
            let mut old = File::open(&part).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = old.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        }
        progress.done.store(have, Ordering::Relaxed);
        let mut written = have;
        let hasher = Mutex::new(hasher);
        let file = Mutex::new(file);
        let result = http::download(
            &Get { from: have, ..get },
            MAX_BYTES,
            &mut |start, total| {
                if let Some(total) = total {
                    progress.total.store(total, Ordering::Relaxed);
                    let missing = total.saturating_sub(start);
                    self.room_for(missing)?;
                }
                if start != written {
                    // the server began elsewhere than asked (it ignored the range): start over
                    let f = file.lock().unwrap();
                    f.set_len(0).map_err(|e| e.to_string())?;
                    *hasher.lock().unwrap() = Sha256::new();
                    written = 0;
                    progress.done.store(0, Ordering::Relaxed);
                }
                Ok(())
            },
            &mut |bytes| {
                file.lock()
                    .unwrap()
                    .write_all(bytes)
                    .map_err(|e| format!("cannot write the image: {e}"))?;
                hasher.lock().unwrap().update(bytes);
                progress
                    .done
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                Ok(())
            },
        )
        .await;
        let done = match result {
            Ok(done) => done,
            Err(why) => {
                // a resumable download keeps what it has; any other leaves nothing behind
                if resume.is_none() {
                    let _ = fs::remove_file(&part);
                }
                return Err(why);
            }
        };
        file.lock().unwrap().sync_all().map_err(|e| e.to_string())?;
        let size = fs::metadata(&part).map_err(|e| e.to_string())?.len();
        // A catalog or signed fetch has a sha256, which is the real check; the size in the index can be stale or describe the
        // compressed form while the mirror sends another. A web address has no sha, so there the size still guards the file.
        if let (Some(total), None) = (done.total, expect.as_ref()) {
            if size != total {
                return Err(format!(
                    "the download is {size} bytes but should be {total}"
                ));
            }
        }
        let sha = hex(&hasher.into_inner().unwrap().finalize());
        if let Some(expect) = expect {
            if expect != sha {
                let _ = fs::remove_file(&part);
                return Err("the file does not match its sha256; it was thrown away".into());
            }
        }
        let Some((kind, ext)) = detect(&part) else {
            let why = format!(
                "the download is {NOT_AN_IMAGE}; it seems to be {}",
                what_it_seems(&first_bytes(&part))
            );
            let _ = fs::remove_file(&part);
            return Err(why);
        };
        let placed = self.place(&part, &sha, size, kind, ext);
        if placed.is_err() {
            let _ = fs::remove_file(&part);
        }
        placed
    }

    /// A web-address import (the Add image page): `wget` on this computer does the download and the agent only watches the partial file to
    /// report progress. The partial file is deleted when wget fails, is interrupted, or the file is too big, too large for the disk, not the
    /// size the server said, or not an image; it only stays as the finished master.
    pub async fn download_with_wget(
        &self,
        wget: &Path,
        url: &str,
        progress: Arc<Progress>,
    ) -> Result<Value, String> {
        self.prepare()?;
        let part = self.base.join(format!(
            ".download-{}-{}.part",
            std::process::id(),
            PART_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _cleanup = Partial(part.clone());
        let gnu = Command::new(wget)
            .arg("--version")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("GNU Wget"))
            .unwrap_or(false);
        let mut cmd = crate::reserve::ordinary_tokio(tokio::process::Command::new(wget));
        if gnu {
            // no redirects: a public address must not be able to send wget to this computer or a private network (http.rs check_public_url)
            cmd.args(["--tries=1", "--timeout=60", "--max-redirect=0", "-O"])
                .arg(&part)
                .arg("--")
                .arg(url);
        } else {
            // BusyBox wget: no retries to turn off, no --max-redirect, and a shorter list of options (it does follow a redirect; the
            // address was checked before it started, so only a redirect from a public server is not covered)
            cmd.args(["-T", "60", "-O"]).arg(&part).arg("--").arg(url);
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        unsafe {
            // wget goes with the agent: if the agent is stopped the download stops (the partial file is removed at the next start)
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                Ok(())
            });
        }
        let mut child = cmd.spawn().map_err(|e| format!("cannot run wget: {e}"))?;
        let last = Arc::new(Mutex::new(String::new()));
        if let Some(err) = child.stderr.take() {
            let (last, progress) = (last.clone(), progress.clone());
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
                // wget prints "Length: 123456 (118K) [..]" once it knows; progress bars use carriage returns, so split on both
                let mut buf = Vec::new();
                let mut reader = BufReader::new(err);
                loop {
                    buf.clear();
                    match reader.read_until(b'\n', &mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    for line in String::from_utf8_lossy(&buf).split(['\r', '\n']) {
                        let line = line.trim();
                        if line.is_empty() {
                            continue;
                        }
                        if let Some(n) = line
                            .strip_prefix("Length:")
                            .and_then(|r| r.split_whitespace().next())
                            .and_then(|n| n.parse::<u64>().ok())
                        {
                            progress.total.store(n, Ordering::Relaxed);
                        }
                        *last.lock().unwrap() = line.chars().take(200).collect();
                    }
                }
                let _ = reader.read_to_end(&mut Vec::new()).await;
            });
        }
        let mut room_checked = 0;
        let status = loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let size = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
            progress.done.store(size, Ordering::Relaxed);
            let total = progress.total.load(Ordering::Relaxed);
            let stop = if size > MAX_BYTES || total > MAX_BYTES {
                Some("the file is bigger than an image may be".to_string())
            } else if total > 0 && room_checked != total {
                room_checked = total;
                self.room_for(total.saturating_sub(size)).err()
            } else {
                None
            };
            if let Some(why) = stop {
                let _ = child.kill().await;
                return Err(why);
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill().await;
                    return Err(format!("lost track of wget: {e}"));
                }
            }
        };
        if !status.success() {
            let why = last.lock().unwrap().clone();
            return Err(format!(
                "the download failed ({}){}",
                status,
                if why.is_empty() {
                    String::new()
                } else {
                    format!(": {why}")
                }
            ));
        }
        let size = fs::metadata(&part)
            .map_err(|e| format!("wget left no file: {e}"))?
            .len();
        let total = progress.total.load(Ordering::Relaxed);
        if total > 0 && size != total {
            return Err(format!(
                "the download is {size} bytes but should be {total}"
            ));
        }
        let store = self.clone();
        let (path, prog) = (part.clone(), progress.clone());
        let (sha, size) = tokio::task::spawn_blocking(move || store.hash(&path, &prog))
            .await
            .map_err(|e| e.to_string())??;
        let Some((kind, ext)) = detect(&part) else {
            return Err(format!(
                "the download is {NOT_AN_IMAGE}; it seems to be {}",
                what_it_seems(&first_bytes(&part))
            ));
        };
        self.place(&part, &sha, size, kind, ext)
    }

    /// Removes the leftovers of a web-address download that an agent which stopped in the middle could not clean up: `.download-<pid>-<n>.part`
    /// of any other process. (A resumable `.fetch-<sha>.part` is kept on purpose.)
    fn remove_stale_downloads(&self) {
        let Ok(entries) = fs::read_dir(&self.base) else {
            return;
        };
        let me = std::process::id().to_string();
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(rest) = name
                .strip_prefix(".download-")
                .and_then(|r| r.strip_suffix(".part"))
            {
                if rest.split('-').next() != Some(me.as_str()) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }

    /// The masters in the store, and the room left.
    pub fn list(&self) -> Result<Value, String> {
        self.prepare()?;
        let mut masters = Vec::new();
        for entry in fs::read_dir(&self.base)
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
        {
            let name = entry.file_name().to_string_lossy().to_string();
            let Some((sha, ext)) = name.split_once('.') else {
                continue;
            };
            let kind = match ext {
                "qcow2" => "qcow2",
                "iso" => "iso",
                "tar.gz" | "tar.xz" | "tar.zst" => "rootfs",
                "ios" => "ios",
                "iol" => "iol",
                _ => continue,
            };
            if !is_sha256(sha) {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            masters.push(json!({"sha256": sha, "ext": ext, "kind": kind, "size": size, "unpacked": self.base.join(sha).join("rootfs").is_dir()}));
        }
        masters.sort_by_key(|m| m["sha256"].as_str().unwrap_or("").to_string());
        Ok(
            json!({"masters": masters, "free_bytes": free_bytes(&self.base), "folder": self.incoming().display().to_string()}),
        )
    }

    /// Deletes a master (and a container image's unpacked folder).
    pub fn remove(&self, sha: &str) -> Result<Value, String> {
        if !is_sha256(sha) {
            return Err("that is not a sha256".into());
        }
        let mut removed = false;
        for ext in ["qcow2", "iso", "tar.gz", "tar.xz", "tar.zst", "ios", "iol"] {
            let path = self.master_path(sha, ext);
            if path.is_file() {
                fs::remove_file(&path).map_err(|e| e.to_string())?;
                removed = true;
            }
        }
        let dir = self.base.join(sha);
        if dir.is_dir() {
            // the shifted copies belong to containers' ids: each is removed from its own namespace first
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                if let Some(base) = crate::userns::shifted_base(&entry.file_name().to_string_lossy()) {
                    crate::userns::remove_tree(&crate::workloads::SystemRunner, base, &entry.path())?;
                }
            }
            fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
            removed = true;
        }
        Ok(json!({"removed": removed}))
    }
}

pub fn free_bytes(path: &Path) -> Option<u64> {
    let c = std::ffi::CString::new(path.to_str()?).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some(stat.f_bavail as u64 * stat.f_frsize as u64)
}

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is missing"))
}

/// Runs a blocking piece of work as a job.
pub(crate) fn blocking_job(
    work: impl FnOnce(&Progress) -> Result<Value, String> + Send + 'static,
) -> Value {
    let (id, progress) = start_job();
    tokio::task::spawn_blocking(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&progress)))
            .unwrap_or_else(|_| Err("the work stopped unexpectedly".into()));
        finish_job(id, result);
    });
    json!({"job": id})
}

/// Was this computer enrolled with `--insecure`? Then the owner already accepted plain traffic to the test site, and the site's own
/// signed file address may be plain too.
fn insecure_enrolment() -> bool {
    let Some(dir) = crate::update::state_dir() else {
        return false;
    };
    crate::identity::Identity::load(&dir).is_ok_and(|identity| identity.insecure)
}

/// The image requests. Returns None for a method that is not an image method. Plain http is allowed only to this computer and to a
/// site this agent enrolled to with `--insecure`; a user's web address must be public (see `image_import_url` and `image_fetch`).
pub async fn handle(
    method: &str,
    params: &Value,
    _insecure: bool,
) -> Option<Result<Value, String>> {
    let store = Store::from_env();
    Some(match method {
        "images_list" => tokio::task::spawn_blocking(move || store.list())
            .await
            .unwrap_or_else(|e| Err(e.to_string())),
        "images_scan" => Ok(blocking_job(move |p| store.scan(p))),
        "image_adopt" => match text(params, "file") {
            Ok(file) => {
                let file = file.to_string();
                Ok(blocking_job(move |p| store.adopt(&file, p)))
            }
            Err(e) => Err(e),
        },
        "image_import_path" => match text(params, "path") {
            Ok(path) => {
                let path = path.to_string();
                Ok(blocking_job(move |p| store.import_path(&path, p)))
            }
            Err(e) => Err(e),
        },
        "image_import_url" => (|| {
            let url = text(params, "url")?.to_string();
            // an http or https address, and a public one: the agent downloads what the site names, so never this computer or a
            // private network (SSRF)
            let parsed = http::Url::parse(&url)?;
            http::check_public_url(&parsed)?;
            let wget = crate::doctor::locate("wget").ok_or_else(|| {
                "wget is not installed on this computer (sudo apt install wget, or apk add wget)".to_string()
            })?;
            Ok(wget_job(store, wget, url))
        })(),
        "image_import_catalog" => {
            catalog_get(params).map(|(get, sha)| download_job(store, get, Some(sha), None))
        }
        "image_fetch" => (|| {
            let sha = text(params, "sha256")?.to_string();
            if !is_sha256(&sha) {
                return Err("that is not a sha256".to_string());
            }
            let url = text(params, "url")?.to_string();
            let token = text(params, "token")?.to_string();
            let url_ok = http::Url::parse(&url)?;
            // The site's own signed upload address (never a user's URL). Plain http is fine on this computer, and on a test site the
            // agent was enrolled to with `--insecure`: the same trust the hub connection already uses. A secure enrolment gets nothing.
            let allow_plain = http::is_loopback_host(&url_ok.host) || insecure_enrolment();
            let get = Get {
                url,
                bearer: Some(token),
                allow_plain,
                ..Get::default()
            };
            Ok(download_job(
                store.clone(),
                get,
                Some(sha.clone()),
                Some(sha),
            ))
        })(),
        "image_job" => match params.get("job").and_then(Value::as_u64) {
            Some(id) => job_status(id)
                .ok_or_else(|| "there is no such job (the agent may have restarted)".to_string()),
            None => Err("job is missing".into()),
        },
        "image_remove" => match text(params, "sha256") {
            Ok(sha) => {
                let sha = sha.to_string();
                tokio::task::spawn_blocking(move || store.remove(&sha))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()))
            }
            Err(e) => Err(e),
        },
        _ => return None,
    })
}

/// The only server a catalog image may come from (it may send the download on to a mirror; the sha256 still has to match).
pub const CATALOG_HOST: &str = "images.linuxcontainers.org";

/// A catalog image: an https address on the catalog server and the sha256 the catalog promises for the file.
fn catalog_get(params: &Value) -> Result<(Get, String), String> {
    let sha = text(params, "sha256")?.to_string();
    if !is_sha256(&sha) {
        return Err("that is not a sha256".into());
    }
    let url = text(params, "url")?.to_string();
    let parsed = http::Url::parse(&url)?;
    if !parsed.https || parsed.host != CATALOG_HOST {
        return Err(format!(
            "a catalog image must come from https://{CATALOG_HOST}"
        ));
    }
    Ok((
        Get {
            url,
            ..Get::default()
        },
        sha,
    ))
}

/// A web-address import: wget does the work, this reports it (see `Store::download_with_wget`).
fn wget_job(store: Store, wget: PathBuf, url: String) -> Value {
    let (id, progress) = start_job();
    tokio::spawn(async move {
        let result = store.download_with_wget(&wget, &url, progress).await;
        finish_job(id, result);
    });
    json!({"job": id})
}

fn download_job(store: Store, get: Get, expect: Option<String>, resume: Option<String>) -> Value {
    let (id, progress) = start_job();
    tokio::spawn(async move {
        let result = store
            .download(get, expect, resume.as_deref(), progress)
            .await;
        finish_job(id, result);
    });
    json!({"job": id})
}

#[cfg(test)]
mod site_files {
    use super::*;

    #[test]
    fn the_plain_http_rule_is_loopback_or_an_insecure_enrolment() {
        // the rule as the request applies it: loopback, or an insecure enrolment
        assert!(http::is_loopback_host("127.0.0.1"));
        assert!(http::is_loopback_host("localhost"));
        assert!(!http::is_loopback_host("192.168.1.5"));
        // with a secure enrolment nothing changes: the flag is only ever set by enroll --insecure
        assert!(!crate::identity::Identity {
            hub_url: "wss://site.test/nervi/ws".into(),
            host_id: 1,
            secret_key: String::new(),
            insecure: false,
        }
        .insecure);
    }
}

#[cfg(test)]
mod cisco_kinds {
    use super::*;

    fn elf(data: u8, machine: [u8; 2]) -> Vec<u8> {
        let mut h = vec![
            0x7f, b'E', b'L', b'F', 1, data, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0,
        ];
        h.extend(machine);
        h
    }

    #[test]
    fn a_refused_file_is_described_so_a_person_can_see_what_went_wrong() {
        assert!(what_it_seems(b"PK\x03\x04 and more").contains("unzipped"));
        assert!(what_it_seems(b"<!DOCTYPE html><html>").contains("web page"));
        assert!(what_it_seems(b"  <html lang=en>").contains("web page"));
        assert!(what_it_seems(&elf(1, [0x3e, 0])).contains("processor number 62"));
        assert!(what_it_seems(&elf(1, [62, 0])).contains("little-endian"));
        assert!(
            what_it_seems(b"hello world, nothing known").contains("not a kind of file Nervi knows")
        );
        assert!(what_it_seems(b"PK\x03\x04").contains("504b0304"));
    }

    #[test]
    fn a_big_endian_mips_elf_is_an_ios_image_and_an_intel_386_elf_an_iou_image_and_anything_else_is_neither(
    ) {
        assert_eq!(elf_kind(&elf(2, [0, 8])), Some((Kind::Ios, "ios")));
        assert_eq!(elf_kind(&elf(1, [3, 0])), Some((Kind::Iol, "iol")));
        assert_eq!(
            elf_kind(&elf(1, [0x3e, 0])),
            None,
            "an x86-64 program is not Cisco"
        );
        assert_eq!(
            elf_kind(&elf(2, [0, 20])),
            Some((Kind::Ios, "ios")),
            "PowerPC"
        );
        assert_eq!(
            elf_kind(&elf(2, [0, 97])),
            Some((Kind::Ios, "ios")),
            "the owner's 3725 image has processor number 97"
        );
        assert_eq!(
            elf_kind(b"PK\x03\x04 a zipped .bin image, which Dynamips cannot run"),
            None
        );
        assert_eq!(elf_kind(&elf(1, [3, 0])[..10]), None);
    }

    #[test]
    fn a_64_bit_x86_iou_image_is_recognised_by_its_header_and_its_own_text() {
        let mut image = vec![
            0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0x3e, 0,
        ];
        image.extend_from_slice(b"\0\0\0\0 x86_64_crb_linux_l2 i86bi_linux_l2-advipservicesk9");
        assert_eq!(elf_kind(&image), Some((Kind::Iol, "iol")));
        // a plain x86-64 program without IOU's text stays refused
        assert_eq!(
            elf_kind(&vec![
                0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0x3e, 0
            ]),
            None
        );
    }
}
