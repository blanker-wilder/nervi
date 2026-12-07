//! Signed agent updates (PROMPT §3, §5 rule 7). The site signs a small manifest (`{arch, version, sha256, size}`) with its release key at deploy;
//! `agent_update` brings the manifest, the signature, the key and the address of the binary. The agent
//!  1. checks the key against the one it already trusts (pinned at the first update; a different key is refused, and so is one other than a key
//!     compiled in with `NERVI_RELEASE_PUBKEY`), and the signature over the manifest;
//!  2. checks the manifest is for this kind of computer and a higher version (no downgrades);
//!  3. downloads the binary beside the running one, and refuses it unless its size and sha256 are the manifest's;
//!  4. runs it with `--version` and refuses it unless it says the manifest's version;
//!  5. keeps the old binary as `<exe>.prev`, moves the new one into place, and starts it in the same process (`exec`).
//!
//! A new binary that cannot connect is given three starts; then the old one is put back. A host never runs a binary the site did not sign.

use crate::http::{self, Get};
use ed25519_dalek::{Signature, VerifyingKey};
use nervi_proto::rpc::b64_decode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// A binary bigger than this is not an agent.
pub const MAX_BYTES: u64 = 200 * 1024 * 1024;
/// How many starts a new binary gets to connect before the old one is put back.
pub const MAX_TRIES: u64 = 3;
const KEY_FILE: &str = "release_key";
const PENDING_FILE: &str = "update.json";
const VERSION_WAIT: Duration = Duration::from_secs(10);
/// A key compiled into the agent (the deploy sets `NERVI_RELEASE_PUBKEY` when it builds): the only key this agent will ever trust.
const COMPILED_KEY: Option<&str> = option_env!("NERVI_RELEASE_PUBKEY");

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    /// What the signed file is: absent or "agent" for the agent, "dynamips" for the Dynamips program (one signature never serves for both).
    #[serde(default)]
    pub kind: Option<String>,
    pub arch: String,
    pub version: String,
    pub sha256: String,
    pub size: u64,
}

/// Dotted numbers, compared part by part ("0.10.0" is above "0.9.9"); anything after a `-` or `+` is ignored. None when it is not a version.
pub fn parse_version(text: &str) -> Option<Vec<u64>> {
    let core = text.split(['-', '+']).next()?;
    let parts: Option<Vec<u64>> = core.split('.').map(|p| p.parse().ok()).collect();
    parts.filter(|p| !p.is_empty() && p.len() <= 4)
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    let (Some(mut a), Some(mut b)) = (parse_version(candidate), parse_version(current)) else {
        return false;
    };
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    a > b
}

fn key_path(state_dir: &Path) -> PathBuf {
    state_dir.join(KEY_FILE)
}

/// What a request has to prove before anything is downloaded. Returns the manifest, and whether the key is new to this agent (to be saved
/// only once the whole update has gone through).
pub fn check_manifest(
    state_dir: &Path,
    manifest_text: &str,
    signature_b64: &str,
    key_b64: &str,
    host_arch: &str,
    current_version: &str,
) -> Result<(Manifest, bool), String> {
    let is_new_key = check_signature(state_dir, manifest_text, signature_b64, key_b64)?;
    let manifest = parse_manifest(manifest_text, host_arch)?;
    if manifest.kind.as_deref().is_some_and(|k| k != "agent") {
        return Err("this is not an agent release".into());
    }
    if !is_newer(&manifest.version, current_version) {
        return Err(format!(
            "version {} is not newer than this agent's {current_version}; an update never goes back",
            manifest.version
        ));
    }
    Ok((manifest, is_new_key))
}

/// The key and signature half of a check: the key is the one this computer trusts (or the first it sees), and it signed `manifest_text`.
/// Returns whether the key is new to this computer (to be saved only once the whole update has gone through, with `save_key`).
pub fn check_signature(
    state_dir: &Path,
    manifest_text: &str,
    signature_b64: &str,
    key_b64: &str,
) -> Result<bool, String> {
    let key_bytes: [u8; 32] = b64_decode(key_b64)
        .and_then(|b| b.try_into().ok())
        .ok_or("the release key is not an Ed25519 key")?;
    if let Some(compiled) = COMPILED_KEY {
        if compiled != key_b64 {
            return Err("this agent was built to trust another release key".into());
        }
    }
    let known = fs::read_to_string(key_path(state_dir)).ok();
    let is_new_key = match known.as_deref().map(str::trim) {
        Some(k) if k == key_b64 => false,
        Some(_) => return Err("the release key is not the one this computer trusts; enrol the computer again to accept a new one".into()),
        None => true,
    };
    let key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|_| "the release key is not an Ed25519 key")?;
    let signature = b64_decode(signature_b64)
        .and_then(|b| Signature::from_slice(&b).ok())
        .ok_or("the signature is malformed")?;
    key.verify_strict(manifest_text.as_bytes(), &signature)
        .map_err(|_| {
            "the signature does not match: this update was not signed by the release key"
        })?;
    Ok(is_new_key)
}

/// Pins the release key this computer trusts from now on.
pub fn save_key(state_dir: &Path, key_b64: &str) -> Result<(), String> {
    fs::write(key_path(state_dir), key_b64).map_err(|e| format!("cannot save the release key: {e}"))
}

/// A manifest's own fields: for this kind of computer, a hash, a size an update can have, a version that is one.
pub fn parse_manifest(manifest_text: &str, host_arch: &str) -> Result<Manifest, String> {
    let manifest: Manifest = serde_json::from_str(manifest_text)
        .map_err(|_| "the manifest is not readable".to_string())?;
    if manifest.arch != host_arch {
        return Err(format!(
            "this update is for {}, and this computer is {host_arch}",
            manifest.arch
        ));
    }
    if manifest.sha256.len() != 64 || !manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the manifest has no valid sha256".into());
    }
    if manifest.size == 0 || manifest.size > MAX_BYTES {
        return Err("the manifest gives a size no agent has".into());
    }
    if parse_version(&manifest.version).is_none() {
        return Err("the manifest's version is not a version".into());
    }
    Ok(manifest)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Downloads the binary to `dest` and keeps it only if it is the one the manifest describes.
pub async fn fetch(
    manifest: &Manifest,
    url: &str,
    allow_plain: bool,
    dest: &Path,
) -> Result<(), String> {
    let result = download_checked(manifest, url, allow_plain, dest).await;
    if result.is_err() {
        let _ = fs::remove_file(dest);
    }
    result
}

async fn download_checked(
    manifest: &Manifest,
    url: &str,
    allow_plain: bool,
    dest: &Path,
) -> Result<(), String> {
    let parsed = http::Url::parse(url)?;
    let get = Get {
        url: url.to_string(),
        allow_plain: allow_plain
            || matches!(parsed.host.as_str(), "127.0.0.1" | "localhost" | "::1"),
        ..Get::default()
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode_0600()
        .open(dest)
        .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
    let mut hasher = Sha256::new();
    let mut seen = 0u64;
    let limit = manifest.size.min(MAX_BYTES);
    http::download(&get, limit, &mut |_, _| Ok(()), &mut |bytes| {
        hasher.update(bytes);
        seen += bytes.len() as u64;
        file.write_all(bytes).map_err(|e| e.to_string())
    })
    .await?;
    file.sync_all().map_err(|e| e.to_string())?;
    if seen != manifest.size {
        return Err(format!(
            "the download is {seen} bytes and the manifest says {}",
            manifest.size
        ));
    }
    if hex(&hasher.finalize()) != manifest.sha256.to_ascii_lowercase() {
        return Err("the download is not the file the release key signed (sha256 differs)".into());
    }
    Ok(())
}

trait Mode0600 {
    fn mode_0600(&mut self) -> &mut Self;
}
impl Mode0600 for fs::OpenOptions {
    fn mode_0600(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(0o600)
    }
}

/// Runs `<binary> --version` and gives what it printed, or an error when it does not answer in time.
fn version_of(binary: &Path) -> Result<String, String> {
    let mut child = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("the new binary does not start: {e}"))?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err("the new binary stopped with an error on --version".into()),
            Ok(None) if started.elapsed() > VERSION_WAIT => {
                let _ = child.kill();
                return Err("the new binary did not answer --version".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        use std::io::Read;
        let _ = stdout.read_to_string(&mut out);
    }
    Ok(out.trim().to_string())
}

#[derive(Debug, Serialize, Deserialize)]
struct Pending {
    from: String,
    to: String,
    tries: u64,
}

fn pending_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PENDING_FILE)
}

fn prev_path(exe: &Path) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(".prev");
    exe.with_file_name(name)
}

pub fn new_path(exe: &Path) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_os_string();
    name.push(".new");
    exe.with_file_name(name)
}

/// Checks the downloaded binary runs and says the manifest's version, then puts it in place of `exe` (the old one stays as `<exe>.prev`) and
/// remembers the update is not yet proven. `new` is renamed, so nothing is half-copied.
pub fn install(
    state_dir: &Path,
    exe: &Path,
    new: &Path,
    manifest: &Manifest,
    current_version: &str,
    save_key: Option<&str>,
) -> Result<(), String> {
    fs::set_permissions(new, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let said = version_of(new)?;
    if said != format!("nervi-agent {}", manifest.version) {
        return Err(format!(
            "the new binary says \"{said}\", not version {}",
            manifest.version
        ));
    }
    let prev = prev_path(exe);
    let _ = fs::remove_file(&prev);
    fs::rename(exe, &prev).map_err(|e| format!("cannot keep the old binary: {e}"))?;
    if let Err(e) = fs::rename(new, exe) {
        let _ = fs::rename(&prev, exe);
        return Err(format!("cannot put the new binary in place: {e}"));
    }
    let pending = Pending {
        from: current_version.to_string(),
        to: manifest.version.clone(),
        tries: 0,
    };
    fs::write(
        pending_path(state_dir),
        serde_json::to_string(&pending).unwrap_or_default(),
    )
    .map_err(|e| e.to_string())?;
    if let Some(key) = save_key {
        fs::write(key_path(state_dir), key)
            .map_err(|e| format!("cannot save the release key: {e}"))?;
    }
    Ok(())
}

/// At the start of `run`: a binary that was just installed gets `MAX_TRIES` starts to connect. After that the old binary is put back and
/// started instead. Returns what happened, for the log.
pub fn startup_check(state_dir: &Path, exe: &Path) -> StartupOutcome {
    let path = pending_path(state_dir);
    let Ok(text) = fs::read_to_string(&path) else {
        return StartupOutcome::Normal;
    };
    let Ok(mut pending) = serde_json::from_str::<Pending>(&text) else {
        let _ = fs::remove_file(&path);
        return StartupOutcome::Normal;
    };
    pending.tries += 1;
    if pending.tries <= MAX_TRIES {
        let _ = fs::write(&path, serde_json::to_string(&pending).unwrap_or_default());
        return StartupOutcome::Trying(pending.to, pending.tries);
    }
    let prev = prev_path(exe);
    let _ = fs::remove_file(&path);
    if prev.is_file() && fs::rename(&prev, exe).is_ok() {
        return StartupOutcome::RolledBack(pending.from, pending.to);
    }
    StartupOutcome::Normal
}

#[derive(Debug, PartialEq, Eq)]
pub enum StartupOutcome {
    Normal,
    /// the version being tried, and which start this is
    Trying(String, u64),
    /// the old binary (version, then the failed one) is back in place: start it
    RolledBack(String, String),
}

/// The new binary has signed in to the hub: the update is proven.
pub fn confirm(state_dir: &Path) {
    if fs::remove_file(pending_path(state_dir)).is_ok() {
        eprintln!("nervi-agent: the updated agent connected; the update is final");
    }
}

/// Starts `exe` again with the same arguments, in this process. Only returns when that failed.
pub fn restart(exe: &Path, args: &[String]) -> std::io::Error {
    Command::new(exe).args(args).exec()
}

struct Context {
    exe: PathBuf,
    args: Vec<String>,
    state_dir: PathBuf,
}

static CONTEXT: OnceLock<Context> = OnceLock::new();

/// Remembers where this agent lives and how it was started (read before any update can move the file).
pub fn init(state_dir: &Path) {
    let _ = CONTEXT.set(Context {
        exe: std::env::current_exe().unwrap_or_default(),
        args: std::env::args().skip(1).collect(),
        state_dir: state_dir.to_path_buf(),
    });
}

/// The path of this agent's file, as it was when it started.
pub fn exe_path() -> Option<PathBuf> {
    CONTEXT.get().map(|c| c.exe.clone())
}

/// The folder this agent keeps its identity and pinned keys in.
pub fn state_dir() -> Option<PathBuf> {
    CONTEXT.get().map(|c| c.state_dir.clone())
}

/// The release key this agent trusts (base64): the one compiled in, else the one pinned at its first update. None when it trusts none yet.
pub fn trusted_key(state_dir: &Path) -> Option<String> {
    if let Some(compiled) = COMPILED_KEY {
        return Some(compiled.to_string());
    }
    fs::read_to_string(key_path(state_dir))
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
}

pub fn start_args() -> Vec<String> {
    CONTEXT.get().map(|c| c.args.clone()).unwrap_or_default()
}

pub fn confirm_connected() {
    if let Some(c) = CONTEXT.get() {
        confirm(&c.state_dir);
        let state_dir = c.state_dir.clone();
        std::thread::spawn(move || crate::disk_helper::ask_to_follow(&state_dir));
    }
}

pub(crate) fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is missing"))
}

/// `agent_update {manifest, signature, key, url}`. None for any other method.
pub async fn handle(method: &str, params: &Value, insecure: bool) -> Option<Result<Value, String>> {
    match method {
        "agent_update" => Some(update(params, insecure).await),
        "agent_dynamips_update" => Some(crate::bundled::update(params, insecure).await),
        "agent_dynamips_info" => Some(Ok(crate::bundled::info())),
        "agent_relays_set" => Some(crate::relay::set(params, insecure)),
        _ => None,
    }
}

async fn update(params: &Value, insecure: bool) -> Result<Value, String> {
    let ctx = CONTEXT
        .get()
        .ok_or("this agent was not started by `nervi-agent run`")?;
    let (manifest_text, signature, key, url) = (
        text(params, "manifest")?,
        text(params, "signature")?,
        text(params, "key")?,
        text(params, "url")?,
    );
    let (manifest, is_new_key) = check_manifest(
        &ctx.state_dir,
        manifest_text,
        signature,
        key,
        &crate::vm::host_arch(),
        crate::VERSION,
    )?;
    let new = new_path(&ctx.exe);
    fetch(&manifest, url, insecure, &new).await?;
    if let Err(e) = install(
        &ctx.state_dir,
        &ctx.exe,
        &new,
        &manifest,
        crate::VERSION,
        is_new_key.then_some(key),
    ) {
        let _ = fs::remove_file(&new);
        return Err(e);
    }
    // the root helper follows once the new agent has connected (an update that is rolled back leaves the helper alone)
    crate::helper_copy::keep_release(&ctx.state_dir, manifest_text, signature);
    let (exe, args) = (ctx.exe.clone(), ctx.args.clone());
    // the answer goes out first; then this process becomes the new binary
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let why = restart(&exe, &args);
        eprintln!("nervi-agent: could not start the updated agent ({why}); stopping so the service manager does");
        std::process::exit(75);
    });
    Ok(json!({"from": crate::VERSION, "to": manifest.version, "restart_in_ms": 1500}))
}
