//! The root helper's own copy of the program (2026-11-26).
//!
//! The helper (`nervi-disk`, `disk_helper.rs`) runs as root. It used to run the agent's program out of the agent's home, which the
//! agent account can replace: whoever held that account was root at the helper's next start. Now:
//!
//! * the helper runs `/usr/local/lib/nervi/nervi-helper`, which only root can write, in a folder only root can write;
//! * the release key it trusts is a file beside it, also root's, copied there when an administrator sets the helper up
//!   (`sudo nervi-agent helper-install`, which `install` does by itself);
//! * after the agent has updated itself it asks the helper to follow. The helper reads the new program once, checks that the release
//!   key signed a manifest with exactly those bytes' size and sha256, and that it is not older than itself, writes **those bytes**
//!   to its own folder and ends; systemd starts the new one. Nothing the agent account says is trusted but the signature.
//!
//! What this does not change: the agent account may still ask the helper for its narrow jobs (a container's disk, entering a lab
//! container, moving a guest into its CPU slice).

use crate::update;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const DIR: &str = "/usr/local/lib/nervi";
pub const NAME: &str = "nervi-helper";
const KEY: &str = "release_key";
/// Where the agent keeps the signed manifest of the release it runs (written at each update).
pub const RELEASE_FILE: &str = "release.json";

pub fn program() -> PathBuf {
    Path::new(DIR).join(NAME)
}

/// Writes `bytes` as `path` with `mode`, whole or not at all: a new file beside it, moved into place.
fn place(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let name = path.file_name().and_then(|n| n.to_str()).ok_or("no file name")?;
    let new = path.with_file_name(format!(".{name}.new"));
    let _ = fs::remove_file(&new);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&new)
        .map_err(|e| format!("{} could not be made: {e}", new.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("{} could not be written: {e}", new.display()))?;
    fs::rename(&new, path).map_err(|e| format!("{} could not be put in place: {e}", path.display()))
}

/// The one-time setup, as root: the folder, the program (`source`, which the administrator chose to run) and the key to trust from
/// now on. Without a key the helper never replaces itself; running this again after the computer's first update pins one.
pub fn set_up(dir: &Path, source: &Path, key: Option<&str>) -> Result<(), String> {
    let bytes = fs::read(source).map_err(|e| format!("cannot read {}: {e}", source.display()))?;
    fs::create_dir_all(dir).map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    place(&dir.join(NAME), &bytes, 0o755)?;
    if let Some(key) = key {
        place(&dir.join(KEY), key.trim().as_bytes(), 0o644)?;
    }
    Ok(())
}

pub fn trusted_key(dir: &Path) -> Option<String> {
    fs::read_to_string(dir.join(KEY))
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
}

/// What the agent account offers: its program, opened once without following a link, and read whole.
fn read_offer(path: &Path) -> Result<Vec<u8>, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("the new program could not be opened: {e}"))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.size() > update::MAX_BYTES {
        return Err("the new program is not a plain file of a likely size".into());
    }
    let mut bytes = Vec::new();
    file.take(update::MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("the new program could not be read: {e}"))?;
    Ok(bytes)
}

/// Replaces the helper's copy in `dir` with `offer` when the release key signed exactly it. `Ok(false)` when the copy is already
/// those bytes.
pub fn follow(
    dir: &Path,
    offer: &Path,
    manifest_text: &str,
    signature: &str,
    arch: &str,
    own_version: &str,
) -> Result<bool, String> {
    let key = trusted_key(dir).ok_or(
        "the helper trusts no release key yet: run `sudo nervi-agent helper-install` on this computer",
    )?;
    update::check_signature(dir, manifest_text, signature, &key)?;
    let manifest = update::parse_manifest(manifest_text, arch)?;
    if manifest.kind.as_deref().is_some_and(|k| k != "agent") {
        return Err("this is not an agent release".into());
    }
    if update::is_newer(own_version, &manifest.version) {
        return Err(format!(
            "version {} is older than the helper's {own_version}; it never goes back",
            manifest.version
        ));
    }
    let bytes = read_offer(offer)?;
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if bytes.len() as u64 != manifest.size || !sha.eq_ignore_ascii_case(&manifest.sha256) {
        return Err("the new program is not the one the release was signed for".into());
    }
    let own = dir.join(NAME);
    if fs::read(&own).is_ok_and(|have| have == bytes) {
        return Ok(false);
    }
    place(&own, &bytes, 0o755)?;
    Ok(true)
}

/// The agent keeps the signed manifest of what it just installed, for the helper to check.
pub fn keep_release(state_dir: &Path, manifest_text: &str, signature: &str) {
    let record = json!({"manifest": manifest_text, "signature": signature});
    if let Err(e) = fs::write(state_dir.join(RELEASE_FILE), record.to_string()) {
        eprintln!("nervi-agent: the release record was not kept ({e}); the root helper will not follow this update");
    }
}

pub fn kept_release(state_dir: &Path) -> Option<(String, String)> {
    let record: Value = serde_json::from_str(&fs::read_to_string(state_dir.join(RELEASE_FILE)).ok()?).ok()?;
    Some((
        record["manifest"].as_str()?.to_string(),
        record["signature"].as_str()?.to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use nervi_proto::rpc::b64_encode as encode;

    struct Case {
        root: PathBuf,
        dir: PathBuf,
        offer: PathBuf,
        key: SigningKey,
    }

    impl Case {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("nervi-helper-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            let (dir, offer) = (root.join("lib"), root.join("offer"));
            let key = SigningKey::from_bytes(&[7u8; 32]);
            let first = root.join("first");
            fs::write(&first, "helper 1").unwrap();
            set_up(&dir, &first, Some(&encode(key.verifying_key().as_bytes()))).unwrap();
            fs::write(&offer, "agent 2").unwrap();
            Self { root, dir, offer, key }
        }

        fn release(&self, version: &str, bytes: &str, key: &SigningKey) -> (String, String) {
            let sha: String = Sha256::digest(bytes.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
            let manifest = json!({"arch": "x86_64", "version": version, "sha256": sha, "size": bytes.len()}).to_string();
            let signature = encode(&key.sign(manifest.as_bytes()).to_bytes());
            (manifest, signature)
        }

        fn follow(&self, (manifest, signature): (String, String)) -> Result<bool, String> {
            follow(&self.dir, &self.offer, &manifest, &signature, "x86_64", "0.2.90")
        }

        fn copy(&self) -> String {
            fs::read_to_string(self.dir.join(NAME)).unwrap()
        }
    }

    impl Drop for Case {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn the_helper_follows_a_signed_release_once() {
        let case = Case::new("follow");
        assert!(case.follow(case.release("0.2.91", "agent 2", &case.key)).unwrap());
        assert_eq!(case.copy(), "agent 2");
        assert_eq!(fs::metadata(case.dir.join(NAME)).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(!case.follow(case.release("0.2.91", "agent 2", &case.key)).unwrap(), "already those bytes");
    }

    #[test]
    fn a_program_the_release_key_did_not_sign_is_refused() {
        let case = Case::new("refuse");
        // another key, even with a good signature of its own
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert!(case.follow(case.release("0.2.91", "agent 2", &other)).unwrap_err().contains("signature"));
        // a real release, but the file was swapped for something else
        let good = case.release("0.2.91", "agent 2", &case.key);
        fs::write(&case.offer, "agent !").unwrap();
        assert!(case.follow(good).unwrap_err().contains("signed for"));
        // an older signed release
        fs::write(&case.offer, "agent 0").unwrap();
        assert!(case.follow(case.release("0.2.89", "agent 0", &case.key)).unwrap_err().contains("older"));
        // a link in place of the program
        fs::remove_file(&case.offer).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &case.offer).unwrap();
        assert!(case.follow(case.release("0.2.91", "agent 2", &case.key)).is_err());
        assert_eq!(case.copy(), "helper 1");
    }

    #[test]
    fn without_a_key_of_its_own_it_never_replaces_itself() {
        let case = Case::new("nokey");
        fs::remove_file(case.dir.join(KEY)).unwrap();
        // not even for a signed release: the first key must not come from the agent account
        assert!(case.follow(case.release("0.2.91", "agent 2", &case.key)).unwrap_err().contains("helper-install"));
        assert!(!case.dir.join(KEY).exists());
    }
}
