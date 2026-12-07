//! The agent's identity on disk: an Ed25519 key pair made at enrolment, and the hub it belongs to. Rails stores only the public key.

use ed25519_dalek::SigningKey;
use nervi_proto::rpc::{b64_decode, b64_encode};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const DEFAULT_STATE_DIR: &str = "/var/lib/nervi/agent";

/// The identity folder: `/var/lib/nervi/agent` for root, the user's own data folder for `navy-agent`.
pub fn default_dir() -> std::path::PathBuf {
    crate::data_root().join("agent")
}
const FILE: &str = "identity.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Identity {
    pub hub_url: String,
    pub host_id: u64,
    /// base64 of the 32-byte Ed25519 secret key
    pub secret_key: String,
    /// TEMPORARY, for testing: allow plain `ws://` to a hub that is not on this machine. Set by `enroll --insecure`; to be removed
    /// once the owner gives the green light (docs/nervi/PROMPT.md, section 10).
    #[serde(default)]
    pub insecure: bool,
}

impl Identity {
    pub fn signing_key(&self) -> Result<SigningKey, String> {
        let bytes = b64_decode(&self.secret_key).ok_or("the secret key is not base64")?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "the secret key is not 32 bytes")?;
        Ok(SigningKey::from_bytes(&seed))
    }

    pub fn path(state_dir: &Path) -> PathBuf {
        state_dir.join(FILE)
    }

    pub fn load(state_dir: &Path) -> Result<Self, String> {
        let path = Self::path(state_dir);
        let text = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "cannot read {}: {e} (run `nervi-agent enroll` first)",
                path.display()
            )
        })?;
        serde_json::from_str(&text).map_err(|e| format!("{} is damaged: {e}", path.display()))
    }

    /// What a host owner chose to delete when revoking the computer. Today the agent holds only its identity; the lab and image
    /// directories join this list as the milestones that create them land.
    pub fn wipe(state_dir: &Path) -> Result<(), String> {
        match std::fs::remove_file(Self::path(state_dir)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!(
                "cannot remove {}: {e}",
                Self::path(state_dir).display()
            )),
        }
    }

    /// Writes the identity with mode 0600 (the secret key is in it), replacing any earlier one.
    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(state_dir)
            .map_err(|e| format!("cannot create {}: {e}", state_dir.display()))?;
        let path = Self::path(state_dir);
        let tmp = path.with_extension("tmp");
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        file.write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
    }
}

/// A new key pair: the secret key (base64) and the public key (base64).
pub fn new_key() -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("no random numbers: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    Ok((
        b64_encode(&seed),
        b64_encode(key.verifying_key().as_bytes()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("nervi-agent-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn identity_round_trips_and_is_private() {
        let dir = temp_dir("identity");
        let (secret, public) = new_key().unwrap();
        let identity = Identity {
            hub_url: "wss://example.test/nervi/ws".into(),
            host_id: 5,
            secret_key: secret,
            insecure: false,
        };
        identity.save(&dir).unwrap();
        let loaded = Identity::load(&dir).unwrap();
        assert_eq!(loaded.host_id, 5);
        assert_eq!(
            b64_encode(loaded.signing_key().unwrap().verifying_key().as_bytes()),
            public
        );
        assert_eq!(
            std::fs::metadata(Identity::path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wiping_removes_the_identity_and_is_repeatable() {
        let dir = temp_dir("wipe");
        let (secret, _) = new_key().unwrap();
        Identity {
            hub_url: "wss://x/nervi/ws".into(),
            host_id: 1,
            secret_key: secret,
            insecure: false,
        }
        .save(&dir)
        .unwrap();
        Identity::wipe(&dir).unwrap();
        assert!(Identity::load(&dir).is_err());
        Identity::wipe(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_identity_saved_before_the_insecure_flag_still_loads() {
        let dir = temp_dir("old");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            Identity::path(&dir),
            r#"{"hub_url":"wss://x/nervi/ws","host_id":2,"secret_key":"AAAA"}"#,
        )
        .unwrap();
        assert!(!Identity::load(&dir).unwrap().insecure);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_identity_says_to_enrol() {
        assert!(Identity::load(&temp_dir("missing"))
            .unwrap_err()
            .contains("enroll"));
    }

    #[test]
    fn keys_are_new_every_time() {
        assert_ne!(new_key().unwrap().0, new_key().unwrap().0);
    }
}
