//! Programs that travel inside the agent, so a lab computer needs nothing installed for them.
//!
//! Dynamips (GPL-2.0, <https://github.com/GNS3/dynamips>, version in `assets/dynamips.version`) is built static from the unmodified upstream source
//! by `script/build_dynamips.sh` and embedded here. The agent's signed release covers the whole file, so the Dynamips inside it is as trusted as
//! the agent itself. The distribution packages of Dynamips are unreliable (Ubuntu's 0.2.14 crashes on current glibc), which is why the agent
//! prefers its own. It is written to the agent's data folder the first time a Cisco device starts, and again if the file there is not the same.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::OnceLock;

#[cfg(target_arch = "x86_64")]
static DYNAMIPS: &[u8] = include_bytes!("../assets/dynamips-x86_64");
#[cfg(not(target_arch = "x86_64"))]
static DYNAMIPS: &[u8] = &[];

/// The Dynamips version that is embedded.
pub const DYNAMIPS_VERSION: &str = include_str!("../assets/dynamips.version");

/// Is there a Dynamips inside this agent (not on every architecture)?
pub fn available() -> bool {
    !DYNAMIPS.is_empty()
}

const CURRENT_FILE: &str = "dynamips.current";

fn bin_dir() -> PathBuf {
    crate::data_root().join("bin")
}

/// "Cisco Router Simulation Platform (version 0.2.25-amd64/Linux stable)" -> "0.2.25".
pub fn version_in(text: &str) -> Option<String> {
    let after = text.split("(version ").nth(1)?;
    let v = after.split(['-', ')', ' ']).next()?;
    crate::update::parse_version(v).map(|_| v.to_string())
}

/// What a Dynamips program says its version is. (`dynamips --version` prints it and then its usage, and exits with 1.)
pub fn version_of(program: &std::path::Path) -> Option<String> {
    let out = std::process::Command::new(program)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    version_in(&String::from_utf8_lossy(&out.stdout))
}

/// A Dynamips the site shipped (`agent_dynamips_update`), when it is still there and newer than the embedded one.
fn shipped() -> Option<(PathBuf, String)> {
    let dir = bin_dir();
    let version = fs::read_to_string(dir.join(CURRENT_FILE)).ok()?;
    let version = version.trim().to_string();
    crate::update::parse_version(&version)?;
    if available() && !crate::update::is_newer(&version, DYNAMIPS_VERSION.trim()) {
        return None;
    }
    let path = dir.join(format!("dynamips-{version}"));
    path.is_file().then_some((path, version))
}

/// The Dynamips to run: `NERVI_DYNAMIPS` if set (a path the owner chose), else the newest of the one the site shipped and the one inside
/// this agent (written to `<data>/bin/`), else None (the program on the computer's PATH is the last resort, for the caller).
pub fn dynamips() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("NERVI_DYNAMIPS").filter(|p| !p.is_empty()) {
        return Some(path.into());
    }
    if let Some((path, _)) = shipped() {
        return Some(path);
    }
    static PLACED: OnceLock<Option<PathBuf>> = OnceLock::new();
    PLACED.get_or_init(|| place(&bin_dir())).clone()
}

/// `agent_dynamips_info`: which Dynamips this computer runs and where it came from.
pub fn info() -> serde_json::Value {
    let (version, source) = match (dynamips(), shipped()) {
        (_, Some((_, v))) => (Some(v), "site"),
        (Some(_), None) if std::env::var_os("NERVI_DYNAMIPS").is_some() => (None, "owner"),
        (Some(_), None) => (Some(DYNAMIPS_VERSION.trim().to_string()), "agent"),
        (None, None) => (None, "none"),
    };
    let version = version.or_else(|| {
        std::env::var_os("NERVI_DYNAMIPS")
            .and_then(|p| version_of(std::path::Path::new(&p)))
            .or_else(|| {
                crate::doctor::locate("dynamips")
                    .as_deref()
                    .and_then(version_of)
            })
    });
    serde_json::json!({ "version": version, "source": source })
}

/// `agent_dynamips_update {manifest, signature, key, url}`: a Dynamips the site built and signed with its release key. It is checked the way an
/// agent update is (the pinned key, the signature, the size and sha256 of the download), must say the version the manifest says, and must be newer
/// than the Dynamips this computer already runs. Routers that are running keep the program they started with; the next start uses the new one.
pub async fn update(
    params: &serde_json::Value,
    insecure: bool,
) -> Result<serde_json::Value, String> {
    use crate::update::{check_signature, parse_manifest, save_key, text};
    let state_dir =
        crate::update::state_dir().ok_or("this agent was not started by `nervi-agent run`")?;
    let (manifest_text, signature, key, url) = (
        text(params, "manifest")?,
        text(params, "signature")?,
        text(params, "key")?,
        text(params, "url")?,
    );
    let is_new_key = check_signature(&state_dir, manifest_text, signature, key)?;
    let manifest = parse_manifest(manifest_text, &crate::vm::host_arch())?;
    if manifest.kind.as_deref() != Some("dynamips") {
        return Err("this is not a Dynamips release".into());
    }
    let have = info()["version"].as_str().map(str::to_string);
    if let Some(have) = &have {
        if !crate::update::is_newer(&manifest.version, have) {
            return Err(format!(
                "this computer already runs Dynamips {have}; {} is not newer. An update never goes back.",
                manifest.version
            ));
        }
    }
    let dir = bin_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let download = dir.join(format!(".dynamips-{}.download", manifest.version));
    crate::update::fetch(&manifest, url, insecure, &download).await?;
    let outcome = (|| {
        fs::set_permissions(&download, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        let said = version_of(&download).ok_or("the file does not say a Dynamips version")?;
        if said != manifest.version {
            return Err(format!(
                "the file says Dynamips {said}, not {}",
                manifest.version
            ));
        }
        let target = dir.join(format!("dynamips-{}", manifest.version));
        fs::rename(&download, &target).map_err(|e| e.to_string())?;
        fs::write(dir.join(CURRENT_FILE), &manifest.version).map_err(|e| e.to_string())?;
        if is_new_key {
            save_key(&state_dir, key)?;
        }
        Ok(())
    })();
    if let Err(e) = outcome {
        let _ = fs::remove_file(&download);
        return Err(e);
    }
    Ok(serde_json::json!({ "from": have, "to": manifest.version }))
}

/// Writes the embedded Dynamips into `dir` (a new name each time the program changes, so a running router keeps its own file) and returns it.
fn place(dir: &std::path::Path) -> Option<PathBuf> {
    if !available() {
        return None;
    }
    let target = dir.join(format!("dynamips-{}", DYNAMIPS_VERSION.trim()));
    if fs::read(&target).is_ok_and(|bytes| bytes == DYNAMIPS) {
        return Some(target);
    }
    fs::create_dir_all(dir).ok()?;
    // written beside it and moved into place: a Dynamips that is running ("Text file busy") is never overwritten
    let temp = dir.join(format!(".dynamips-{}.new", std::process::id()));
    fs::write(&temp, DYNAMIPS).ok()?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o755)).ok()?;
    fs::rename(&temp, &target).ok()?;
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_dynamips_is_an_executable_elf_and_is_placed_once() {
        if !available() {
            return;
        }
        assert_eq!(&DYNAMIPS[..4], b"\x7fELF");
        let dir = std::env::temp_dir().join(format!("nervi-bundled-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let first = place(&dir).expect("placed");
        assert!(first.is_file());
        assert_eq!(
            fs::metadata(&first).unwrap().permissions().mode() & 0o111,
            0o111
        );
        // a damaged copy is replaced, a good one is kept
        fs::write(&first, b"damaged").unwrap();
        let second = place(&dir).expect("placed again");
        assert_eq!(first, second);
        assert_eq!(fs::read(&second).unwrap(), DYNAMIPS);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_version_is_read_from_what_dynamips_prints() {
        assert_eq!(
            version_in(
                "Cisco Router Simulation Platform (version 0.2.25-amd64/Linux stable)\nCopyright"
            ),
            Some("0.2.25".into())
        );
        assert_eq!(version_in("something else"), None);
        assert_eq!(version_in("(version ../../etc)"), None);
        if available() {
            let dir = std::env::temp_dir().join(format!("nervi-bundled-v-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let placed = place(&dir).unwrap();
            assert_eq!(
                version_of(&placed).as_deref(),
                Some(DYNAMIPS_VERSION.trim())
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
