//! The configuration ISO of a node: one small image, `config.iso`, beside the node's disk. The site builds it (a tiny ISO 9660 with the
//! day-0 configuration) and the agent stores it; `vm.rs` attaches it as a read-only CD-ROM when the machine is defined, so the image reads
//! its first configuration before anyone logs in. Only models whose driver or model says `config_iso` get one.

use nervi_proto::rpc::{b64_decode, b64_encode};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub const NAME: &str = "config.iso";
/// The same ceiling the site keeps (8 MB): a whole configuration is a few KB, not an installer.
pub const MAX_BYTES: usize = 8 * 1024 * 1024;

/// Writes the image through a temporary file, so an interrupted upload never leaves half an ISO attached to a machine.
pub fn write(dir: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("the configuration image is empty".into());
    }
    if bytes.len() > MAX_BYTES {
        return Err("the configuration image is larger than 8 MB".into());
    }
    fs::create_dir_all(dir).map_err(|e| format!("could not make the node folder: {e}"))?;
    let tmp = dir.join(format!("{NAME}.new"));
    let _ = fs::remove_file(&tmp);
    fs::write(&tmp, bytes).map_err(|e| format!("could not write the configuration image: {e}"))?;
    fs::rename(&tmp, dir.join(NAME))
        .map_err(|e| format!("could not replace the configuration image: {e}"))
}

pub fn read(dir: &Path) -> Result<Vec<u8>, String> {
    let path = dir.join(NAME);
    let size = fs::metadata(&path)
        .map_err(|_| "there is no configuration image for this device".to_string())?
        .len();
    if size as usize > MAX_BYTES {
        return Err("the configuration image is larger than 8 MB".into());
    }
    fs::read(&path).map_err(|e| format!("could not read the configuration image: {e}"))
}

/// Removes the image. A device without one is not an error: the caller is cleaning up after a model that changed its boot method.
pub fn delete(dir: &Path) -> Result<bool, String> {
    match fs::remove_file(dir.join(NAME)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("could not remove the configuration image: {e}")),
    }
}

pub fn path_for(dir: &Path) -> PathBuf {
    dir.join(NAME)
}

pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    let get = |key: &str| {
        params
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let (lab, node) = (get("lab"), get("node"));
    if !crate::vm::valid_name(&lab) || !crate::vm::valid_name(&node) {
        return Some(Err("that is not a lab or device name".into()));
    }
    let dir = crate::vm::Paths::from_env().node_dir(&lab, &node);
    match method {
        "configiso_read" => Some(read(&dir).map(|bytes| json!({ "bytes": b64_encode(&bytes) }))),
        "configiso_write" => {
            let Some(bytes) = params.get("bytes").and_then(Value::as_str) else {
                return Some(Err("the configuration image is missing".into()));
            };
            let Some(bytes) = b64_decode(bytes) else {
                return Some(Err("the configuration image is not base64".into()));
            };
            Some(write(&dir, &bytes).map(|_| json!({ "written": NAME, "bytes": bytes.len() })))
        }
        "configiso_delete" => Some(delete(&dir).map(|removed| json!({ "removed": removed }))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("nervi-configiso-{name}-{}", std::process::id()))
    }

    #[test]
    fn it_writes_reads_and_deletes_the_image() {
        let dir = temp_dir("roundtrip");
        let _ = fs::remove_dir_all(&dir);
        let image = b"\x00CD001 an iso".to_vec();
        write(&dir, &image).unwrap();
        assert_eq!(read(&dir).unwrap(), image);
        assert_eq!(
            fs::metadata(dir.join(NAME)).unwrap().len(),
            image.len() as u64
        );
        assert!(delete(&dir).unwrap());
        assert!(!delete(&dir).unwrap(), "a second delete is not an error");
        assert!(read(&dir).is_err());
        assert_eq!(path_for(&dir), dir.join(NAME));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_or_oversized_image_is_refused() {
        let dir = temp_dir("limits");
        assert!(write(&dir, b"").is_err());
        assert!(write(&dir, &vec![0u8; MAX_BYTES + 1]).is_err());
        assert!(read(&dir).is_err(), "nothing was written");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_traversal_name_is_refused() {
        let bytes = b64_encode(b"not an iso");
        for (lab, node) in [
            ("../labs", "n1"),
            ("lab1", "../../etc"),
            ("lab1", "n/1"),
            ("", "n1"),
        ] {
            let answer = handle(
                "configiso_write",
                &json!({ "lab": lab, "node": node, "bytes": bytes }),
            )
            .await;
            assert!(
                answer.is_some_and(|a| a.is_err()),
                "{lab}/{node} must be refused"
            );
        }
        let read = handle("configiso_read", &json!({ "lab": "lab1", "node": "../n1" })).await;
        assert!(read.is_some_and(|a| a.is_err()));
    }
}
