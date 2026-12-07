//! Signed updates: what is refused (another key, a changed manifest, an old or foreign version, a download that is not the signed file, a
//! binary that does not say the right version), what is kept (the old binary), and what happens to a new binary that cannot connect.

use ed25519_dalek::{Signer, SigningKey};
use nervi_agent::update::*;
use nervi_proto::rpc::b64_encode;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-update-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A "binary" that is a script saying its version.
fn script(version: &str) -> Vec<u8> {
    format!("#!/bin/sh\necho \"nervi-agent {version}\"\n").into_bytes()
}

struct Release {
    manifest: String,
    signature: String,
    key: String,
}

fn release(signer: &SigningKey, body: &[u8], version: &str) -> Release {
    let manifest = serde_json::json!({"arch": "x86_64", "version": version, "sha256": hex(&Sha256::digest(body)), "size": body.len()}).to_string();
    Release {
        signature: b64_encode(&signer.sign(manifest.as_bytes()).to_bytes()),
        key: b64_encode(signer.verifying_key().as_bytes()),
        manifest,
    }
}

fn check(dir: &Dir, r: &Release, current: &str) -> Result<(Manifest, bool), String> {
    check_manifest(&dir.0, &r.manifest, &r.signature, &r.key, "x86_64", current)
}

#[test]
fn versions_compare_by_number_not_by_text() {
    assert!(is_newer("0.10.0", "0.9.9"));
    assert!(is_newer("1.0", "0.9.9"));
    assert!(is_newer("0.2.1", "0.2.0"));
    assert!(!is_newer("0.2.0", "0.2.0"));
    assert!(!is_newer("0.1.9", "0.2.0"));
    assert!(!is_newer("junk", "0.2.0"));
    assert!(!is_newer("0.3.0", "junk"));
    assert_eq!(parse_version("1.2.3-rc1"), Some(vec![1, 2, 3]));
    assert_eq!(parse_version(""), None);
    assert_eq!(parse_version("1.2.3.4.5"), None);
}

#[test]
fn a_manifest_signed_by_the_key_for_this_computer_and_newer_passes() {
    let dir = Dir::new("ok");
    let r = release(&key(1), &script("0.3.0"), "0.3.0");
    let (manifest, new_key) = check(&dir, &r, "0.2.0").unwrap();
    assert_eq!(
        (manifest.version.as_str(), manifest.arch.as_str()),
        ("0.3.0", "x86_64")
    );
    assert!(new_key, "the first key is new to this computer");
    // once it was pinned the same key is no longer new
    fs::write(dir.0.join("release_key"), &r.key).unwrap();
    assert!(!check(&dir, &r, "0.2.0").unwrap().1);
}

#[test]
fn another_key_a_changed_manifest_and_a_wrong_signature_are_refused() {
    let dir = Dir::new("refuse");
    let r = release(&key(1), &script("0.3.0"), "0.3.0");
    fs::write(dir.0.join("release_key"), &r.key).unwrap();
    // signed by someone else, key and all
    let other = release(&key(2), &script("0.3.0"), "0.3.0");
    assert!(check(&dir, &other, "0.2.0")
        .unwrap_err()
        .contains("not the one this computer trusts"));
    // the trusted key, but a signature made by another
    let forged = Release {
        signature: other.signature.clone(),
        ..release(&key(1), &script("0.3.0"), "0.3.0")
    };
    assert!(check(&dir, &forged, "0.2.0")
        .unwrap_err()
        .contains("not signed by the release key"));
    // a manifest changed after it was signed (a different sha256)
    let swapped = Release {
        manifest: r
            .manifest
            .replace(&hex(&Sha256::digest(script("0.3.0"))), &"0".repeat(64)),
        ..release(&key(1), &script("0.3.0"), "0.3.0")
    };
    assert!(check(&dir, &swapped, "0.2.0")
        .unwrap_err()
        .contains("not signed by the release key"));
    // junk
    assert!(
        check_manifest(&dir.0, &r.manifest, "###", &r.key, "x86_64", "0.2.0")
            .unwrap_err()
            .contains("malformed")
    );
    assert!(check_manifest(&dir.0, &r.manifest, &r.signature, "###", "x86_64", "0.2.0").is_err());
}

#[test]
fn an_update_never_goes_back_and_is_for_this_kind_of_computer() {
    let dir = Dir::new("version");
    let r = release(&key(1), &script("0.3.0"), "0.3.0");
    assert!(check(&dir, &r, "0.3.0").unwrap_err().contains("not newer"));
    assert!(check(&dir, &r, "0.4.0")
        .unwrap_err()
        .contains("never goes back"));
    assert!(check_manifest(
        &dir.0,
        &r.manifest,
        &r.signature,
        &r.key,
        "aarch64",
        "0.2.0"
    )
    .unwrap_err()
    .contains("for x86_64"));
    // signed, but a size no agent has / a sha256 that is not one
    for bad in [
        r#"{"arch":"x86_64","version":"0.3.0","sha256":"abc","size":10}"#,
        r#"{"arch":"x86_64","version":"0.3.0","sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":0}"#,
        r#"{"arch":"x86_64","version":"nope","sha256":"0000000000000000000000000000000000000000000000000000000000000000","size":5}"#,
    ] {
        let signer = key(1);
        let sig = b64_encode(&signer.sign(bad.as_bytes()).to_bytes());
        assert!(
            check_manifest(&dir.0, bad, &sig, &r.key, "x86_64", "0.2.0").is_err(),
            "{bad}"
        );
    }
}

/// A web server that answers every request with `body`, like the site's agent download.
async fn serve(body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let body = body.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 2048];
                let _ = conn.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(head.as_bytes()).await;
                let _ = conn.write_all(&body).await;
            });
        }
    });
    format!("http://127.0.0.1:{port}/nervi/agent/x86_64")
}

#[tokio::test]
async fn the_download_must_be_the_file_that_was_signed() {
    let dir = Dir::new("fetch");
    let good = script("0.3.0");
    let r = release(&key(1), &good, "0.3.0");
    let (manifest, _) = check(&dir, &r, "0.2.0").unwrap();
    let dest = dir.0.join("agent.new");

    fetch(&manifest, &serve(good.clone()).await, false, &dest)
        .await
        .unwrap();
    assert_eq!(fs::read(&dest).unwrap(), good);

    // a file changed by one byte: refused, and nothing is left behind
    let mut tampered = good.clone();
    tampered[20] ^= 1;
    let why = fetch(&manifest, &serve(tampered).await, false, &dest)
        .await
        .unwrap_err();
    assert!(why.contains("sha256 differs"), "{why}");
    assert!(!dest.exists());

    // shorter, longer, or nothing at all
    let why = fetch(&manifest, &serve(good[..10].to_vec()).await, false, &dest)
        .await
        .unwrap_err();
    assert!(why.contains("bytes and the manifest says"), "{why}");
    let mut longer = good.clone();
    longer.extend_from_slice(b"more");
    assert!(fetch(&manifest, &serve(longer).await, false, &dest)
        .await
        .is_err());
    assert!(!dest.exists());

    // plain http to another computer needs the testing flag; loopback does not
    let manifest_far = manifest.clone();
    let why = fetch(&manifest_far, "http://192.0.2.1/x", false, &dest)
        .await
        .unwrap_err();
    assert!(why.contains("plain http"), "{why}");
}

#[test]
fn installing_keeps_the_old_binary_and_refuses_one_that_says_another_version() {
    let dir = Dir::new("install");
    let exe = dir.0.join("nervi-agent");
    fs::write(&exe, script("0.2.0")).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();

    // a binary that says 0.9.9 when the manifest says 0.3.0
    let lying = script("0.9.9");
    let r = release(&key(1), &lying, "0.3.0");
    let (manifest, _) = check(&dir, &r, "0.2.0").unwrap();
    let new = new_path(&exe);
    fs::write(&new, &lying).unwrap();
    let why = install(&dir.0, &exe, &new, &manifest, "0.2.0", Some(&r.key)).unwrap_err();
    assert!(why.contains("says \"nervi-agent 0.9.9\""), "{why}");
    assert_eq!(
        fs::read(&exe).unwrap(),
        script("0.2.0"),
        "the running one is untouched"
    );
    assert!(!dir.0.join("update.json").exists() && !dir.0.join("release_key").exists());

    // not a program at all
    fs::write(&new, b"just text").unwrap();
    assert!(install(&dir.0, &exe, &new, &manifest, "0.2.0", None).is_err());
    assert_eq!(fs::read(&exe).unwrap(), script("0.2.0"));

    // the right one
    let good = script("0.3.0");
    let r = release(&key(1), &good, "0.3.0");
    let (manifest, _) = check(&dir, &r, "0.2.0").unwrap();
    fs::write(&new, &good).unwrap();
    install(&dir.0, &exe, &new, &manifest, "0.2.0", Some(&r.key)).unwrap();
    assert_eq!(fs::read(&exe).unwrap(), good);
    assert_eq!(
        fs::read(dir.0.join("nervi-agent.prev")).unwrap(),
        script("0.2.0")
    );
    assert_eq!(
        fs::read_to_string(dir.0.join("release_key")).unwrap(),
        r.key
    );
    assert!(dir.0.join("update.json").is_file());
    assert!(!new.exists());
}

#[test]
fn a_new_binary_gets_three_starts_to_connect_and_then_the_old_one_comes_back() {
    let dir = Dir::new("rollback");
    let exe = dir.0.join("nervi-agent");
    fs::write(&exe, script("0.2.0")).unwrap();
    let new = new_path(&exe);
    let good = script("0.3.0");
    let r = release(&key(1), &good, "0.3.0");
    let (manifest, _) = check(&dir, &r, "0.2.0").unwrap();
    fs::write(&new, &good).unwrap();
    install(&dir.0, &exe, &new, &manifest, "0.2.0", Some(&r.key)).unwrap();

    assert_eq!(
        startup_check(&dir.0, &exe),
        StartupOutcome::Trying("0.3.0".into(), 1)
    );
    assert_eq!(
        startup_check(&dir.0, &exe),
        StartupOutcome::Trying("0.3.0".into(), 2)
    );
    assert_eq!(
        startup_check(&dir.0, &exe),
        StartupOutcome::Trying("0.3.0".into(), 3)
    );
    assert_eq!(
        startup_check(&dir.0, &exe),
        StartupOutcome::RolledBack("0.2.0".into(), "0.3.0".into())
    );
    assert_eq!(
        fs::read(&exe).unwrap(),
        script("0.2.0"),
        "the old binary is back"
    );
    assert_eq!(startup_check(&dir.0, &exe), StartupOutcome::Normal);
}

#[test]
fn a_new_binary_that_connects_is_final() {
    let dir = Dir::new("confirm");
    let exe = dir.0.join("nervi-agent");
    fs::write(&exe, script("0.2.0")).unwrap();
    let good = script("0.3.0");
    let r = release(&key(1), &good, "0.3.0");
    let (manifest, _) = check(&dir, &r, "0.2.0").unwrap();
    fs::write(new_path(&exe), &good).unwrap();
    install(&dir.0, &exe, &new_path(&exe), &manifest, "0.2.0", None).unwrap();
    assert_eq!(
        startup_check(&dir.0, &exe),
        StartupOutcome::Trying("0.3.0".into(), 1)
    );
    confirm(&dir.0);
    for _ in 0..5 {
        assert_eq!(startup_check(&dir.0, &exe), StartupOutcome::Normal);
    }
    assert_eq!(fs::read(&exe).unwrap(), good);
}
