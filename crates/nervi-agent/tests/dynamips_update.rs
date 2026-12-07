//! A Dynamips the site signed: taken when everything is right, and refused (with the Dynamips the computer has kept) when the key is not the
//! trusted one, the manifest is an agent's, the file is not the signed one, it says another version, or it is not newer. One test, because the
//! agent's state folder and data folder are process-wide.

use ed25519_dalek::{Signer, SigningKey};
use nervi_proto::rpc::b64_encode;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A "Dynamips": a script that prints the banner a Dynamips prints for --version, then exits with 1 as it does.
fn program(version: &str) -> Vec<u8> {
    format!("#!/bin/sh\necho 'Cisco Router Simulation Platform (version {version}-amd64/Linux stable)'\nexit 1\n").into_bytes()
}

fn signed(signer: &SigningKey, kind: Option<&str>, body: &[u8], version: &str) -> Value {
    let mut manifest = json!({"arch": nervi_agent::vm::host_arch(), "version": version, "sha256": hex(&Sha256::digest(body)), "size": body.len()});
    if let Some(kind) = kind {
        manifest["kind"] = json!(kind);
    }
    let manifest = manifest.to_string();
    json!({
        "signature": b64_encode(&signer.sign(manifest.as_bytes()).to_bytes()),
        "key": b64_encode(signer.verifying_key().as_bytes()),
        "manifest": manifest,
    })
}

/// Serves `body` to every request on a port of 127.0.0.1.
async fn serve(body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/nervi/dynamips/x86_64",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 2048];
                let _ = socket.read(&mut buffer).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    url
}

fn params(release: &Value, url: &str) -> Value {
    let mut p = release.clone();
    p["url"] = json!(url);
    p
}

#[tokio::test]
async fn a_signed_dynamips_is_taken_and_a_wrong_one_is_refused() {
    let base = std::env::temp_dir().join(format!("nervi-dyn-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (state, data) = (base.join("state"), base.join("data"));
    fs::create_dir_all(&state).unwrap();
    std::env::set_var("NERVI_DATA_DIR", &data);
    nervi_agent::update::init(&state);
    let signer = SigningKey::from_bytes(&[7u8; 32]);
    let good = program("9.9.9");
    let url = serve(good.clone()).await;
    let update = |p: Value| async move { nervi_agent::bundled::update(&p, false).await };

    // a manifest that is an agent's (no kind) is refused, whoever signed it
    let agent_manifest = signed(&signer, None, &good, "9.9.9");
    assert!(update(params(&agent_manifest, &url))
        .await
        .unwrap_err()
        .contains("not a Dynamips release"));
    let first = signed(&signer, Some("dynamips"), &good, "9.9.9");
    // the file is not the signed one
    let other_url = serve(program("9.9.8")).await;
    let err = update(params(&first, &other_url)).await.unwrap_err();
    assert!(err.contains("sha256") || err.contains("bytes"), "{err}");
    // the file says another version than the manifest
    let lying = signed(&signer, Some("dynamips"), &good, "9.9.10");
    let err = update(params(&lying, &url)).await.unwrap_err();
    assert!(err.contains("says Dynamips 9.9.9, not 9.9.10"), "{err}");
    assert!(
        !data.join("bin").join("dynamips.current").exists(),
        "nothing was kept after a refusal"
    );

    // all right: it is placed, made the one to run, and the key is pinned
    let done = update(params(&first, &url)).await.unwrap();
    assert_eq!(done["to"], "9.9.9");
    let current = data.join("bin").join("dynamips.current");
    assert_eq!(fs::read_to_string(&current).unwrap(), "9.9.9");
    let placed = data.join("bin").join("dynamips-9.9.9");
    assert_eq!(
        fs::metadata(&placed).unwrap().permissions().mode() & 0o111,
        0o111
    );
    assert_eq!(
        nervi_agent::bundled::dynamips().as_deref(),
        Some(placed.as_path())
    );
    let info = nervi_agent::bundled::info();
    assert_eq!(
        (info["version"].as_str(), info["source"].as_str()),
        (Some("9.9.9"), Some("site"))
    );
    assert_eq!(
        fs::read_to_string(state.join("release_key"))
            .unwrap()
            .trim(),
        b64_encode(signer.verifying_key().as_bytes())
    );

    // the same version again, and an older one, are not updates
    assert!(update(params(&first, &url))
        .await
        .unwrap_err()
        .contains("not newer"));
    let older = signed(&signer, Some("dynamips"), &program("9.9.0"), "9.9.0");
    assert!(update(params(&older, &serve(program("9.9.0")).await))
        .await
        .unwrap_err()
        .contains("not newer"));

    // another key than the pinned one is refused, even with a newer version
    let thief = SigningKey::from_bytes(&[8u8; 32]);
    let newer = program("9.9.11");
    let forged = signed(&thief, Some("dynamips"), &newer, "9.9.11");
    assert!(update(params(&forged, &serve(newer).await))
        .await
        .unwrap_err()
        .contains("not the one this computer trusts"));
    assert_eq!(
        fs::read_to_string(&current).unwrap(),
        "9.9.9",
        "the Dynamips in use did not change"
    );
    let _ = fs::remove_dir_all(&base);
}
