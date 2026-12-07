//! The image store on a real folder: scan, adopt, copy from a path, download, resume, remove, and the checks that keep a request inside
//! Nervi's own folders.

use nervi_agent::http::Get;
use nervi_agent::images::{detect, is_sha256, safe_name, Kind, Progress, Store};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A fresh empty folder under the system temp folder, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("nervi-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Dir(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn qcow2(extra: &str) -> Vec<u8> {
    let mut bytes = b"QFI\xfb\0\0\0\x03".to_vec();
    bytes.extend_from_slice(extra.as_bytes());
    bytes
}

fn iso() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x8001];
    bytes.extend_from_slice(b"CD001\x01");
    bytes
}

fn store(dir: &Dir) -> Store {
    Store::new(dir.path().join("images"), vec![dir.path().join("imports")])
}

fn tar_gz(dir: &Path) -> Vec<u8> {
    let src = dir.join("src");
    fs::create_dir_all(src.join("etc")).unwrap();
    fs::write(src.join("etc/hostname"), "alpine\n").unwrap();
    let out = dir.join("rootfs.tar.gz");
    let status = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&out)
        .arg("-C")
        .arg(&src)
        .arg(".")
        .status()
        .unwrap();
    assert!(status.success());
    fs::read(out).unwrap()
}

#[test]
fn files_are_known_by_their_first_bytes_not_their_names() {
    let dir = Dir::new("detect");
    let write = |name: &str, bytes: &[u8]| {
        let p = dir.path().join(name);
        fs::write(&p, bytes).unwrap();
        p
    };
    assert_eq!(
        detect(&write("a.bin", &qcow2("x"))),
        Some((Kind::Qcow2, "qcow2"))
    );
    assert_eq!(detect(&write("b.qcow2", &iso())), Some((Kind::Iso, "iso")));
    assert_eq!(
        detect(&write("c.iso", &[0x1f, 0x8b, 8, 0])),
        Some((Kind::Rootfs, "tar.gz"))
    );
    assert_eq!(
        detect(&write("d", &[0xfd, b'7', b'z', b'X', b'Z', 0])),
        Some((Kind::Rootfs, "tar.xz"))
    );
    assert_eq!(
        detect(&write("e", &[0x28, 0xb5, 0x2f, 0xfd, 1])),
        Some((Kind::Rootfs, "tar.zst"))
    );
    assert_eq!(detect(&write("f.qcow2", b"#!/bin/sh\nrm -rf /\n")), None);
    assert_eq!(detect(&write("empty", b"")), None);
    assert_eq!(detect(&dir.path().join("missing")), None);
}

#[test]
fn names_and_digests_are_checked() {
    assert!(safe_name("vios-15.qcow2"));
    assert!(safe_name("Cisco CSR (17.3).qcow2"));
    for bad in ["", ".hidden", "a/b", "../x", "a\\b", "a\0b", "a\nb"] {
        assert!(!safe_name(bad), "{bad:?}");
    }
    assert!(!safe_name(&"x".repeat(201)));
    assert!(is_sha256(&sha(b"x")));
    assert!(!is_sha256("ABC"));
    assert!(!is_sha256(&"G".repeat(64)));
    assert!(!is_sha256(&sha(b"x").to_uppercase()));
}

#[test]
fn scanning_lists_what_is_in_the_folder_with_its_sha256() {
    let dir = Dir::new("scan");
    let s = store(&dir);
    s.prepare().unwrap();
    let disk = qcow2("disk");
    fs::write(s.incoming().join("router.qcow2"), &disk).unwrap();
    fs::write(s.incoming().join("notes.txt"), "not an image").unwrap();
    fs::write(s.incoming().join(".hidden.qcow2"), &disk).unwrap();
    fs::create_dir(s.incoming().join("sub")).unwrap();
    symlink("/etc/passwd", s.incoming().join("link.qcow2")).unwrap();
    let found = s.scan(&Progress::default()).unwrap();
    let files = found["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{found}");
    let router = files.iter().find(|f| f["name"] == "router.qcow2").unwrap();
    assert_eq!(router["kind"], "qcow2");
    assert_eq!(router["sha256"], sha(&disk));
    assert_eq!(router["size"], disk.len());
    let notes = files.iter().find(|f| f["name"] == "notes.txt").unwrap();
    assert!(notes["kind"].is_null() && notes["sha256"].is_null());
}

#[test]
fn adopting_makes_a_read_only_master_named_by_its_sha256() {
    let dir = Dir::new("adopt");
    let s = store(&dir);
    s.prepare().unwrap();
    let disk = qcow2("adopt");
    fs::write(s.incoming().join("r.qcow2"), &disk).unwrap();
    let got = s.adopt("r.qcow2", &Progress::default()).unwrap();
    assert_eq!(got["sha256"], sha(&disk));
    assert_eq!(got["kind"], "qcow2");
    assert_eq!(got["already"], false);
    let master = dir
        .path()
        .join("images")
        .join(format!("{}.qcow2", sha(&disk)));
    assert!(master.is_file());
    assert_eq!(
        fs::metadata(&master).unwrap().permissions().mode() & 0o777,
        0o444
    );
    assert!(!s.incoming().join("r.qcow2").exists(), "the file moved");
    // the same content again, under another name
    fs::write(s.incoming().join("copy.qcow2"), &disk).unwrap();
    let again = s.adopt("copy.qcow2", &Progress::default()).unwrap();
    assert_eq!(again["already"], true);
    assert!(!s.incoming().join("copy.qcow2").exists());
    let list = s.list().unwrap();
    assert_eq!(list["masters"].as_array().unwrap().len(), 1);
}

#[test]
fn adopting_refuses_paths_links_and_things_that_are_not_images() {
    let dir = Dir::new("adopt-bad");
    let s = store(&dir);
    s.prepare().unwrap();
    fs::write(dir.path().join("outside.qcow2"), qcow2("x")).unwrap();
    for name in ["../outside.qcow2", "/etc/passwd", "a/b", ".x", ""] {
        assert!(s.adopt(name, &Progress::default()).is_err(), "{name:?}");
    }
    fs::write(s.incoming().join("script.qcow2"), "#!/bin/sh\n").unwrap();
    assert!(s
        .adopt("script.qcow2", &Progress::default())
        .unwrap_err()
        .contains("not a qcow2"));
    symlink(
        dir.path().join("outside.qcow2"),
        s.incoming().join("link.qcow2"),
    )
    .unwrap();
    assert!(s.adopt("link.qcow2", &Progress::default()).is_err());
    assert!(s.adopt("missing.qcow2", &Progress::default()).is_err());
    assert!(
        dir.path().join("outside.qcow2").exists(),
        "nothing outside was touched"
    );
}

#[test]
fn a_path_import_copies_from_allowed_folders_only() {
    let dir = Dir::new("path");
    let s = store(&dir);
    s.prepare().unwrap();
    let imports = dir.path().join("imports");
    fs::create_dir_all(&imports).unwrap();
    let disk = qcow2("path");
    fs::write(imports.join("a.qcow2"), &disk).unwrap();
    let got = s
        .import_path(
            imports.join("a.qcow2").to_str().unwrap(),
            &Progress::default(),
        )
        .unwrap();
    assert_eq!(got["sha256"], sha(&disk));
    assert!(imports.join("a.qcow2").exists(), "the original stays");
    // a file elsewhere, a traversal, and a link out of the folder
    fs::write(dir.path().join("secret.qcow2"), qcow2("secret")).unwrap();
    for path in [
        dir.path().join("secret.qcow2"),
        imports.join("../secret.qcow2"),
        PathBuf::from("/etc/passwd"),
        PathBuf::from("relative/x.qcow2"),
    ] {
        assert!(
            s.import_path(path.to_str().unwrap(), &Progress::default())
                .is_err(),
            "{path:?}"
        );
    }
    symlink(
        dir.path().join("secret.qcow2"),
        imports.join("sneaky.qcow2"),
    )
    .unwrap();
    assert!(s
        .import_path(
            imports.join("sneaky.qcow2").to_str().unwrap(),
            &Progress::default()
        )
        .is_err());
    assert_eq!(s.list().unwrap()["masters"].as_array().unwrap().len(), 1);
}

/// Serves `body` on every request; honours `Range: bytes=N-`.
async fn serve(body: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let from = request
                    .split("Range: bytes=")
                    .nth(1)
                    .and_then(|r| r.split('-').next())
                    .and_then(|n| n.parse::<usize>().ok());
                let head = match from {
                    Some(from) => format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{}\r\nContent-Length: {}\r\n\r\n",
                        body.len() - 1,
                        body.len(),
                        body.len() - from
                    ),
                    None => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()),
                };
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body[from.unwrap_or(0)..]).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    port
}

fn get(port: u16) -> Get {
    Get {
        url: format!("http://127.0.0.1:{port}/img"),
        allow_plain: true,
        ..Get::default()
    }
}

#[tokio::test]
async fn the_same_image_by_folder_path_and_web_address_is_one_master() {
    let dir = Dir::new("three");
    let s = store(&dir);
    s.prepare().unwrap();
    let imports = dir.path().join("imports");
    fs::create_dir_all(&imports).unwrap();
    let disk = qcow2("one image three ways");
    // 1. the folder
    fs::write(s.incoming().join("x.qcow2"), &disk).unwrap();
    assert_eq!(
        s.adopt("x.qcow2", &Progress::default()).unwrap()["already"],
        false
    );
    // 2. a path
    fs::write(imports.join("x.qcow2"), &disk).unwrap();
    assert_eq!(
        s.import_path(
            imports.join("x.qcow2").to_str().unwrap(),
            &Progress::default()
        )
        .unwrap()["already"],
        true
    );
    // 3. a web address
    let port = serve(disk.clone()).await;
    let got = s
        .download(get(port), None, None, Arc::new(Progress::default()))
        .await
        .unwrap();
    assert_eq!(got["already"], true);
    assert_eq!(got["sha256"], sha(&disk));
    let list = s.list().unwrap();
    assert_eq!(list["masters"].as_array().unwrap().len(), 1, "{list}");
    let leftovers: Vec<_> = fs::read_dir(dir.path().join("images"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        leftovers
            .iter()
            .all(|n| n == "incoming" || n.ends_with(".qcow2")),
        "{leftovers:?}"
    );
}

#[tokio::test]
async fn a_download_with_the_wrong_sha256_leaves_nothing() {
    let dir = Dir::new("mismatch");
    let s = store(&dir);
    let port = serve(qcow2("real")).await;
    let err = s
        .download(
            get(port),
            Some(sha(b"something else")),
            Some(&sha(b"something else")),
            Arc::new(Progress::default()),
        )
        .await
        .unwrap_err();
    assert!(err.contains("sha256"), "{err}");
    assert!(s.list().unwrap()["masters"].as_array().unwrap().is_empty());
    let hidden: Vec<_> = fs::read_dir(dir.path().join("images"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert!(hidden.is_empty(), "the partial file was thrown away");
}

#[tokio::test]
async fn a_download_that_is_not_an_image_is_refused() {
    let dir = Dir::new("notimage");
    let s = store(&dir);
    let port = serve(b"<html>login</html>".to_vec()).await;
    let err = s
        .download(get(port), None, None, Arc::new(Progress::default()))
        .await
        .unwrap_err();
    assert!(err.contains("not a qcow2"), "{err}");
    assert!(s.list().unwrap()["masters"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn an_interrupted_fetch_resumes_from_the_partial_file() {
    let dir = Dir::new("resume");
    let s = store(&dir);
    s.prepare().unwrap();
    let disk = qcow2(&"resume me ".repeat(1000));
    let digest = sha(&disk);
    // an earlier try got the first part
    fs::write(
        dir.path()
            .join("images")
            .join(format!(".fetch-{digest}.part")),
        &disk[..1500],
    )
    .unwrap();
    let port = serve(disk.clone()).await;
    let progress = Arc::new(Progress::default());
    let got = s
        .download(
            get(port),
            Some(digest.clone()),
            Some(&digest),
            Arc::clone(&progress),
        )
        .await
        .unwrap();
    assert_eq!(got["sha256"], digest);
    assert_eq!(
        fs::read(dir.path().join("images").join(format!("{digest}.qcow2"))).unwrap(),
        disk
    );
    assert_eq!(
        progress.done.load(std::sync::atomic::Ordering::Relaxed),
        disk.len() as u64
    );
}

#[test]
fn a_container_image_is_unpacked_once_and_removed_with_its_folder() {
    let dir = Dir::new("rootfs");
    let s = store(&dir);
    s.prepare().unwrap();
    let tarball = tar_gz(dir.path());
    fs::write(s.incoming().join("alpine.tar.gz"), &tarball).unwrap();
    let got = s.adopt("alpine.tar.gz", &Progress::default()).unwrap();
    assert_eq!(got["kind"], "rootfs");
    let digest = sha(&tarball);
    let root = dir.path().join("images").join(&digest).join("rootfs");
    assert_eq!(
        fs::read_to_string(root.join("etc/hostname")).unwrap(),
        "alpine\n"
    );
    let list = s.list().unwrap();
    assert_eq!(list["masters"][0]["unpacked"], true);
    assert_eq!(s.remove(&digest).unwrap()["removed"], true);
    assert!(!dir.path().join("images").join(&digest).exists());
    assert!(s.list().unwrap()["masters"].as_array().unwrap().is_empty());
    assert_eq!(s.remove(&digest).unwrap()["removed"], false);
}

#[test]
fn removing_needs_a_real_sha256() {
    let dir = Dir::new("remove");
    let s = store(&dir);
    s.prepare().unwrap();
    for bad in ["../etc", "incoming", "", "ABC"] {
        assert!(s.remove(bad).is_err(), "{bad:?}");
    }
    assert!(dir.path().join("images/incoming").is_dir());
}

/// The RPC layer: a start request answers with a job number at once, and `image_job` follows it.
#[tokio::test]
async fn requests_start_jobs_and_unknown_ones_are_not_images() {
    use nervi_agent::images::handle;
    use serde_json::json;
    let dir = Dir::new("rpc");
    std::env::set_var("NERVI_IMAGES_DIR", dir.path().join("images"));
    std::env::set_var("NERVI_IMPORT_DIRS", dir.path().join("imports"));
    let s = Store::from_env();
    s.prepare().unwrap();
    let disk = qcow2("rpc");
    fs::write(s.incoming().join("r.qcow2"), &disk).unwrap();

    assert!(
        handle("image_run", &json!({}), false).await.is_none(),
        "not an image request"
    );
    assert!(handle("ping", &json!({}), false).await.is_none());
    assert!(
        handle("image_adopt", &json!({}), false)
            .await
            .unwrap()
            .is_err(),
        "a name is needed"
    );
    assert!(handle("image_adopt", &json!({"file": 7}), false)
        .await
        .unwrap()
        .is_err());
    assert!(handle("image_job", &json!({"job": 999999}), false)
        .await
        .unwrap()
        .is_err());
    assert!(handle("image_remove", &json!({"sha256": "../x"}), false)
        .await
        .unwrap()
        .is_err());

    let started = handle("images_scan", &json!({}), false)
        .await
        .unwrap()
        .unwrap();
    let job = started["job"].as_u64().unwrap();
    let status = loop {
        let status = handle("image_job", &json!({"job": job}), false)
            .await
            .unwrap()
            .unwrap();
        if status["state"] != "running" {
            break status;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(status["state"], "done");
    assert_eq!(status["result"]["files"][0]["sha256"], sha(&disk));

    let job = handle("image_adopt", &json!({"file": "r.qcow2"}), false)
        .await
        .unwrap()
        .unwrap()["job"]
        .as_u64()
        .unwrap();
    let done = loop {
        let status = handle("image_job", &json!({"job": job}), false)
            .await
            .unwrap()
            .unwrap();
        if status["state"] != "running" {
            break status;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(done["result"]["sha256"], sha(&disk));
    let list = handle("images_list", &json!({}), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(list["masters"].as_array().unwrap().len(), 1);
    assert_eq!(
        handle("image_remove", &json!({"sha256": sha(&disk)}), false)
            .await
            .unwrap()
            .unwrap()["removed"],
        true
    );

    // a catalog image needs a real sha256 and an https address on the catalog server, nothing else
    let good = sha(b"catalog");
    for bad in [
        json!({"sha256": "x", "url": "https://images.linuxcontainers.org/a"}),
        json!({"sha256": good, "url": "http://images.linuxcontainers.org/a"}),
        json!({"sha256": good, "url": "https://evil.example/a"}),
        json!({"sha256": good, "url": "https://images.linuxcontainers.org.evil.example/a"}),
        json!({"sha256": good, "url": "https://user@images.linuxcontainers.org/a"}),
        json!({"sha256": good}),
        json!({"url": "https://images.linuxcontainers.org/a"}),
    ] {
        assert!(
            handle("image_import_catalog", &bad, true)
                .await
                .unwrap()
                .is_err(),
            "{bad}"
        );
    }
    // a fetch needs a real sha256, an address and a token; plain http only to this machine (--insecure no longer widens it)
    assert!(handle(
        "image_fetch",
        &json!({"sha256": "x", "url": "http://a/b", "token": "t"}),
        false
    )
    .await
    .unwrap()
    .is_err());
    assert!(handle(
        "image_fetch",
        &json!({"sha256": sha(b"a"), "url": "ftp://a/b", "token": "t"}),
        false
    )
    .await
    .unwrap()
    .is_err());
    assert!(handle(
        "image_fetch",
        &json!({"sha256": sha(b"a"), "url": "https://a/b"}),
        false
    )
    .await
    .unwrap()
    .is_err());
    let plain = handle(
        "image_fetch",
        &json!({"sha256": sha(b"a"), "url": "http://10.255.255.1:9/b", "token": "t"}),
        false,
    )
    .await
    .unwrap()
    .unwrap();
    let job = plain["job"].as_u64().unwrap();
    let failed = loop {
        let status = handle("image_job", &json!({"job": job}), false)
            .await
            .unwrap()
            .unwrap();
        if status["state"] != "running" {
            break status;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert!(
        failed["error"].as_str().unwrap().contains("plain http"),
        "{failed}"
    );
    // --insecure no longer widens a fetch: plain http to another machine is still refused
    let insecure_plain = handle(
        "image_fetch",
        &json!({"sha256": sha(b"a"), "url": "http://10.255.255.1:9/b", "token": "t"}),
        true,
    )
    .await
    .unwrap()
    .unwrap();
    let job = insecure_plain["job"].as_u64().unwrap();
    let refused = loop {
        let status = handle("image_job", &json!({"job": job}), false)
            .await
            .unwrap()
            .unwrap();
        if status["state"] != "running" {
            break status;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert!(
        refused["error"].as_str().unwrap().contains("plain http"),
        "{refused}"
    );
}

/// A web address the site names may not be this computer or a private network: the check happens before wget is started, so nothing on
/// the local network is ever contacted.
#[tokio::test]
async fn a_web_address_on_a_private_network_is_refused_before_wget_starts() {
    use nervi_agent::images::handle;
    use serde_json::json;
    let dir = Dir::new("url-private");
    std::env::set_var("NERVI_IMAGES_DIR", dir.path().join("images"));
    for address in [
        "http://127.0.0.1/disk.qcow2",
        "https://127.0.0.1/disk.qcow2",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://10.0.0.1/disk.qcow2",
        "http://192.168.1.1/disk.qcow2",
        "http://[::1]:9/disk.qcow2",
    ] {
        let why = handle("image_import_url", &json!({"url": address}), false)
            .await
            .unwrap()
            .unwrap_err();
        assert!(why.contains("private or local network"), "{address}: {why}");
    }
}

#[test]
fn errors_name_the_folder_the_files_in_it_and_the_real_reason() {
    let dir = Dir::new("messages");
    let s = store(&dir);
    s.prepare().unwrap();
    // a file that is not there: the folder that was looked at, and what is in it
    let empty = s.adopt("vjunos.qcow2", &Progress::default()).unwrap_err();
    assert!(
        empty.contains(&s.incoming().display().to_string()),
        "{empty}"
    );
    assert!(empty.contains("The folder is empty"), "{empty}");
    fs::write(s.incoming().join("vJunos-switch.qcow2"), qcow2("x")).unwrap();
    let near = s
        .adopt("vjunos-switch.qcow2", &Progress::default())
        .unwrap_err();
    assert!(
        near.contains("vJunos-switch.qcow2"),
        "the name that is there is shown: {near}"
    );
    assert!(near.contains("match exactly"), "{near}");
    // a link, a folder, an empty file and a file that is not an image say so
    symlink(dir.path().join("x"), s.incoming().join("link.qcow2")).unwrap();
    assert!(s
        .adopt("link.qcow2", &Progress::default())
        .unwrap_err()
        .contains("is a link"));
    fs::create_dir(s.incoming().join("folder")).unwrap();
    assert!(s
        .adopt("folder", &Progress::default())
        .unwrap_err()
        .contains("is a folder"));
    fs::write(s.incoming().join("empty.qcow2"), "").unwrap();
    assert!(s
        .adopt("empty.qcow2", &Progress::default())
        .unwrap_err()
        .contains("is empty"));
    fs::write(s.incoming().join("page.qcow2"), "<html>").unwrap();
    let page = s.adopt("page.qcow2", &Progress::default()).unwrap_err();
    assert!(
        page.contains("not a qcow2") && page.contains("starts with 3c68746d6c"),
        "{page}"
    );
    // a name that is not a name says what a name is
    assert!(s
        .adopt(".hidden", &Progress::default())
        .unwrap_err()
        .contains("not starting with a dot"));
    // a path import: a file that is not there, and a folder Nervi may not read
    let gone = s
        .import_path("/srv/nowhere/a.qcow2", &Progress::default())
        .unwrap_err();
    assert!(gone.contains("/srv/nowhere/a.qcow2"), "{gone}");
    fs::write(dir.path().join("outside.qcow2"), qcow2("o")).unwrap();
    let out = s
        .import_path(
            dir.path().join("outside.qcow2").to_str().unwrap(),
            &Progress::default(),
        )
        .unwrap_err();
    assert!(
        out.contains("It reads from:") && out.contains("incoming"),
        "{out}"
    );
}

fn wget() -> PathBuf {
    nervi_agent::doctor::locate("wget").expect("wget is needed to run these tests")
}

fn leftovers(dir: &Dir) -> Vec<String> {
    fs::read_dir(dir.path().join("images"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".part"))
        .collect()
}

/// A server that says it will send `promised` bytes and sends only `sent` of them, then stops (or holds the connection open when `hold`).
async fn serve_cut(promised: usize, sent: Vec<u8>, hold: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let sent = sent.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = socket.read(&mut buf).await;
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {promised}\r\n\r\n");
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&sent).await;
                if hold {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    port
}

#[tokio::test]
async fn a_web_address_import_runs_wget_and_makes_the_same_master() {
    let dir = Dir::new("wget-ok");
    let s = store(&dir);
    let disk = qcow2("by wget");
    let port = serve(disk.clone()).await;
    let progress = Arc::new(Progress::default());
    let got = s
        .download_with_wget(
            &wget(),
            &format!("http://127.0.0.1:{port}/img"),
            progress.clone(),
        )
        .await
        .unwrap();
    assert_eq!(got["sha256"], sha(&disk));
    assert!(
        leftovers(&dir).is_empty(),
        "nothing is left but the master: {:?}",
        leftovers(&dir)
    );
    assert!(dir
        .path()
        .join("images")
        .join(format!("{}.qcow2", sha(&disk)))
        .is_file());
}

#[tokio::test]
async fn a_download_that_fails_or_is_cut_off_leaves_no_file() {
    let dir = Dir::new("wget-cut");
    let s = store(&dir);
    let port = serve_cut(100_000, vec![b'x'; 1000], false).await; // promises 100 KB, sends 1 KB, hangs up
    let err = s
        .download_with_wget(
            &wget(),
            &format!("http://127.0.0.1:{port}/img"),
            Arc::new(Progress::default()),
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("download failed") || err.contains("should be"),
        "{err}"
    );
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
    // a server that is not there
    let err = s
        .download_with_wget(
            &wget(),
            "http://127.0.0.1:9/img",
            Arc::new(Progress::default()),
        )
        .await
        .unwrap_err();
    assert!(err.contains("download failed"), "{err}");
    assert!(leftovers(&dir).is_empty());
}

#[tokio::test]
async fn a_download_that_is_not_an_image_or_cannot_run_leaves_no_file() {
    let dir = Dir::new("wget-bad");
    let s = store(&dir);
    let port = serve(b"just some text".to_vec()).await;
    let err = s
        .download_with_wget(
            &wget(),
            &format!("http://127.0.0.1:{port}/img"),
            Arc::new(Progress::default()),
        )
        .await
        .unwrap_err();
    assert!(err.contains("not a qcow2 disk"), "{err}");
    assert!(leftovers(&dir).is_empty());
    let err = s
        .download_with_wget(
            Path::new("/nonexistent/wget"),
            "http://127.0.0.1:9/x",
            Arc::new(Progress::default()),
        )
        .await
        .unwrap_err();
    assert!(err.contains("cannot run wget"), "{err}");
    assert!(leftovers(&dir).is_empty());
}

#[tokio::test]
async fn an_interrupted_download_stops_wget_and_deletes_the_file() {
    let dir = Dir::new("wget-drop");
    let s = store(&dir);
    let port = serve_cut(10_000_000, vec![b'x'; 5000], true).await; // sends a little, then waits
    let progress = Arc::new(Progress::default());
    let url = format!("http://127.0.0.1:{port}/img");
    let program = wget();
    let running = s.download_with_wget(&program, &url, progress.clone());
    // the job is dropped (the agent is told to stop, or the task is cancelled) while wget is still downloading
    let timed_out = tokio::time::timeout(std::time::Duration::from_millis(1500), running).await;
    assert!(timed_out.is_err(), "it should still have been downloading");
    assert!(
        progress.done.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "progress was reported while it ran"
    );
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
}

#[test]
fn a_partial_download_of_a_stopped_agent_is_removed_but_a_resumable_one_is_kept() {
    let dir = Dir::new("wget-stale");
    let s = store(&dir);
    s.prepare().unwrap();
    let mine = format!(".download-{}-7.part", std::process::id());
    for name in [
        ".download-999999-1.part",
        ".download-999999.part",
        ".fetch-abc.part",
        mine.as_str(),
    ] {
        fs::write(dir.path().join("images").join(name), b"x").unwrap();
    }
    s.prepare().unwrap();
    let mut left = leftovers(&dir);
    left.sort();
    let mine = mine.clone();
    let mut want = vec![".fetch-abc.part".to_string(), mine.clone()];
    want.sort();
    assert_eq!(left, want);
}
