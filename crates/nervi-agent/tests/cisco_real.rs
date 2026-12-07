//! A real check of a Cisco 7200 on a computer with Dynamips (not part of `cargo test` unless asked for).
//!
//! `NERVI_TEST_IOS_IMAGE=/path/to/c7200.image cargo test -p nervi-agent --test cisco_real -- --ignored --nocapture`
//!
//! It copies the owner's image into a temporary store, makes the router exactly as the site does for the INTERNET lab
//! (NPE-400, 256 MB, 128 KB NVRAM, a PA-2FE-TX in slot 1 and a PA-4T+ in slot 2) and waits for the IOS banner on the
//! console socket. It needs root (taps), `dynamips` in PATH, and a few minutes.

use nervi_agent::cisco::{Engine, Profile, Spec};
use nervi_agent::vm::Paths;
use std::fs;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore]
fn the_owner_7200_image_starts_and_reaches_the_ios_banner() {
    // the console bridge is a subcommand of the agent program, not of this test executable
    std::env::set_var("NERVI_AGENT_BIN", env!("CARGO_BIN_EXE_nervi-agent"));
    let image =
        std::env::var("NERVI_TEST_IOS_IMAGE").expect("set NERVI_TEST_IOS_IMAGE to a c7200 image");
    let base = std::env::temp_dir().join(format!("nervi-cisco-real-{}", std::process::id()));
    let _clean = Dir(base.clone());
    let paths = Paths {
        labs: base.join("labs"),
        run: base.join("run"),
        images: base.join("images"),
    };
    fs::create_dir_all(&paths.images).unwrap();
    fs::create_dir_all(paths.run.join("l18")).unwrap();
    // the sha256 the production image has; only the file's name matters here
    let sha = "464c0c999a6491e01c74db14dfe78327f636c5a4c966c5e5ab077c02ae0a807e";
    fs::copy(&image, paths.images.join(format!("{sha}.ios"))).unwrap();

    let mut slots = std::collections::BTreeMap::new();
    slots.insert("1".to_string(), "PA-2FE-TX".to_string());
    slots.insert("2".to_string(), "PA-4T+".to_string());
    let spec = Spec {
        lab: "l18".into(),
        node: "n103".into(),
        runtime: "dynamips".into(),
        image: sha.into(),
        profile: Profile {
            platform: "7200".into(),
            npe: "npe-400".into(),
            ram: 256,
            nvram: 128,
            slots,
            ..Default::default()
        },
    };

    let engine = Engine {
        paths: paths.clone(),
    };
    let made = engine.apply(&spec).expect("the router is made");
    assert_eq!(
        made["ports"].as_array().map(std::vec::Vec::len),
        Some(7),
        "1 IO + 2 + 4 ports"
    );
    engine
        .power("l18", "n103", "on")
        .expect("Dynamips starts the router");
    assert!(engine.is_running("l18", "n103"), "the process is alive");

    let socket = paths.run.join("l18").join("n103.serial");
    // the console bridge is a separate process and binds its unix socket a moment after the start returns
    let mut stream = None;
    for _ in 0..50 {
        match UnixStream::connect(&socket) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    if stream.is_none() {
        for name in ["run.json", "dynamips.log", "console.log"] {
            eprintln!(
                "--- {name} ---\n{}",
                fs::read_to_string(paths.labs.join("l18/n103").join(name)).unwrap_or_default()
            );
        }
        eprintln!(
            "--- agent binary: {} ---",
            env!("CARGO_BIN_EXE_nervi-agent")
        );
    }
    let mut stream = stream.expect("the console socket exists");
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut seen = String::new();
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline && !seen.contains("Cisco IOS Software") {
        let mut buffer = [0u8; 8192];
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => seen.push_str(&String::from_utf8_lossy(&buffer[..n])),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue
            }
            Err(e) => panic!("the console stopped: {e}"),
        }
    }
    engine.power("l18", "n103", "off").ok();
    assert!(
        seen.contains("Cisco IOS Software") && seen.contains("C7200-ADVENTERPRISEK9-M"),
        "the IOS banner did not arrive; the console said:\n{}",
        seen.chars()
            .rev()
            .take(3000)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>()
    );
    // the exact symptoms of the old failure: no per-port enable commands, and the process is not stopped by a timeout
    assert!(
        seen.contains("Version 15.2(4)M7"),
        "the owner's image is the one that booted"
    );
}
