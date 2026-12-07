//! Saving a container as a new container image: the image's files with the container's changes over them, packed, stored by sha256 and
//! unpacked like any other container image. The overlay mount is pretended (a copy of both layers); `cp` and `tar` are the real programs.

use nervi_agent::ct::Engine;
use nervi_agent::images::{Progress, Store};
use nervi_agent::vm::Paths;
use nervi_agent::workloads::Runner;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

const SHA: &str = "412454ed98025ad9cd910d13f3d448b184e81502baa83180e89f98d0f13674be";

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nervi-tpl-{name}-{}", std::process::id()));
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

struct Fake {
    state: Mutex<&'static str>,
    mount_fails: bool,
    log: Mutex<Vec<String>>,
}

impl Runner for Fake {
    fn installed(&self, _: &str) -> bool {
        true
    }
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        self.log
            .lock()
            .unwrap()
            .push(format!("{program} {}", args.join(" ")));
        match (program, args) {
            ("lxc-info", _) => Ok(self.state.lock().unwrap().to_string()),
            ("mount", ["-t", "overlay", "overlay", "-o", options, mnt]) => {
                if self.mount_fails {
                    return Err("mount: wrong fs type".into());
                }
                assert!(options.starts_with("ro,lowerdir="), "{options}");
                // upper first, then lower: the upper layer wins
                let dirs = options
                    .trim_start_matches("ro,lowerdir=")
                    .split(':')
                    .collect::<Vec<_>>();
                for dir in dirs.iter().rev() {
                    assert!(Command::new("cp")
                        .args(["-a", &format!("{dir}/."), mnt])
                        .status()
                        .unwrap()
                        .success());
                }
                Ok(String::new())
            }
            ("umount", _) => Ok(String::new()),
            ("cp" | "tar", _) => {
                let out = Command::new(program)
                    .args(args)
                    .output()
                    .map_err(|e| e.to_string())?;
                if out.status.success() {
                    Ok(String::new())
                } else {
                    Err(String::from_utf8_lossy(&out.stderr).into())
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

struct World {
    dir: Dir,
    fake: Fake,
}

impl World {
    fn new(name: &str, state: &'static str, mount_fails: bool) -> Self {
        let dir = Dir::new(name);
        let rootfs = dir.0.join("images").join(SHA).join("rootfs");
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::write(rootfs.join("etc/hostname"), "alpine\n").unwrap();
        let node = dir.0.join("labs/pg1/c1");
        fs::create_dir_all(node.join("upper/root")).unwrap();
        fs::write(node.join("upper/root/note.txt"), "my work\n").unwrap();
        fs::write(
            node.join("node.json"),
            format!(r#"{{"kind":"ct","lab":"pg1","node":"c1","image":"{SHA}","privileged":true,"id_base":100000}}"#),
        )
        .unwrap();
        World {
            dir,
            fake: Fake {
                state: Mutex::new(state),
                mount_fails,
                log: Mutex::default(),
            },
        }
    }
    fn engine(&self) -> Engine<'_> {
        Engine {
            runner: &self.fake,
            paths: Paths {
                labs: self.dir.0.join("labs"),
                run: self.dir.0.join("run"),
                images: self.dir.0.join("images"),
            },
            lxc_dir: self.dir.0.join("lxc"),
            host_arch: "x86_64".into(),
            id_base: 100_000,
            euid: 0,
            shift_owners: false,
        }
    }
    fn store(&self) -> Store {
        Store::new(self.dir.0.join("images"), vec![])
    }
    fn leftovers(&self) -> Vec<String> {
        fs::read_dir(self.dir.0.join("images"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(".template-"))
            .collect()
    }
}

#[test]
fn a_stopped_container_becomes_a_new_container_image_with_its_changes() {
    let w = World::new("ok", "STOPPED", false);
    let answer = w
        .engine()
        .save_template("pg1", "c1", &w.store(), &Progress::default())
        .unwrap();
    assert_eq!(answer["kind"], "rootfs");
    let sha = answer["sha256"].as_str().unwrap();
    let images = w.dir.0.join("images");
    assert!(images.join(format!("{sha}.tar.gz")).is_file(), "the master");
    assert_eq!(
        fs::read_to_string(images.join(sha).join("rootfs/root/note.txt")).unwrap(),
        "my work\n",
        "the container's change"
    );
    assert_eq!(
        fs::read_to_string(images.join(sha).join("rootfs/etc/hostname")).unwrap(),
        "alpine\n",
        "the image's own files"
    );
    assert_ne!(sha, SHA);
    assert!(w.leftovers().is_empty(), "{:?}", w.leftovers());
    // the container itself is untouched
    assert!(w.dir.0.join("labs/pg1/c1/upper/root/note.txt").is_file());
}

#[test]
fn a_running_container_is_refused_and_nothing_is_made() {
    let w = World::new("running", "RUNNING", false);
    let why = w
        .engine()
        .save_template("pg1", "c1", &w.store(), &Progress::default())
        .unwrap_err();
    assert!(why.contains("must be stopped"), "{why}");
    assert!(w
        .fake
        .log
        .lock()
        .unwrap()
        .iter()
        .all(|c| !c.starts_with("mount")));
    assert!(w
        .engine()
        .save_template("pg1", "nope", &w.store(), &Progress::default())
        .is_err());
    assert!(w
        .engine()
        .save_template("../x", "c1", &w.store(), &Progress::default())
        .is_err());
}

#[test]
fn a_failure_leaves_no_half_made_files() {
    let w = World::new("fail", "STOPPED", true);
    let why = w
        .engine()
        .save_template("pg1", "c1", &w.store(), &Progress::default())
        .unwrap_err();
    assert!(why.contains("could not read"), "{why}");
    assert!(w.leftovers().is_empty(), "{:?}", w.leftovers());
}
