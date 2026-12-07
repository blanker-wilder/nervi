//! Install from an ISO (PROMPT §4.3). A temporary machine `nervi-install-i<N>` boots the installer from a CD-ROM onto a blank qcow2 disk; the
//! person installs over its screen and shuts it down. Finishing keeps that disk itself as the read-only master (no conversion, no copy; the
//! wait is the sha256 pass), and a Compact action can compress it later. See
//! the image store, named by its sha256 like every other image, and removes the temporary machine. The ISO stays. A failed conversion leaves
//! the machine so the person can try again; the machine's one port can be plugged into a lab cloud (`net_cloud` on lab `install`, port 0 of
//! node `i<N>`) to give it internet; cancelling is an ordinary `vm_delete` of `install`/`i<N>`.

use crate::images::{blocking_job, is_sha256, Kind, Progress, Store};
use crate::vm::{
    accel_for, check_spec, domain_name, guest_owner, host_arch, is_vm_node, lock, nic_model_name,
    spec_digest, Engine, Paths, Profile, Spec,
};
use crate::workloads::{run_program, Runner};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

/// The lab folder every temporary install machine lives in.
pub const LAB: &str = "install";
const MAX_DISK_GB: u64 = 2048;
/// Converting a big disk is slow in software emulation hosts; nothing here takes longer than this.
const CONVERT_LIMIT: Duration = Duration::from_secs(6 * 60 * 60);

pub fn node_name(id: u64) -> String {
    format!("i{id}")
}

impl Engine<'_> {
    /// Makes the blank disk and the machine with the ISO in its CD-ROM, and switches it on.
    pub fn install_start(
        &self,
        id: u64,
        iso: &str,
        disk_gb: u64,
        mut profile: Profile,
    ) -> Result<Value, String> {
        let _guard = lock();
        let node = node_name(id);
        if !is_sha256(iso) {
            return Err("the installer must be a sha256".into());
        }
        if !(1..=MAX_DISK_GB).contains(&disk_gb) {
            return Err(format!("the disk must be between 1 and {MAX_DISK_GB} GB"));
        }
        // an installer needs a screen, and one network port that stays unplugged until the person gives the machine internet
        profile.nic_count = 1;
        profile.nic_mode = "ports_at_boot".into();
        if profile.display_mode == "terminal" {
            profile.display_mode = "screen".into();
        }
        let spec = Spec {
            lab: LAB.into(),
            node: node.clone(),
            image: iso.into(),
            profile,
            guest: None,
        };
        check_spec(&spec, &self.host_arch)?;
        let iso_file = self.paths.images.join(format!("{iso}.iso"));
        let meta = fs::symlink_metadata(&iso_file)
            .map_err(|_| "that installer is not on this computer".to_string())?;
        if !meta.is_file() {
            return Err("that installer is not a plain file".into());
        }
        let name = domain_name(LAB, &node);
        if self.domain_exists(&name) {
            return Err("an install with that number is already here".into());
        }
        let accel = accel_for(&spec.profile.kvm, self.host_has_kvm);
        let dir = self.paths.node_dir(LAB, &node);
        self.make_dir(&self.paths.labs, false)?;
        self.make_dir(&self.paths.labs.join(LAB), false)?;
        self.make_dir(&dir, false)?;
        fs::write(dir.join(".building"), "vm").map_err(|e| e.to_string())?;
        self.make_dir(&self.paths.run, true)?;
        self.make_dir(&self.paths.run.join(LAB), true)?;
        self.ensure_parked_bridge()?;
        let disk = dir.join("disk.qcow2");
        let size = format!("{disk_gb}G");
        self.runner
            .run(
                "qemu-img",
                &[
                    "create",
                    "-q",
                    "-f",
                    "qcow2",
                    &disk.to_string_lossy(),
                    &size,
                ],
            )
            .map_err(|e| format!("could not make the disk: {e}"))?;
        fs::set_permissions(&disk, fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;
        self.chown_guest(&disk);
        self.check_video(&spec.profile, accel)?;
        let xml = crate::vm::domain_xml_with(&spec, &self.paths, accel, Some(&iso_file));
        let settings = crate::vm::Definition { spec: &spec, accel, cdrom: Some(iso), mgmt: None };
        self.define_domain(&name, xml, &dir.join("domain.xml"), &settings)?;
        let node_json = json!({"kind": "vm", "lab": LAB, "node": node, "digest": spec_digest(&spec, accel), "image": iso, "install": true,
            "emulation": accel.name(), "nics": {"count": 1, "mode": spec.profile.nic_mode, "model": nic_model_name(&spec.profile.nic_model)}});
        fs::write(dir.join("node.json"), node_json.to_string()).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(dir.join(".building"));
        self.virsh(&["start", &name])
            .map_err(|e| format!("libvirt could not start the machine: {e}"))?;
        Ok(
            json!({"lab": LAB, "node": node, "domain": name, "emulation": accel.name(),
            "state": self.state_of(&name).unwrap_or_else(|| "other".into())}),
        )
    }

    /// Turns the installed disk into a master in `store` and removes the temporary machine. The machine must be switched off.
    pub fn install_finish(
        &self,
        id: u64,
        store: &Store,
        progress: &Progress,
    ) -> Result<Value, String> {
        let node = node_name(id);
        let dir = self.paths.node_dir(LAB, &node);
        let disk = dir.join("disk.qcow2");
        {
            let _guard = lock();
            let installing = is_vm_node(&dir)
                && fs::read_to_string(dir.join("node.json"))
                    .ok()
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .is_some_and(|v| v["install"] == true);
            if !installing || !disk.is_file() {
                return Err("there is no such install".into());
            }
            if self.state_of(&domain_name(LAB, &node)).as_deref() != Some("stopped") {
                return Err(
                    "the machine is still on: shut it down from inside it (or use Shut down), then save it".into(),
                );
            }
        }
        store.prepare()?;
        // Saving keeps the installed disk itself: it becomes the read-only master in place, with no conversion and no second copy (the
        // owner, 2026-11-24: "click on save disk, just acknowledges the disk to be kept"). The image is an uncompressed, sparse qcow2 the
        // size of what the install wrote; a Compact action can compress it later, in the background, when no lab is using it.
        let size = fs::metadata(&disk).map(|m| m.len()).unwrap_or(0);
        progress
            .total
            .store(size, std::sync::atomic::Ordering::Relaxed);
        let (sha, bytes) = store.hash(&disk, progress)?;
        let placed = store.place(&disk, &sha, bytes, Kind::Qcow2, "qcow2")?;
        let _guard = lock();
        let removed = self.remove_node(LAB, &node)?;
        let mut answer = placed;
        answer["removed"] = json!(removed);
        Ok(answer)
    }
}

struct SlowRunner;

impl Runner for SlowRunner {
    fn installed(&self, program: &str) -> bool {
        crate::doctor::locate(program).is_some()
    }
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        // libvirt answers quickly; only the conversion needs the long limit
        let limit = if program == "qemu-img" && args.first() == Some(&"convert") {
            CONVERT_LIMIT
        } else {
            Duration::from_secs(60)
        };
        run_program(program, args, limit)
    }
}

fn engine<'a>(runner: &'a SlowRunner) -> Engine<'a> {
    Engine {
        runner,
        paths: Paths::from_env(),
        host_has_kvm: Path::new("/dev/kvm").exists(),
        host_arch: host_arch(),
        guest_owner: guest_owner(),
    }
}

fn number(params: &Value, key: &str) -> Result<u64, String> {
    params
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{key} is missing"))
}

/// `install_start {id, iso, disk_gb, profile}` and `install_finish {id}` (a job: poll it with `image_job`). None for any other method.
pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    match method {
        "install_start" => {
            let params = params.clone();
            Some(
                tokio::task::spawn_blocking(move || -> Result<Value, String> {
                    let profile: Profile = serde_json::from_value(
                        params.get("profile").cloned().unwrap_or(Value::Null),
                    )
                    .map_err(|e| format!("the profile is not valid: {e}"))?;
                    let iso = params
                        .get("iso")
                        .and_then(Value::as_str)
                        .ok_or("iso is missing")?;
                    let runner = SlowRunner;
                    engine(&runner).install_start(
                        number(&params, "id")?,
                        iso,
                        number(&params, "disk_gb")?,
                        profile,
                    )
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string())),
            )
        }
        "install_finish" => Some(match number(params, "id") {
            Ok(id) => Ok(blocking_job(move |progress| {
                let runner = SlowRunner;
                engine(&runner).install_finish(id, &Store::from_env(), progress)
            })),
            Err(e) => Err(e),
        }),
        _ => None,
    }
}
