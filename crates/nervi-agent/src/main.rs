//! `nervi-agent` command line.
//!
//!   nervi-agent enroll --hub wss://SITE/nervi/ws --code CODE [--state-dir DIR] [--insecure]
//!   nervi-agent run [--state-dir DIR] [--insecure] [--direct ADDR:PORT --direct-name NAME --direct-cert FILE --direct-key FILE]
//!   nervi-agent install [--hub wss://SITE/nervi/ws --code CODE] [--insecure] [--release-key KEY]
//!   nervi-agent uninstall [--print] [--delete-data] [--force]
//!   nervi-agent doctor [--json] [--install-deps] [--yes]
//!   nervi-agent disk-helper
//!   nervi-agent --version

use nervi_agent::identity::Identity;
use nervi_agent::{doctor, session, update, VERSION};
use nervi_proto::rpc::REVOKED_DELETE_DATA;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

const USAGE: &str = "usage:
  nervi-agent enroll --hub wss://SITE/nervi/ws --code CODE [--state-dir DIR] [--insecure]
  nervi-agent run [--state-dir DIR] [--insecure] [--direct ADDR:PORT --direct-name NAME --direct-cert FILE --direct-key FILE]
  nervi-agent install [--hub wss://SITE/nervi/ws --code CODE] [--insecure] [--release-key KEY]
  nervi-agent uninstall [--print] [--delete-data] [--force]
  nervi-agent doctor [--json] [--install-deps] [--yes]
  nervi-agent disk-helper
  nervi-agent helper-install [--release-key KEY]
  nervi-agent --version

  install     once, as root: makes the nervi-agent account, its folders and the service; nothing afterwards runs as root
  uninstall   as root: stops and removes the service; keeps the nervi-agent (or older navy-agent) account, images and labs unless --delete-data.
              --print shows what it would do. It refuses when the running agent is not the one the service file starts (--force)
  --insecure  for a development site: allow plain ws://, only to a hub on this computer or at a private network address (192.168.x.x, 10.x.x.x); nothing is encrypted
  --direct    also serve consoles straight to browsers on this network, over TLS with the certificate given (its name is --direct-name)
  helper-install  as root, once on a computer installed before 0.2.92: gives the root helper its own copy, which follows signed updates
  disk-helper run by the root nervi-disk service: makes and mounts a container's sized disk; only the agent account may ask it";

/// The value after `--name`, if given.
fn option(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

const INSECURE_WARNING: &str = "WARNING: --insecure. Nothing between this computer and the hub is encrypted. Use it only with a development site on this computer or your own network.";

/// `--insecure` is only for a hub on this computer: plain `ws://` to another machine would send everything in the open. Refused here,
/// before an identity is made or used, so it cannot be turned on by mistake or left in a service file.
fn check_insecure_hub(url: &str, insecure: bool) -> Result<(), String> {
    nervi_agent::http::check_insecure(url, insecure).map_err(|why| format!("nervi-agent: {why}"))
}

fn state_dir(args: &[String]) -> PathBuf {
    option(args, "--state-dir")
        .or_else(|| std::env::var("NERVI_AGENT_STATE_DIR").ok())
        .map(PathBuf::from)
        .unwrap_or_else(nervi_agent::identity::default_dir)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // before any thread exists: a process may join a user namespace only while it has one (ctprobe.rs)
    if args.first().map(String::as_str) == Some("ct-read") {
        return match nervi_agent::ctprobe::ct_read_command(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("nervi-agent ct-read: {why}");
                ExitCode::from(1)
            }
        };
    }
    match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime.block_on(run(args)),
        Err(e) => {
            eprintln!("nervi-agent: could not start ({e})");
            ExitCode::from(1)
        }
    }
}

async fn run(args: Vec<String>) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("--version") | Some("version") => {
            println!("nervi-agent {VERSION}");
            ExitCode::SUCCESS
        }
        Some("doctor") => run_doctor(&args),
        // one-time setup as root: the navy-agent account, its folders, the service; no root afterwards
        Some("install") => {
            // checked here too, so a service file is not written with --insecure for a hub on another machine
            if let Some(hub) = option(&args, "--hub") {
                if let Err(why) = check_insecure_hub(&hub, flag(&args, "--insecure")) {
                    eprintln!("{why}");
                    return ExitCode::from(2);
                }
            }
            ExitCode::from(nervi_agent::setup::install(&args[1..]) as u8)
        }
        // takes off what install put on (the owner, 2026-11-23: "there is no uninstall help on the agent")
        Some("uninstall") => ExitCode::from(nervi_agent::setup::uninstall(&args[1..]) as u8),
        Some("helper-install") => ExitCode::from(nervi_agent::setup::helper_install(&args[1..]) as u8),
        // the root side of a container's sized disk (disk_helper.rs); the unit runs this binary, so an update keeps it signed and in step
        Some("disk-helper") => {
            if unsafe { libc::geteuid() } != 0 {
                eprintln!("nervi-agent: the disk helper must run as root (the nervi-disk service starts it)");
                return ExitCode::from(2);
            }
            match nervi_agent::disk_helper::serve() {
                Ok(()) => ExitCode::SUCCESS,
                Err(why) => {
                    eprintln!("nervi-agent: {why}");
                    ExitCode::from(1)
                }
            }
        }
        // a helper the agent starts for a Cisco device's console (cisco.rs); it keeps running when the agent restarts
        Some("console-bridge") => {
            ExitCode::from(nervi_agent::cisco::console_bridge(&args[1..]).await as u8)
        }
        // the native IOU NETIO bridge (iou_bridge.rs): no GNS3, UBridge or EVE-NG helper is needed
        Some("iou-bridge") => ExitCode::from(nervi_agent::iou_bridge::run(&args[1..]) as u8),
        Some("enroll") => {
            let (Some(hub), Some(code)) = (option(&args, "--hub"), option(&args, "--code")) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            let insecure = flag(&args, "--insecure");
            if let Err(why) = check_insecure_hub(&hub, insecure) {
                eprintln!("{why}");
                return ExitCode::from(2);
            }
            if insecure {
                eprintln!("{INSECURE_WARNING}");
            }
            match session::enroll(&hub, &code, &state_dir(&args), insecure).await {
                Ok(identity) => {
                    println!(
                        "Enrolled as host {}. Identity saved in {}. Start it with: nervi-agent run",
                        identity.host_id,
                        Identity::path(&state_dir(&args)).display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Could not enrol: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("run") => {
            // LXC needs a writable XDG_RUNTIME_DIR; a service has no login session. Set it before any lab program runs.
            nervi_agent::ensure_runtime_dir();
            let identity = match Identity::load(&state_dir(&args)) {
                Ok(i) => Identity {
                    insecure: i.insecure || flag(&args, "--insecure"),
                    ..i
                },
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            if identity.insecure {
                if let Err(why) = check_insecure_hub(&identity.hub_url, true) {
                    eprintln!("{why}");
                    return ExitCode::from(2);
                }
                eprintln!("{INSECURE_WARNING}");
            }
            if let Ok(exe) = std::env::current_exe() {
                match update::startup_check(&state_dir(&args), &exe) {
                    update::StartupOutcome::Normal => {}
                    update::StartupOutcome::Trying(to, n) => eprintln!(
                        "nervi-agent: version {to} is on trial (start {n} of {})",
                        update::MAX_TRIES
                    ),
                    update::StartupOutcome::RolledBack(from, to) => {
                        eprintln!("nervi-agent: version {to} could not connect in {} starts; the old version {from} is put back and started", update::MAX_TRIES);
                        let why =
                            update::restart(&exe, &std::env::args().skip(1).collect::<Vec<_>>());
                        eprintln!("nervi-agent: could not start the old version ({why})");
                        return ExitCode::from(75);
                    }
                }
            }
            // never killed for memory, first in line for the CPU, and the machines held back by a reserve (reserve.rs)
            nervi_agent::reserve::start();
            update::init(&state_dir(&args));
            // An upgrade or a reboot can leave a running lab without its bridges or DHCP: the networks of every lab already here are
            // applied again in the background (net.rs), before the site sends anything. Nothing is started or stopped. It runs on a
            // blocking thread of this runtime, so the management networks' relays (mgmtnet.rs) can be started again too.
            // Virtual PCs are threads of this process: those that were running come back first, so the wiring below plugs them. Then
            // a watch for containers that restart by themselves.
            let _reconcile = tokio::task::spawn_blocking(|| {
                nervi_agent::vpc::restore_after_restart();
                nervi_agent::net::reconcile_after_start();
            });
            std::thread::spawn(nervi_agent::ct::watch_restarted_containers);
            let direct = nervi_agent::direct::Direct::new(identity.host_id);
            direct.register();
            if let Some(listen) = option(&args, "--direct") {
                let (Some(name), Some(cert), Some(key)) = (
                    option(&args, "--direct-name"),
                    option(&args, "--direct-cert"),
                    option(&args, "--direct-key"),
                ) else {
                    eprintln!(
                        "--direct needs --direct-name, --direct-cert and --direct-key\n{USAGE}"
                    );
                    return ExitCode::from(2);
                };
                match nervi_agent::direct::start(
                    &direct,
                    &listen,
                    &name,
                    cert.as_ref(),
                    key.as_ref(),
                )
                .await
                {
                    Ok(_) => eprintln!("nervi-agent: direct consoles on {listen} as wss://{name}"),
                    Err(why) => {
                        eprintln!("nervi-agent: direct consoles not started: {why}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                match direct.resume(&state_dir(&args)).await {
                    Ok(Some(how)) => eprintln!("nervi-agent: direct consoles on {how}"),
                    Ok(None) => {}
                    // the site sets it up again when the computer connects; the hub's consoles work meanwhile
                    Err(why) => eprintln!("nervi-agent: direct consoles not started: {why}"),
                }
            }
            // links to the relays the site named: consoles only, kept up for good (relay.rs)
            tokio::spawn(nervi_agent::relay::run(state_dir(&args), identity.insecure));
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("signal handler");
            tokio::select! {
                why = session::run(&identity) => {
                    // exit code 3: the unit file stops restarting on it, because a revoked host cannot be let back in by retrying
                    eprintln!("nervi-agent: the hub no longer accepts this host ({why}). Stopping.");
                    if why == REVOKED_DELETE_DATA {
                        // the owner chose to erase everything: machines, networks, images and labs first, then the identity
                        for line in nervi_agent::purge::everything() {
                            eprintln!("nervi-agent: {line}");
                        }
                        match Identity::wipe(&state_dir(&args)) {
                            Ok(()) => eprintln!("nervi-agent: the owner chose to delete this computer's Nervi data; it was deleted."),
                            Err(e) => eprintln!("nervi-agent: could not delete the data: {e}"),
                        }
                    } else {
                        eprintln!("nervi-agent: the owner chose to keep this computer's Nervi data; nothing was deleted.");
                    }
                    ExitCode::from(3)
                }
                _ = tokio::signal::ctrl_c() => ExitCode::SUCCESS,
                _ = term.recv() => ExitCode::SUCCESS,
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_doctor(args: &[String]) -> ExitCode {
    let checks = doctor::run_checks();
    if args.iter().any(|a| a == "--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&checks).unwrap_or_default()
        );
    } else {
        for c in &checks {
            let mark = if c.ok {
                "ok     "
            } else if c.required {
                "MISSING"
            } else {
                "missing"
            };
            println!("[{mark}] {:<10} {}", c.name, c.note);
        }
    }
    let packages = doctor::missing_packages(&checks);
    if args.iter().any(|a| a == "--install-deps") && !packages.is_empty() {
        install(&packages, args.iter().any(|a| a == "--yes"));
    } else if !packages.is_empty() && !args.iter().any(|a| a == "--json") {
        println!("\nMissing software can be installed on Debian, Ubuntu and Raspberry Pi OS with: nervi-agent doctor --install-deps");
    }
    if checks.iter().all(|c| c.ok || !c.required) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Offers `apt-get install` for the missing packages and runs it only after a "y". The packages come from a fixed table, never from input.
/// The agent runs as the unprivileged `nervi-agent` account: it never installs anything itself, it prints the command for an administrator.
fn install(packages: &[String], assume_yes: bool) {
    let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    if unsafe { libc::geteuid() } != 0 {
        println!(
            "\nThe agent runs as an ordinary account ({}), so it does not install system packages.",
            nervi_agent::setup::account()
        );
        println!(
            "Ask an administrator to run this on the computer:\n\n  sudo apt-get install -y {}\n",
            packages.join(" ")
        );
        return;
    }
    if !doctor::is_debian_like(&release) {
        println!("\n--install-deps only knows Debian, Ubuntu and Raspberry Pi OS. Install the packages for your system by hand: {}", packages.join(" "));
        return;
    }
    println!("\nThis will run: apt-get install -y {}", packages.join(" "));
    if !assume_yes {
        print!("Go ahead? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        if !answer.trim().eq_ignore_ascii_case("y") {
            println!("Nothing installed.");
            return;
        }
    }
    // EVALUATION D6: on a fresh image the package lists are empty, so install fails until they are fetched
    match Command::new("apt-get").arg("update").status() {
        Ok(status) if status.success() => {}
        Ok(status) => eprintln!("apt-get update stopped with {status}; the install may fail because the package lists are empty."),
        Err(e) => eprintln!("could not run apt-get update: {e}"),
    }
    match Command::new("apt-get")
        .arg("install")
        .arg("-y")
        .args(packages)
        .status()
    {
        Ok(status) if status.success() => {
            println!("Installed. Run `nervi-agent doctor` again to check.")
        }
        // this code already runs as root (checked above), so "Are you root?" would be wrong: say what usually fails instead
        Ok(status) => eprintln!(
            "apt-get stopped with {status}. Usual causes: no network, empty package lists (apt-get update failed), or a package name this release does not have."
        ),
        Err(e) => eprintln!("could not run apt-get: {e}"),
    }
    add_missing_id_range();
}

/// EVALUATION D3: unprivileged containers need a subuid and subgid range for the account the agent runs as. As root, add it when it is
/// missing (a fixed range, a fixed command); nothing else is changed.
fn add_missing_id_range() {
    let checks = doctor::run_checks();
    if checks.iter().any(|c| c.name == "id range" && !c.ok) {
        println!("Adding an id range for unprivileged containers: usermod --add-subuids 200000-265535 --add-subgids 200000-265535 root");
        match Command::new("usermod")
            .args(["--add-subuids", "200000-265535", "--add-subgids", "200000-265535", "root"])
            .status()
        {
            Ok(status) if status.success() => println!("Id range added."),
            Ok(status) => eprintln!("usermod stopped with {status}."),
            Err(e) => eprintln!("could not run usermod: {e}"),
        }
    }
}
