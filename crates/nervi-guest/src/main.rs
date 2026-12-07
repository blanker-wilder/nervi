//! `nervi-guest` command line.
//!
//!   nervi-guest run
//!   nervi-guest version
//!
//! `run` speaks the guest protocol on the first channel it can open — `NERVI_GUEST_CHANNEL` when the host names one, then
//! `/dev/virtio-ports/org.nervi.guest`, then `/run/nervi/guest.sock`. It takes no arguments, no token and no settings file.

use nervi_guest::channel::Channel;
use nervi_guest::probe::{self, Host};
use nervi_guest::protocol::ProbeMsg;
use nervi_guest::{signals, VERSION};
use std::process::ExitCode;

const USAGE: &str = "usage:
  nervi-guest run       speak the guest protocol on the host's channel
  nervi-guest version";

fn run_command() -> ExitCode {
    let host = Host::local();
    let runner = Box::new(move |probe: &ProbeMsg| {
        probe::run_path_probe(
            &probe.kind,
            &probe.target,
            probe.port,
            probe.count,
            probe.size,
            &host,
        )
    });
    signals::install();
    let mut channel = Channel::new(runner);
    let mut log = |line: &str| eprintln!("nervi-guest: {line}");
    eprintln!("nervi-guest {VERSION}: waiting for the host's channel");
    channel.serve(signals::stop_requested(), &mut log);
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match args.first().map(String::as_str) {
        Some("version") | Some("--version") => {
            if args.len() > 1 {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            println!("nervi-guest {VERSION}");
            ExitCode::SUCCESS
        }
        Some("run") => {
            if args.len() > 1 {
                eprintln!("nervi-guest: run takes no arguments");
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            run_command()
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
