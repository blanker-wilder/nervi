//! The guest's channel to the host: newline-delimited JSON over a Unix socket or a virtio serial port.
//!
//! The channel is the guest's only way to talk: there is no HTTP client, no token and no settings file. On every
//! connection it says `hello`, sends a `heartbeat` every few seconds, runs each `probe` it is given and answers with one
//! `result`. When the channel closes it opens it again with a short backoff, for as long as the process lives.
//!
//! It opens, in order, [`ENV_CHANNEL`] (a path), `/dev/virtio-ports/org.nervi.guest` and `/run/nervi/guest.sock`. A socket
//! path is connected as a socket; anything else is opened as a file, so the same code serves a virtio port.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::probe::PathProbe;
use crate::protocol::{self, ProbeMsg};

/// The path the host passes to the guest, first in the list when it is set.
pub const ENV_CHANNEL: &str = "NERVI_GUEST_CHANNEL";
/// The virtio serial port first, then the socket a host may mount instead.
pub const DEFAULT_PATHS: [&str; 2] = ["/dev/virtio-ports/org.nervi.guest", "/run/nervi/guest.sock"];

pub const HEARTBEAT: Duration = Duration::from_secs(5);
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// How long one wait for a line may block before the loop looks at the clock again, so a heartbeat is never late and a
/// stop is noticed within this slice.
const POLL_SLICE: Duration = Duration::from_millis(200);
/// A line longer than this is not a probe; it is logged and dropped instead of growing without end.
const MAX_LINE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub heartbeat: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            heartbeat: HEARTBEAT,
            backoff_min: BACKOFF_MIN,
            backoff_max: BACKOFF_MAX,
        }
    }
}

/// The paths to try, in order: the environment's path when it names one, then the virtio port, then the socket.
pub fn channel_paths(env_value: Option<&OsStr>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(value) = env_value.filter(|value| !value.is_empty()) {
        paths.push(PathBuf::from(value));
    }
    for path in DEFAULT_PATHS {
        let path = PathBuf::from(path);
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

pub fn paths_from_env() -> Vec<PathBuf> {
    channel_paths(std::env::var_os(ENV_CHANNEL).as_deref())
}

/// A connection with a read and a write side: a Unix socket, or a file that is opened (a virtio port is one).
enum Link {
    Socket(UnixStream),
    Device(File),
}

impl Link {
    fn open(path: &Path) -> io::Result<Self> {
        match UnixStream::connect(path) {
            Ok(stream) => Ok(Self::Socket(stream)),
            Err(as_socket) => match OpenOptions::new().read(true).write(true).open(path) {
                Ok(file) => Ok(Self::Device(file)),
                Err(as_file) => Err(io::Error::new(
                    as_file.kind(),
                    format!("not a socket ({as_socket}) and not a file ({as_file})"),
                )),
            },
        }
    }

    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Socket(stream) => stream.try_clone().map(Self::Socket),
            Self::Device(file) => file.try_clone().map(Self::Device),
        }
    }

    fn raw_fd(&self) -> RawFd {
        match self {
            Self::Socket(stream) => stream.as_raw_fd(),
            Self::Device(file) => file.as_raw_fd(),
        }
    }
}

impl Read for Link {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Socket(stream) => stream.read(buf),
            Self::Device(file) => file.read(buf),
        }
    }
}

impl Write for Link {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Socket(stream) => stream.write(buf),
            Self::Device(file) => file.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Socket(stream) => stream.flush(),
            Self::Device(file) => file.flush(),
        }
    }
}

/// The probe runner: the protocol gives the numbers, the probe code runs them. Tests put a stub here so no test sends a
/// packet.
pub type ProbeRunner = dyn FnMut(&ProbeMsg) -> PathProbe + Send;

pub struct Channel {
    paths: Vec<PathBuf>,
    settings: Settings,
    runner: Box<ProbeRunner>,
}

impl Channel {
    pub fn new(runner: Box<ProbeRunner>) -> Self {
        Self::with(paths_from_env(), Settings::default(), runner)
    }

    pub fn with(paths: Vec<PathBuf>, settings: Settings, runner: Box<ProbeRunner>) -> Self {
        Self {
            paths,
            settings: Settings {
                heartbeat: settings.heartbeat.max(Duration::from_millis(1)),
                backoff_min: settings.backoff_min.max(Duration::from_millis(1)),
                backoff_max: settings.backoff_max.max(settings.backoff_min),
            },
            runner,
        }
    }

    /// Opens the channel, serves it until it closes, then opens it again, until `stop` is set. Only a signal stops it.
    pub fn serve(&mut self, stop: &AtomicBool, log: &mut dyn FnMut(&str)) {
        let mut backoff = self.settings.backoff_min;
        while !stop.load(Ordering::SeqCst) {
            if let Some(link) = self.open(log) {
                backoff = self.settings.backoff_min;
                match session(link, self.settings, stop, self.runner.as_mut(), log) {
                    Ok(()) if !stop.load(Ordering::SeqCst) => log("the channel closed"),
                    Ok(()) => {}
                    Err(e) => log(&format!("the channel broke: {e}")),
                }
            }
            if stop.load(Ordering::SeqCst) {
                break;
            }
            log(&format!(
                "opening the channel again in {} ms",
                backoff.as_millis()
            ));
            if !sleep_interruptible(backoff, stop) {
                break;
            }
            backoff = (backoff * 2).min(self.settings.backoff_max);
        }
    }

    fn open(&self, log: &mut dyn FnMut(&str)) -> Option<Link> {
        for path in &self.paths {
            match Link::open(path) {
                Ok(link) => {
                    log(&format!("opened {}", path.display()));
                    return Some(link);
                }
                Err(e) => log(&format!("could not open {}: {e}", path.display())),
            }
        }
        None
    }
}

/// One connection, from the `hello` to the last line. Returns when the host closes the channel, the channel breaks or
/// `stop` is set.
fn session(
    mut link: Link,
    settings: Settings,
    stop: &AtomicBool,
    runner: &mut dyn FnMut(&ProbeMsg) -> PathProbe,
    log: &mut dyn FnMut(&str),
) -> io::Result<()> {
    let mut writer = link.try_clone()?;
    let fd = link.raw_fd();
    write_line(&mut writer, &protocol::hello_line())?;

    let mut pending: Vec<u8> = Vec::new();
    let mut next_heartbeat = Instant::now() + settings.heartbeat;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let now = Instant::now();
        if now >= next_heartbeat {
            write_line(
                &mut writer,
                &protocol::heartbeat_line(protocol::now_seconds()),
            )?;
            next_heartbeat = now + settings.heartbeat;
        }
        let wait = next_heartbeat
            .saturating_duration_since(Instant::now())
            .min(POLL_SLICE);
        if !readable(fd, wait)? {
            continue;
        }
        let mut chunk = [0u8; 8192];
        let read = link.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        pending.extend_from_slice(&chunk[..read]);
        while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            handle_line(&line[..end], runner, &mut writer, log)?;
        }
        if pending.len() > MAX_LINE {
            log("ignored a line longer than 64 KiB");
            pending.clear();
        }
    }
}

/// One line from the host. A line that is not a probe is logged and the loop reads the next one; a probe always gets a
/// result, even when the guest does not know its kind or its target.
fn handle_line(
    bytes: &[u8],
    runner: &mut dyn FnMut(&ProbeMsg) -> PathProbe,
    writer: &mut Link,
    log: &mut dyn FnMut(&str),
) -> io::Result<()> {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    if text.is_empty() {
        return Ok(());
    }
    match protocol::parse_probe(text) {
        Ok(probe) => {
            let answer = runner(&probe);
            write_line(writer, &protocol::result_line(&probe.id, &answer))?;
            let port = if probe.port == 0 {
                String::new()
            } else {
                format!(":{}", probe.port)
            };
            log(&format!(
                "probe {} {} {}{}: {}",
                probe.id,
                probe.kind,
                probe.target,
                port,
                if answer.ok { "ran" } else { "failed" }
            ));
        }
        Err(why) => log(&format!("ignored a line: {why}")),
    }
    Ok(())
}

fn write_line(link: &mut Link, line: &str) -> io::Result<()> {
    link.write_all(line.as_bytes())?;
    link.flush()
}

/// Waits until the descriptor has something to read, or the wait runs out. `poll` is used rather than a read timeout
/// because a virtio port is a file and files have no read timeout.
fn readable(fd: RawFd, wait: Duration) -> io::Result<bool> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = wait.as_millis().min(i32::MAX as u128) as libc::c_int;
    let ready = unsafe { libc::poll(&mut pollfd, 1, millis) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error);
    }
    Ok(ready > 0)
}

fn sleep_interruptible(duration: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        std::thread::sleep((deadline - now).min(POLL_SLICE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_path_comes_first_and_no_path_repeats() {
        let env = OsStr::new("/tmp/from-the-host.sock");
        assert_eq!(
            channel_paths(Some(env)),
            [
                PathBuf::from("/tmp/from-the-host.sock"),
                PathBuf::from(DEFAULT_PATHS[0]),
                PathBuf::from(DEFAULT_PATHS[1]),
            ]
        );
        assert_eq!(
            channel_paths(None),
            [
                PathBuf::from(DEFAULT_PATHS[0]),
                PathBuf::from(DEFAULT_PATHS[1])
            ]
        );
        assert_eq!(channel_paths(Some(OsStr::new(""))).len(), 2);
        assert_eq!(
            channel_paths(Some(OsStr::new(DEFAULT_PATHS[1]))),
            [
                PathBuf::from(DEFAULT_PATHS[1]),
                PathBuf::from(DEFAULT_PATHS[0])
            ]
        );
    }

    #[test]
    fn the_settings_keep_a_usable_beat_and_backoff() {
        let channel = Channel::with(
            Vec::new(),
            Settings {
                heartbeat: Duration::ZERO,
                backoff_min: Duration::from_millis(5),
                backoff_max: Duration::from_millis(1),
            },
            Box::new(|_| unreachable!()),
        );
        assert_eq!(channel.settings.heartbeat, Duration::from_millis(1));
        assert_eq!(channel.settings.backoff_min, Duration::from_millis(5));
        assert_eq!(channel.settings.backoff_max, Duration::from_millis(5));
    }

    #[test]
    fn a_sleep_ends_early_when_stop_is_set() {
        let stop = AtomicBool::new(true);
        let before = Instant::now();
        assert!(!sleep_interruptible(Duration::from_secs(5), &stop));
        assert!(before.elapsed() < Duration::from_secs(1));

        let stop = AtomicBool::new(false);
        assert!(sleep_interruptible(Duration::from_millis(1), &stop));
    }
}
