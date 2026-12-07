//! The checks a guest runs on itself: files, users, groups, processes, ports, packages, services and a local HTTP GET.
//!
//! Nothing here runs a shell or takes a command string from the master. The master names a built-in probe; every program is
//! started with a fixed argument list, and every name and path is checked before it is used.

use serde_json::Value;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::VERSION;

const FILE_LIMIT: u64 = 1024 * 1024;
const OUTPUT_LIMIT: u64 = 64 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_TIMEOUT: Duration = Duration::from_secs(1);
const PATH_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_PROBES: usize = 32;
const MAX_DETAIL: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Error,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub status: Status,
    pub detail: String,
}

impl Report {
    fn pass(detail: impl Into<String>) -> Self {
        Self {
            status: Status::Pass,
            detail: truncated(detail.into()),
        }
    }

    fn fail(detail: impl Into<String>) -> Self {
        Self {
            status: Status::Fail,
            detail: truncated(detail.into()),
        }
    }

    fn error(detail: impl Into<String>) -> Self {
        Self {
            status: Status::Error,
            detail: truncated(detail.into()),
        }
    }
}

/// The machine the probes look at. Production uses [`Host::local`]; the unit tests point the same code at a temporary root.
pub struct Host {
    root: PathBuf,
    proc_root: PathBuf,
    path_dirs: Vec<PathBuf>,
}

impl Host {
    pub fn local() -> Self {
        let mut path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|path| {
                std::env::split_paths(&path)
                    .filter(|dir| dir.is_absolute())
                    .collect()
            })
            .unwrap_or_default();
        for dir in [
            "/usr/local/sbin",
            "/usr/local/bin",
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
        ] {
            let dir = PathBuf::from(dir);
            if !path_dirs.contains(&dir) {
                path_dirs.push(dir);
            }
        }
        Self {
            root: PathBuf::from("/"),
            proc_root: PathBuf::from("/proc"),
            path_dirs,
        }
    }

    fn real_path(&self, path: &str) -> PathBuf {
        let relative = path.trim_start_matches('/');
        if relative.is_empty() {
            self.root.clone()
        } else {
            self.root.join(relative)
        }
    }

    fn resolve_program(&self, name: &str) -> Option<PathBuf> {
        self.path_dirs.iter().find_map(|dir| {
            let candidate = dir.join(name);
            let metadata = fs::metadata(&candidate).ok()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
                    return Some(candidate);
                }
            }
            None
        })
    }

    fn run(&self, program: &Path, args: &[&str]) -> Result<CommandOutput, String> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("could not run {}: {e}", program.display()))?;
        let deadline = Instant::now() + COMMAND_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{} took more than {} seconds",
                        program.display(),
                        COMMAND_TIMEOUT.as_secs()
                    ));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("could not wait for {}: {e}", program.display()));
                }
            }
        };
        let stdout = child.stdout.take().map(read_pipe).unwrap_or_default();
        let stderr = child.stderr.take().map(read_pipe).unwrap_or_default();
        Ok(CommandOutput {
            success: status.success(),
            code: status.code(),
            stdout,
            stderr,
        })
    }
}

struct CommandOutput {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl CommandOutput {
    fn exit_note(&self) -> String {
        self.code
            .map(|code| format!(" (exit {code})"))
            .unwrap_or_default()
    }

    fn first_line(&self) -> String {
        self.stderr
            .lines()
            .chain(self.stdout.lines())
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("")
            .to_string()
    }
}

fn read_pipe(pipe: impl Read) -> String {
    let mut body = Vec::new();
    let _ = pipe.take(OUTPUT_LIMIT).read_to_end(&mut body);
    String::from_utf8_lossy(&body).into_owned()
}

/// The report for one check spec. It never panics: a bad spec, an unknown probe or an unreadable file is an `error`, and a
/// probe that says "not there" is a `fail`.
pub fn run_check(spec: &Value, host: &Host) -> Report {
    let probes = match parse_spec(spec) {
        Ok(probes) => probes,
        Err(why) => return Report::error(why),
    };

    let mut passed = 0usize;
    let mut first_pass: Option<String> = None;
    let mut first_fail: Option<String> = None;
    let mut first_error: Option<String> = None;
    for (index, value) in probes.iter().enumerate() {
        let probe = match Probe::parse(value) {
            Ok(probe) => probe,
            Err(why) => {
                if first_error.is_none() {
                    first_error = Some(format!("probe {}: {why}", index + 1));
                }
                continue;
            }
        };
        let report = probe.run(host);
        match report.status {
            Status::Pass => {
                passed += 1;
                if first_pass.is_none() {
                    first_pass = Some(report.detail);
                }
            }
            Status::Fail if first_fail.is_none() => {
                first_fail = Some(format!(
                    "probe {} ({}): {}",
                    index + 1,
                    probe.kind(),
                    report.detail
                ));
            }
            Status::Error if first_error.is_none() => {
                first_error = Some(format!(
                    "probe {} ({}): {}",
                    index + 1,
                    probe.kind(),
                    report.detail
                ));
            }
            _ => {}
        }
    }

    if let Some(why) = first_error {
        Report::error(why)
    } else if let Some(why) = first_fail {
        Report::fail(why)
    } else if passed == 0 {
        Report::error("the check has no probes")
    } else if passed == 1 {
        Report::pass(first_pass.unwrap_or_else(|| "the probe passed".into()))
    } else {
        Report::pass(format!("all {passed} probes passed"))
    }
}

fn parse_spec(spec: &Value) -> Result<&[Value], String> {
    let object = spec
        .as_object()
        .ok_or("the check spec is not a JSON object")?;
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("the check spec has no kind")?;
    // "probe" is the name an early master draft used; both mean the same built-in probe list.
    if kind != "agent" && kind != "probe" {
        return Err(format!("the check kind {kind:?} is not agent"));
    }
    let probes = object
        .get("probes")
        .and_then(Value::as_array)
        .ok_or("the check spec has no probes array")?;
    if probes.is_empty() {
        return Err("the check has no probes".into());
    }
    if probes.len() > MAX_PROBES {
        return Err(format!("the check has more than {MAX_PROBES} probes"));
    }
    Ok(probes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Probe {
    FileExists { path: String },
    FileContains { path: String, text: String },
    FileMode { path: String, mode: u32 },
    UserExists { user: String },
    UserInGroup { user: String, group: String },
    ProcessRunning { name: String },
    PortListening { port: u16 },
    PackageInstalled { package: String },
    PackageRemoved { package: String },
    ServiceActive { service: String },
    HttpOk { port: u16, path: String },
}

impl Probe {
    fn parse(value: &Value) -> Result<Self, String> {
        let kind = value
            .get("kind")
            .and_then(Value::as_str)
            .or_else(|| value.get("type").and_then(Value::as_str))
            .ok_or("the probe has no kind")?;
        Ok(match kind {
            "file_exists" => {
                let path = path_field(value)?;
                Self::FileExists { path }
            }
            "file_contains" => {
                let path = path_field(value)?;
                let text = text_field(value, "text")?;
                if text.len() > 4096 {
                    return Err("text must be at most 4096 characters".into());
                }
                if text.contains('\0') {
                    return Err("text has a NUL".into());
                }
                Self::FileContains {
                    path,
                    text: text.to_string(),
                }
            }
            "file_mode" => {
                let path = path_field(value)?;
                let mode = mode_field(value)?;
                Self::FileMode { path, mode }
            }
            "user_exists" => Self::UserExists {
                user: name_field(value, "user")?,
            },
            "user_in_group" => Self::UserInGroup {
                user: name_field(value, "user")?,
                group: name_field(value, "group")?,
            },
            "process_running" => Self::ProcessRunning {
                name: process_field(value)?,
            },
            "port_listening" => Self::PortListening {
                port: port_field(value)?,
            },
            "package_installed" => Self::PackageInstalled {
                package: package_field(value)?,
            },
            "package_removed" => Self::PackageRemoved {
                package: package_field(value)?,
            },
            "service_active" => Self::ServiceActive {
                service: service_field(value)?,
            },
            "http_ok" => {
                let port = port_field(value)?;
                let path = http_path_field(value)?;
                Self::HttpOk { port, path }
            }
            other => return Err(format!("{other:?} is not a known probe")),
        })
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::FileExists { .. } => "file_exists",
            Self::FileContains { .. } => "file_contains",
            Self::FileMode { .. } => "file_mode",
            Self::UserExists { .. } => "user_exists",
            Self::UserInGroup { .. } => "user_in_group",
            Self::ProcessRunning { .. } => "process_running",
            Self::PortListening { .. } => "port_listening",
            Self::PackageInstalled { .. } => "package_installed",
            Self::PackageRemoved { .. } => "package_removed",
            Self::ServiceActive { .. } => "service_active",
            Self::HttpOk { .. } => "http_ok",
        }
    }

    fn run(&self, host: &Host) -> Report {
        match self {
            Self::FileExists { path } => file_exists(host, path),
            Self::FileContains { path, text } => file_contains(host, path, text),
            Self::FileMode { path, mode } => file_mode(host, path, *mode),
            Self::UserExists { user } => user_exists(host, user),
            Self::UserInGroup { user, group } => user_in_group(host, user, group),
            Self::ProcessRunning { name } => process_running(host, name),
            Self::PortListening { port } => port_listening(*port),
            Self::PackageInstalled { package } => package_installed(host, package),
            Self::PackageRemoved { package } => package_removed(host, package),
            Self::ServiceActive { service } => service_active(host, service),
            Self::HttpOk { port, path } => http_ok(*port, path),
        }
    }
}

fn file_exists(host: &Host, path: &str) -> Report {
    let target = host.real_path(path);
    match fs::metadata(&target) {
        Ok(_) => Report::pass(format!("{path} exists")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Report::fail(format!("{path} does not exist"))
        }
        Err(e) => Report::error(format!("{path} could not be read: {e}")),
    }
}

fn file_contains(host: &Host, path: &str, text: &str) -> Report {
    let target = host.real_path(path);
    let body = match read_regular_file(&target, FILE_LIMIT) {
        Ok(Some(body)) => body,
        Ok(None) => return Report::fail(format!("{path} does not exist")),
        Err(e) => return Report::error(format!("{path} could not be read: {e}")),
    };
    let needle = text.as_bytes();
    if body.windows(needle.len()).any(|window| window == needle) {
        Report::pass(format!("{path} has the text"))
    } else {
        Report::fail(format!("{path} does not have the text"))
    }
}

fn file_mode(host: &Host, path: &str, want: u32) -> Report {
    let target = host.real_path(path);
    let metadata = match fs::metadata(&target) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Report::fail(format!("{path} does not exist"));
        }
        Err(e) => return Report::error(format!("{path} could not be read: {e}")),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o7777;
        if mode == want {
            Report::pass(format!("{path} has mode {mode:04o}"))
        } else {
            Report::fail(format!("{path} has mode {mode:04o}, wanted {want:04o}"))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (metadata, want);
        Report::error("file modes are only supported on Unix")
    }
}

fn user_exists(host: &Host, user: &str) -> Report {
    let text = match read_etc_text(host, "/etc/passwd") {
        Ok(text) => text,
        Err(e) => return Report::error(e),
    };
    if text
        .lines()
        .any(|line| line.split(':').next() == Some(user))
    {
        Report::pass(format!("user {user} exists"))
    } else {
        Report::fail(format!("user {user} does not exist"))
    }
}

fn user_in_group(host: &Host, user: &str, group: &str) -> Report {
    let text = match read_etc_text(host, "/etc/group") {
        Ok(text) => text,
        Err(e) => return Report::error(e),
    };
    let found = text.lines().any(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        fields.first() == Some(&group)
            && fields
                .get(3)
                .is_some_and(|members| members.split(',').any(|member| member == user))
    });
    if found {
        Report::pass(format!("user {user} is in group {group}"))
    } else {
        Report::fail(format!("user {user} is not in group {group}"))
    }
}

fn read_etc_text(host: &Host, path: &str) -> Result<String, String> {
    let target = host.real_path(path);
    match read_regular_file(&target, FILE_LIMIT) {
        Ok(Some(body)) => Ok(String::from_utf8_lossy(&body).into_owned()),
        Ok(None) => Err(format!("{path} is not there")),
        Err(e) => Err(format!("{path} could not be read: {e}")),
    }
}

fn read_regular_file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, String> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !metadata.is_file() {
        return Err("not a regular file".into());
    }
    if metadata.len() > limit {
        return Err(format!("is larger than the {} byte limit", limit));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A path can turn into a FIFO between the metadata check and the open; O_NONBLOCK makes that an error instead of a
        // wait. It is ignored for ordinary files.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(path).map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    file.by_ref()
        .take(limit + 1)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    if body.len() as u64 > limit {
        return Err(format!("is larger than the {} byte limit", limit));
    }
    Ok(Some(body))
}

fn process_running(host: &Host, name: &str) -> Report {
    let entries = match fs::read_dir(&host.proc_root) {
        Ok(entries) => entries,
        Err(e) => {
            return Report::error(format!("could not read {}: {e}", host.proc_root.display()))
        }
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid) = file_name
            .to_str()
            .filter(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()))
        else {
            continue;
        };
        if let Some(comm) = read_proc_file(&host.proc_root.join(pid).join("comm"), 256) {
            if String::from_utf8_lossy(&comm).trim() == name {
                return Report::pass(format!("process {name} is running"));
            }
        }
        if let Some(cmdline) = read_proc_file(&host.proc_root.join(pid).join("cmdline"), 4096) {
            if let Some(first) = cmdline.split(|byte| *byte == 0).next() {
                let first = String::from_utf8_lossy(first);
                if first.rsplit('/').next() == Some(name) {
                    return Report::pass(format!("process {name} is running"));
                }
            }
        }
    }
    Report::fail(format!("process {name} is not running"))
}

fn read_proc_file(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(path).ok()?;
    let mut body = Vec::new();
    file.by_ref().take(limit).read_to_end(&mut body).ok()?;
    Some(body)
}

fn port_listening(port: u16) -> Report {
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    match TcpStream::connect_timeout(&address, TCP_TIMEOUT) {
        Ok(_) => Report::pass(format!("{address} accepted a TCP connection")),
        Err(e) => Report::fail(format!(
            "nothing accepted a TCP connection on {address} ({e})"
        )),
    }
}

fn package_installed(host: &Host, package: &str) -> Report {
    let mut last_error: Option<String> = None;

    if let Some(program) = host.resolve_program("dpkg-query") {
        match host.run(&program, &["-W", "-f=${Status}", package]) {
            Ok(output) if output.success && dpkg_installed(&output.stdout) => {
                return Report::pass(format!("package {package} is installed"));
            }
            Ok(output) if output.success => {
                let line = output.first_line();
                return Report::fail(if line.is_empty() {
                    format!("package {package} is not installed")
                } else {
                    format!("package {package} is not installed ({line})")
                });
            }
            Ok(_) => return Report::fail(format!("package {package} is not installed")),
            Err(e) => last_error = Some(e),
        }
    }

    if let Some(program) = host.resolve_program("rpm") {
        match host.run(&program, &["-q", package]) {
            Ok(output) if output.success => {
                return Report::pass(format!("package {package} is installed"));
            }
            Ok(output) => {
                return Report::fail(format!(
                    "package {package} is not installed{}",
                    output.exit_note()
                ));
            }
            Err(e) => last_error = Some(e),
        }
    }

    if let Some(program) = host.resolve_program("apk") {
        match host.run(&program, &["info", "-e", package]) {
            Ok(output) if output.success => {
                return Report::pass(format!("package {package} is installed"));
            }
            Ok(output) => {
                return Report::fail(format!(
                    "package {package} is not installed{}",
                    output.exit_note()
                ));
            }
            Err(e) => last_error = Some(e),
        }
    }

    match last_error {
        Some(e) => Report::error(format!("could not ask a package manager: {e}")),
        None => Report::error("no package manager found (tried dpkg-query, rpm and apk)"),
    }
}

/// The same package query as `package_installed`, with the answer turned round: a package that is not in the database
/// passes a removal check. The host's own `ct_probe` has the same pair.
fn package_removed(host: &Host, package: &str) -> Report {
    let installed = package_installed(host, package);
    match installed.status {
        Status::Pass => Report::fail(format!("package {package} is still installed")),
        Status::Fail => Report::pass(format!("package {package} is not installed")),
        Status::Error => installed,
    }
}

/// dpkg's status field ends in `installed` for an installed package, also when its selection is `hold`. A removed package
/// whose configuration is left is `deinstall ok config-files`, which is not installed.
fn dpkg_installed(status: &str) -> bool {
    status.split_whitespace().last() == Some("installed")
}

fn service_active(host: &Host, service: &str) -> Report {
    let Some(program) = host.resolve_program("systemctl") else {
        return Report::error("systemctl was not found");
    };
    match host.run(&program, &["is-active", "--quiet", service]) {
        Ok(output) if output.success => Report::pass(format!("service {service} is active")),
        Ok(output) => {
            let line = output.first_line();
            Report::fail(if line.is_empty() {
                format!("service {service} is not active{}", output.exit_note())
            } else {
                format!(
                    "service {service} is not active{} ({line})",
                    output.exit_note()
                )
            })
        }
        Err(e) => Report::error(format!("could not ask systemctl: {e}")),
    }
}

fn http_ok(port: u16, path: &str) -> Report {
    let shown = format!("http://127.0.0.1:{port}{path}");
    match http_status(port, path) {
        Ok(status) => {
            if (200..400).contains(&status) {
                Report::pass(format!("{shown} answered {status}"))
            } else {
                Report::fail(format!("{shown} answered {status}"))
            }
        }
        Err(e) => Report::fail(format!("{shown} could not be reached ({e})")),
    }
}

fn http_status(port: u16, path: &str) -> Result<u16, String> {
    use std::io::{Read, Write};
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let deadline = Instant::now() + HTTP_TIMEOUT;
    let mut stream =
        TcpStream::connect_timeout(&address, HTTP_TIMEOUT).map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(HTTP_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: nervi-guest/{VERSION}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the answer took more than 3 seconds".into());
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        let read = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if head.len() > MAX_HEADER_BYTES {
            return Err("the answer had no end of headers".into());
        }
    }
    status_line(&head).ok_or_else(|| "the answer was not HTTP".to_string())
}

fn status_line(head: &[u8]) -> Option<u16> {
    let end = head.windows(2).position(|window| window == b"\r\n")?;
    let line = std::str::from_utf8(&head[..end]).ok()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    parts
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|code| (100..600).contains(code))
}

fn text_field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| format!("{key} is missing"))
}

fn path_field(value: &Value) -> Result<String, String> {
    let path = text_field(value, "path")?;
    valid_path(path)?;
    Ok(path.to_string())
}

fn http_path_field(value: &Value) -> Result<String, String> {
    let path = text_field(value, "path")?;
    if !path.starts_with('/')
        || path.len() > 200
        || !path.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(
            "path must start with /, be at most 200 characters, and have no spaces or control characters"
                .into(),
        );
    }
    Ok(path.to_string())
}

fn name_field(value: &Value, key: &str) -> Result<String, String> {
    let name = text_field(value, key)?;
    if !valid_user_or_group(name) {
        return Err(format!(
            "{key} must be 1 to 64 characters of letters, digits, _, ., - or $, and cannot start with -"
        ));
    }
    Ok(name.to_string())
}

fn process_field(value: &Value) -> Result<String, String> {
    let name = text_field(value, "name")?;
    if name.len() > 128 || name.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err("name must be 1 to 128 printable characters".into());
    }
    Ok(name.to_string())
}

fn package_field(value: &Value) -> Result<String, String> {
    let package = text_field(value, "package")?;
    let mut bytes = package.bytes();
    if package.len() > 128
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'_' | b'-'))
    {
        return Err(
            "package must be 1 to 128 characters of letters, digits, +, ., _ or -, and start with a letter or digit"
                .into(),
        );
    }
    Ok(package.to_string())
}

fn service_field(value: &Value) -> Result<String, String> {
    let service = text_field(value, "service")?;
    let mut bytes = service.bytes();
    if service.len() > 128
        || !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes.all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@' | b':' | b'+')
        })
    {
        return Err(
            "service must be 1 to 128 characters of letters, digits, -, _, ., @, : or +, and start with a letter or digit"
                .into(),
        );
    }
    Ok(service.to_string())
}

fn port_field(value: &Value) -> Result<u16, String> {
    value
        .get("port")
        .and_then(Value::as_u64)
        .filter(|port| (1..=65535).contains(port))
        .map(|port| port as u16)
        .ok_or_else(|| "port must be 1 to 65535".to_string())
}

/// The textual form is octal (`"644"` or `"0644"`). A JSON number is the permission bit value, so Ruby's `0644` (= 420)
/// works too.
fn mode_field(value: &Value) -> Result<u32, String> {
    match value.get("mode") {
        Some(Value::String(text)) => {
            let text = text.strip_prefix("0o").unwrap_or(text).trim();
            if text.is_empty()
                || text.len() > 4
                || !text.bytes().all(|byte| matches!(byte, b'0'..=b'7'))
            {
                return Err("mode must be octal, such as 644 or 0600".into());
            }
            u32::from_str_radix(text, 8).map_err(|_| "mode must be octal".to_string())
        }
        Some(Value::Number(number)) => number
            .as_u64()
            .filter(|mode| *mode <= 0o7777)
            .map(|mode| mode as u32)
            .ok_or_else(|| "mode must be a permission bit value up to 07777".to_string()),
        _ => Err("mode must be octal, such as 644 or 0600".into()),
    }
}

fn valid_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err("path must be absolute".into());
    }
    if path.len() > 4096 {
        return Err("path is longer than 4096 characters".into());
    }
    if path.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err("path has control characters".into());
    }
    if Path::new(path)
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err("path must not contain ..".into());
    }
    Ok(())
}

fn valid_user_or_group(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'$'))
}

fn truncated(text: String) -> String {
    if text.chars().count() <= MAX_DETAIL {
        return text;
    }
    let mut short: String = text.chars().take(MAX_DETAIL - 1).collect();
    short.push('…');
    short
}

/// What a path ping from inside the guest said, with the guest's own routing and ARP tables for the hop notes.
pub struct PathProbe {
    pub ok: bool,
    pub out: String,
    pub route: String,
    pub arp: String,
}

/// Runs one fixed `ping` from inside the device, then reads its own `/proc/net/route` and `/proc/net/arp`. No shell and no command
/// from the master: the target is the only value it supplies, and it must be one IPv4 address.
pub fn run_path_ping(target: &str, count: u32, size: u16, host: &Host) -> PathProbe {
    let target = target.trim();
    let route = table(host, "/proc/net/route");
    let arp = table(host, "/proc/net/arp");
    if target.parse::<Ipv4Addr>().is_err() {
        return PathProbe {
            ok: false,
            out: "the target is not an IPv4 address".into(),
            route,
            arp,
        };
    }
    let Some(ping) = host.resolve_program("ping") else {
        return PathProbe {
            ok: false,
            out: "ping is not installed in this device".into(),
            route,
            arp,
        };
    };
    let count = count.clamp(1, 20).to_string();
    let payload = size.clamp(28, 1500).saturating_sub(28).to_string();
    let interval = if count.parse::<u32>().unwrap_or(3) >= 10 { "0.2" } else if count.parse::<u32>().unwrap_or(3) >= 5 { "0.5" } else { "1" };
    match host.run(&ping, &["-c", &count, "-W", "1", "-i", interval, "-s", &payload, target]) {
        Ok(output) => PathProbe {
            ok: true,
            out: format!("{}{}", output.stdout, output.stderr)
                .chars()
                .take(4000)
                .collect(),
            route,
            arp,
        },
        Err(why) => PathProbe {
            ok: false,
            out: why,
            route,
            arp,
        },
    }
}

fn table(host: &Host, path: &str) -> String {
    fs::read_to_string(host.real_path(path))
        .map(|text| text.chars().take(4096).collect())
        .unwrap_or_default()
}

/// The one probe entry point the channel uses: the host names a kind and a target, and this picks the fixed command. A
/// kind the guest does not know is answered with `ok: false` and no tables, so the host always gets a result back for the
/// id it sent. The host never sends a shell string.
pub fn run_path_probe(
    kind: &str,
    target: &str,
    port: u16,
    count: u32,
    size: u16,
    host: &Host,
) -> PathProbe {
    let refused = |out: &str| PathProbe {
        ok: false,
        out: out.to_string(),
        route: String::new(),
        arp: String::new(),
    };
    match kind {
        // "ping" is the original name; "icmp" is the protocol name the host sends for the same probe.
        "ping" | "icmp" => run_path_ping(target, count, size, host),
        "tcp" if port != 0 => run_path_tcp(target, port, host),
        "udp" if port != 0 => run_path_udp(target, port, host),
        "tcp" | "udp" => refused("this path probe has no port"),
        other => {
            let out = if other.is_empty() {
                "this path probe has no kind".to_string()
            } else {
                format!("this guest agent does not know the probe {other:?}")
            };
            refused(&out)
        }
    }
}

/// A probe target checked down to one IPv4 address and one port, so the socket call takes only parsed values.
fn path_address(target: &str, port: u16) -> Result<SocketAddr, String> {
    let address: Ipv4Addr = target
        .trim()
        .parse()
        .map_err(|_| "the target is not an IPv4 address".to_string())?;
    if port == 0 {
        return Err("the port must be 1 to 65535".into());
    }
    Ok(SocketAddr::new(IpAddr::V4(address), port))
}

/// One TCP connect from inside the device: the SYN and its answer cross the lab's cables, and the route and ARP tables are read
/// beside it as the ping does.
pub fn run_path_tcp(target: &str, port: u16, host: &Host) -> PathProbe {
    let route = table(host, "/proc/net/route");
    let arp = table(host, "/proc/net/arp");
    let address = match path_address(target, port) {
        Ok(address) => address,
        Err(out) => {
            return PathProbe {
                ok: false,
                out,
                route,
                arp,
            }
        }
    };
    match TcpStream::connect_timeout(&address, PATH_CONNECT_TIMEOUT) {
        Ok(stream) => {
            let local = stream
                .local_addr()
                .map(|local| local.to_string())
                .unwrap_or_default();
            PathProbe {
                ok: true,
                out: format!("connected to {address} from {local}"),
                route,
                arp,
            }
        }
        Err(e) => PathProbe {
            ok: false,
            out: format!("could not connect to {address}: {e}"),
            route,
            arp,
        },
    }
}

/// One UDP datagram from inside the device. A send that the kernel accepts is `ok`; whether anything answers is the trace's
/// business.
pub fn run_path_udp(target: &str, port: u16, host: &Host) -> PathProbe {
    let route = table(host, "/proc/net/route");
    let arp = table(host, "/proc/net/arp");
    let address = match path_address(target, port) {
        Ok(address) => address,
        Err(out) => {
            return PathProbe {
                ok: false,
                out,
                route,
                arp,
            }
        }
    };
    let socket = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
        Ok(socket) => socket,
        Err(e) => {
            return PathProbe {
                ok: false,
                out: format!("could not open a UDP socket: {e}"),
                route,
                arp,
            }
        }
    };
    match socket.send_to(b"x", address) {
        Ok(1) => PathProbe {
            ok: true,
            out: format!("sent one byte to {address}"),
            route,
            arp,
        },
        Ok(sent) => PathProbe {
            ok: true,
            out: format!("sent {sent} bytes to {address}"),
            route,
            arp,
        },
        Err(e) => PathProbe {
            ok: false,
            out: format!("could not send to {address}: {e}"),
            route,
            arp,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs::File;
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, MutexGuard};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A test that writes a script and then runs it must not overlap with another that does the same: a fork in one test
    /// while another has its script open for writing carries the write descriptor into the child, and the exec is then
    /// refused with "Text file busy". The lock makes the suite steady on a busy host.
    static SPAWN: Mutex<()> = Mutex::new(());

    fn exclusive() -> MutexGuard<'static, ()> {
        SPAWN.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nervi-guest-probe-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_host(root: &Path) -> Host {
        Host {
            root: root.to_path_buf(),
            proc_root: root.join("proc"),
            path_dirs: Vec::new(),
        }
    }

    fn check(probes: Value) -> Value {
        json!({"kind": "agent", "probes": probes})
    }

    fn script(dir: &Path, name: &str, body: &str) {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn files_are_read_with_a_cap_and_their_mode_is_compared() {
        let root = temp_dir("files");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/motd"), "hello nginx\n").unwrap();
        fs::set_permissions(root.join("etc/motd"), fs::Permissions::from_mode(0o644)).unwrap();
        let host = test_host(&root);

        let report = run_check(
            &check(json!([
                {"kind": "file_exists", "path": "/etc/motd"},
                {"kind": "file_contains", "path": "/etc/motd", "text": "nginx"},
                {"kind": "file_mode", "path": "/etc/motd", "mode": "644"}
            ])),
            &host,
        );
        assert_eq!(report.status, Status::Pass, "{}", report.detail);
        assert!(report.detail.contains("all 3 probes passed"));

        let report = run_check(
            &check(json!([
                {"kind": "file_contains", "path": "/etc/motd", "text": "apache"}
            ])),
            &host,
        );
        assert_eq!(report.status, Status::Fail);
        assert!(report.detail.contains("file_contains"), "{}", report.detail);
        assert!(report.detail.contains("/etc/motd"), "{}", report.detail);

        let report = run_check(
            &check(json!([
                {"kind": "file_mode", "path": "/etc/motd", "mode": "600"}
            ])),
            &host,
        );
        assert_eq!(report.status, Status::Fail);
        assert!(report.detail.contains("0644"), "{}", report.detail);

        let report = run_check(
            &check(json!([
                {"kind": "file_mode", "path": "/etc/motd", "mode": 420}
            ])),
            &host,
        );
        assert_eq!(report.status, Status::Pass, "{}", report.detail);

        let report = run_check(
            &check(json!([
                {"kind": "file_exists", "path": "/etc/absent"}
            ])),
            &host,
        );
        assert_eq!(report.status, Status::Fail);
        assert!(report.detail.contains("does not exist"));
    }

    #[test]
    fn a_large_file_is_an_error_not_a_silent_truncated_search() {
        let root = temp_dir("large");
        fs::create_dir_all(root.join("etc")).unwrap();
        let file = File::create(root.join("etc/big")).unwrap();
        file.set_len(FILE_LIMIT + 1).unwrap();
        let report = run_check(
            &check(json!([
                {"kind": "file_contains", "path": "/etc/big", "text": "needle"}
            ])),
            &test_host(&root),
        );
        assert_eq!(report.status, Status::Error, "{}", report.detail);
        assert!(report.detail.contains("larger"), "{}", report.detail);
    }

    #[test]
    fn users_and_groups_come_from_the_hosts_own_files() {
        let root = temp_dir("users");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\nana:x:1000:1000::/home/ana:/bin/sh\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/group"),
            "sudo:x:27:ana,bo\nwheel:x:10:root\n",
        )
        .unwrap();
        let host = test_host(&root);

        for (user, pass) in [("ana", true), ("root", true), ("ann", false)] {
            let report = run_check(
                &check(json!([{"kind": "user_exists", "user": user}])),
                &host,
            );
            assert_eq!(
                report.status,
                if pass { Status::Pass } else { Status::Fail }
            );
        }
        for (user, group, pass) in [
            ("ana", "sudo", true),
            ("bo", "sudo", true),
            ("ana", "wheel", false),
        ] {
            let report = run_check(
                &check(json!([{"kind": "user_in_group", "user": user, "group": group}])),
                &host,
            );
            assert_eq!(
                report.status,
                if pass { Status::Pass } else { Status::Fail }
            );
        }
        for bad in ["", "-root", "a:b", "a b"] {
            let report = run_check(&check(json!([{"kind": "user_exists", "user": bad}])), &host);
            assert_eq!(report.status, Status::Error, "{bad:?}");
        }
    }

    #[test]
    fn processes_are_read_from_proc_without_running_anything() {
        let root = temp_dir("proc");
        for pid in ["123", "456", "not-a-pid"] {
            fs::create_dir_all(root.join("proc").join(pid)).unwrap();
        }
        fs::write(root.join("proc/123/comm"), "nginx\n").unwrap();
        fs::write(root.join("proc/456/cmdline"), b"/usr/sbin/sshd\0-D\0").unwrap();
        let host = test_host(&root);

        for (name, pass) in [("nginx", true), ("sshd", true), ("apache", false)] {
            let report = run_check(
                &check(json!([{"kind": "process_running", "name": name}])),
                &host,
            );
            assert_eq!(
                report.status,
                if pass { Status::Pass } else { Status::Fail },
                "{name}: {}",
                report.detail
            );
        }

        fs::remove_dir_all(root.join("proc")).unwrap();
        let report = run_check(
            &check(json!([{"kind": "process_running", "name": "nginx"}])),
            &host,
        );
        assert_eq!(report.status, Status::Error);
    }

    #[test]
    fn a_local_listener_is_a_listening_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = test_host(&temp_dir("port"));
        let report = run_check(
            &check(json!([{"kind": "port_listening", "port": port}])),
            &host,
        );
        assert_eq!(report.status, Status::Pass, "{}", report.detail);

        drop(listener);
        let report = run_check(
            &check(json!([{"kind": "port_listening", "port": port}])),
            &host,
        );
        assert_eq!(report.status, Status::Fail, "{}", report.detail);
    }

    #[test]
    fn http_ok_reads_a_status_and_never_follows_a_redirect() {
        fn answer(response: &'static str) -> (u16, std::thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = [0u8; 1024];
                use std::io::Read as _;
                let _ = socket.read(&mut request);
                use std::io::Write as _;
                socket.write_all(response.as_bytes()).unwrap();
            });
            (port, handle)
        }

        let (port, handle) = answer("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        let report = run_check(
            &check(json!([{"kind": "http_ok", "port": port, "path": "/health"}])),
            &test_host(&temp_dir("http-ok")),
        );
        assert_eq!(report.status, Status::Pass, "{}", report.detail);
        assert!(report.detail.contains("204"), "{}", report.detail);
        handle.join().unwrap();

        let (port, handle) =
            answer("HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n");
        let report = run_check(
            &check(json!([{"kind": "http_ok", "port": port, "path": "/"}])),
            &test_host(&temp_dir("http-redirect")),
        );
        assert_eq!(report.status, Status::Pass, "{}", report.detail);
        handle.join().unwrap();

        let (port, handle) = answer("HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n");
        let report = run_check(
            &check(json!([{"kind": "http_ok", "port": port, "path": "/"}])),
            &test_host(&temp_dir("http-fail")),
        );
        assert_eq!(report.status, Status::Fail);
        assert!(report.detail.contains("500"));
        handle.join().unwrap();

        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let report = run_check(
            &check(json!([{"kind": "http_ok", "port": closed_port, "path": "/"}])),
            &test_host(&temp_dir("http-closed")),
        );
        assert_eq!(report.status, Status::Fail);
    }

    #[test]
    fn package_managers_are_tried_in_order_with_fixed_arguments() {
        let _guard = exclusive();
        let root = temp_dir("packages");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        script(
            &bin,
            "dpkg-query",
            "case \"$3\" in\n  installed) echo 'install ok installed'; exit 0 ;;\n  config) echo 'deinstall ok config-files'; exit 0 ;;\n  *) echo 'no such package' >&2; exit 1 ;;\nesac",
        );
        let mut host = test_host(&root);
        host.path_dirs = vec![bin.clone()];

        for (package, status) in [
            ("installed", Status::Pass),
            ("config", Status::Fail),
            ("missing", Status::Fail),
        ] {
            let report = run_check(
                &check(json!([{"kind": "package_installed", "package": package}])),
                &host,
            );
            assert_eq!(report.status, status, "{package}: {}", report.detail);
        }
        for (package, status) in [
            ("installed", Status::Fail),
            ("config", Status::Pass),
            ("missing", Status::Pass),
        ] {
            let report = run_check(
                &check(json!([{"kind": "package_removed", "package": package}])),
                &host,
            );
            assert_eq!(
                report.status, status,
                "removed {package}: {}",
                report.detail
            );
        }

        let rpm_bin = root.join("rpm-bin");
        fs::create_dir_all(&rpm_bin).unwrap();
        script(
            &rpm_bin,
            "rpm",
            "case \"$2\" in\n  rpm-pkg) exit 0 ;;\n  *) exit 1 ;;\nesac",
        );
        let mut host = test_host(&root);
        host.path_dirs = vec![rpm_bin];
        for (package, status) in [("rpm-pkg", Status::Pass), ("other", Status::Fail)] {
            let report = run_check(
                &check(json!([{"kind": "package_installed", "package": package}])),
                &host,
            );
            assert_eq!(report.status, status, "{package}: {}", report.detail);
        }

        let apk_bin = root.join("apk-bin");
        fs::create_dir_all(&apk_bin).unwrap();
        script(
            &apk_bin,
            "apk",
            "case \"$3\" in\n  apk-pkg) exit 0 ;;\n  *) exit 1 ;;\nesac",
        );
        let mut host = test_host(&root);
        host.path_dirs = vec![apk_bin];
        for (package, status) in [("apk-pkg", Status::Pass), ("other", Status::Fail)] {
            let report = run_check(
                &check(json!([{"kind": "package_installed", "package": package}])),
                &host,
            );
            assert_eq!(report.status, status, "{package}: {}", report.detail);
        }

        let report = run_check(
            &check(json!([{"kind": "package_installed", "package": "nginx"}])),
            &test_host(&root),
        );
        assert_eq!(report.status, Status::Error);
        assert!(report.detail.contains("no package manager"));
    }

    #[test]
    fn service_active_is_one_systemctl_query_and_a_missing_systemd_is_an_error() {
        let _guard = exclusive();
        let root = temp_dir("service");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        script(
            &bin,
            "systemctl",
            "case \"$3\" in\n  nginx) exit 0 ;;\n  *) exit 3 ;;\nesac",
        );
        let mut host = test_host(&root);
        host.path_dirs = vec![bin];

        let report = run_check(
            &check(json!([{"kind": "service_active", "service": "nginx"}])),
            &host,
        );
        assert_eq!(report.status, Status::Pass, "{}", report.detail);
        let report = run_check(
            &check(json!([{"kind": "service_active", "service": "other"}])),
            &host,
        );
        assert_eq!(report.status, Status::Fail, "{}", report.detail);

        let report = run_check(
            &check(json!([{"kind": "service_active", "service": "nginx"}])),
            &test_host(&root),
        );
        assert_eq!(report.status, Status::Error);
        assert!(report.detail.contains("systemctl"));
    }

    #[test]
    fn a_bad_probe_is_an_error_but_the_other_probes_still_run() {
        let root = temp_dir("aggregation");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/motd"), "hello").unwrap();
        let host = test_host(&root);

        let report = run_check(
            &check(json!([
                {"kind": "file_exists", "path": "/etc/motd"},
                {"kind": "file_contains", "path": "/etc/motd", "text": "absent"},
                {"kind": "not_a_probe"}
            ])),
            &host,
        );
        assert_eq!(report.status, Status::Error, "{}", report.detail);
        assert!(report.detail.contains("not_a_probe"), "{}", report.detail);

        let report = run_check(
            &check(json!([
                {"kind": "file_exists", "path": "relative"},
                {"kind": "file_exists", "path": "/etc/../etc/motd"}
            ])),
            &host,
        );
        assert_eq!(report.status, Status::Error);
        assert!(report.detail.contains("absolute"), "{}", report.detail);

        for bad in [
            json!({"kind": "agent"}),
            json!({"kind": "agent", "probes": []}),
            json!({"kind": "agent", "probes": "file_exists"}),
            json!({"kind": "something", "probes": [{"kind": "file_exists", "path": "/x"}]}),
            json!({"probes": [{"kind": "file_exists", "path": "/x"}]}),
            json!({"kind": "agent", "probes": [null]}),
            json!({"kind": "agent", "probes": [{"kind": "file_mode", "path": "/x", "mode": "999"}]}),
            json!({"kind": "agent", "probes": [{"kind": "port_listening", "port": 0}]}),
            json!({"kind": "agent", "probes": [{"kind": "http_ok", "port": 80, "path": "x"}]}),
            json!({"kind": "agent", "probes": [{"kind": "package_installed", "package": "-nginx"}]}),
            json!({"kind": "agent", "probes": [{"kind": "service_active", "service": "-nginx"}]}),
        ] {
            let report = run_check(&bad, &host);
            assert_eq!(report.status, Status::Error, "{bad}: {}", report.detail);
        }

        let many: Vec<Value> = (0..=MAX_PROBES)
            .map(|_| json!({"kind": "file_exists", "path": "/etc/motd"}))
            .collect();
        let report = run_check(&check(Value::Array(many)), &host);
        assert_eq!(report.status, Status::Error);
        assert!(report.detail.contains("more than"), "{}", report.detail);
    }

    #[test]
    fn a_short_early_master_spec_with_type_instead_of_kind_is_understood() {
        let root = temp_dir("early-spec");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/motd"), "hello").unwrap();
        let report = run_check(
            &json!({"kind": "probe", "probes": [{"type": "file_exists", "path": "/etc/motd"}]}),
            &test_host(&root),
        );
        assert_eq!(report.status, Status::Pass, "{}", report.detail);
    }

    #[test]
    fn dpkg_accepts_an_installed_package_whatever_its_selection_is() {
        assert!(dpkg_installed("install ok installed"));
        assert!(dpkg_installed("hold ok installed"));
        assert!(!dpkg_installed("deinstall ok config-files"));
        assert!(!dpkg_installed(""));
    }

    #[test]
    fn a_failure_detail_is_short_and_names_the_first_failure() {
        let root = temp_dir("detail");
        let report = run_check(
            &check(json!([
                {"kind": "file_exists", "path": "/first"},
                {"kind": "file_exists", "path": "/second"}
            ])),
            &test_host(&root),
        );
        assert_eq!(report.status, Status::Fail);
        assert!(report.detail.contains("/first"), "{}", report.detail);
        assert!(!report.detail.contains("/second"), "{}", report.detail);
        assert!(report.detail.chars().count() <= MAX_DETAIL);
    }

    #[test]
    fn a_path_tcp_probe_connects_and_a_closed_port_fails() {
        let root = temp_dir("path-tcp");
        let host = test_host(&root);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let answer = run_path_tcp("127.0.0.1", port, &host);
        assert!(answer.ok, "{}", answer.out);
        assert!(answer.out.contains(&port.to_string()), "{}", answer.out);
        server.join().unwrap();

        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let answer = run_path_tcp("127.0.0.1", closed_port, &host);
        assert!(!answer.ok, "{}", answer.out);

        assert!(!run_path_tcp("10.0.0.9; rm", 80, &host).ok);
        assert!(!run_path_tcp("127.0.0.1", 0, &host).ok);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_path_udp_probe_sends_one_byte() {
        let root = temp_dir("path-udp");
        let host = test_host(&root);
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let port = receiver.local_addr().unwrap().port();
        let answer = run_path_udp("127.0.0.1", port, &host);
        assert!(answer.ok, "{}", answer.out);
        let mut body = [0u8; 8];
        let (read, _) = receiver.recv_from(&mut body).unwrap();
        assert_eq!(&body[..read], b"x");

        assert!(!run_path_udp("not-an-address", port, &host).ok);
        assert!(!run_path_udp("127.0.0.1", 0, &host).ok);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_path_ping_runs_ping_once_with_the_one_address_and_reads_its_tables() {
        let _guard = exclusive();
        let root = temp_dir("path-ping");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).unwrap();
        script(&bin, "ping", "echo \"3 packets transmitted, 3 received\"; echo \"$@\"");
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(root.join("proc/net/route"), "Iface\tDestination\neth0\t00000000\n").unwrap();
        fs::write(root.join("proc/net/arp"), "10.0.0.1 0x1 0x2 52:54:00:00:00:01 eth0\n").unwrap();
        let mut host = test_host(&root);
        host.path_dirs = vec![bin];
        let answer = run_path_ping("10.0.0.9", 3, 64, &host);
        assert!(answer.ok, "{}", answer.out);
        assert!(answer.out.contains("-c 3 -W 1 -i 1 -s 36 10.0.0.9"), "{}", answer.out);
        assert!(answer.route.contains("eth0"), "{}", answer.route);
        assert!(answer.arp.contains("52:54:00:00:00:01"), "{}", answer.arp);
        let bad = run_path_ping("10.0.0.9; rm", 3, 64, &host);
        assert!(!bad.ok);
        assert!(bad.out.contains("not an IPv4 address"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_one_entry_point_picks_the_fixed_command_and_refuses_the_rest() {
        // No program is run and no socket is opened here: each kind is identified by the refusal only that branch gives.
        let root = temp_dir("path-entry");
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::write(
            root.join("proc/net/route"),
            "Iface\tDestination\neth0\t00000000\n",
        )
        .unwrap();
        let host = test_host(&root);

        let no_ping = run_path_probe("icmp", "10.0.0.9", 0, 3, 64, &host);
        assert!(!no_ping.ok);
        assert!(
            no_ping.out.contains("ping is not installed"),
            "{}",
            no_ping.out
        );
        assert!(no_ping.route.contains("eth0"), "{}", no_ping.route);

        for kind in ["ping", "icmp"] {
            let bad = run_path_probe(kind, "10.0.0.9; rm", 0, 3, 64, &host);
            assert!(!bad.ok, "{kind}");
            assert!(
                bad.out.contains("not an IPv4 address"),
                "{kind}: {}",
                bad.out
            );
        }
        for kind in ["tcp", "udp"] {
            let bad = run_path_probe(kind, "not-an-address", 443, 3, 64, &host);
            assert!(!bad.ok, "{kind}");
            assert!(
                bad.out.contains("not an IPv4 address"),
                "{kind}: {}",
                bad.out
            );
            let no_port = run_path_probe(kind, "10.0.0.9", 0, 3, 64, &host);
            assert!(!no_port.ok, "{kind}");
            assert!(no_port.out.contains("no port"), "{kind}: {}", no_port.out);
            assert!(no_port.route.is_empty() && no_port.arp.is_empty(), "{kind}");
        }
        let unknown = run_path_probe("shell", "10.0.0.9", 0, 3, 64, &host);
        assert!(!unknown.ok);
        assert!(unknown.out.contains("does not know"), "{}", unknown.out);
        let empty = run_path_probe("", "10.0.0.9", 0, 3, 64, &host);
        assert!(!empty.ok);
        assert!(empty.out.contains("no kind"), "{}", empty.out);
        let _ = fs::remove_dir_all(&root);
    }
}
