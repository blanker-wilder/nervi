//! A device's configuration as text, read from it and written to it through its console, the way EVE-NG and GNS3 do for the devices that
//! keep it in no file the host can read (PROMPT.md item 89).
//!
//!  * **Cisco** (Dynamips, IOU, ASA): `show running-config` out. A merge is typed in (`configure terminal` + the lines + `write memory`);
//!    a replacement is never typed line by line: a device that is switched off takes the whole text as its startup configuration for the
//!    next start (`cisco::Engine::stage_config`), and a running Cisco or ASA device refuses, because it has no file transfer path here.
//!  * **Juniper** (vJunos): `show configuration | display set` out. A merge is `load set terminal` (or `load merge terminal` for the braces
//!    form) + `commit`. A replacement in the set form is `delete` + `load set terminal` + one `commit` (`load override terminal` reads only
//!    the braces form, which it is used for). The text is typed a line at a time, a little ahead of the device's echo. When the load or the
//!    commit fails, the input is ended, and `rollback 0` is typed at the prompt and must be confirmed before "nothing was changed" is said.
//!
//! The commands go through the console the learners already have open (`console::tap`), so what is typed shows in their terminal. Logging
//! in is done only when the console asks and the person gave a login for it; nothing of it is kept or logged.

use crate::console::{tap, Tap};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// The most text a configuration may be: a router's configuration is a few KB, a big one a few hundred.
pub const MAX_TEXT: usize = 512 * 1024;
const GET_READY: Duration = Duration::from_secs(90);

/// A login for a console that asks for one. Never stored.
#[derive(Clone, Debug, Default)]
pub struct Login {
    pub user: String,
    pub password: String,
}

impl Login {
    pub fn from_params(params: &Value) -> Result<Self, String> {
        let get = |key: &str| params.get(key).and_then(Value::as_str).unwrap_or("");
        let (user, password) = (get("username"), get("password"));
        for value in [user, password] {
            if value.len() > 64 || value.chars().any(char::is_control) {
                return Err("a login may not have control characters or be longer than 64".into());
            }
        }
        Ok(Self {
            user: user.to_string(),
            password: password.to_string(),
        })
    }
}

// ---- reading what a console printed ----

/// Text without the terminal's escape sequences, carriage returns and backspaces.
pub fn plain(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    for n in chars.by_ref() {
                        if n.is_ascii_alphabetic() {
                            break;
                        }
                    }
                } else {
                    chars.next();
                }
            }
            '\r' => {}
            '\u{8}' => {
                out.pop();
            }
            c if c.is_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

/// The line the cursor is on (the prompt, when the device waits for a command), without trailing spaces.
pub fn last_line(plain_text: &str) -> &str {
    plain_text.rsplit('\n').next().unwrap_or("").trim_end()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Where {
    /// IOS `Router>`
    CiscoUser,
    /// IOS `Router#`
    CiscoPrivileged,
    /// IOS `Router(config)#`
    CiscoConfig,
    /// IOS `Would you like to enter the initial configuration dialog? [yes/no]:`
    CiscoDialog,
    /// IOS `Press RETURN to get started!`
    CiscoPress,
    /// Junos `root@name>`
    JunosCli,
    /// Junos `root@name#` after `[edit]`
    JunosEdit,
    /// a shell of the device's operating system: `root@name:~ #`, `%`
    JunosShell,
    AsksUser,
    AsksPassword,
    More,
    Unknown,
}

/// What a device is waiting for, from what it last printed.
pub fn where_is(plain_text: &str) -> Where {
    let line = last_line(plain_text);
    let lower = line.to_ascii_lowercase();
    if lower.ends_with("[yes/no]:") || lower.ends_with("[yes/no]") {
        return Where::CiscoDialog;
    }
    if lower.contains("press return") {
        return Where::CiscoPress;
    }
    if lower.contains("--more--") {
        return Where::More;
    }
    if lower.ends_with("password:") {
        return Where::AsksPassword;
    }
    if lower.ends_with("username:") || lower.ends_with("login:") {
        return Where::AsksUser;
    }
    if line.ends_with(">") {
        return if line.contains('@') {
            Where::JunosCli
        } else {
            Where::CiscoUser
        };
    }
    if line.ends_with('#') || line.ends_with('%') || line.ends_with('$') {
        if line.contains("(config") {
            return Where::CiscoConfig;
        }
        if line.contains('@') {
            // Junos: `user@host#` in configuration mode, `user@host:path #` in a shell
            return if line.contains(':') || !line.ends_with('#') {
                Where::JunosShell
            } else {
                Where::JunosEdit
            };
        }
        if line.ends_with('#') {
            return Where::CiscoPrivileged;
        }
    }
    Where::Unknown
}

/// [`where_is`] for a device whose vendor is known: the prompt text alone cannot tell a Junos `root>` (no `@` when the device has no host
/// name yet) from an IOS `Router>`, so the vendor decides what a bare `>` or `#` means.
pub fn here(vendor: &str, plain_text: &str) -> Where {
    let seen = where_is(plain_text);
    if vendor != "junos" {
        return seen;
    }
    match seen {
        Where::CiscoUser => Where::JunosCli,
        // `user#` with no `@`: configuration mode
        Where::CiscoPrivileged | Where::CiscoConfig => Where::JunosEdit,
        other => other,
    }
}

/// IOS's `show running-config`, the text between the banner lines and `end`.
pub fn cisco_config_from(plain_text: &str) -> Option<String> {
    let mut lines = Vec::new();
    let mut started = false;
    for line in plain_text.lines() {
        let line = line.trim_end();
        if !started {
            if line.starts_with("version ") || line == "!" || line.starts_with("! ") {
                started = true;
            } else {
                continue;
            }
        }
        if line.contains("--More--") {
            continue;
        }
        lines.push(line.to_string());
        if line == "end" {
            return Some(lines.join("\n") + "\n");
        }
    }
    None
}

/// The commands of a Junos `show configuration | display set`.
pub fn junos_set_lines(plain_text: &str) -> Vec<String> {
    plain_text
        .lines()
        .map(str::trim_end)
        .filter(|l| {
            ["set ", "deactivate ", "protect "]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .map(String::from)
        .collect()
}

/// The lines of an IOS configuration worth typing: not the report lines `show running-config` puts on top, nor the closing `end`.
pub fn cisco_lines_to_type(text: &str) -> Vec<String> {
    const REPORT: [&str; 7] = [
        "Building configuration",
        "Current configuration",
        "Last configuration change",
        "NVRAM config last updated",
        "No configuration change since last restart",
        "Using ",
        "version ",
    ];
    text.lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .filter(|l| *l != "end")
        .filter(|l| !REPORT.iter().any(|p| l.starts_with(p)))
        .map(String::from)
        .collect()
}

/// What may be typed into a console: no control characters (a Ctrl-D would end Junos's input early), not too large.
pub fn check_text(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("the configuration is empty".into());
    }
    if text.len() > MAX_TEXT {
        return Err("that configuration is larger than 512 KB".into());
    }
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err("the configuration has a control character in it".into());
    }
    Ok(())
}

/// A Junos text is in the `set` form when any line starts like one; otherwise it is the braces form.
pub fn junos_is_set_form(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start();
        [
            "set ",
            "delete ",
            "deactivate ",
            "activate ",
            "protect ",
            "unprotect ",
            "rename ",
            "insert ",
        ]
        .iter()
        .any(|p| l.starts_with(p))
    })
}

// ---- driving the console ----

fn vendor_of(params: &Value) -> Result<&'static str, String> {
    match params.get("vendor").and_then(Value::as_str) {
        Some("cisco") => Ok("cisco"),
        Some("junos") => Ok("junos"),
        Some("asa") => Ok("asa"),
        _ => Err("only Cisco and Juniper devices can read and write a configuration".into()),
    }
}

/// How the text changes the device: `replace` makes it the whole configuration; `merge` adds it to what is there. Replace is the default
/// when a caller does not say, so no request can quietly merge.
fn mode_of(params: &Value) -> Result<&'static str, String> {
    match params.get("mode").and_then(Value::as_str) {
        None | Some("replace") => Ok("replace"),
        Some("merge") => Ok("merge"),
        Some(_) => Err("the mode must be replace or merge".into()),
    }
}

/// The Junos command that takes the text from the terminal. `load override terminal` reads only the braces form, so a replacement in the
/// set form is `delete` (everything) followed by `load set terminal`, committed together ([`junos_clears_first`]). A merge is
/// `load set terminal` for set commands and `load merge terminal` for the braces form.
pub fn junos_load_command(mode: &str, text: &str) -> &'static str {
    if junos_is_set_form(text) {
        "load set terminal"
    } else if mode == "replace" {
        "load override terminal"
    } else {
        "load merge terminal"
    }
}

/// Whether the configuration is deleted before the text is loaded: a replacement in the set form.
pub fn junos_clears_first(mode: &str, text: &str) -> bool {
    mode == "replace" && junos_is_set_form(text)
}

/// Whether a Junos text sets the root password. Junos refuses to commit a whole configuration without one.
pub fn junos_has_root_password(text: &str) -> bool {
    if junos_is_set_form(text) {
        text.lines().any(|l| {
            l.trim_start()
                .starts_with("set system root-authentication ")
        })
    } else {
        text.contains("root-authentication")
    }
}

/// Lines a factory-default vJunos prints on its console every few seconds by itself (zero-touch provisioning). They say nothing about what
/// was typed, and they push the device's real answer out of view.
pub fn junos_noise(line: &str) -> bool {
    line.contains("Auto Image Upgrade:") || line.contains("\"delete chassis auto-image-upgrade\"")
}

fn without_noise(plain_text: &str) -> String {
    plain_text
        .lines()
        .filter(|l| !junos_noise(l))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether a Junos console waits at its prompt (`root>` or `root#`) after `raw`, ignoring the provisioning lines that may come after it.
pub fn junos_prompt_at_end(raw: &str) -> bool {
    let text = without_noise(&plain(raw));
    let last = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    matches!(here("junos", last), Where::JunosCli | Where::JunosEdit)
}

/// Whether Junos reported an error in `plain_text` (not counting the provisioning lines).
pub fn junos_has_error(plain_text: &str) -> bool {
    plain_text.lines().filter(|l| !junos_noise(l)).any(|l| {
        l.contains("error:")
            || l.contains("syntax error")
            || l.contains("Missing mandatory statement")
    })
}

/// What Junos said about the change, in its own words: its error and warning lines and the `[edit …]` lines that say where, not the echo
/// of the text or the provisioning lines. When it said nothing of the kind, the last lines it printed.
pub fn junos_said(plain_text: &str) -> String {
    let lines: Vec<&str> = plain_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !junos_noise(l))
        .filter(|l| {
            l.contains("error")
                || l.contains("warning:")
                || l.contains("Missing mandatory statement")
                || l.starts_with("[edit ")
                || l.starts_with("terminal:")
                || l.starts_with('\'')
        })
        .take(12)
        .collect();
    if lines.is_empty() {
        return tail(&without_noise(plain_text));
    }
    let joined = lines.join(" | ");
    let end = (0..=joined.len().min(600))
        .rev()
        .find(|i| joined.is_char_boundary(*i))
        .unwrap_or(0);
    joined[..end].to_string()
}

/// How much of the text may be typed ahead of what the device has echoed back. A serial console has no flow control: 885 bytes sent at
/// once to a vJunos lost characters in the middle of a line (production, 2026-11-03), while a few lines at a time were fine.
const TYPE_AHEAD: usize = 200;

/// Types `body` a line at a time, never more than [`TYPE_AHEAD`] bytes ahead of the device's echo. A device that echoes nothing is given a
/// moment per window and then the next lines.
async fn type_paced(tap: &mut Tap, body: &str) -> Result<(), String> {
    let (mut sent, mut seen) = (0usize, 0usize);
    for text in body.lines() {
        tap.send(format!("{text}\n").as_bytes()).await?;
        sent += text.len() + 1;
        while sent > seen + TYPE_AHEAD {
            let (caught_up, echoed) = tap
                .read_until(
                    |t| t.len() + TYPE_AHEAD >= sent,
                    Duration::from_millis(300),
                    Duration::from_secs(5),
                )
                .await?;
            seen = if caught_up {
                seen.max(echoed.len())
            } else {
                sent
            };
        }
    }
    Ok(())
}

/// Leaves whatever the console is in (the input of a `load … terminal` is ended with Ctrl-C), waits for the configuration prompt, and
/// undoes the uncommitted change with `rollback 0`. True when the device confirmed it.
async fn junos_roll_back(tap: &mut Tap) -> bool {
    tap.clear();
    if tap.send(b"\x03").await.is_err() {
        return false;
    }
    if !matches!(
        tap.read_until(
            junos_prompt_at_end,
            Duration::from_millis(800),
            Duration::from_secs(10)
        )
        .await,
        Ok((true, _))
    ) {
        return false;
    }
    tap.clear();
    if line(tap, "rollback 0").await.is_err() {
        return false;
    }
    match tap
        .read_until(
            |t| plain(t).contains("load complete") && junos_prompt_at_end(t),
            Duration::from_secs(2),
            Duration::from_secs(20),
        )
        .await
    {
        Ok((_, text)) => plain(&text).contains("load complete"),
        Err(_) => false,
    }
}

/// What the person is told about the undo after a refused change.
fn undone_note(undone: bool) -> &'static str {
    if undone {
        "nothing was changed"
    } else {
        "it was asked to undo the change, but the device did not confirm it: in its console, type `rollback 0` in configuration mode before the next change"
    }
}

async fn line(tap: &Tap, text: &str) -> Result<(), String> {
    tap.send(format!("{text}\r").as_bytes()).await
}

/// Junos names the line it could not read as `terminal:LINE:(COLUMN) syntax error`: the line of the text that was typed, and where in it.
/// Says which line of `body` that is, so the person does not have to count.
pub fn junos_syntax_pointer(printed: &str, body: &str) -> Option<String> {
    let at = printed.find("terminal:")?;
    let rest = &printed[at + "terminal:".len()..];
    let (line, rest) = rest.split_once(':')?;
    let line: usize = line.trim().parse().ok()?;
    let column: usize = rest
        .strip_prefix('(')?
        .split(')')
        .next()?
        .trim()
        .parse()
        .ok()?;
    let text = body.lines().nth(line.checked_sub(1)?)?;
    let shown: String = text.chars().take(160).collect();
    let from: String = text
        .chars()
        .skip(column.saturating_sub(1))
        .take(40)
        .collect();
    Some(format!(
        "The device could not read line {line} of the text, at column {column}: \"{shown}\" (from there: \"{from}\")."
    ))
}

/// The last lines the console printed, for a message that says what the device actually answered.
pub fn tail(raw: &str) -> String {
    let lines: Vec<&str> = plain_lines(raw);
    let from = lines.len().saturating_sub(10);
    let joined = lines[from..].join(" | ");
    let start = joined.len().saturating_sub(600);
    let start = (start..joined.len())
        .find(|i| joined.is_char_boundary(*i))
        .unwrap_or(0);
    joined[start..].to_string()
}

fn plain_lines(raw: &str) -> Vec<&str> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// Types Enter until the device shows a prompt of the wanted kind, answering what stands in the way.
async fn get_to(
    tap: &mut Tap,
    login: &Login,
    wanted: &[Where],
    vendor: &str,
) -> Result<Where, String> {
    let deadline = Instant::now() + GET_READY;
    let mut password_tries = 0;
    let mut enable_tried = false;
    // A Junos console left in the middle of a `load … terminal` (an earlier attempt that was cut short) waits for Ctrl-D and takes
    // every Enter as text: Ctrl-C ends that input and costs nothing at a prompt.
    if vendor == "junos" {
        tap.send(b"\x03").await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    loop {
        tap.clear();
        tap.send(b"\r").await?;
        let (_, raw) = tap
            .read_until(
                |_| false,
                Duration::from_millis(900),
                Duration::from_secs(5),
            )
            .await?;
        let text = plain(&raw);
        let here = here(vendor, &text);
        if wanted.contains(&here) {
            return Ok(here);
        }
        match here {
            Where::CiscoDialog => line(tap, "no").await?,
            Where::More => tap.send(b"q").await?,
            Where::CiscoUser => {
                if enable_tried {
                    return Err("the device is in user mode and would not enter privileged mode (it needs an enable password)".into());
                }
                enable_tried = true;
                line(tap, "enable").await?;
            }
            Where::CiscoConfig => line(tap, "end").await?,
            Where::JunosShell => line(tap, "cli").await?,
            Where::AsksUser => {
                if login.user.is_empty() && vendor != "junos" {
                    return Err("the console asks for a user name; give one under \"The device asks for a login\" and try again".into());
                }
                let user = if login.user.is_empty() {
                    "root"
                } else {
                    &login.user
                };
                line(tap, user).await?;
            }
            Where::AsksPassword => {
                password_tries += 1;
                if password_tries > 2 {
                    return Err("the device did not accept the login; give the user name and password under \"The device asks for a login\" and try again".into());
                }
                line(tap, &login.password).await?;
            }
            _ => {
                if text.contains("Login incorrect") || text.contains("Authentication failed") {
                    return Err("the device did not accept the login".into());
                }
            }
        }
        if Instant::now() > deadline {
            return Err("the device is still starting or shows nothing: wait until it has a prompt in its console and try again".into());
        }
    }
}

/// The device's console, or a sentence for a device that is off.
async fn open_tap(lab: &str, node: &str) -> Result<Tap, String> {
    tap(lab, node).await.map_err(|why| {
        if why.contains("no serial console") {
            "Switch the device on first: its configuration is read from and typed into its console."
                .to_string()
        } else {
            why
        }
    })
}

fn prompt_at_end(vendor: &str, text: &str) -> bool {
    let plain_text = plain(text);
    !matches!(here(vendor, &plain_text), Where::Unknown | Where::More)
}

pub async fn read(params: &Value) -> Result<Value, String> {
    let vendor = vendor_of(params)?;
    let (lab, node) = names(params)?;
    let login = Login::from_params(params)?;
    let mut tap = open_tap(&lab, &node).await?;
    if vendor == "cisco" || vendor == "asa" {
        get_to(&mut tap, &login, &[Where::CiscoPrivileged], vendor).await?;
        tap.clear();
        line(&tap, "terminal length 0").await?;
        tap.read_until(
            |t| prompt_at_end(vendor, t),
            Duration::from_millis(800),
            Duration::from_secs(10),
        )
        .await?;
        tap.clear();
        line(&tap, "show running-config").await?;
        let (_, raw) = tap
            .read_until(
                |t| {
                    let p = plain(t);
                    p.lines().any(|l| l.trim_end() == "end")
                        && here(vendor, &p) == Where::CiscoPrivileged
                },
                Duration::from_secs(4),
                Duration::from_secs(90),
            )
            .await?;
        let text = cisco_config_from(&plain(&raw))
            .ok_or("the device did not finish printing its configuration; try again in a moment")?;
        Ok(json!({"text": text, "format": "ios"}))
    } else {
        let at = get_to(
            &mut tap,
            &login,
            &[Where::JunosCli, Where::JunosEdit],
            vendor,
        )
        .await?;
        // The CLI folds long lines at the screen width (80 on a serial console); a folded `set` line would be read as a cut-off one.
        let run = if at == Where::JunosEdit { "run " } else { "" };
        for setting in ["set cli screen-width 1000", "set cli screen-length 0"] {
            tap.clear();
            line(&tap, &format!("{run}{setting}")).await?;
            tap.read_until(
                |t| prompt_at_end(vendor, t),
                Duration::from_millis(800),
                Duration::from_secs(10),
            )
            .await?;
        }
        tap.clear();
        let command = if at == Where::JunosEdit {
            "run show configuration | display set | no-more"
        } else {
            "show configuration | display set | no-more"
        };
        line(&tap, command).await?;
        let (_, raw) = tap
            .read_until(
                |t| {
                    matches!(here(vendor, &plain(t)), Where::JunosCli | Where::JunosEdit)
                        && t.lines().count() > 2
                },
                Duration::from_secs(4),
                Duration::from_secs(90),
            )
            .await?;
        let lines = junos_set_lines(&plain(&raw));
        if lines.is_empty() {
            return Err("the device printed no configuration (it may still be starting)".into());
        }
        Ok(json!({"text": lines.join("\n") + "\n", "format": "junos-set"}))
    }
}

/// Types `text` into a running device. Returns what happened for the person to read.
/// One read-only command typed at the console: `show …`, `ping …`, `traceroute …` or `display …`. The allowlist is what makes this
/// safe to expose: a configuration change cannot be smuggled in, and a second command cannot be chained with `;` or `&&`.
pub fn exec_command(params: &Value) -> Result<String, String> {
    const PREFIXES: [&str; 4] = ["show ", "ping ", "traceroute ", "display "];
    let command = params
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if command.is_empty() {
        return Err("there is no command to run".into());
    }
    if command.len() > 200 {
        return Err("the command is longer than 200 characters".into());
    }
    if command.contains('\n')
        || command.contains('\r')
        || command.contains(';')
        || command.contains("&&")
    {
        return Err("one read-only command at a time".into());
    }
    if !PREFIXES.iter().any(|prefix| command.starts_with(prefix)) {
        return Err("only show, ping, traceroute and display commands may be run".into());
    }
    Ok(command)
}

/// Runs one read-only command and returns what the console printed. Used to check a configuration (an OSPF neighbour, a ping) without
/// logging in by hand; it never changes the device.
pub async fn exec(params: &Value) -> Result<Value, String> {
    let vendor = vendor_of(params)?;
    let (lab, node) = names(params)?;
    let login = Login::from_params(params)?;
    let command = exec_command(params)?;
    let mut tap = open_tap(&lab, &node).await?;
    let wanted: &[Where] = if vendor == "junos" {
        &[Where::JunosCli, Where::JunosEdit]
    } else {
        &[Where::CiscoPrivileged]
    };
    let at = get_to(&mut tap, &login, wanted, vendor).await?;
    if vendor == "junos" {
        // No paging and no folded lines: a `show` with 50 routes must not stop at a `---(more)---` prompt.
        let run = if at == Where::JunosEdit { "run " } else { "" };
        for setting in ["set cli screen-width 1000", "set cli screen-length 0"] {
            tap.clear();
            line(&tap, &format!("{run}{setting}")).await?;
            tap.read_until(
                |t| prompt_at_end(vendor, t),
                Duration::from_millis(800),
                Duration::from_secs(10),
            )
            .await?;
        }
    }
    let typed = if vendor == "junos" && at == Where::JunosEdit {
        format!("run {command}")
    } else {
        command.clone()
    };
    tap.clear();
    line(&tap, &typed).await?;
    let (_, raw) = tap
        .read_until(
            |t| prompt_at_end(vendor, t),
            Duration::from_secs(2),
            Duration::from_secs(60),
        )
        .await?;
    let mut output = plain(&raw);
    // 64 KB is plenty for a `show` or a ping; a longer answer is cut rather than filling the site's memory.
    if output.len() > 64 * 1024 {
        output.truncate(64 * 1024);
    }
    Ok(json!({"output": output, "command": command}))
}

pub async fn write(params: &Value) -> Result<Value, String> {
    let vendor = vendor_of(params)?;
    let mode = mode_of(params)?;
    let (lab, node) = names(params)?;
    let login = Login::from_params(params)?;
    let text = params.get("text").and_then(Value::as_str).unwrap_or("");
    check_text(text)?;
    if vendor == "cisco" && mode == "replace" {
        if crate::cisco::stage_config(&lab, &node, text)? {
            return Ok(
                json!({"applied": cisco_lines_to_type(text).len(), "errors": [], "saved": false, "staged": true, "mode": mode}),
            );
        }
        return Err(
            "This Cisco device is running and cannot take a whole replacement from here: switch it off, replace its configuration, then start it. Nothing was changed."
                .into(),
        );
    }
    if vendor == "cisco" && !crate::cisco::is_running(&lab, &node) {
        return Err("A switched-off device can only take a whole configuration (replace), not a merge. Nothing was changed.".into());
    }
    if vendor == "asa" && mode == "replace" {
        return Err(
            "An ASA cannot take a whole replacement while it runs: switch it off, replace its configuration, then start it. Nothing was changed."
                .into(),
        );
    }
    if vendor == "junos" && mode == "replace" && !junos_has_root_password(text) {
        return Err(
            "A whole Juniper configuration must set the root password (a `set system root-authentication …` line): Junos refuses to commit one without it. Add that line, or merge instead. Nothing was changed."
                .into(),
        );
    }
    let mut tap = open_tap(&lab, &node).await?;
    if vendor == "cisco" || vendor == "asa" {
        get_to(&mut tap, &login, &[Where::CiscoPrivileged], vendor).await?;
        tap.clear();
        line(&tap, "configure terminal").await?;
        tap.read_until(
            |t| here(vendor, &plain(t)) == Where::CiscoConfig,
            Duration::from_secs(2),
            Duration::from_secs(10),
        )
        .await?;
        let mut errors = Vec::new();
        let mut typed = 0;
        for l in cisco_lines_to_type(text) {
            tap.clear();
            line(&tap, &l).await?;
            let (_, raw) = tap
                .read_until(
                    |t| matches!(here(vendor, &plain(t)), Where::CiscoConfig),
                    Duration::from_millis(500),
                    Duration::from_secs(20),
                )
                .await?;
            typed += 1;
            for reply in plain(&raw)
                .lines()
                .filter(|r| r.trim_start().starts_with('%'))
            {
                if errors.len() < 20 {
                    errors.push(json!({"line": l, "message": reply.trim()}));
                }
            }
        }
        tap.clear();
        line(&tap, "end").await?;
        tap.read_until(
            |t| prompt_at_end(vendor, t),
            Duration::from_millis(800),
            Duration::from_secs(10),
        )
        .await?;
        tap.clear();
        line(&tap, "write memory").await?;
        let (saved, _) = tap
            .read_until(
                |t| plain(t).contains("[OK]"),
                Duration::from_secs(5),
                Duration::from_secs(60),
            )
            .await?;
        Ok(json!({"applied": typed, "errors": errors, "saved": saved, "mode": mode}))
    } else {
        let at = get_to(
            &mut tap,
            &login,
            &[Where::JunosCli, Where::JunosEdit],
            vendor,
        )
        .await?;
        if at == Where::JunosCli {
            tap.clear();
            line(&tap, "configure").await?;
            let (ok, raw) = tap
                .read_until(
                    |t| here(vendor, &plain(t)) == Where::JunosEdit,
                    Duration::from_secs(2),
                    Duration::from_secs(15),
                )
                .await?;
            if !ok {
                return Err(format!(
                    "the device would not enter configuration mode (another person may hold it: try again). It answered: {}",
                    tail(&plain(&raw))
                ));
            }
        }
        // `load` works from the top of the configuration; a console left inside `[edit system]` or the like would load relative to that
        tap.clear();
        line(&tap, "top").await?;
        tap.read_until(
            junos_prompt_at_end,
            Duration::from_millis(800),
            Duration::from_secs(10),
        )
        .await?;
        if junos_clears_first(mode, text) {
            // a replacement in the set form: everything is deleted, the text loaded and both committed as one change
            tap.clear();
            line(&tap, "delete").await?;
            let (asked, raw) = tap
                .read_until(
                    |t| plain(t).contains("[yes,no]"),
                    Duration::from_secs(2),
                    Duration::from_secs(10),
                )
                .await?;
            if !asked {
                return Err(format!(
                    "the device did not ask to delete its configuration before the replacement; nothing was changed. It answered: {}",
                    junos_said(&plain(&raw))
                ));
            }
            tap.clear();
            line(&tap, "yes").await?;
            tap.read_until(
                junos_prompt_at_end,
                Duration::from_millis(800),
                Duration::from_secs(10),
            )
            .await?;
        }
        let command = junos_load_command(mode, text);
        tap.clear();
        line(&tap, command).await?;
        let (ready, raw) = tap
            .read_until(
                |t| t.contains("^D"),
                Duration::from_secs(2),
                Duration::from_secs(15),
            )
            .await?;
        if !ready {
            // sending the text now would run every line as a command
            junos_roll_back(&mut tap).await;
            return Err(format!(
                "the device did not start taking the configuration (it did not show the \"Type ^D\" line after {command}). It answered: {}",
                tail(&plain(&raw))
            ));
        }
        tap.clear();
        let body = text.replace("\r\n", "\n").replace('\r', "\n");
        type_paced(&mut tap, &body).await?;
        tap.send(b"\n\x04").await?;
        // the load ends with the [edit] prompt; Junos prints its errors before it, so deciding at the first "error" would type the
        // rollback into the input it is still reading
        let (_, loaded) = tap
            .read_until(
                |t| {
                    let p = plain(t);
                    junos_prompt_at_end(t) && (p.contains("load complete") || p.contains("error"))
                },
                Duration::from_secs(5),
                Duration::from_secs(90),
            )
            .await?;
        let loaded = plain(&loaded);
        if !loaded.contains("load complete") || junos_has_error(&loaded) {
            let undone = junos_roll_back(&mut tap).await;
            let pointer = junos_syntax_pointer(&loaded, &body)
                .map(|p| format!(" {p}"))
                .unwrap_or_default();
            return Err(format!(
                "the device refused the configuration ({}).{pointer} It answered: {}",
                undone_note(undone),
                junos_said(&loaded)
            ));
        }
        tap.clear();
        line(&tap, "commit").await?;
        let (_, committed) = tap
            .read_until(
                |t| {
                    let p = plain(t);
                    p.contains("commit complete") || (junos_prompt_at_end(t) && junos_has_error(&p))
                },
                Duration::from_secs(8),
                Duration::from_secs(60),
            )
            .await?;
        let committed = plain(&committed);
        if !committed.contains("commit complete") {
            let undone = junos_roll_back(&mut tap).await;
            return Err(format!(
                "the device would not commit the configuration ({}). It answered: {}",
                undone_note(undone),
                junos_said(&committed)
            ));
        }
        if at == Where::JunosCli {
            tap.clear();
            line(&tap, "exit").await?;
            tap.read_until(
                |t| prompt_at_end(vendor, t),
                Duration::from_millis(800),
                Duration::from_secs(10),
            )
            .await?;
        }
        Ok(
            json!({"applied": text.lines().filter(|l| !l.trim().is_empty()).count(), "errors": [], "saved": true, "mode": mode}),
        )
    }
}

fn names(params: &Value) -> Result<(String, String), String> {
    let get = |key: &str| {
        params
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let (lab, node) = (get("lab"), get("node"));
    if !crate::vm::valid_name(&lab) || !crate::vm::valid_name(&node) {
        return Err("that is not a lab or device name".into());
    }
    Ok((lab, node))
}

/// The requests for a device's configuration as text. None for a method that is not one of them.
pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    // the site waits two minutes at most; a console that is slower than this is told so rather than left hanging
    let slow = || {
        Err("the device took longer than two minutes to answer; it may still be working. Look at its console, then try again".to_string())
    };
    let limit = Duration::from_secs(110);
    match method {
        "devconfig_read" => Some(
            tokio::time::timeout(limit, read(params))
                .await
                .unwrap_or_else(|_| slow()),
        ),
        "devconfig_write" => Some(
            tokio::time::timeout(limit, write(params))
                .await
                .unwrap_or_else(|_| slow()),
        ),
        "devconfig_exec" => Some(
            tokio::time::timeout(limit, exec(params))
                .await
                .unwrap_or_else(|_| slow()),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_read_only_commands_may_be_run() {
        let command = |text: &str| exec_command(&json!({ "command": text }));
        assert_eq!(
            command("show ip ospf neighbor").unwrap(),
            "show ip ospf neighbor"
        );
        assert_eq!(
            command("ping 10.0.0.2 repeat 5").unwrap(),
            "ping 10.0.0.2 repeat 5"
        );
        assert_eq!(
            command("traceroute 10.0.0.2").unwrap(),
            "traceroute 10.0.0.2"
        );
        assert_eq!(command("display version").unwrap(), "display version");
        assert_eq!(
            command("show configuration | display set | no-more").unwrap(),
            "show configuration | display set | no-more"
        );
        for bad in [
            "",
            "configure terminal",
            "write memory",
            "show version; reload",
            "show version && reload",
            "show version\nreload",
            "reload",
        ] {
            assert!(command(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(
            command(&format!("show {}", "x".repeat(200))).is_err(),
            "too long"
        );
    }

    #[test]
    fn it_knows_where_a_cisco_or_juniper_console_is() {
        assert_eq!(where_is("\r\nRouter>"), Where::CiscoUser);
        assert_eq!(where_is("\nR1#"), Where::CiscoPrivileged);
        assert_eq!(where_is("\nR1(config-if)#"), Where::CiscoConfig);
        assert_eq!(
            where_is("Would you like to enter the initial configuration dialog? [yes/no]: "),
            Where::CiscoDialog
        );
        assert_eq!(
            where_is("\n\nPress RETURN to get started!"),
            Where::CiscoPress
        );
        assert_eq!(where_is("login: "), Where::AsksUser);
        assert_eq!(where_is("Password:"), Where::AsksPassword);
        assert_eq!(where_is("\nroot@vjunos> "), Where::JunosCli);
        assert_eq!(where_is("[edit]\nroot@vjunos# "), Where::JunosEdit);
        assert_eq!(where_is("\nroot@vjunos:~ # "), Where::JunosShell);
        assert_eq!(where_is("\nroot@vjunos:RE:0% "), Where::JunosShell);
        assert_eq!(where_is("booting kernel..."), Where::Unknown);
    }

    #[test]
    fn a_junos_prompt_without_a_host_name_is_still_junos() {
        for prompt in ["\nroot> ", "\n{master:0}\nadmin> ", "\nroot@> "] {
            assert_eq!(here("junos", prompt), Where::JunosCli, "{prompt:?}");
        }
        assert_eq!(here("junos", "[edit]\nroot# "), Where::JunosEdit);
        assert_eq!(here("junos", "\nroot@vjunos:~ # "), Where::JunosShell);
        // the same text is an IOS prompt for a Cisco device
        assert_eq!(here("cisco", "\nRouter> "), Where::CiscoUser);
        assert_eq!(here("cisco", "\nRouter# "), Where::CiscoPrivileged);
    }

    #[test]
    fn it_says_which_line_of_the_text_junos_could_not_read() {
        let body = "set system host-name a\nset interfaces ge-0/0/0 unit 0 family inet addres 10.0.0.1/24\n";
        let said = junos_syntax_pointer(
            "\r\nterminal:2:(44) syntax error\r\nerror: error recovery ignores input",
            body,
        )
        .unwrap();
        assert!(
            said.contains("line 2")
                && said.contains("column 44")
                && said.contains("addres 10.0.0.1/24\""),
            "{said}"
        );
        assert!(
            said.contains("from there: \"addres 10.0.0.1/24\""),
            "{said}"
        );
        assert_eq!(junos_syntax_pointer("load complete", body), None);
        assert_eq!(
            junos_syntax_pointer("terminal:9:(1) syntax error", body),
            None,
            "a line the text does not have"
        );
        assert_eq!(junos_syntax_pointer("terminal:0:(1) x", body), None);
    }

    #[test]
    fn the_tail_is_the_last_lines_of_what_the_device_printed() {
        let raw = (1..=15)
            .map(|n| format!("line {n}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(tail(&raw), "line 6 | line 7 | line 8 | line 9 | line 10 | line 11 | line 12 | line 13 | line 14 | line 15");
        assert_eq!(tail(""), "");
        assert!(tail(&"é".repeat(2000)).len() <= 600);
    }

    #[test]
    fn plain_text_has_no_escapes_returns_or_backspaces() {
        assert_eq!(plain("a\r\n\u{1b}[0mb\u{8}c"), "a\nc");
    }

    #[test]
    fn it_takes_a_cisco_configuration_out_of_the_listing() {
        let raw = "show running-config\nBuilding configuration...\n\nCurrent configuration : 500 bytes\n!\nversion 12.4\nhostname R1\n!\ninterface Fa0/0\n ip address 10.0.0.1 255.255.255.0\n!\nend\n\nR1#";
        let text = cisco_config_from(raw).unwrap();
        assert!(text.starts_with("!\nversion 12.4\nhostname R1"));
        assert!(text.ends_with("!\nend\n"));
        assert!(!text.contains("Building"));
        assert_eq!(
            cisco_config_from("Building configuration...\n!\nhostname R1"),
            None
        );
    }

    #[test]
    fn it_types_a_cisco_configuration_without_the_report_lines() {
        let lines = cisco_lines_to_type("Building configuration...\nCurrent configuration : 5 bytes\nversion 12.4\nhostname R1\n!\n\ninterface Fa0/0\n no shutdown\nend\n");
        assert_eq!(
            lines,
            ["hostname R1", "!", "interface Fa0/0", " no shutdown"]
        );
    }

    #[test]
    fn it_takes_the_set_lines_out_of_a_junos_listing() {
        let raw = "show configuration | display set | no-more\nset version 23.2R1\nset system host-name vjunos\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n\nroot@vjunos> ";
        let lines = junos_set_lines(raw);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1], "set system host-name vjunos");
    }

    #[test]
    fn a_junos_text_is_in_the_set_form_or_the_braces_form() {
        assert!(junos_is_set_form("set system host-name a\n"));
        assert!(junos_is_set_form("  delete interfaces ge-0/0/0\n"));
        assert!(!junos_is_set_form("system {\n    host-name a;\n}\n"));
    }

    #[test]
    fn a_replacement_overrides_the_whole_junos_configuration_and_a_merge_adds_to_it() {
        // `load override terminal` reads only the braces form: set lines given to it were a syntax error on line 1 (production, 2026-11-03)
        assert_eq!(
            junos_load_command("replace", "set system host-name a\n"),
            "load set terminal"
        );
        assert!(junos_clears_first("replace", "set system host-name a\n"));
        assert_eq!(
            junos_load_command("replace", "system { host-name a; }\n"),
            "load override terminal"
        );
        assert!(!junos_clears_first("replace", "system { host-name a; }\n"));
        assert_eq!(
            junos_load_command("merge", "set system host-name a\n"),
            "load set terminal"
        );
        assert!(!junos_clears_first("merge", "set system host-name a\n"));
        assert_eq!(
            junos_load_command("merge", "system { host-name a; }\n"),
            "load merge terminal"
        );
    }

    #[test]
    fn a_whole_junos_configuration_needs_its_root_password() {
        assert!(junos_has_root_password(
            "set version 23.4\nset system root-authentication encrypted-password \"$6$x\"\n"
        ));
        assert!(!junos_has_root_password(
            "set system host-name a\nset system login user ann class super-user\n"
        ));
        assert!(junos_has_root_password(
            "system {\n root-authentication {\n encrypted-password \"$6$x\";\n }\n}\n"
        ));
    }

    #[test]
    fn the_provisioning_lines_neither_hide_the_prompt_nor_the_answer() {
        let raw = "commit\r\n[edit interfaces fxp0 unit 0 family inet6]\r\n  'dhcpv6-client'\r\n    Missing mandatory statement: 'client-ia-type'\r\nerror: commit failed: (missing mandatory statements)\r\n\r\n[edit]\r\nroot# \r\nAuto Image Upgrade: DHCP INET6 Client State Reset : fxp0.0     \r\nAuto Image Upgrade: To stop, on CLI apply\r\n\"delete chassis auto-image-upgrade\"  and commit\r\n";
        assert!(junos_prompt_at_end(raw));
        assert!(junos_has_error(&plain(raw)));
        let said = junos_said(&plain(raw));
        assert!(
            said.contains("Missing mandatory statement: 'client-ia-type'")
                && said.contains("error: commit failed"),
            "{said}"
        );
        assert!(
            said.contains("[edit interfaces fxp0 unit 0 family inet6]")
                && said.contains("'dhcpv6-client'"),
            "{said}"
        );
        assert!(!said.contains("Auto Image Upgrade"), "{said}");
        // the provisioning lines are no error, and a console in the middle of the echo is not at a prompt
        assert!(!junos_has_error(
            "Auto Image Upgrade: error: no DHCP server"
        ));
        assert!(!junos_prompt_at_end("load set terminal\r\n[Type ^D at a new line to end input]\r\nset system host-name a\r\n"));
    }

    #[test]
    fn the_mode_is_replace_or_merge_and_replace_is_the_default() {
        assert_eq!(mode_of(&json!({})), Ok("replace"));
        assert_eq!(mode_of(&json!({"mode": "replace"})), Ok("replace"));
        assert_eq!(mode_of(&json!({"mode": "merge"})), Ok("merge"));
        assert!(mode_of(&json!({"mode": "append"})).is_err());
    }

    #[test]
    fn text_with_a_control_character_or_nothing_is_refused() {
        assert!(check_text("hostname R1\n").is_ok());
        assert!(check_text("   \n").is_err());
        assert!(check_text("hostname R1\u{4}\n").is_err());
        assert!(check_text(&"a".repeat(MAX_TEXT + 1)).is_err());
    }

    #[test]
    fn a_login_is_short_and_has_no_control_characters() {
        assert!(Login::from_params(&json!({"username": "admin", "password": "x"})).is_ok());
        assert!(Login::from_params(&json!({"username": "a\nb"})).is_err());
        assert!(Login::from_params(&json!({"password": "x".repeat(65)})).is_err());
    }
}
