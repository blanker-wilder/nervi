//! A read-only SSH command on a network device's management port, run by the lab host. The site never dials the device,
//! and the player's console is not touched. OpenSSH is used as the client; the password goes through an askpass helper,
//! never through the process arguments.

use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const MAX_OUT: usize = 200_000;
const MAX_COMMAND: usize = 400;
const MAX_TIMEOUT: u64 = 120;

pub async fn handle(method: &str, params: &Value) -> Option<Result<Value, String>> {
    if method != "mgmt_exec" {
        return None;
    }
    Some(exec(params).await)
}

fn text(params: &Value, key: &str) -> String {
    params.get(key).and_then(Value::as_str).unwrap_or("").trim().to_string()
}

/// A value kept exactly as sent: a password may end in a space on the device.
fn raw(params: &Value, key: &str) -> String {
    params.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn number(params: &Value, key: &str, fallback: u64) -> u64 {
    params.get(key).and_then(Value::as_u64).unwrap_or(fallback)
}

fn safe_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn safe_user(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn safe_command(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_COMMAND && !value.contains(['\n', '\r'])
}

fn runtime_dir() -> std::path::PathBuf {
    crate::update::state_dir().unwrap_or_else(|| std::env::temp_dir().join("nervi-agent"))
}

/// The helper OpenSSH runs when it needs the password. It reads the password from the environment; the script holds no secret.
fn askpass() -> Result<std::path::PathBuf, String> {
    let dir = runtime_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join("mgmt-askpass.sh");
    if !path.exists() {
        fs::write(&path, "#!/bin/sh\nprintf '%s\\n' \"$NERVI_MGMT_PASSWORD\"\n")
            .map_err(|e| format!("cannot write the askpass helper: {e}"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot protect the askpass helper: {e}"))?;
    }
    Ok(path)
}

async fn exec(params: &Value) -> Result<Value, String> {
    let host = text(params, "host");
    let user = text(params, "username");
    let password = raw(params, "password");
    let command = text(params, "command");
    let port = number(params, "port", 22);
    let timeout = number(params, "timeout", 60).clamp(5, MAX_TIMEOUT);

    if !safe_host(&host) {
        return Err("The management address is missing or invalid.".into());
    }
    if !safe_user(&user) {
        return Err("The management user is missing or invalid.".into());
    }
    if password.is_empty() {
        return Err("The management password is missing.".into());
    }
    if password.len() > 256 || password.chars().any(char::is_control) {
        return Err("The management password is invalid.".into());
    }
    if !safe_command(&command) {
        return Err("The management command is missing, too long or spans lines.".into());
    }
    if !(1..=65_535).contains(&port) {
        return Err("The management port must be between 1 and 65535.".into());
    }

    let helper = askpass()?;
    let known_hosts = runtime_dir().join("mgmt-known-hosts");
    let mut ssh = Command::new("ssh");
    ssh.arg("-p")
        .arg(port.to_string())
        .arg("-l")
        .arg(&user)
        .arg("-o")
        .arg("BatchMode=no")
        .arg("-o")
        .arg("PreferredAuthentications=password,keyboard-interactive")
        .arg("-o")
        .arg("PubkeyAuthentication=no")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
        .arg("-o")
        .arg("LogLevel=ERROR")
        .arg("-o")
        .arg("ConnectTimeout=15")
        .arg("-o")
        .arg("NumberOfPasswordPrompts=1")
        .arg(&host)
        .arg(&command)
        .env("NERVI_MGMT_PASSWORD", password)
        .env("SSH_ASKPASS", helper)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", ":0")
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(timeout), ssh.output())
        .await
        .map_err(|_| "The device did not answer in time.".to_string())?
        .map_err(|e| format!("Could not start ssh: {e}"))?;

    let mut out = String::from_utf8_lossy(&output.stdout).to_string();
    let err = String::from_utf8_lossy(&output.stderr).to_string();
    if !err.trim().is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&err);
    }
    let out: String = out.chars().take(MAX_OUT).collect();
    Ok(json!({ "ok": output.status.success(), "out": out, "code": output.status.code() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parameter_guards_refuse_the_dangerous_shapes() {
        assert!(safe_host("10.0.0.2"));
        assert!(!safe_host("10.0.0.2\nrm -rf /"));
        assert!(!safe_host("host name"));
        assert!(safe_user("nervi-check"));
        assert!(!safe_user("root\n"));
        assert!(safe_command("show version"));
        assert!(!safe_command("show version\nreload"));
        assert!(!safe_command(""));
    }

    #[test]
    fn a_password_is_read_exactly_as_sent() {
        assert_eq!(" pass word ", raw(&json!({ "password": " pass word " }), "password"));
    }

    #[tokio::test]
    async fn a_handle_only_answers_its_own_method() {
        assert!(handle("devconfig_read", &json!({})).await.is_none());
    }
}
