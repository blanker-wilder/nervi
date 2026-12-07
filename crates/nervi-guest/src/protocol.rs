//! The guest's wire protocol: one JSON object per line on the channel the host provides.
//!
//! Host to guest: a `probe`. Guest to host: `hello` once per connection, `heartbeat` every few seconds, and one `result`
//! for every probe. The shapes are fixed here, so a message is built or read in one place and tested without a channel.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::probe::PathProbe;
use crate::VERSION;

/// An id is echoed back in the result, so it must fit a line and carry no whitespace: 1 to 200 graphic ASCII characters.
pub const MAX_ID_BYTES: usize = 200;
pub const DEFAULT_COUNT: u32 = 3;
pub const DEFAULT_SIZE: u16 = 64;

/// One probe the host asked for. The kind, target and numbers are all the host supplies; the guest never takes a shell
/// string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeMsg {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub port: u16,
    pub count: u32,
    pub size: u16,
}

#[derive(Debug, Deserialize)]
struct WireProbe {
    #[serde(rename = "type")]
    msg_type: String,
    id: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    port: u16,
    #[serde(default = "default_count")]
    count: u32,
    #[serde(default = "default_size")]
    size: u16,
}

fn default_count() -> u32 {
    DEFAULT_COUNT
}

fn default_size() -> u16 {
    DEFAULT_SIZE
}

/// Reads one line from the host. A line that is not a `probe` with a usable id is refused with the reason, and the caller
/// logs it and reads the next line; the kind and target are checked by [`crate::probe::run_path_probe`], which answers
/// even when it does not know them.
pub fn parse_probe(line: &str) -> Result<ProbeMsg, String> {
    let wire: WireProbe =
        serde_json::from_str(line).map_err(|e| format!("the line is not a probe: {e}"))?;
    if wire.msg_type != "probe" {
        return Err(format!("the message type {:?} is not probe", wire.msg_type));
    }
    if !valid_id(&wire.id) {
        return Err("the probe id must be 1 to 200 graphic ASCII characters".into());
    }
    Ok(ProbeMsg {
        id: wire.id,
        kind: wire.kind,
        target: wire.target,
        port: wire.port,
        count: wire.count,
        size: wire.size,
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_BYTES && id.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

#[derive(Serialize)]
struct Hello<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    version: &'a str,
    arch: &'a str,
    hostname: &'a str,
}

#[derive(Serialize)]
struct Heartbeat {
    #[serde(rename = "type")]
    msg_type: &'static str,
    at: u64,
}

#[derive(Serialize)]
struct ResultLine<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    id: &'a str,
    ok: bool,
    out: &'a str,
    route: &'a str,
    arp: &'a str,
}

/// The first line of every connection: this guest's version, architecture and name.
pub fn hello_line() -> String {
    to_line(&Hello {
        msg_type: "hello",
        version: VERSION,
        arch: std::env::consts::ARCH,
        hostname: &hostname(),
    })
}

pub fn heartbeat_line(at: u64) -> String {
    to_line(&Heartbeat {
        msg_type: "heartbeat",
        at,
    })
}

/// The answer to one probe: the same id, whether it ran, and the text, route and ARP tables the probe collected.
pub fn result_line(id: &str, answer: &PathProbe) -> String {
    to_line(&ResultLine {
        msg_type: "result",
        id,
        ok: answer.ok,
        out: &answer.out,
        route: &answer.route,
        arp: &answer.arp,
    })
}

pub fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

/// This machine's name, for `hello`: `/proc/sys/kernel/hostname`, then `/etc/hostname`, then `$HOSTNAME`, else `unknown`.
pub fn hostname() -> String {
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Some(name) = read_trimmed(path) {
            let name = clean_name(&name);
            if !name.is_empty() {
                return name;
            }
        }
    }
    if let Some(name) = std::env::var_os("HOSTNAME") {
        let name = clean_name(&name.to_string_lossy());
        if !name.is_empty() {
            return name;
        }
    }
    "unknown".into()
}

fn read_trimmed(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

/// Printable, no spaces, capped: the name travels in JSON and is shown on the host's page.
fn clean_name(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(80)
        .collect()
}

fn to_line<T: Serialize>(value: &T) -> String {
    // Every field here is a string, a bool or an integer, so encoding cannot fail; the fallback is a shape the host
    // refuses rather than a silent empty line.
    let mut line =
        serde_json::to_string(value).unwrap_or_else(|_| "{\"type\":\"error\"}".to_string());
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn json(line: &str) -> Value {
        serde_json::from_str(line.trim_end()).unwrap()
    }

    #[test]
    fn hello_carries_the_version_the_arch_and_a_hostname() {
        let line = hello_line();
        assert!(line.ends_with('\n'));
        let value = json(&line);
        assert_eq!(value["type"], "hello");
        assert_eq!(value["version"], VERSION);
        assert_eq!(value["arch"], std::env::consts::ARCH);
        assert!(value["hostname"]
            .as_str()
            .is_some_and(|name| !name.is_empty() && !name.contains(char::is_whitespace)));
        assert!(line.starts_with("{\"type\":\"hello\",\"version\":"));
    }

    #[test]
    fn a_heartbeat_is_one_unix_second() {
        let line = heartbeat_line(1_700_000_000);
        assert_eq!(line, "{\"type\":\"heartbeat\",\"at\":1700000000}\n");
        let now = now_seconds();
        assert!(now > 1_600_000_000, "{now}");
    }

    #[test]
    fn a_result_keeps_the_id_and_the_three_texts() {
        let ran = PathProbe {
            ok: true,
            out: "3 packets transmitted".into(),
            route: "Iface Destination".into(),
            arp: "10.0.0.1 eth0".into(),
        };
        let line = result_line("probe-7", &ran);
        assert_eq!(
            line,
            "{\"type\":\"result\",\"id\":\"probe-7\",\"ok\":true,\"out\":\"3 packets transmitted\",\"route\":\"Iface Destination\",\"arp\":\"10.0.0.1 eth0\"}\n"
        );

        let failed = PathProbe {
            ok: false,
            out: "the target is not an IPv4 address".into(),
            route: String::new(),
            arp: String::new(),
        };
        let value = json(&result_line("p-9", &failed));
        assert_eq!(value["type"], "result");
        assert_eq!(value["id"], "p-9");
        assert_eq!(value["ok"], false);
        assert_eq!(value["out"], "the target is not an IPv4 address");
        assert_eq!(value["route"], "");
        assert_eq!(value["arp"], "");
    }

    #[test]
    fn the_documented_probe_line_is_understood_whole() {
        let probe = parse_probe(
            r#"{"type":"probe","id":"a-1","kind":"icmp","target":"10.0.0.1","port":443,"count":3,"size":64}"#,
        )
        .unwrap();
        assert_eq!(
            probe,
            ProbeMsg {
                id: "a-1".into(),
                kind: "icmp".into(),
                target: "10.0.0.1".into(),
                port: 443,
                count: 3,
                size: 64,
            }
        );

        let tcp =
            parse_probe(r#"{"type":"probe","id":"b","kind":"tcp","target":"10.0.0.2","port":22}"#)
                .unwrap();
        assert_eq!(
            (tcp.port, tcp.count, tcp.size),
            (22, DEFAULT_COUNT, DEFAULT_SIZE)
        );
    }

    #[test]
    fn a_line_that_is_not_a_probe_is_refused_with_a_reason() {
        for (line, needle) in [
            ("not json at all", "not a probe"),
            ("[1,2,3]", "not a probe"),
            (r#"{"type":"nope","id":"a"}"#, "is not probe"),
            (r#"{"id":"a","kind":"tcp"}"#, "not a probe"),
            (r#"{"type":"probe","id":""}"#, "id"),
            (r#"{"type":"probe","id":"two words"}"#, "id"),
            (r#"{"type":"probe"}"#, "not a probe"),
        ] {
            let why = parse_probe(line).unwrap_err();
            assert!(why.contains(needle), "{line}: {why}");
        }
        assert!(parse_probe(&format!(
            r#"{{"type":"probe","id":"{}"}}"#,
            "x".repeat(MAX_ID_BYTES + 1)
        ))
        .is_err());
    }

    #[test]
    fn an_unknown_kind_parses_and_is_left_to_the_probe() {
        let probe =
            parse_probe(r#"{"type":"probe","id":"c","kind":"shell","target":"/bin/sh"}"#).unwrap();
        assert_eq!(
            (probe.kind.as_str(), probe.target.as_str()),
            ("shell", "/bin/sh")
        );
        assert_eq!(
            (probe.port, probe.count, probe.size),
            (0, DEFAULT_COUNT, DEFAULT_SIZE)
        );
    }

    #[test]
    fn a_host_name_keeps_only_printable_characters() {
        assert_eq!(clean_name("pc1.lab\n"), "pc1.lab");
        assert_eq!(clean_name("\t(r\x1b"), "(r");
        assert_eq!(clean_name("abcdef"), "abcdef");
        assert_eq!(clean_name("a b"), "ab");
        assert_eq!(clean_name(""), "");
    }
}
