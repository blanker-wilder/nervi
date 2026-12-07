//! What travels inside `Rpc` and `Event` frames on the control channel: JSON-RPC style requests and responses, the connection
//! handshake, and the events an agent pushes. Rails mirrors these JSON shapes.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Prefix of the bytes an agent signs to prove it holds its private key; keeps a signature from being reused for anything else.
const AUTH_DOMAIN: &[u8] = b"nervi-agent-auth-v1\n";

/// The bytes the agent signs for a hub's nonce.
pub fn auth_message(nonce: &[u8]) -> Vec<u8> {
    [AUTH_DOMAIN, nonce].concat()
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

/// A request, either way. `id` ties the response to it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

/// The answer to a [`Request`]: a `result`, or an `error`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: u64, code: i32, message: impl Into<String>) -> Self {
        Self {
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// The method the hub opens with; its params are [`Hello`].
pub const METHOD_HELLO: &str = "hello";
/// Asks the agent to check its software; the result is a list of [`DoctorCheck`].
pub const METHOD_DOCTOR: &str = "doctor";
/// Asks the agent to answer, to measure the round trip.
pub const METHOD_PING: &str = "ping";

/// The reasons the hub gives an agent whose host was revoked: the owner chose to keep or to delete the computer's Nervi data
/// (so the same labs can be moved to another host, or not). The agent acts on the exact text.
pub const REVOKED_KEEP_DATA: &str = "revoked by the owner (data kept)";
pub const REVOKED_DELETE_DATA: &str = "revoked by the owner (data deleted)";

/// The reason for a revoked host, given the owner's choice.
pub fn revoked_reason(delete_data: bool) -> &'static str {
    if delete_data {
        REVOKED_DELETE_DATA
    } else {
        REVOKED_KEEP_DATA
    }
}

/// Code for a method the agent does not define.
pub const ERR_UNKNOWN_METHOD: i32 = -32601;
/// Code for a request the agent understood but could not carry out (a missing file, a name that is not allowed, a failed check).
pub const ERR_BAD_REQUEST: i32 = -32000;

/// The hub's challenge. The nonce is base64 of 32 random bytes, new on every connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hello {
    pub nonce: String,
    pub hub_version: String,
}

/// What the agent says about itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub version: String,
    pub arch: String,
    pub hostname: String,
    /// What this agent can do beyond the base protocol (see the `FEATURE_*` names). An older agent sends none.
    #[serde(default)]
    pub features: Vec<String>,
}

/// The agent opens a socket of its own to the hub for each console it is asked to open with a `stream` token (see `hub.rs`), so the
/// consoles do not share one TCP connection with each other and with the control traffic.
pub const FEATURE_STREAM_SOCKETS: &str = "stream-sockets";

/// The agent's answer to [`Hello`]: either "I am host N" or "enrol me with this code". Either way `signature` is the agent's signature
/// of [`auth_message`] over the nonce (base64), made with the key whose public half is registered (or being registered).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Credentials {
    Auth {
        host_id: u64,
        signature: String,
        info: AgentInfo,
    },
    Enroll {
        code: String,
        public_key: String,
        signature: String,
        info: AgentInfo,
    },
}

/// Event names (the `event` field of an [`Event`]).
pub const EVENT_READY: &str = "ready";
pub const EVENT_HEARTBEAT: &str = "heartbeat";
pub const EVENT_DOCTOR: &str = "doctor";
/// What the machine is, sent once when the agent connects.
pub const EVENT_FACTS: &str = "facts";
/// One reading of what the machine is doing, sent every 15 seconds.
pub const EVENT_TELEMETRY: &str = "telemetry";
/// The virtual machines and containers on the computer, sent every 15 seconds.
pub const EVENT_WORKLOADS: &str = "workloads";
/// A device's power state changed: the agent emits this after a successful `vm_power` or `ct_power`.
pub const EVENT_DEVICE_STATE: &str = "device_state";

/// A one-way message: hub to agent (`ready`), agent to hub (`heartbeat`, `doctor`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub event: String,
    #[serde(default)]
    pub data: Value,
}

/// The hub tells the agent it is in; `host_id` is how a newly enrolled agent learns its number.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ready {
    pub host_id: u64,
}

/// What the machine is. All of it is read from `/proc`, `/sys` and `/etc/os-release`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Facts {
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub cpu_model: String,
    pub cpu_cores: u32,
    pub mem_total: u64,
    /// size of the filesystem that holds `/var/lib/nervi` (the labs and images), else of `/`
    pub disk_total: u64,
    pub hostname: String,
    pub uptime_secs: u64,
}

/// One reading, every 15 seconds. Rates are per second since the previous reading; the network figures add up the physical interfaces
/// (the uplinks), so bridges and virtual cables never count twice.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sample {
    /// busy share of all CPUs, 0 to 100
    pub cpu_pct: f64,
    pub mem_used: u64,
    pub mem_total: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub uptime_secs: u64,
}

/// One virtual machine or container on the computer, whoever made it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Workload {
    pub name: String,
    /// `vm` or `container`
    pub kind: String,
    /// `running`, `paused`, `stopped` or `other`
    pub state: String,
    /// like `top`: 100 is one full CPU core busy; none while the machine is not running or before a second reading
    pub cpu_pct: Option<f64>,
    /// memory the machine is using now, in bytes
    pub mem_bytes: Option<u64>,
    /// bytes received and sent since the machine started
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    /// addresses, with the prefix length (`10.0.0.5/24`) when it is known
    pub addresses: Vec<String>,
    /// the same, by the lab port ("0" is the first) they are on, for a machine of a lab whose ports could be told apart
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_addresses: Option<std::collections::BTreeMap<String, Vec<String>>>,
    /// every interface was read: a port that is not in `port_addresses` has no address (otherwise it is only not known)
    pub ports_complete: bool,
    /// Unix epoch seconds when the device was started; None for stopped devices or when not known
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
}

/// Everything on the computer that libvirt and LXC know about. `notes` say, in a few words, what could not be read (a tool that is not
/// installed, a command that failed), so an empty list is not mistaken for "nothing there".
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Workloads {
    pub machines: Vec<Workload>,
    pub notes: Vec<String>,
}

/// One software requirement and whether this host has it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    /// A required piece is needed for every lab; an optional one only limits what can run (no `/dev/kvm`: containers only).
    pub required: bool,
    /// The Debian/Ubuntu/Raspberry Pi OS package that provides it.
    pub package: String,
    pub note: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn credentials_use_a_kind_tag() {
        let info = AgentInfo {
            version: "0.1.0".into(),
            arch: "x86_64".into(),
            hostname: "pc".into(),
            features: vec![FEATURE_STREAM_SOCKETS.into()],
        };
        let auth = Credentials::Auth {
            host_id: 7,
            signature: "sig".into(),
            info: info.clone(),
        };
        let value = serde_json::to_value(&auth).unwrap();
        assert_eq!(value["kind"], "auth");
        assert_eq!(value["host_id"], 7);
        let back: Credentials = serde_json::from_value(value).unwrap();
        assert_eq!(back, auth);

        let enroll = json!({"kind": "enroll", "code": "ABCD", "public_key": "k", "signature": "s", "info": {"version": "1", "arch": "x86_64", "hostname": "h"}});
        assert!(matches!(
            serde_json::from_value::<Credentials>(enroll).unwrap(),
            Credentials::Enroll { .. }
        ));
    }

    #[test]
    fn unknown_credential_kinds_are_refused() {
        assert!(
            serde_json::from_value::<Credentials>(json!({"kind": "run", "cmd": "id"})).is_err()
        );
    }

    #[test]
    fn responses_carry_a_result_or_an_error_never_both() {
        let ok = serde_json::to_value(Response::ok(1, json!({"a": 1}))).unwrap();
        assert_eq!(ok, json!({"id": 1, "result": {"a": 1}}));
        let err = serde_json::to_value(Response::err(2, ERR_UNKNOWN_METHOD, "no")).unwrap();
        assert_eq!(
            err,
            json!({"id": 2, "error": {"code": -32601, "message": "no"}})
        );
    }

    #[test]
    fn a_request_without_params_still_parses() {
        let request: Request = serde_json::from_str(r#"{"id":3,"method":"ping"}"#).unwrap();
        assert_eq!(request.params, Value::Null);
    }

    #[test]
    fn the_signed_message_is_domain_separated() {
        assert!(auth_message(b"nonce").starts_with(b"nervi-agent-auth-v1\n"));
        assert!(auth_message(b"nonce").ends_with(b"nonce"));
    }

    #[test]
    fn facts_and_samples_round_trip_and_tolerate_missing_fields() {
        let sample = Sample {
            cpu_pct: 12.5,
            mem_used: 1,
            mem_total: 2,
            load1: 0.5,
            ..Sample::default()
        };
        let back: Sample = serde_json::from_value(serde_json::to_value(&sample).unwrap()).unwrap();
        assert_eq!(back, sample);
        let partial: Facts = serde_json::from_str(r#"{"os":"Debian","cpu_cores":4}"#).unwrap();
        assert_eq!(
            (partial.os.as_str(), partial.cpu_cores, partial.mem_total),
            ("Debian", 4, 0)
        );
    }

    #[test]
    fn revoke_reasons_say_what_happens_to_the_data() {
        assert!(revoked_reason(true).contains("deleted"));
        assert!(revoked_reason(false).contains("kept"));
        assert_ne!(revoked_reason(true), revoked_reason(false));
    }

    #[test]
    fn base64_round_trips() {
        assert_eq!(b64_decode(&b64_encode(&[0, 255, 7])), Some(vec![0, 255, 7]));
        assert_eq!(b64_decode("not base64!"), None);
    }
}
