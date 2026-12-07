//! Direct console tickets: what a browser shows an agent to open one console without going through the hub.
//!
//! Rails checks access (owner, shared-with, admin) and signs `v1.<payload>.<signature>`: the payload JSON in base64url, the signature Ed25519
//! over `nervi-direct-v1.` + the encoded payload, both without padding. The agent holds only the public keys (in a list the site signs with
//! its release key, `direct_setup`), so a computer's owner can read a ticket but never make one, for their own computer or anyone else's.
//! The agent checks everything here with no call back to the hub: the key, the signature, that the ticket is for this computer, its lifetime
//! and that it was not used before.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::collections::HashMap;

/// Signed bytes start with this, so a signature made for anything else under the same key is never a ticket.
const CONTEXT: &[u8] = b"nervi-direct-v1.";
/// How far this computer's clock may be from the site's (the hub's hello says the site's time; see `Clock`).
pub const LEEWAY: u64 = 5;
/// The longest a ticket may live, whatever it says: Rails issues 30 s.
pub const MAX_LIFE: u64 = 60;
/// A ticket longer than this is refused before anything is decoded.
const MAX_LEN: usize = 2048;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// a VM's serial console
    Serial,
    /// a VM's VNC screen
    Screen,
    /// a container's shell
    Shell,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Serial => "serial",
            Kind::Screen => "screen",
            Kind::Shell => "shell",
        }
    }
}

/// What a ticket says.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    /// the key that signed it
    pub kid: String,
    /// the computer it is for (the agent's host id): a ticket for another computer is refused
    pub aud: u64,
    /// the person it was made for (for the log; the access check was Rails')
    pub sub: u64,
    pub lab: String,
    pub node: String,
    pub kind: Kind,
    /// the page that may use it (`https://lab.example.org`); the WebSocket's Origin must be the same
    pub origin: String,
    pub iat: u64,
    pub exp: u64,
    /// its number, used once
    pub jti: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Malformed,
    UnknownKey,
    BadSignature,
    WrongComputer,
    WrongOrigin,
    Expired,
    NotYet,
    TooLong,
    Used,
}

impl Refused {
    pub fn words(&self) -> &'static str {
        match self {
            Refused::Malformed | Refused::BadSignature | Refused::UnknownKey | Refused::TooLong => {
                "This console link is not valid."
            }
            Refused::WrongComputer => "This console link is for another computer.",
            Refused::WrongOrigin => "This console link was opened from another site.",
            Refused::Expired | Refused::NotYet => {
                "This console link has expired. Open the console again."
            }
            Refused::Used => "This console link was already used. Open the console again.",
        }
    }
}

/// The site's public keys by id. The hub sends the list at every connect; two keys are listed while one is being replaced.
#[derive(Default, Clone)]
pub struct Keyring(HashMap<String, VerifyingKey>);

impl Keyring {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn insert(&mut self, kid: &str, key: VerifyingKey) {
        self.0.insert(kid.to_string(), key);
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Checks a ticket's key, signature and contents. `now` is the site's time as this computer knows it (`Clock::now`).
pub fn check(
    keys: &Keyring,
    host: u64,
    origin: Option<&str>,
    token: &str,
    now: u64,
) -> Result<Ticket, Refused> {
    if token.len() > MAX_LEN {
        return Err(Refused::Malformed);
    }
    let rest = token.strip_prefix("v1.").ok_or(Refused::Malformed)?;
    let (body, sig) = rest.split_once('.').ok_or(Refused::Malformed)?;
    let sig: [u8; 64] = URL_SAFE_NO_PAD
        .decode(sig)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or(Refused::Malformed)?;
    let payload = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| Refused::Malformed)?;
    // the key id is read before the signature is checked only to pick the key; nothing else of the payload is trusted until then
    #[derive(Deserialize)]
    struct Kid {
        kid: String,
    }
    let Kid { kid } = serde_json::from_slice(&payload).map_err(|_| Refused::Malformed)?;
    let key = keys.0.get(&kid).ok_or(Refused::UnknownKey)?;
    let mut signed = Vec::with_capacity(CONTEXT.len() + body.len());
    signed.extend_from_slice(CONTEXT);
    signed.extend_from_slice(body.as_bytes());
    key.verify_strict(&signed, &Signature::from_bytes(&sig))
        .map_err(|_| Refused::BadSignature)?;

    let ticket: Ticket = serde_json::from_slice(&payload).map_err(|_| Refused::Malformed)?;
    if !valid_id(&ticket.lab)
        || !valid_id(&ticket.node)
        || ticket.jti.is_empty()
        || ticket.jti.len() > 64
    {
        return Err(Refused::Malformed);
    }
    if ticket.aud != host {
        return Err(Refused::WrongComputer);
    }
    if origin != Some(ticket.origin.as_str()) {
        return Err(Refused::WrongOrigin);
    }
    if ticket.exp <= ticket.iat || ticket.exp - ticket.iat > MAX_LIFE {
        return Err(Refused::TooLong);
    }
    if ticket.iat > now + LEEWAY {
        return Err(Refused::NotYet);
    }
    if now >= ticket.exp + LEEWAY {
        return Err(Refused::Expired);
    }
    Ok(ticket)
}

/// The ticket numbers accepted and not yet expired: a ticket opens one console once. Kept in memory; after a restart the agent refuses
/// tickets issued before it started (`since`), so a restart cannot make a used ticket good again.
pub struct Used {
    seen: HashMap<String, u64>,
    since: u64,
}

impl Used {
    pub fn new(started: u64) -> Self {
        Used {
            seen: HashMap::new(),
            since: started,
        }
    }

    pub fn take(&mut self, ticket: &Ticket, now: u64) -> Result<(), Refused> {
        self.seen.retain(|_, exp| *exp + LEEWAY > now);
        if ticket.iat + LEEWAY < self.since {
            return Err(Refused::Used);
        }
        if self.seen.contains_key(&ticket.jti) {
            return Err(Refused::Used);
        }
        self.seen.insert(ticket.jti.clone(), ticket.exp);
        Ok(())
    }
}

/// The site's time as this computer knows it: the hub's hello carries the site's clock, and the difference is kept, so a computer whose
/// clock is minutes off (a Pi without a real-time clock) still accepts a 30-second ticket.
#[derive(Clone, Copy, Default)]
pub struct Clock {
    offset: i64,
}

impl Clock {
    pub fn from_hello(site_now: u64, local_now: u64) -> Self {
        Clock {
            offset: site_now as i64 - local_now as i64,
        }
    }

    pub fn now(&self, local_now: u64) -> u64 {
        (local_now as i64 + self.offset).max(0) as u64
    }
}
