//! Console tickets. Rails checks that the person may open a console, then signs a ticket: `<payload>.<mac>`, both base64url without
//! padding, the payload JSON and the mac HMAC-SHA256 of the encoded payload under the secret Rails and the hub share. A ticket names one
//! console, lasts 60 seconds and works once: the hub remembers the ids it has accepted until they expire.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// What a ticket says.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Ticket {
    pub host: u64,
    /// "serial", "shell" or "screen"
    pub kind: String,
    pub lab: String,
    pub node: String,
    /// who the ticket was made for (for the log; the check was Rails')
    pub user: u64,
    /// when it stops working, in seconds since 1970
    pub exp: u64,
    /// its number, used once
    pub jti: String,
}

/// What a signed port target says: which container port of which computer a web request is for. Rails signs one for each request after it has
/// checked the address belongs to a running playground; it lasts a minute and is not single-use (one browser request, one target).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct PortTarget {
    pub host: u64,
    pub lab: String,
    pub node: String,
    pub port: u16,
    pub exp: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Malformed,
    BadSignature,
    Expired,
    Used,
}

impl Refused {
    pub fn words(&self) -> &'static str {
        match self {
            Refused::Malformed | Refused::BadSignature => "This console link is not valid.",
            Refused::Expired => "This console link has expired. Open the console again.",
            Refused::Used => "This console link was already used. Open the console again.",
        }
    }
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let mut first = Sha256::new();
    first.update(&inner);
    first.update(message);
    let mut second = Sha256::new();
    second.update(&outer);
    second.update(first.finalize());
    second.finalize().into()
}

/// Makes a ticket (the hub only checks them; this is for tests and the same format Rails writes).
pub fn sign(secret: &str, payload: &serde_json::Value) -> String {
    let body = URL_SAFE_NO_PAD.encode(payload.to_string());
    let mac = URL_SAFE_NO_PAD.encode(hmac_sha256(secret.as_bytes(), body.as_bytes()));
    format!("{body}.{mac}")
}

/// Comparison that does not stop at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Checks a ticket's signature and lifetime.
pub fn check(secret: &str, token: &str, now: u64) -> Result<Ticket, Refused> {
    let (body, mac) = token.split_once('.').ok_or(Refused::Malformed)?;
    let given = URL_SAFE_NO_PAD
        .decode(mac)
        .map_err(|_| Refused::Malformed)?;
    let expected = hmac_sha256(secret.as_bytes(), body.as_bytes());
    if !same(&given, &expected) {
        return Err(Refused::BadSignature);
    }
    let payload = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| Refused::Malformed)?;
    let ticket: Ticket = serde_json::from_slice(&payload).map_err(|_| Refused::Malformed)?;
    if now >= ticket.exp {
        return Err(Refused::Expired);
    }
    Ok(ticket)
}

/// Checks a port target's signature and lifetime (the same format and secret as a console ticket).
pub fn check_target(secret: &str, token: &str, now: u64) -> Result<PortTarget, Refused> {
    let (body, mac) = token.split_once('.').ok_or(Refused::Malformed)?;
    let given = URL_SAFE_NO_PAD
        .decode(mac)
        .map_err(|_| Refused::Malformed)?;
    if !same(&given, &hmac_sha256(secret.as_bytes(), body.as_bytes())) {
        return Err(Refused::BadSignature);
    }
    let payload = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| Refused::Malformed)?;
    let target: PortTarget = serde_json::from_slice(&payload).map_err(|_| Refused::Malformed)?;
    if now >= target.exp {
        return Err(Refused::Expired);
    }
    Ok(target)
}

/// The ids of tickets already used, kept until they would have expired anyway.
#[derive(Default)]
pub struct Used(HashMap<String, u64>);

impl Used {
    /// Records `ticket` as used; Err when it already was.
    pub fn take(&mut self, ticket: &Ticket, now: u64) -> Result<(), Refused> {
        self.0.retain(|_, exp| *exp > now);
        if self.0.insert(ticket.jti.clone(), ticket.exp).is_some() {
            return Err(Refused::Used);
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "a-shared-secret-of-some-length";

    fn payload(exp: u64, jti: &str) -> serde_json::Value {
        json!({"host": 2, "kind": "serial", "lab": "lab1", "node": "r1", "user": 1, "exp": exp, "jti": jti})
    }

    #[test]
    fn hmac_matches_the_rfc_4231_vectors() {
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hex(hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // a key longer than the block is hashed first (test case 6)
        assert_eq!(
            hex(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn a_good_ticket_is_read() {
        let token = sign(SECRET, &payload(2000, "t1"));
        let ticket = check(SECRET, &token, 1000).unwrap();
        assert_eq!(
            (ticket.host, ticket.kind.as_str(), ticket.lab.as_str()),
            (2, "serial", "lab1")
        );
        assert_eq!(ticket.node, "r1");
    }

    #[test]
    fn another_secret_a_changed_payload_or_junk_is_refused() {
        let token = sign(SECRET, &payload(2000, "t1"));
        assert_eq!(
            check("another-secret-entirely", &token, 1000),
            Err(Refused::BadSignature)
        );
        let (body, mac) = token.split_once('.').unwrap();
        let other = URL_SAFE_NO_PAD.encode(payload(2000, "t2").to_string());
        assert_eq!(
            check(SECRET, &format!("{other}.{mac}"), 1000),
            Err(Refused::BadSignature)
        );
        assert_eq!(check(SECRET, body, 1000), Err(Refused::Malformed));
        assert_eq!(check(SECRET, "a.b", 1000), Err(Refused::Malformed));
        assert_eq!(check(SECRET, "", 1000), Err(Refused::Malformed));
        // signed correctly but not a ticket
        assert_eq!(
            check(SECRET, &sign(SECRET, &json!({"x": 1})), 1000),
            Err(Refused::Malformed)
        );
    }

    #[test]
    fn a_port_target_is_checked_like_a_ticket() {
        let body = json!({"host": 2, "lab": "pg1", "node": "c1", "port": 8080, "exp": 2000});
        let token = sign(SECRET, &body);
        let target = check_target(SECRET, &token, 1000).unwrap();
        assert_eq!(
            (target.host, target.lab.as_str(), target.port),
            (2, "pg1", 8080)
        );
        assert_eq!(check_target(SECRET, &token, 2000), Err(Refused::Expired));
        assert_eq!(
            check_target("another-secret-entirely", &token, 1000),
            Err(Refused::BadSignature)
        );
        assert_eq!(check_target(SECRET, "junk", 1000), Err(Refused::Malformed));
        // a console ticket is not a port target, though it is signed with the same secret
        let ticket = sign(SECRET, &payload(2000, "t1"));
        assert_eq!(check_target(SECRET, &ticket, 1000), Err(Refused::Malformed));
        // and a port target is not a console ticket
        assert!(check(SECRET, &token, 1000).is_err());
        let out_of_range = sign(
            SECRET,
            &json!({"host": 2, "lab": "pg1", "node": "c1", "port": 70000, "exp": 2000}),
        );
        assert_eq!(
            check_target(SECRET, &out_of_range, 1000),
            Err(Refused::Malformed)
        );
    }

    #[test]
    fn an_expired_ticket_is_refused() {
        let token = sign(SECRET, &payload(2000, "t1"));
        assert!(check(SECRET, &token, 1999).is_ok());
        assert_eq!(check(SECRET, &token, 2000), Err(Refused::Expired));
        assert_eq!(check(SECRET, &token, 9000), Err(Refused::Expired));
    }

    #[test]
    fn a_ticket_works_once() {
        let mut used = Used::default();
        let ticket = check(SECRET, &sign(SECRET, &payload(2000, "t1")), 1000).unwrap();
        assert_eq!(used.take(&ticket, 1000), Ok(()));
        assert_eq!(used.take(&ticket, 1001), Err(Refused::Used));
        let second = check(SECRET, &sign(SECRET, &payload(2000, "t2")), 1000).unwrap();
        assert_eq!(used.take(&second, 1001), Ok(()));
        // after expiry the memory is dropped
        let later = check(SECRET, &sign(SECRET, &payload(5000, "t3")), 3000).unwrap();
        assert_eq!(used.take(&later, 3000), Ok(()));
        assert_eq!(used.len(), 1);
    }
}
