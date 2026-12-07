//! `nervi-hub`: runs on the web server. Agents dial in to it over WebSocket; Rails talks to it on a local unix socket. It keeps no
//! database: it asks Rails to vouch for an agent, and tells Rails what happens to it.

pub mod api;
pub mod hub;
pub mod ports;
pub mod rails;
pub mod ticket;

/// The hub's version, sent to agents.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
