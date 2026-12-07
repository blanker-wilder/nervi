//! `nervi-guest`: a peripheral on the virtual machine that runs one host-named probe at a time.

pub mod channel;
pub mod probe;
pub mod protocol;
pub mod signals;
pub mod time;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
