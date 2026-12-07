//! `nervi-relay`. Settings come from the environment (the systemd unit loads them):
//!
//!   NERVI_RELAY_SECRET   shared with the site (required, at least 16 characters): signs the computers' passes and the learners' tickets
//!   NERVI_RELAY_LISTEN   where to listen, default 127.0.0.1:7431 (a TLS front such as Caddy or nginx forwards `/relay/` here)
//!   NERVI_RELAY_MAX      the most consoles at once, default 200

use nervi_relay::{router, Relay, VERSION};
use std::process::ExitCode;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("nervi-relay {VERSION}");
        return ExitCode::SUCCESS;
    }
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nervi-relay: {e}");
            ExitCode::from(1)
        }
    }
}

async fn serve() -> Result<(), String> {
    let secret = env_or("NERVI_RELAY_SECRET", "");
    if secret.len() < 16 {
        return Err(
            "NERVI_RELAY_SECRET must be set, at least 16 characters, the same as the site's".into(),
        );
    }
    let max: usize = env_or("NERVI_RELAY_MAX", "200")
        .parse()
        .map_err(|_| "NERVI_RELAY_MAX must be a number".to_string())?;
    let listen = env_or("NERVI_RELAY_LISTEN", "127.0.0.1:7431");
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    // TCP_NODELAY: keystrokes and screen updates go out at once
    let listener = axum::serve::ListenerExt::tap_io(listener, |tcp| {
        let _ = tcp.set_nodelay(true);
    });
    eprintln!("nervi-relay {VERSION}: listening on {listen}, up to {max} consoles");
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    tokio::select! {
        r = axum::serve(listener, router(Relay::new(secret, max))) => r.map_err(|e| e.to_string()),
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = term.recv() => Ok(()),
    }
}
