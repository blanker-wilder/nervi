//! `nervi-hub` service. Settings come from the environment (a systemd unit can load them from an environment file):
//!
//!   NERVI_SECRET       shared with Rails (required, at least 16 characters)
//!   NERVI_HUB_LISTEN   where agents connect, default 127.0.0.1:7421 (nginx forwards /nervi/ws here)
//!   NERVI_HUB_PORTS    where nginx sends web requests for published ports (a Playground's), default 127.0.0.1:7422; loopback only
//!   NERVI_HUB_SOCKET   Rails' way in, a unix socket path (default tmp/sockets/nervi-hub.sock)
//!   NERVI_RAILS_URL    unix:/path/to/puma.sock or http://host:port (default: unix:$PUMA_SOCKET when that is set, else http://127.0.0.1:3000)
//!   NERVI_RAILS_HOST   the Host header Rails expects (default: the first host of APP_HOST)

use nervi_hub::hub::{ws_router, Hub};
use nervi_hub::rails::Rails;
use nervi_hub::{api, VERSION};
use std::os::unix::fs::PermissionsExt;
use std::process::ExitCode;
use std::time::Duration;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("nervi-hub {VERSION}");
        return ExitCode::SUCCESS;
    }
    match serve().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nervi-hub: {e}");
            ExitCode::from(1)
        }
    }
}

async fn serve() -> Result<(), String> {
    let secret = env_or("NERVI_SECRET", "");
    if secret.len() < 16 {
        return Err("NERVI_SECRET must be set, at least 16 characters, the same as Rails".into());
    }
    let setting = |name: &str| std::env::var(name).ok();
    let (rails_url, rails_host) = nervi_hub::rails::defaults(
        setting("NERVI_RAILS_URL").as_deref(),
        setting("PUMA_SOCKET").as_deref(),
        setting("NERVI_RAILS_HOST").as_deref(),
        setting("APP_HOST").as_deref(),
    );
    let rails = Rails::parse(&rails_url, rails_host.as_deref(), &secret)?;
    let hub = Hub::new(rails, secret);

    let listen = env_or("NERVI_HUB_LISTEN", "127.0.0.1:7421");
    let agents = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    // TCP_NODELAY: small packets (keystrokes, terminal output) are sent at once, not held back waiting for an acknowledgement
    let agents = axum::serve::ListenerExt::tap_io(agents, |tcp| {
        let _ = tcp.set_nodelay(true);
    });
    let ports_listen = env_or("NERVI_HUB_PORTS", "127.0.0.1:7422");
    let ports = tokio::net::TcpListener::bind(&ports_listen)
        .await
        .map_err(|e| format!("cannot listen on {ports_listen}: {e}"))?;
    let socket_path = env_or("NERVI_HUB_SOCKET", "tmp/sockets/nervi-hub.sock");
    let _ = std::fs::remove_file(&socket_path); // left behind by a hub that did not exit cleanly
    let socket = tokio::net::UnixListener::bind(&socket_path)
        .map_err(|e| format!("cannot create {socket_path}: {e}"))?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| e.to_string())?;
    eprintln!("nervi-hub {VERSION}: agents on {listen}, published ports on {ports_listen}, Rails API on {socket_path}");

    // Rails may still be starting; keep asking until it hears that this hub is up (and marks the hosts offline).
    let announcer = std::sync::Arc::clone(&hub);
    tokio::spawn(async move {
        let mut pause = Duration::from_secs(1);
        while let Err(e) = announcer.announce_start().await {
            eprintln!(
                "nervi-hub: could not tell Rails it started ({e}); trying again in {pause:?}"
            );
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(30));
        }
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    let agent_server = axum::serve(agents, ws_router(std::sync::Arc::clone(&hub)));
    let ports_server = nervi_hub::ports::serve(ports, std::sync::Arc::clone(&hub));
    let api_server = axum::serve(socket, api::router(hub));
    tokio::select! {
        r = agent_server => r.map_err(|e| e.to_string()),
        r = api_server => r.map_err(|e| e.to_string()),
        r = ports_server => r.map_err(|e| e.to_string()),
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = term.recv() => Ok(()),
    }
}
