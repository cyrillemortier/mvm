//! Binaire sidecar `mesh-admin-gui` — Interface d'administration multi-plateforme (Windows, Linux, macOS, Android).

use std::net::SocketAddr;

use anyhow::{Result, bail};
use clap::Parser;
use mesh_admin_gui::{
    AdminGuiConfig, DiscoveryInfo, bind_server, generate_session_token, open_gui_window,
    parse_and_validate_scopes, write_discovery,
};
use mesh_core::now_secs;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "mesh-admin-gui",
    version,
    about = "Sidecar GUI d'administration MVM (Mortier VPN Mesh) — pilote les machines et politiques du réseau"
)]
struct Args {
    /// Adresse d'écoute locale (strictement loopback 127.0.0.1 par défaut ; port 0 = aléatoire).
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,

    /// Socket IPC du démon (`RUSTMESH_IPC_SOCKET` ou défaut système).
    #[arg(long, env = "RUSTMESH_IPC_SOCKET")]
    socket: Option<String>,

    /// Ouvre automatiquement la fenêtre d'administration au démarrage.
    #[arg(long, default_value_t = false)]
    open: bool,

    /// Mode embarqué WebView (ex. Android `AdminActivity`) : autorise `X-Frame-Options: SAMEORIGIN`.
    #[arg(long, default_value_t = false)]
    embed: bool,

    /// Jeton de session imposé (sinon généré aléatoirement sur 256 bits).
    #[arg(long, env = "RUSTMESH_ADMIN_GUI_TOKEN")]
    token: Option<String>,

    /// Autorise une écoute hors loopback (déconseillé, réservé au débogage).
    #[arg(long, default_value_t = false)]
    allow_lan: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let args = Args::parse();
    if !args.allow_lan && !args.listen.ip().is_loopback() {
        bail!(
            "refus de sécurité : écoute hors loopback ({}) interdite sans --allow-lan",
            args.listen
        );
    }

    let scopes = parse_and_validate_scopes(std::env::var("RUSTMESH_IPC_SCOPES").ok().as_deref())?;
    let ipc_endpoint = args.socket.unwrap_or_else(mesh_ipc::default_endpoint);
    let token = match args.token.filter(|t| t.len() >= 16) {
        Some(t) => t,
        None => generate_session_token()?,
    };

    let cfg = AdminGuiConfig {
        listen: args.listen,
        ipc_endpoint,
        scopes,
        token: token.clone(),
        embed: args.embed,
    };

    let (addr, app, listener) = bind_server(cfg).await?;
    let url = format!("http://{addr}/#token={token}");

    let discovery_path = write_discovery(&DiscoveryInfo {
        url: url.clone(),
        listen: addr.to_string(),
        pid: std::process::id(),
        started_at: now_secs(),
    });

    // Imprime l'URL sur stdout pour intégration CLI / WebView / scripts.
    println!("MVM Admin GUI prêt : {url}");
    info!(%addr, "interface d'administration disponible sur loopback");

    if args.open
        && let Err(e) = open_gui_window(&url)
    {
        warn!(error = %e, "ouverture automatique de la fenêtre impossible ; ouvrez manuellement : {url}");
    }

    let server = axum::serve(listener, app).with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    let res = server.await;

    if let Some(p) = discovery_path {
        let _ = std::fs::remove_file(p);
    }
    res?;
    Ok(())
}
