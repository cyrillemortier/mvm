//! Binaire `mesh-tower` : Tour de Contrôle des licences `rust-mesh` & Hub « Blind Discover » / Pod éphémère.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use mesh_core::discover::{DEFAULT_DISCOVER_BASE_URL, DEFAULT_DISCOVER_TTL_SECS};
use mesh_core::{Key32, MeshId};
use mesh_tower::discover_hub::{DiscoverHub, run_stun_responder};
use mesh_tower::modules_cache::{DEFAULT_CACHE_MEM_BYTES, ModulesCache};
use mesh_tower::store::TowerStore;
use mesh_tower::{TowerState, admin_router, public_router};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{info, warn};

fn env_str(k: &str) -> Option<String> {
    std::env::var(k).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn parse_hex_array<const N: usize>(raw: &str, name: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(raw.trim()).with_context(|| format!("{name} : hexadécimal invalide"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{name} doit contenir exactement {N} octets"))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let public_addr: SocketAddr = env_str("TOWER_PUBLIC_ADDR")
        .unwrap_or_else(|| "0.0.0.0:8080".into())
        .parse()
        .context("TOWER_PUBLIC_ADDR invalide")?;
    let discover_base_url = env_str("TOWER_DISCOVER_BASE_URL")
        .or_else(|| env_str("TOWER_PUBLIC_URL"))
        .unwrap_or_else(|| DEFAULT_DISCOVER_BASE_URL.to_string());

    if let (Some(mesh_hex), Some(ak_hex)) = (
        env_str("TOWER_EPHEMERAL_ONLY_MESH_ID"),
        env_str("TOWER_EPHEMERAL_AUTHORITY_KEY"),
    ) {
        let mesh_id = MeshId(parse_hex_array::<16>(&mesh_hex, "TOWER_EPHEMERAL_ONLY_MESH_ID")?);
        let authority_key =
            Key32(parse_hex_array::<32>(&ak_hex, "TOWER_EPHEMERAL_AUTHORITY_KEY")?);
        let ttl_secs = env_str("TOWER_EPHEMERAL_TTL_SECS")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_DISCOVER_TTL_SECS)
            .clamp(1, 3600);
        let max_kbps = env_str("TOWER_EPHEMERAL_MAX_KBPS").and_then(|s| s.parse::<u32>().ok());

        let store = Arc::new(TowerStore::ephemeral()?);
        let modules_cache = Arc::new(ModulesCache::ephemeral(DEFAULT_CACHE_MEM_BYTES));
        let discover =
            DiscoverHub::new_ephemeral(discover_base_url, mesh_id, authority_key, ttl_secs, max_kbps);
        let state = TowerState::with_discover(store, modules_cache, discover, None, None, None);

        match UdpSocket::bind("0.0.0.0:3478").await {
            Ok(sock) => {
                info!("répondeur STUN UDP à l'écoute sur 0.0.0.0:3478");
                tokio::spawn(run_stun_responder(sock));
            }
            Err(e) => {
                warn!(error = %e, "impossible de lier le répondeur STUN UDP 0.0.0.0:3478");
            }
        }

        let pub_listener = TcpListener::bind(public_addr)
            .await
            .with_context(|| format!("bind public {public_addr}"))?;
        info!(
            %public_addr,
            mesh_id = %mesh_id,
            ttl_secs,
            "mesh-tower démarré en mode Pod K8s Éphémère (scale-to-zero)"
        );

        let mesh_for_exit = mesh_id.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(ttl_secs)).await;
            info!(mesh_id = %mesh_for_exit, ttl_secs, "TTL épuisé : arrêt propre (scale-to-zero)");
            std::process::exit(0);
        });

        let pub_svc = public_router(state).into_make_service_with_connect_info::<SocketAddr>();
        axum::serve(pub_listener, pub_svc).await.context("serveur éphémère")?;
        return Ok(());
    }

    let data_dir = PathBuf::from(env_str("TOWER_DATA_DIR").unwrap_or_else(|| "/data".into()));
    let admin_addr: SocketAddr = env_str("TOWER_ADMIN_ADDR")
        .unwrap_or_else(|| "0.0.0.0:8081".into())
        .parse()
        .context("TOWER_ADMIN_ADDR invalide")?;

    let store = Arc::new(TowerStore::open(data_dir)?);
    info!(pubkey = %store.pubkey_hex(), "Tour de Contrôle initialisée");

    let cache_dir = store.data_dir().join("modules-cache");
    let modules_cache = Arc::new(
        ModulesCache::open(cache_dir, DEFAULT_CACHE_MEM_BYTES)
            .context("initialisation du cache d'artefacts modules")?,
    );
    let discover = DiscoverHub::new(discover_base_url);
    let state = TowerState::with_discover(
        store,
        modules_cache,
        discover,
        env_str("TOWER_WEBHOOK_SECRET"),
        env_str("TOWER_NTFY_URL"),
        env_str("TOWER_STRIPE_CHECKOUT_URL"),
    );

    let pub_listener = TcpListener::bind(public_addr)
        .await
        .with_context(|| format!("bind public {public_addr}"))?;
    let adm_listener = TcpListener::bind(admin_addr)
        .await
        .with_context(|| format!("bind admin {admin_addr}"))?;

    info!(%public_addr, %admin_addr, "mesh-tower en écoute");

    let pub_svc = public_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let adm_svc = admin_router(state);

    tokio::try_join!(
        async { axum::serve(pub_listener, pub_svc).await.context("serveur public") },
        async { axum::serve(adm_listener, adm_svc).await.context("serveur admin") },
    )?;
    Ok(())
}
