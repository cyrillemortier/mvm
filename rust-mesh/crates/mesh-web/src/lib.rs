//! Serveur HTTP intégré au démon rust-mesh (Contrats v5) :
//! - page de statut par nœud (`status`), servie sur l'IP mesh, réservée aux clients du mesh ;
//! - portail d'enrôlement de l'autorité (`portal`), derrière oauth2-proxy ;
//! - console d'administration réservée au réseau local (`console`, Contrats v17) ;
//! - partage de fichiers entre appareils (`files`, client `files_client`, Contrats v28), sur l'IP mesh seulement ;
//! - API d'invitation par le mesh (`mesh_api`, Contrats v7) et relais d'enrôlement (`relay`).

#![allow(clippy::result_large_err)] // Err = Response axum (taille imposée par la bibliothèque)

pub mod codes;
pub mod console;
pub mod federation;
pub mod files;
pub mod files_client;
pub mod identity;
pub mod k8s_join;
pub mod mesh_api;
pub mod migration;
pub mod oidc_login;
mod pages;
pub mod portal;
pub mod ratelimit;
pub mod relay;
pub mod relay_ws;
pub mod status;
#[cfg(test)]
mod keycloak_tests;
#[cfg(test)]
mod testutil;

pub use console::{console_router, serve_console};
pub use k8s_join::{K8sJoinState, k8s_join_router, serve_k8s_join};
pub use files::{FILES_PORT, FilesConfig, files_router, start_files};
pub use mesh_api::mesh_api_router;
pub use portal::{PortalConfig, PortalState, portal_router, public_router, run_portal, run_portal_with, serve_portal, serve_public};
pub use relay::{RelayConfig, relay_router, relay_router_with_ws, serve_relay, serve_relay_with_ws};
pub use status::{serve_status, start_status, status_router, status_router_with_api};
