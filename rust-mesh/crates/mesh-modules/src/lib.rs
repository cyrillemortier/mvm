//! Architecture **Core léger + Sidecars officiels** pour `rust-mesh` :
//! - [`store`] : stockage local atomique (`0755` sur Unix), vérifié SHA-256 et partageable par chunks ;
//! - [`distribution`] : distribution **P2P Mesh-First** (1 seul téléchargement PQ ML-KEM-768 depuis
//!   `mesh-tower` par site, les autres pairs récupèrent sur le réseau local/mesh) ;
//! - [`manager`] : superviseur [`ModuleManager`] réconciliant les modules activés par la licence,
//!   vérifiant systématiquement signature Ed25519 + SHA-256 et lançant les sidecars avec un socket IPC scopé.

#![forbid(unsafe_code)]

pub mod app_fleet_runner;
pub mod distribution;
pub mod manager;
pub mod store;

pub use app_fleet_runner::{
    AppFleetRunner, FleetActionKind, FleetExecutionPlan, FleetExecutionSummary,
    PlannedFleetAction, collect_node_inventory, command_for_package, command_for_script,
    load_fleet_state, save_fleet_state, sign_admin_script, sign_package_spec, verify_admin_script,
    verify_local_artifact_sha256, verify_package_spec,
};

pub use distribution::{
    FetchOutcome, HttpTowerModuleClient, ModuleDistributor, PeerChunkReq, PeerChunkResp,
    PeerModuleQuery, PeerModuleReply, PeerModuleTransport, StorePeerServer, TowerModuleClient,
};
pub use manager::{
    MockProcessSpawner, ModuleManager, OsProcessSpawner, ProcessSpawner, SpawnSpec,
};
pub use store::{DEFAULT_CHUNK_SIZE, ModuleStore};
