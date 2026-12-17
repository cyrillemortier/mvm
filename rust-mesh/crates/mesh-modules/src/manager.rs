//! Superviseur [`ModuleManager`] : réconcilie l'état souhaité (`enabled_modules` de la licence)
//! avec les processus sidecars actifs, vérifie systématiquement la signature Ed25519 + le SHA-256
//! avant tout lancement, et applique le principe du moindre privilège (`RUSTMESH_IPC_SCOPES=...`).

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use mesh_core::{
    Key32, ModuleDownloadSource, ModuleId, ModuleRuntimeState, ModuleScope, ModuleStatusEntry,
    ModulesStatusSnapshot, SignedModuleManifest, default_scopes_for, format_ipc_scopes,
    is_forbidden_sidecar_scope, now_secs,
};
use mesh_crypto::verify_module_manifest;
use tracing::{info, warn};

use crate::distribution::ModuleDistributor;

/// Spécification de lancement d'un sidecar transmis au [`ProcessSpawner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnSpec {
    pub module_id: ModuleId,
    pub binary_path: PathBuf,
    pub ipc_socket: String,
    pub ipc_scopes: Vec<ModuleScope>,
    pub env_vars: Vec<(String, String)>,
}

/// Trait injectable de gestion de processus sidecar (OS réel ou mock de test).
pub trait ProcessSpawner: Send + Sync {
    fn spawn(&self, spec: SpawnSpec) -> Result<u64>;
    fn stop(&self, handle: u64) -> Result<()>;
    fn is_alive(&self, handle: u64) -> bool;
}

/// Lanceur de processus système réel (`std::process::Command`).
#[derive(Default)]
pub struct OsProcessSpawner {
    next_handle: AtomicU64,
    children: Mutex<BTreeMap<u64, Child>>,
}

impl OsProcessSpawner {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ProcessSpawner for OsProcessSpawner {
    fn spawn(&self, spec: SpawnSpec) -> Result<u64> {
        let mut cmd = Command::new(&spec.binary_path);
        cmd.env("RUSTMESH_IPC_SOCKET", &spec.ipc_socket);
        cmd.env("RUSTMESH_IPC_SCOPES", format_ipc_scopes(&spec.ipc_scopes));
        for (k, v) in &spec.env_vars {
            cmd.env(k, v);
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("échec lancement sidecar {}", spec.binary_path.display()))?;
        let handle = self.next_handle.fetch_add(1, Ordering::SeqCst) + 1;
        self.children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(handle, child);
        Ok(handle)
    }

    fn stop(&self, handle: u64) -> Result<()> {
        let child = self
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&handle);
        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        Ok(())
    }

    fn is_alive(&self, handle: u64) -> bool {
        let mut guard = self.children.lock().unwrap_or_else(|e| e.into_inner());
        let Some(child) = guard.get_mut(&handle) else {
            return false;
        };
        matches!(child.try_wait(), Ok(None))
    }
}

/// Lanceur factice en mémoire pour les tests unitaires et d'intégration.
#[derive(Default)]
pub struct MockProcessSpawner {
    next_handle: AtomicU64,
    running: Mutex<BTreeMap<u64, SpawnSpec>>,
    stopped: Mutex<Vec<u64>>,
}

impl MockProcessSpawner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn running_specs(&self) -> Vec<(u64, SpawnSpec)> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(h, s)| (*h, s.clone()))
            .collect()
    }

    pub fn stopped_handles(&self) -> Vec<u64> {
        self.stopped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ProcessSpawner for MockProcessSpawner {
    fn spawn(&self, spec: SpawnSpec) -> Result<u64> {
        let handle = self.next_handle.fetch_add(1, Ordering::SeqCst) + 1;
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(handle, spec);
        Ok(handle)
    }

    fn stop(&self, handle: u64) -> Result<()> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&handle);
        self.stopped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(handle);
        Ok(())
    }

    fn is_alive(&self, handle: u64) -> bool {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&handle)
    }
}

struct RunningSidecar {
    handle: u64,
    sha256_hex: String,
}

#[derive(Default)]
struct ManagerState {
    enabled_modules: Vec<String>,
    running: BTreeMap<ModuleId, RunningSidecar>,
    entries: BTreeMap<ModuleId, ModuleStatusEntry>,
    tower_downloads: u64,
    mesh_peer_downloads: u64,
    local_cache_hits: u64,
}

/// Superviseur de sidecars signés Ed25519 avec distribution Mesh-First et moindre privilège IPC.
pub struct ModuleManager {
    release_pubkey: Key32,
    distributor: Arc<ModuleDistributor>,
    spawner: Arc<dyn ProcessSpawner>,
    ipc_socket: String,
    state: Mutex<ManagerState>,
}

impl ModuleManager {
    pub fn new(
        release_pubkey: Key32,
        distributor: Arc<ModuleDistributor>,
        spawner: Arc<dyn ProcessSpawner>,
        ipc_socket: impl Into<String>,
    ) -> Self {
        Self {
            release_pubkey,
            distributor,
            spawner,
            ipc_socket: ipc_socket.into(),
            state: Mutex::new(ManagerState::default()),
        }
    }

    /// Réconcilie les sidecars actifs avec `enabled_modules` (issus de la licence) et le catalogue signé.
    pub async fn reconcile(
        &self,
        enabled_modules: &[String],
        catalog: &[SignedModuleManifest],
    ) -> Result<ModulesStatusSnapshot> {
        let mut desired = Vec::new();
        let mut desired_set = HashSet::new();
        for raw in enabled_modules {
            let id = ModuleId::parse(raw).map_err(|e| anyhow!("{e}"))?;
            if desired_set.insert(id.clone()) {
                desired.push(id);
            }
        }

        // 1. Arrêter les sidecars qui ne sont plus activés dans la licence.
        let to_stop: Vec<(ModuleId, u64)> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.enabled_modules = desired.iter().map(|id| id.as_str().to_string()).collect();
            let stop_ids: Vec<ModuleId> = st
                .running
                .keys()
                .filter(|id| !desired_set.contains(*id))
                .cloned()
                .collect();
            let mut out = Vec::new();
            for id in stop_ids {
                if let Some(r) = st.running.remove(&id) {
                    out.push((id.clone(), r.handle));
                }
                if let Some(entry) = st.entries.get_mut(&id) {
                    entry.enabled = false;
                    entry.state = ModuleRuntimeState::Stopped;
                    entry.updated_at = now_secs();
                }
            }
            out
        };
        for (id, handle) in to_stop {
            if let Err(e) = self.spawner.stop(handle) {
                warn!(module = %id, error = %e, "erreur arrêt sidecar désactivé");
            } else {
                info!(module = %id, "sidecar désactivé arrêté");
            }
        }

        // 2. Activer / mettre à jour les sidecars demandés.
        for id in desired {
            let signed = catalog.iter().find(|s| {
                s.decode_unverified()
                    .is_ok_and(|m| m.id == id)
            });

            let Some(signed) = signed else {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.entries.insert(
                    id.clone(),
                    ModuleStatusEntry {
                        id: id.clone(),
                        version: String::new(),
                        target: String::new(),
                        sha256: String::new(),
                        enabled: true,
                        state: ModuleRuntimeState::Failed,
                        source: None,
                        source_peer: None,
                        scopes: default_scopes_for(&id),
                        verified: false,
                        last_error: Some("absent du catalogue signé".into()),
                        updated_at: now_secs(),
                    },
                );
                continue;
            };

            // Vérification Ed25519 + récupération Mesh-First / Tower PQ.
            let outcome = match self
                .distributor
                .ensure_module(signed, &self.release_pubkey)
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.entries.insert(
                        id.clone(),
                        ModuleStatusEntry {
                            id: id.clone(),
                            version: String::new(),
                            target: String::new(),
                            sha256: String::new(),
                            enabled: true,
                            state: ModuleRuntimeState::Failed,
                            source: None,
                            source_peer: None,
                            scopes: default_scopes_for(&id),
                            verified: false,
                            last_error: Some(e.to_string()),
                            updated_at: now_secs(),
                        },
                    );
                    continue;
                }
            };

            // Vérification finale systématique (signature Ed25519 + SHA-256 disque) avant exec.
            let verified_manifest = verify_module_manifest(&self.release_pubkey, signed)
                .map_err(|e| anyhow!("re-vérification Ed25519 échouée avant lancement : {e}"))?;
            let verified_path = self
                .distributor
                .store()
                .get_verified(&verified_manifest)?
                .ok_or_else(|| anyhow!("binaire introuvable ou SHA-256 invalide avant lancement"))?;

            let sha_hex = verified_manifest.sha256_hex();
            let scopes = default_scopes_for(&id);
            for sc in &scopes {
                if is_forbidden_sidecar_scope(sc.as_str()) {
                    bail!("scope interdit détecté pour sidecar {} : {}", id, sc);
                }
            }

            let already_running = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.running.get(&id).and_then(|r| {
                    if r.sha256_hex == sha_hex && self.spawner.is_alive(r.handle) {
                        Some(r.handle)
                    } else {
                        None
                    }
                })
            };

            let handle = if let Some(h) = already_running {
                h
            } else {
                // Si une ancienne version tournait, l'arrêter d'abord.
                let old = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .running
                    .remove(&id);
                if let Some(old_proc) = old {
                    let _ = self.spawner.stop(old_proc.handle);
                }

                let scopes_env = format_ipc_scopes(&scopes);
                let spec = SpawnSpec {
                    module_id: id.clone(),
                    binary_path: verified_path,
                    ipc_socket: self.ipc_socket.clone(),
                    ipc_scopes: scopes.clone(),
                    env_vars: vec![
                        ("RUSTMESH_MODULE_ID".into(), id.as_str().to_string()),
                        ("RUSTMESH_MODULE_VERSION".into(), verified_manifest.version.clone()),
                        ("RUSTMESH_IPC_SCOPES".into(), scopes_env),
                    ],
                };
                self.spawner.spawn(spec)?
            };

            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match outcome.source {
                ModuleDownloadSource::LocalCache => st.local_cache_hits += 1,
                ModuleDownloadSource::MeshPeer | ModuleDownloadSource::FederatedPeer => {
                    st.mesh_peer_downloads += 1
                }
                ModuleDownloadSource::TowerPq => st.tower_downloads += 1,
            }
            st.running.insert(
                id.clone(),
                RunningSidecar {
                    handle,
                    sha256_hex: sha_hex.clone(),
                },
            );
            st.entries.insert(
                id.clone(),
                ModuleStatusEntry {
                    id,
                    version: verified_manifest.version,
                    target: verified_manifest.target,
                    sha256: sha_hex,
                    enabled: true,
                    state: ModuleRuntimeState::Running,
                    source: Some(outcome.source),
                    source_peer: outcome.source_peer,
                    scopes,
                    verified: true,
                    last_error: None,
                    updated_at: now_secs(),
                },
            );
        }

        let snap = self.snapshot();
        self.persist_snapshot(&snap)?;
        Ok(snap)
    }

    /// Retourne un instantané courant de tous les modules supervisés et des compteurs de distribution.
    pub fn snapshot(&self) -> ModulesStatusSnapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        ModulesStatusSnapshot {
            enabled_modules: st.enabled_modules.clone(),
            modules: st.entries.values().cloned().collect(),
            tower_downloads: st.tower_downloads,
            mesh_peer_downloads: st.mesh_peer_downloads,
            local_cache_hits: st.local_cache_hits,
        }
    }

    fn persist_snapshot(&self, snap: &ModulesStatusSnapshot) -> Result<()> {
        let path = self.distributor.store().status_snapshot_path();
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(snap)?;
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distribution::{
        BoxFuture, PeerChunkReq, PeerChunkResp, PeerModuleQuery, PeerModuleReply,
        PeerModuleTransport, TowerModuleClient,
    };
    use crate::store::ModuleStore;
    use mesh_core::{ModuleManifest, PqArtifactEnvelope};
    use mesh_crypto::{DeviceIdentity, seal_artifact_pq, sign_module_manifest};
    use sha2::{Digest, Sha256};

    struct EmptyPeers;
    impl PeerModuleTransport for EmptyPeers {
        fn active_peers(&self) -> Vec<String> {
            vec![]
        }
        fn query_peer<'a>(&'a self, _: &'a str, _: PeerModuleQuery) -> BoxFuture<'a, Result<PeerModuleReply>> {
            Box::pin(async { bail!("no peers") })
        }
        fn fetch_chunk<'a>(&'a self, _: &'a str, _: PeerChunkReq) -> BoxFuture<'a, Result<PeerChunkResp>> {
            Box::pin(async { bail!("no peers") })
        }
    }

    struct SingleTower(ModuleManifest, Vec<u8>);
    impl TowerModuleClient for SingleTower {
        fn download_pq<'a>(
            &'a self,
            _: &'a ModuleManifest,
            ek: &'a [u8],
        ) -> BoxFuture<'a, Result<PqArtifactEnvelope>> {
            let m = self.0.clone();
            let b = self.1.clone();
            let ek = ek.to_vec();
            Box::pin(async move { seal_artifact_pq(&ek, &m, &b).map_err(|e| anyhow!("{e}")) })
        }
    }

    #[tokio::test]
    async fn manager_reconcile_scopes_ipc_et_arret_propre() {
        let release_key = DeviceIdentity::generate().unwrap();
        let payload = b"#!/bin/sh\necho remote-sidecar\n".to_vec();
        let sha256: [u8; 32] = Sha256::digest(&payload).into();
        let manifest = ModuleManifest {
            id: ModuleId::remote(),
            version: "0.16.0".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            sha256,
            size_bytes: payload.len() as u64,
            min_core_version: "0.13.0".into(),
            published_at: 1_750_000_000,
            download_path: "/api/v1/modules/download/remote/0.16.0/x86_64-unknown-linux-gnu".into(),
        };
        let signed = sign_module_manifest(&release_key, &manifest).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ModuleStore::open(dir.path().to_path_buf()).unwrap());
        let distributor = Arc::new(ModuleDistributor::new(
            store,
            Arc::new(EmptyPeers),
            Arc::new(SingleTower(manifest.clone(), payload)),
        ));
        let spawner = Arc::new(MockProcessSpawner::new());
        let mgr = ModuleManager::new(
            release_key.public(),
            distributor,
            spawner.clone(),
            "/run/rust-mesh/meshd.sock",
        );

        // Activation de `remote`
        let snap1 = mgr
            .reconcile(&["remote".into()], std::slice::from_ref(&signed))
            .await
            .unwrap();
        assert_eq!(snap1.enabled_modules, vec!["remote".to_string()]);
        assert_eq!(snap1.tower_downloads, 1);
        assert_eq!(snap1.modules.len(), 1);
        assert_eq!(snap1.modules[0].state, ModuleRuntimeState::Running);
        assert_eq!(snap1.modules[0].source, Some(ModuleDownloadSource::TowerPq));
        assert!(snap1.modules[0].verified);

        let running = spawner.running_specs();
        assert_eq!(running.len(), 1);
        let (_, spec) = &running[0];
        assert!(spec.ipc_scopes.contains(&ModuleScope::RemoteSession));
        assert!(!spec.ipc_scopes.contains(&ModuleScope::EgressControl));
        let scopes_env = spec
            .env_vars
            .iter()
            .find(|(k, _)| k == "RUSTMESH_IPC_SCOPES")
            .unwrap()
            .1
            .clone();
        assert!(scopes_env.contains("remote:session"));
        assert!(!scopes_env.contains("private-key"));

        // Désactivation de `remote` -> processus arrêté proprement
        let snap2 = mgr.reconcile(&[], &[signed]).await.unwrap();
        assert!(snap2.enabled_modules.is_empty());
        assert_eq!(snap2.modules[0].state, ModuleRuntimeState::Stopped);
        assert!(spawner.running_specs().is_empty());
        assert_eq!(spawner.stopped_handles().len(), 1);
    }
}
