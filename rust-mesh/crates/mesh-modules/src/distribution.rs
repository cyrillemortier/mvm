//! Distribution **P2P Mesh-First → repli Tower PQ (ML-KEM-768)** des binaires sidecars.
//!
//! Stratégie stricte :
//! 1. Vérifier la signature Ed25519 du [`SignedModuleManifest`] contre la clé publique de release.
//! 2. Vérifier le cache local ([`ModuleStore`]) avec contrôle SHA-256.
//! 3. Interroger les pairs actifs du mesh (transport déjà chiffré WireGuard + ML-KEM-768) ;
//!    si un pair détient le `sha256` exact, télécharger par chunks vérifiés et revérifier le
//!    `sha256` final contre le manifeste signé. Un pair malveillant envoyant un chunk corrompu
//!    est rejeté proprement avec bascule vers le pair suivant ou Tower.
//! 4. Seulement si aucun pair du mesh ne le possède, télécharger depuis `mesh-tower` en mode
//!    **PQ (`PqArtifactEnvelope` ML-KEM-768)**, déchiffrer, vérifier le `sha256`, puis stocker
//!    dans [`ModuleStore`] afin de le redistribuer immédiatement aux autres nœuds du site.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mesh_core::modules::serde_sha256;
use mesh_core::{
    ByteBuf, Key32, ModuleDownloadSource, ModuleId, ModuleManifest, PqArtifactEnvelope,
    SignedModuleManifest, from_cbor,
};
use mesh_crypto::pq::PqKeyPair;
use mesh_crypto::{open_artifact_pq, verify_module_manifest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::store::ModuleStore;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Protocole P2P typé entre pairs du mesh
// ---------------------------------------------------------------------------

/// Requête envoyée à un pair du mesh : « détiens-tu ce sidecar avec ce SHA-256 exact ? ».
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerModuleQuery {
    pub module: ModuleId,
    pub version: String,
    pub target: String,
    #[serde(with = "serde_sha256")]
    pub sha256: [u8; 32],
}

/// Réponse d'un pair du mesh à une [`PeerModuleQuery`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerModuleReply {
    pub available: bool,
    pub size_bytes: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
}

/// Demande d'un chunk précis à un pair du mesh.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerChunkReq {
    pub module: ModuleId,
    pub version: String,
    pub target: String,
    #[serde(with = "serde_sha256")]
    pub sha256: [u8; 32],
    pub chunk_index: u32,
    pub chunk_size: u32,
}

/// Chunk renvoyé par un pair du mesh avec son empreinte SHA-256 locale.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerChunkResp {
    pub chunk_index: u32,
    pub data: ByteBuf,
    #[serde(with = "serde_sha256")]
    pub chunk_sha256: [u8; 32],
}

// ---------------------------------------------------------------------------
// Traits de transport (injectables pour tests & production)
// ---------------------------------------------------------------------------

/// Transport P2P sur le mesh (déjà chiffré WireGuard + ML-KEM-768).
pub trait PeerModuleTransport: Send + Sync {
    /// Identifiants ou adresses des pairs actifs joignables sur le mesh local (même bâtiment).
    fn active_peers(&self) -> Vec<String>;

    /// Pairs passerelles des bâtiments / réseaux voisins reliés par fédération (propagation organique inter-meshes).
    fn federated_peers(&self) -> Vec<String> {
        Vec::new()
    }

    /// Interroge un pair pour savoir s'il possède l'artefact exact.
    fn query_peer<'a>(&'a self, peer: &'a str, query: PeerModuleQuery) -> BoxFuture<'a, Result<PeerModuleReply>>;

    /// Télécharge un chunk auprès d'un pair.
    fn fetch_chunk<'a>(&'a self, peer: &'a str, req: PeerChunkReq) -> BoxFuture<'a, Result<PeerChunkResp>>;
}

/// Client de téléchargement PQ vers `mesh-tower`.
pub trait TowerModuleClient: Send + Sync {
    /// Télécharge un artefact encapsulé en **ML-KEM-768 + ChaCha20-Poly1305** pour la clé publique `pq_ek_bytes`.
    fn download_pq<'a>(
        &'a self,
        manifest: &'a ModuleManifest,
        pq_ek_bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<PqArtifactEnvelope>>;
}

/// Serveur P2P côté pair adossé au [`ModuleStore`] local.
#[derive(Clone)]
pub struct StorePeerServer {
    store: Arc<ModuleStore>,
}

impl StorePeerServer {
    pub fn new(store: Arc<ModuleStore>) -> Self {
        Self { store }
    }

    pub fn handle_query(&self, query: &PeerModuleQuery) -> Result<PeerModuleReply> {
        self.store.answer_query(query)
    }

    pub fn handle_chunk(&self, req: &PeerChunkReq) -> Result<PeerChunkResp> {
        self.store.read_chunk(req)
    }
}

/// Implémentation HTTP réelle du client `mesh-tower` utilisant `?pq_ek=<base64url>`.
#[derive(Clone, Debug)]
pub struct HttpTowerModuleClient {
    base_url: String,
    timeout: Duration,
}

impl HttpTowerModuleClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            timeout: Duration::from_secs(60),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl TowerModuleClient for HttpTowerModuleClient {
    fn download_pq<'a>(
        &'a self,
        manifest: &'a ModuleManifest,
        pq_ek_bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<PqArtifactEnvelope>> {
        let base_url = self.base_url.clone();
        let timeout = self.timeout;
        let path = if manifest.download_path.starts_with('/') {
            manifest.download_path.clone()
        } else {
            format!(
                "/api/v1/modules/download/{}/{}/{}",
                manifest.id, manifest.version, manifest.target
            )
        };
        let ek_b64 = URL_SAFE_NO_PAD.encode(pq_ek_bytes);
        let url = format!("{base_url}{path}?pq_ek={ek_b64}");

        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<PqArtifactEnvelope> {
                let ag: ureq::Agent = ureq::Agent::config_builder()
                    .http_status_as_error(false)
                    .timeout_global(Some(timeout))
                    .max_redirects(0)
                    .build()
                    .into();
                let mut resp = ag
                    .get(&url)
                    .call()
                    .with_context(|| format!("téléchargement PQ depuis {url}"))?;
                let status = resp.status().as_u16();
                if status != 200 {
                    bail!("mesh-tower a répondu HTTP {status} pour {url}");
                }
                let raw = resp
                    .body_mut()
                    .with_config()
                    .limit(128 * 1024 * 1024)
                    .read_to_vec()
                    .context("lecture enveloppe PQ")?;
                let env: PqArtifactEnvelope = from_cbor(&raw)
                    .map_err(|e| anyhow!("décodage CBOR PqArtifactEnvelope invalide : {e}"))?;
                Ok(env)
            })
            .await
            .context("tâche HTTP Tower interrompue")?
        })
    }
}

// ---------------------------------------------------------------------------
// ModuleDistributor (Mesh-First → repli Tower PQ)
// ---------------------------------------------------------------------------

/// Résultat d'une récupération vérifiée d'artefact sidecar.
#[derive(Clone, Debug)]
pub struct FetchOutcome {
    pub path: PathBuf,
    pub manifest: ModuleManifest,
    pub source: ModuleDownloadSource,
    pub source_peer: Option<String>,
}

/// Orchestrateur de téléchargement **Mesh-First → Tower PQ**.
pub struct ModuleDistributor {
    store: Arc<ModuleStore>,
    peers: Arc<dyn PeerModuleTransport>,
    tower: Arc<dyn TowerModuleClient>,
}

impl ModuleDistributor {
    pub fn new(
        store: Arc<ModuleStore>,
        peers: Arc<dyn PeerModuleTransport>,
        tower: Arc<dyn TowerModuleClient>,
    ) -> Self {
        Self { store, peers, tower }
    }

    pub fn store(&self) -> &Arc<ModuleStore> {
        &self.store
    }

    /// Garantit la présence locale d'un binaire sidecar vérifié (Ed25519 + SHA-256).
    ///
    /// Ordre strict :
    /// 1. Vérification signature Ed25519 du manifeste ;
    /// 2. Cache local (`ModuleStore`) ;
    /// 3. Pairs actifs du mesh (P2P chunks vérifiés) ;
    /// 4. Repli `mesh-tower` chiffré Post-Quantique (`ML-KEM-768 + ChaCha20-Poly1305`).
    pub async fn ensure_module(
        &self,
        signed: &SignedModuleManifest,
        release_pubkey: &Key32,
    ) -> Result<FetchOutcome> {
        // 1. Toujours vérifier la signature Ed25519 AVANT tout I/O ou réseau.
        let manifest = verify_module_manifest(release_pubkey, signed)
            .map_err(|e| anyhow!("manifeste module refusé (signature Ed25519) : {e}"))?;

        // 2. Cache local vérifié SHA-256.
        if let Some(path) = self.store.get_verified(&manifest)? {
            return Ok(FetchOutcome {
                path,
                manifest,
                source: ModuleDownloadSource::LocalCache,
                source_peer: None,
            });
        }

        // 3. Distribution P2P Mesh-First auprès des pairs actifs.
        let active_peers = self.peers.active_peers();
        for peer in active_peers {
            match self.try_fetch_from_peer(&peer, &manifest).await {
                Ok(Some(bytes)) => {
                    let path = self.store.put(&manifest, &bytes)?;
                    info!(
                        module = %manifest.id,
                        version = %manifest.version,
                        peer = %peer,
                        "sidecar récupéré en P2P depuis un pair du mesh (0 appel Tower)"
                    );
                    return Ok(FetchOutcome {
                        path,
                        manifest,
                        source: ModuleDownloadSource::MeshPeer,
                        source_peer: Some(peer),
                    });
                }
                Ok(None) => continue,
                Err(e) => {
                    warn!(
                        module = %manifest.id,
                        peer = %peer,
                        error = %e,
                        "pair P2P rejeté (erreur ou binaire corrompu), bascule vers le pair suivant / Tower"
                    );
                }
            }
        }

        // 3b. Propagation organique inter-bâtiments (passerelles des meshes voisins fédérés).
        for peer in self.peers.federated_peers() {
            match self.try_fetch_from_peer(&peer, &manifest).await {
                Ok(Some(bytes)) => {
                    let path = self.store.put(&manifest, &bytes)?;
                    info!(
                        module = %manifest.id,
                        version = %manifest.version,
                        peer = %peer,
                        "sidecar récupéré en P2P depuis un bâtiment voisin fédéré (0 appel Tower)"
                    );
                    return Ok(FetchOutcome {
                        path,
                        manifest,
                        source: ModuleDownloadSource::FederatedPeer,
                        source_peer: Some(peer),
                    });
                }
                Ok(None) => continue,
                Err(e) => {
                    warn!(
                        module = %manifest.id,
                        peer = %peer,
                        error = %e,
                        "passerelle fédérée rejetée, bascule vers le pair suivant / Tower"
                    );
                }
            }
        }

        // 4. Repli vers mesh-tower en mode Post-Quantique ML-KEM-768.
        let kp = PqKeyPair::generate()
            .map_err(|e| anyhow!("échec génération clé éphémère ML-KEM-768 : {e}"))?;
        let ek = kp.encaps_key_bytes();
        let envelope = self.tower.download_pq(&manifest, &ek).await?;

        if envelope.module_id != manifest.id
            || envelope.module_version != manifest.version
            || envelope.target != manifest.target
            || envelope.sha256 != manifest.sha256
        {
            bail!("métadonnées de l'enveloppe PQ incohérentes avec le manifeste signé");
        }

        let plaintext = open_artifact_pq(&kp, &envelope)
            .map_err(|e| anyhow!("échec déchiffrement / authentification PQ ML-KEM-768 : {e}"))?;
        if plaintext.len() as u64 != manifest.size_bytes {
            bail!(
                "taille déchiffrée incohérente : {} reçus, {} attendus",
                plaintext.len(),
                manifest.size_bytes
            );
        }
        let digest: [u8; 32] = Sha256::digest(&plaintext).into();
        if digest != manifest.sha256 {
            bail!("SHA-256 du binaire déchiffré incompatible avec le manifeste signé");
        }

        let path = self.store.put(&manifest, &plaintext)?;
        info!(
            module = %manifest.id,
            version = %manifest.version,
            "sidecar téléchargé depuis mesh-tower (PQ ML-KEM-768) et partagé au mesh"
        );
        Ok(FetchOutcome {
            path,
            manifest,
            source: ModuleDownloadSource::TowerPq,
            source_peer: None,
        })
    }

    async fn try_fetch_from_peer(
        &self,
        peer: &str,
        manifest: &ModuleManifest,
    ) -> Result<Option<Vec<u8>>> {
        let query = PeerModuleQuery {
            module: manifest.id.clone(),
            version: manifest.version.clone(),
            target: manifest.target.clone(),
            sha256: manifest.sha256,
        };
        let reply = self.peers.query_peer(peer, query).await?;
        if !reply.available {
            return Ok(None);
        }
        if reply.size_bytes != manifest.size_bytes {
            bail!(
                "taille annoncée par le pair {peer} incohérente ({} != {})",
                reply.size_bytes,
                manifest.size_bytes
            );
        }
        if reply.size_bytes > 0 && (reply.chunk_size == 0 || reply.total_chunks == 0) {
            bail!("paramètres de chunks invalides annoncés par le pair {peer}");
        }

        let mut assembled = Vec::with_capacity(manifest.size_bytes as usize);
        for chunk_index in 0..reply.total_chunks {
            let resp = self
                .peers
                .fetch_chunk(
                    peer,
                    PeerChunkReq {
                        module: manifest.id.clone(),
                        version: manifest.version.clone(),
                        target: manifest.target.clone(),
                        sha256: manifest.sha256,
                        chunk_index,
                        chunk_size: reply.chunk_size,
                    },
                )
                .await?;
            if resp.chunk_index != chunk_index {
                bail!("index de chunk inattendu depuis {peer}");
            }
            let chunk_hash: [u8; 32] = Sha256::digest(&resp.data.0).into();
            if chunk_hash != resp.chunk_sha256 {
                bail!("chunk #{chunk_index} corrompu depuis {peer} (SHA-256 chunk invalide)");
            }
            assembled.extend_from_slice(&resp.data.0);
            if assembled.len() as u64 > manifest.size_bytes {
                bail!("pair {peer} a envoyé plus d'octets que la taille du manifeste");
            }
        }

        if assembled.len() as u64 != manifest.size_bytes {
            bail!(
                "taille totale reçue du pair {peer} incohérente ({} != {})",
                assembled.len(),
                manifest.size_bytes
            );
        }
        let final_hash: [u8; 32] = Sha256::digest(&assembled).into();
        if final_hash != manifest.sha256 {
            bail!("SHA-256 global du binaire reçu du pair {peer} invalide (pair malveillant)");
        }
        Ok(Some(assembled))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use mesh_crypto::{DeviceIdentity, seal_artifact_pq, sign_module_manifest};

    /// Mock Tower qui chiffre à la volée en ML-KEM-768 et compte les téléchargements.
    struct MockPqTower {
        artifacts: HashMap<String, (ModuleManifest, Vec<u8>)>,
        calls: AtomicU64,
    }

    impl MockPqTower {
        fn new(manifest: ModuleManifest, payload: Vec<u8>) -> Self {
            let mut artifacts = HashMap::new();
            artifacts.insert(manifest.id.as_str().to_string(), (manifest, payload));
            Self { artifacts, calls: AtomicU64::new(0) }
        }

        fn call_count(&self) -> u64 {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl TowerModuleClient for MockPqTower {
        fn download_pq<'a>(
            &'a self,
            manifest: &'a ModuleManifest,
            pq_ek_bytes: &'a [u8],
        ) -> BoxFuture<'a, Result<PqArtifactEnvelope>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let entry = self.artifacts.get(manifest.id.as_str()).cloned();
            let ek = pq_ek_bytes.to_vec();
            Box::pin(async move {
                let (m, bytes) = entry.ok_or_else(|| anyhow!("absent de Tower"))?;
                seal_artifact_pq(&ek, &m, &bytes).map_err(|e| anyhow!("{e}"))
            })
        }
    }

    enum PeerBehavior {
        Healthy(StorePeerServer),
        MaliciousCorruptChunk(StorePeerServer),
    }

    struct InMemoryMeshTransport {
        self_name: String,
        peers: Arc<Mutex<Vec<(String, PeerBehavior)>>>,
    }

    impl PeerModuleTransport for InMemoryMeshTransport {
        fn active_peers(&self) -> Vec<String> {
            self.peers
                .lock()
                .unwrap()
                .iter()
                .map(|(n, _)| n.clone())
                .filter(|n| n != &self.self_name)
                .collect()
        }

        fn query_peer<'a>(&'a self, peer: &'a str, query: PeerModuleQuery) -> BoxFuture<'a, Result<PeerModuleReply>> {
            let guard = self.peers.lock().unwrap();
            let res = guard
                .iter()
                .find(|(n, _)| n == peer)
                .map(|(_, b)| match b {
                    PeerBehavior::Healthy(s) | PeerBehavior::MaliciousCorruptChunk(s) => s.handle_query(&query),
                })
                .unwrap_or_else(|| Err(anyhow!("pair inconnu")));
            Box::pin(async move { res })
        }

        fn fetch_chunk<'a>(&'a self, peer: &'a str, req: PeerChunkReq) -> BoxFuture<'a, Result<PeerChunkResp>> {
            let guard = self.peers.lock().unwrap();
            let res = guard
                .iter()
                .find(|(n, _)| n == peer)
                .map(|(_, b)| match b {
                    PeerBehavior::Healthy(s) => s.handle_chunk(&req),
                    PeerBehavior::MaliciousCorruptChunk(s) => {
                        let mut resp = s.handle_chunk(&req)?;
                        // Pair malveillant : corrompt les données tout en recalculant le chunk_sha256
                        // pour tenter de tromper le client (doit être bloqué par le SHA-256 final du manifeste !).
                        if !resp.data.0.is_empty() {
                            resp.data.0[0] ^= 0xff;
                        }
                        resp.chunk_sha256 = Sha256::digest(&resp.data.0).into();
                        Ok(resp)
                    }
                })
                .unwrap_or_else(|| Err(anyhow!("pair inconnu")));
            Box::pin(async move { res })
        }
    }

    fn make_manifest(key: &DeviceIdentity, payload: &[u8]) -> (ModuleManifest, SignedModuleManifest) {
        let sha256: [u8; 32] = Sha256::digest(payload).into();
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
        let signed = sign_module_manifest(key, &manifest).unwrap();
        (manifest, signed)
    }

    #[tokio::test]
    async fn scenario_p2p_mesh_first_un_seul_telechargement_tower_pour_trois_noeuds() {
        let release_key = DeviceIdentity::generate().unwrap();
        let payload = vec![0x5au8; 150_000]; // 3 chunks de 64 Kio
        let (manifest, signed) = make_manifest(&release_key, &payload);

        let tower = Arc::new(MockPqTower::new(manifest.clone(), payload.clone()));

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let dir_c = tempfile::tempdir().unwrap();
        let store_a = Arc::new(ModuleStore::open(dir_a.path().to_path_buf()).unwrap());
        let store_b = Arc::new(ModuleStore::open(dir_b.path().to_path_buf()).unwrap());
        let store_c = Arc::new(ModuleStore::open(dir_c.path().to_path_buf()).unwrap());

        let mesh_peers = Arc::new(Mutex::new(vec![
            ("node-a".to_string(), PeerBehavior::Healthy(StorePeerServer::new(store_a.clone()))),
            ("node-b".to_string(), PeerBehavior::Healthy(StorePeerServer::new(store_b.clone()))),
            ("node-c".to_string(), PeerBehavior::Healthy(StorePeerServer::new(store_c.clone()))),
        ]));

        let dist_a = ModuleDistributor::new(
            store_a.clone(),
            Arc::new(InMemoryMeshTransport { self_name: "node-a".into(), peers: mesh_peers.clone() }),
            tower.clone(),
        );
        let dist_b = ModuleDistributor::new(
            store_b.clone(),
            Arc::new(InMemoryMeshTransport { self_name: "node-b".into(), peers: mesh_peers.clone() }),
            tower.clone(),
        );
        let dist_c = ModuleDistributor::new(
            store_c.clone(),
            Arc::new(InMemoryMeshTransport { self_name: "node-c".into(), peers: mesh_peers.clone() }),
            tower.clone(),
        );

        // 1. Nœud A : aucun pair n'a le binaire -> 1 seul téléchargement PQ depuis Tower !
        let out_a = dist_a.ensure_module(&signed, &release_key.public()).await.unwrap();
        assert_eq!(out_a.source, ModuleDownloadSource::TowerPq);
        assert_eq!(tower.call_count(), 1);
        assert_eq!(std::fs::read(&out_a.path).unwrap(), payload);

        // 2. Nœud B : récupère depuis Nœud A sur le mesh -> 0 nouvel appel Tower !
        let out_b = dist_b.ensure_module(&signed, &release_key.public()).await.unwrap();
        assert_eq!(out_b.source, ModuleDownloadSource::MeshPeer);
        assert_eq!(out_b.source_peer.as_deref(), Some("node-a"));
        assert_eq!(tower.call_count(), 1);
        assert_eq!(std::fs::read(&out_b.path).unwrap(), payload);

        // 3. Nœud C : récupère en P2P -> toujours 1 seul appel Tower au total !
        let out_c = dist_c.ensure_module(&signed, &release_key.public()).await.unwrap();
        assert_eq!(out_c.source, ModuleDownloadSource::MeshPeer);
        assert_eq!(tower.call_count(), 1);
        assert_eq!(std::fs::read(&out_c.path).unwrap(), payload);

        // 4. Deuxième appel sur Nœud B : cache local immédiat -> 0 appel réseau.
        let out_b2 = dist_b.ensure_module(&signed, &release_key.public()).await.unwrap();
        assert_eq!(out_b2.source, ModuleDownloadSource::LocalCache);
        assert_eq!(tower.call_count(), 1);
    }

    #[tokio::test]
    async fn rejet_pair_malveillant_et_bascule_propre_vers_pair_sain_ou_tower() {
        let release_key = DeviceIdentity::generate().unwrap();
        let payload = vec![0x33u8; 80_000];
        let (manifest, signed) = make_manifest(&release_key, &payload);
        let tower = Arc::new(MockPqTower::new(manifest.clone(), payload.clone()));

        let dir_evil = tempfile::tempdir().unwrap();
        let dir_good = tempfile::tempdir().unwrap();
        let dir_cli = tempfile::tempdir().unwrap();
        let store_evil = Arc::new(ModuleStore::open(dir_evil.path().to_path_buf()).unwrap());
        let store_good = Arc::new(ModuleStore::open(dir_good.path().to_path_buf()).unwrap());
        let store_cli = Arc::new(ModuleStore::open(dir_cli.path().to_path_buf()).unwrap());

        store_evil.put(&manifest, &payload).unwrap();
        store_good.put(&manifest, &payload).unwrap();

        // Cas 1 : pair malveillant en premier, pair sain en second -> bascule sur pair sain (0 appel Tower)
        let peers_with_good = Arc::new(Mutex::new(vec![
            ("evil-peer".to_string(), PeerBehavior::MaliciousCorruptChunk(StorePeerServer::new(store_evil.clone()))),
            ("good-peer".to_string(), PeerBehavior::Healthy(StorePeerServer::new(store_good.clone()))),
        ]));
        let dist1 = ModuleDistributor::new(
            store_cli.clone(),
            Arc::new(InMemoryMeshTransport { self_name: "client".into(), peers: peers_with_good }),
            tower.clone(),
        );
        let out1 = dist1.ensure_module(&signed, &release_key.public()).await.unwrap();
        assert_eq!(out1.source, ModuleDownloadSource::MeshPeer);
        assert_eq!(out1.source_peer.as_deref(), Some("good-peer"));
        assert_eq!(tower.call_count(), 0);

        // Cas 2 : uniquement un pair malveillant -> rejeté proprement, bascule vers Tower PQ
        let dir_cli2 = tempfile::tempdir().unwrap();
        let store_cli2 = Arc::new(ModuleStore::open(dir_cli2.path().to_path_buf()).unwrap());
        let peers_only_evil = Arc::new(Mutex::new(vec![
            ("evil-peer".to_string(), PeerBehavior::MaliciousCorruptChunk(StorePeerServer::new(store_evil))),
        ]));
        let dist2 = ModuleDistributor::new(
            store_cli2,
            Arc::new(InMemoryMeshTransport { self_name: "client2".into(), peers: peers_only_evil }),
            tower.clone(),
        );
        let out2 = dist2.ensure_module(&signed, &release_key.public()).await.unwrap();
        assert_eq!(out2.source, ModuleDownloadSource::TowerPq);
        assert_eq!(tower.call_count(), 1);
        assert_eq!(std::fs::read(&out2.path).unwrap(), payload);
    }

    #[tokio::test]
    async fn rejette_manifeste_falsifie_avant_tout_appel_reseau() {
        let release_key = DeviceIdentity::generate().unwrap();
        let rogue_key = DeviceIdentity::generate().unwrap();
        let payload = b"binaire".to_vec();
        let (manifest, forged) = make_manifest(&rogue_key, &payload);
        let tower = Arc::new(MockPqTower::new(manifest, payload));

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ModuleStore::open(dir.path().to_path_buf()).unwrap());
        let peers = Arc::new(Mutex::new(Vec::new()));
        let dist = ModuleDistributor::new(
            store,
            Arc::new(InMemoryMeshTransport { self_name: "cli".into(), peers }),
            tower.clone(),
        );

        assert!(dist.ensure_module(&forged, &release_key.public()).await.is_err());
        assert_eq!(tower.call_count(), 0);
    }
}
