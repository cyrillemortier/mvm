//! Cache hybride mémoire (LRU borné en octets) + disque d'artefacts sidecars immuables pour `mesh-tower`.
//!
//! Chaque artefact est indexé par `(module, version, target)`, vérifié par signature Ed25519
//! (`SignedModuleManifest`) et par empreinte SHA-256 à l'ingestion comme à la relecture disque.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use mesh_core::{Key32, ModuleId, ModuleManifest, SignedModuleManifest};
use mesh_crypto::verify_module_manifest;
use sha2::{Digest, Sha256};

/// Capacité mémoire par défaut du cache LRU (64 Mio).
pub const DEFAULT_CACHE_MEM_BYTES: usize = 64 * 1024 * 1024;

/// Clé d'indexation d'un artefact sidecar.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactKey {
    pub module: String,
    pub version: String,
    pub target: String,
}

impl ArtifactKey {
    pub fn new(module: &str, version: &str, target: &str) -> Result<Self> {
        let id = ModuleId::parse(module).map_err(|e| anyhow!("{e}"))?;
        validate_segment(version, "version")?;
        validate_segment(target, "target")?;
        Ok(Self {
            module: id.as_str().to_string(),
            version: version.trim().to_string(),
            target: target.trim().to_string(),
        })
    }
}

fn validate_segment(raw: &str, label: &str) -> Result<()> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 96 {
        bail!("{label} invalide : « {raw} »");
    }
    if s.contains('/') || s.contains('\\') || s.contains("..") {
        bail!("{label} invalide (traversée de chemin interdite) : « {raw} »");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("{label} invalide (caractères autorisés : [A-Za-z0-9._-]) : « {raw} »");
    }
    Ok(())
}

#[derive(Clone)]
struct IndexedEntry {
    signed: SignedModuleManifest,
    manifest: ModuleManifest,
    bin_path: PathBuf,
}

struct LruMem {
    max_bytes: usize,
    used_bytes: usize,
    order: VecDeque<ArtifactKey>,
    blobs: BTreeMap<ArtifactKey, Arc<Vec<u8>>>,
}

impl LruMem {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            order: VecDeque::new(),
            blobs: BTreeMap::new(),
        }
    }

    fn get(&mut self, key: &ArtifactKey) -> Option<Arc<Vec<u8>>> {
        let blob = self.blobs.get(key)?.clone();
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        self.order.push_back(key.clone());
        Some(blob)
    }

    fn insert(&mut self, key: ArtifactKey, blob: Arc<Vec<u8>>) {
        let size = blob.len();
        if size > self.max_bytes {
            return;
        }
        if let Some(old) = self.blobs.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old.len());
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
        }
        while self.used_bytes.saturating_add(size) > self.max_bytes {
            let Some(evict_key) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.blobs.remove(&evict_key) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.len());
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(size);
        self.order.push_back(key.clone());
        self.blobs.insert(key, blob);
    }
}

/// Résultat d'une lecture d'artefact depuis le cache hybride.
#[derive(Clone, Debug)]
pub struct CachedArtifact {
    pub manifest: ModuleManifest,
    pub bytes: Arc<Vec<u8>>,
    pub mem_hit: bool,
}

/// Statistiques du cache hybride mémoire + disque.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub mem_entries: usize,
    pub mem_used_bytes: usize,
    pub mem_hits: u64,
    pub disk_hits: u64,
}

struct CacheInner {
    entries: BTreeMap<ArtifactKey, IndexedEntry>,
    mem: LruMem,
    mem_hits: u64,
    disk_hits: u64,
}

/// Cache hybride mémoire (LRU borné) + disque d'artefacts sidecars immuables.
pub struct ModulesCache {
    root_dir: PathBuf,
    inner: Mutex<CacheInner>,
}

impl ModulesCache {
    /// Crée un cache vide en mémoire (aucune création de répertoire disque, mode Pod éphémère).
    pub fn ephemeral(max_mem_bytes: usize) -> Self {
        Self {
            root_dir: PathBuf::from("/nonexistent-ephemeral"),
            inner: Mutex::new(CacheInner {
                entries: BTreeMap::new(),
                mem: LruMem::new(max_mem_bytes),
                mem_hits: 0,
                disk_hits: 0,
            }),
        }
    }

    /// Ouvre (ou crée) le répertoire de cache disque et charge les manifestes existants.
    pub fn open(root_dir: PathBuf, max_mem_bytes: usize) -> Result<Self> {
        std::fs::create_dir_all(&root_dir)
            .with_context(|| format!("création du cache modules {}", root_dir.display()))?;
        let mut entries = BTreeMap::new();
        scan_disk_entries(&root_dir, &mut entries);
        Ok(Self {
            root_dir,
            inner: Mutex::new(CacheInner {
                entries,
                mem: LruMem::new(max_mem_bytes),
                mem_hits: 0,
                disk_hits: 0,
            }),
        })
    }

    fn artifact_paths(&self, key: &ArtifactKey) -> (PathBuf, PathBuf) {
        let dir = self
            .root_dir
            .join(&key.module)
            .join(&key.version);
        let bin = dir.join(format!("{}.bin", key.target));
        let manifest = dir.join(format!("{}.manifest.json", key.target));
        (bin, manifest)
    }

    /// Ingère un artefact signé dans le cache : vérifie la signature Ed25519 du manifeste
    /// ET le SHA-256 / la taille du binaire avant persistance atomique sur disque et insertion LRU.
    pub fn ingest(
        &self,
        signed: SignedModuleManifest,
        release_pubkey: &Key32,
        bytes: Vec<u8>,
    ) -> Result<ModuleManifest> {
        let manifest = verify_module_manifest(release_pubkey, &signed)
            .map_err(|e| anyhow!("manifeste rejeté (signature Ed25519) : {e}"))?;
        if bytes.len() as u64 != manifest.size_bytes {
            bail!(
                "taille artefact incohérente : {} octets reçus, {} attendus",
                bytes.len(),
                manifest.size_bytes
            );
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != manifest.sha256 {
            bail!("SHA-256 artefact incohérent avec le manifeste signé");
        }
        let key = ArtifactKey::new(manifest.id.as_str(), &manifest.version, &manifest.target)?;
        let (bin_path, manifest_path) = self.artifact_paths(&key);
        if let Some(parent) = bin_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        atomic_write(&bin_path, &bytes)?;
        let manifest_json = serde_json::to_vec_pretty(&signed)?;
        atomic_write(&manifest_path, &manifest_json)?;

        let blob = Arc::new(bytes);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.insert(
            key.clone(),
            IndexedEntry {
                signed,
                manifest: manifest.clone(),
                bin_path,
            },
        );
        guard.mem.insert(key, blob);
        Ok(manifest)
    }

    /// Liste les manifestes signés disponibles, filtrables par `target`.
    pub fn list_catalog(&self, target_filter: Option<&str>) -> Vec<SignedModuleManifest> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .values()
            .filter(|e| {
                target_filter
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .is_none_or(|t| e.manifest.target == t)
            })
            .map(|e| e.signed.clone())
            .collect()
    }

    /// Récupère un artefact (hit mémoire LRU d'abord, puis relecture disque avec vérification SHA-256).
    pub fn get_artifact(
        &self,
        module: &str,
        version: &str,
        target: &str,
    ) -> Result<Option<CachedArtifact>> {
        let key = ArtifactKey::new(module, version, target)?;
        let (manifest, bin_path) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.entries.get(&key).cloned() else {
                return Ok(None);
            };
            if let Some(blob) = guard.mem.get(&key) {
                guard.mem_hits = guard.mem_hits.saturating_add(1);
                return Ok(Some(CachedArtifact {
                    manifest: entry.manifest,
                    bytes: blob,
                    mem_hit: true,
                }));
            }
            (entry.manifest, entry.bin_path)
        };

        let bytes = std::fs::read(&bin_path)
            .with_context(|| format!("lecture artefact disque {}", bin_path.display()))?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != manifest.sha256 {
            bail!(
                "corruption détectée sur le cache disque pour {}/{}/{}",
                key.module,
                key.version,
                key.target
            );
        }
        let blob = Arc::new(bytes);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.disk_hits = guard.disk_hits.saturating_add(1);
        guard.mem.insert(key, blob.clone());
        Ok(Some(CachedArtifact {
            manifest,
            bytes: blob,
            mem_hit: false,
        }))
    }

    pub fn stats(&self) -> CacheStats {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        CacheStats {
            entries: guard.entries.len(),
            mem_entries: guard.mem.blobs.len(),
            mem_used_bytes: guard.mem.used_bytes,
            mem_hits: guard.mem_hits,
            disk_hits: guard.disk_hits,
        }
    }
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn scan_disk_entries(root: &Path, out: &mut BTreeMap<ArtifactKey, IndexedEntry>) {
    let Ok(modules) = std::fs::read_dir(root) else { return };
    for m_dir in modules.flatten() {
        if !m_dir.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(versions) = std::fs::read_dir(m_dir.path()) else { continue };
        for v_dir in versions.flatten() {
            if !v_dir.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let Ok(files) = std::fs::read_dir(v_dir.path()) else { continue };
            for f in files.flatten() {
                let path = f.path();
                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(target) = fname.strip_suffix(".manifest.json") else {
                    continue;
                };
                let bin_path = v_dir.path().join(format!("{target}.bin"));
                if !bin_path.is_file() {
                    continue;
                }
                let Ok(raw) = std::fs::read(&path) else { continue };
                let Ok(signed) = serde_json::from_slice::<SignedModuleManifest>(&raw) else {
                    continue;
                };
                let Ok(manifest) = signed.decode_unverified() else { continue };
                let Ok(key) = ArtifactKey::new(manifest.id.as_str(), &manifest.version, &manifest.target) else {
                    continue;
                };
                out.insert(key, IndexedEntry { signed, manifest, bin_path });
            }
        }
    }
}

/// Vérifie si un en-tête `If-None-Match` correspond à `etag` (ex. `"<sha256>"`).
pub fn etag_matches(if_none_match: &str, expected_etag: &str) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    trimmed.split(',').any(|part| {
        let token = part.trim();
        let token = token.strip_prefix("W/").unwrap_or(token).trim();
        token == expected_etag
    })
}

/// Parse un en-tête HTTP `Range: bytes=...` (plage unique RFC 9110).
/// Retourne `Some((start, end_inclusive))` ou `None` si invalide / hors bornes.
pub fn parse_http_range(header: &str, total_len: usize) -> Option<(usize, usize)> {
    if total_len == 0 {
        return None;
    }
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let suffix: usize = end_s.trim().parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        Some((start, total_len - 1))
    } else {
        let start: usize = start_s.trim().parse().ok()?;
        if start >= total_len {
            return None;
        }
        let end = if end_s.trim().is_empty() {
            total_len - 1
        } else {
            let parsed_end: usize = end_s.trim().parse().ok()?;
            if parsed_end < start {
                return None;
            }
            parsed_end.min(total_len - 1)
        };
        Some((start, end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_crypto::{DeviceIdentity, sign_module_manifest};

    fn build_signed(
        key: &DeviceIdentity,
        module: &str,
        version: &str,
        target: &str,
        data: &[u8],
    ) -> SignedModuleManifest {
        let sha256: [u8; 32] = Sha256::digest(data).into();
        let m = ModuleManifest {
            id: ModuleId::parse(module).unwrap(),
            version: version.into(),
            target: target.into(),
            sha256,
            size_bytes: data.len() as u64,
            min_core_version: "0.13.0".into(),
            published_at: 1_750_000_000,
            download_path: format!("/api/v1/modules/download/{module}/{version}/{target}"),
        };
        sign_module_manifest(key, &m).unwrap()
    }

    #[test]
    fn lru_eviction_et_relecture_disque_verifiee() {
        let dir = tempfile::tempdir().unwrap();
        let key = DeviceIdentity::generate().unwrap();
        // Cache mémoire borné à 20 octets : seul 1 artefact de 16 octets tient en RAM.
        let cache = ModulesCache::open(dir.path().to_path_buf(), 20).unwrap();

        let d1 = vec![0x11u8; 16];
        let d2 = vec![0x22u8; 16];
        let s1 = build_signed(&key, "remote", "1.0.0", "x86_64-unknown-linux-gnu", &d1);
        let s2 = build_signed(&key, "fleet", "1.0.0", "x86_64-unknown-linux-gnu", &d2);

        cache.ingest(s1, &key.public(), d1.clone()).unwrap();
        cache.ingest(s2, &key.public(), d2.clone()).unwrap();

        // d2 est en RAM (hit mémoire)
        let c2 = cache
            .get_artifact("fleet", "1.0.0", "x86_64-unknown-linux-gnu")
            .unwrap()
            .unwrap();
        assert!(c2.mem_hit);
        assert_eq!(*c2.bytes, d2);

        // d1 a été évincé de la RAM -> relecture disque (mem_hit = false), vérifié SHA-256
        let c1 = cache
            .get_artifact("remote", "1.0.0", "x86_64-unknown-linux-gnu")
            .unwrap()
            .unwrap();
        assert!(!c1.mem_hit);
        assert_eq!(*c1.bytes, d1);

        let st = cache.stats();
        assert_eq!(st.mem_hits, 1);
        assert_eq!(st.disk_hits, 1);
    }

    #[test]
    fn ingestion_rejette_sha256_ou_signature_invalide() {
        let dir = tempfile::tempdir().unwrap();
        let key = DeviceIdentity::generate().unwrap();
        let rogue = DeviceIdentity::generate().unwrap();
        let cache = ModulesCache::open(dir.path().to_path_buf(), 1024).unwrap();

        let data = b"sidecar-ok".to_vec();
        let signed = build_signed(&key, "remote", "1.0.0", "x86_64-unknown-linux-gnu", &data);

        // Mauvais SHA-256
        assert!(cache.ingest(signed.clone(), &key.public(), b"sidecar-NO".to_vec()).is_err());
        // Mauvaise clé de release
        assert!(cache.ingest(signed, &rogue.public(), data).is_err());
    }

    #[test]
    fn parse_range_et_etag() {
        assert_eq!(parse_http_range("bytes=0-9", 100), Some((0, 9)));
        assert_eq!(parse_http_range("bytes=50-", 100), Some((50, 99)));
        assert_eq!(parse_http_range("bytes=-10", 100), Some((90, 99)));
        assert_eq!(parse_http_range("bytes=0-500", 100), Some((0, 99)));
        assert!(parse_http_range("bytes=100-110", 100).is_none());
        assert!(parse_http_range("bytes=20-10", 100).is_none());

        assert!(etag_matches("\"abc\"", "\"abc\""));
        assert!(etag_matches("W/\"abc\"", "\"abc\""));
        assert!(etag_matches("*", "\"abc\""));
        assert!(!etag_matches("\"def\"", "\"abc\""));
    }
}
