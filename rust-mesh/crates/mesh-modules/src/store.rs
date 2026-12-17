//! Store local partageable (`ModuleStore`) : écriture atomique (`.tmp` + vérification SHA-256 +
//! permissions `0755` sur Unix + `rename`) et lecture par chunks vérifiés pour les pairs du mesh.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use mesh_core::{ByteBuf, ModuleId, ModuleManifest};
use sha2::{Digest, Sha256};

use crate::distribution::{PeerChunkReq, PeerChunkResp, PeerModuleQuery, PeerModuleReply};

/// Taille par défaut d'un chunk P2P transféré sur le mesh (64 Kio).
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Store local des binaires sidecars vérifiés.
#[derive(Clone, Debug)]
pub struct ModuleStore {
    root_dir: PathBuf,
}

impl ModuleStore {
    /// Ouvre (ou crée) le répertoire de stockage local des sidecars.
    pub fn open(root_dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&root_dir)
            .with_context(|| format!("création du store modules {}", root_dir.display()))?;
        Ok(Self { root_dir })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Chemin déterministe d'un binaire sidecar (segments validés contre toute traversée de chemin).
    pub fn binary_path(&self, module: &ModuleId, version: &str, target: &str) -> Result<PathBuf> {
        validate_path_segment(version, "version")?;
        validate_path_segment(target, "target")?;
        Ok(self
            .root_dir
            .join(format!("{}-{}-{}.bin", module.as_str(), version, target)))
    }

    /// Chemin du fichier d'état persisté (`modules-status.json`).
    pub fn status_snapshot_path(&self) -> PathBuf {
        self.root_dir.join("modules-status.json")
    }

    /// Stocke atomiquement un binaire après vérification stricte de sa taille et de son SHA-256.
    /// Applique les permissions `0755` sur Unix avant le `rename`.
    pub fn put(&self, manifest: &ModuleManifest, data: &[u8]) -> Result<PathBuf> {
        if data.len() as u64 != manifest.size_bytes {
            bail!(
                "taille binaire incohérente pour {} : {} reçus, {} attendus",
                manifest.id,
                data.len(),
                manifest.size_bytes
            );
        }
        let digest: [u8; 32] = Sha256::digest(data).into();
        if digest != manifest.sha256 {
            bail!(
                "empreinte SHA-256 invalide pour {} (attendu {}, reçu {})",
                manifest.id,
                hex::encode(manifest.sha256),
                hex::encode(digest)
            );
        }

        let dest = self.binary_path(&manifest.id, &manifest.version, &manifest.target)?;
        let tmp = self.root_dir.join(format!(
            ".{}-{}-{}.tmp.{}",
            manifest.id.as_str(),
            manifest.version,
            manifest.target,
            std::process::id()
        ));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)
                .with_context(|| format!("création temporaire {}", tmp.display()))?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
                .with_context(|| format!("chmod 0755 sur {}", tmp.display()))?;
        }
        std::fs::rename(&tmp, &dest)
            .with_context(|| format!("rename atomique vers {}", dest.display()))?;
        Ok(dest)
    }

    /// Vérifie si le binaire correspondant au manifeste est présent localement et intact (SHA-256).
    pub fn get_verified(&self, manifest: &ModuleManifest) -> Result<Option<PathBuf>> {
        let path = self.binary_path(&manifest.id, &manifest.version, &manifest.target)?;
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)
            .with_context(|| format!("lecture binaire {}", path.display()))?;
        if bytes.len() as u64 != manifest.size_bytes {
            return Ok(None);
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != manifest.sha256 {
            return Ok(None);
        }
        Ok(Some(path))
    }

    /// Vérifie si un artefact identifié par `(module, version, target, sha256)` est présent et intact.
    pub fn has_verified_artifact(
        &self,
        module: &ModuleId,
        version: &str,
        target: &str,
        expected_sha256: &[u8; 32],
    ) -> Result<Option<u64>> {
        let path = self.binary_path(module, version, target)?;
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if &digest == expected_sha256 {
            Ok(Some(bytes.len() as u64))
        } else {
            Ok(None)
        }
    }

    /// Répond à une requête P2P `PeerModuleQuery` depuis ce store local.
    pub fn answer_query(&self, query: &PeerModuleQuery) -> Result<PeerModuleReply> {
        let Some(size_bytes) = self.has_verified_artifact(
            &query.module,
            &query.version,
            &query.target,
            &query.sha256,
        )?
        else {
            return Ok(PeerModuleReply {
                available: false,
                size_bytes: 0,
                chunk_size: DEFAULT_CHUNK_SIZE as u32,
                total_chunks: 0,
            });
        };
        let chunk_size = DEFAULT_CHUNK_SIZE as u32;
        let total_chunks = if size_bytes == 0 {
            0
        } else {
            size_bytes.div_ceil(u64::from(chunk_size)) as u32
        };
        Ok(PeerModuleReply {
            available: true,
            size_bytes,
            chunk_size,
            total_chunks,
        })
    }

    /// Lit un chunk vérifié pour servir un autre pair du mesh.
    pub fn read_chunk(&self, req: &PeerChunkReq) -> Result<PeerChunkResp> {
        if req.chunk_size == 0 || req.chunk_size as usize > 1024 * 1024 {
            bail!("taille de chunk invalide : {}", req.chunk_size);
        }
        let path = self.binary_path(&req.module, &req.version, &req.target)?;
        let bytes = std::fs::read(&path)
            .map_err(|_| anyhow!("artefact absent du store local : {}", path.display()))?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != req.sha256 {
            bail!("artefact local corrompu (SHA-256 incompatible)");
        }
        let cs = req.chunk_size as usize;
        let start = (req.chunk_index as usize).saturating_mul(cs);
        if start >= bytes.len() {
            bail!("chunk_index {} hors bornes (taille {})", req.chunk_index, bytes.len());
        }
        let end = start.saturating_add(cs).min(bytes.len());
        let slice = bytes[start..end].to_vec();
        let chunk_sha256: [u8; 32] = Sha256::digest(&slice).into();
        Ok(PeerChunkResp {
            chunk_index: req.chunk_index,
            data: ByteBuf(slice),
            chunk_sha256,
        })
    }
}

fn validate_path_segment(raw: &str, label: &str) -> Result<()> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 96 || s.contains('/') || s.contains('\\') || s.contains("..") {
        bail!("{label} invalide : « {raw} »");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("{label} invalide : « {raw} »");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_for(id: ModuleId, data: &[u8]) -> ModuleManifest {
        let sha256: [u8; 32] = Sha256::digest(data).into();
        ModuleManifest {
            id,
            version: "0.16.0".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            sha256,
            size_bytes: data.len() as u64,
            min_core_version: "0.13.0".into(),
            published_at: 1_750_000_000,
            download_path: "/api/v1/modules/download/remote/0.16.0/x86_64-unknown-linux-gnu".into(),
        }
    }

    #[test]
    fn put_atomique_permissions_et_lecture_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let store = ModuleStore::open(dir.path().to_path_buf()).unwrap();
        let payload = vec![0x42u8; 100_000];
        let m = manifest_for(ModuleId::remote(), &payload);

        let path = store.put(&m, &payload).unwrap();
        assert!(path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        assert!(store.get_verified(&m).unwrap().is_some());

        let q = PeerModuleQuery {
            module: m.id.clone(),
            version: m.version.clone(),
            target: m.target.clone(),
            sha256: m.sha256,
        };
        let rep = store.answer_query(&q).unwrap();
        assert!(rep.available);
        assert_eq!(rep.size_bytes, payload.len() as u64);
        assert_eq!(rep.total_chunks, 2);

        let mut reassembled = Vec::new();
        for idx in 0..rep.total_chunks {
            let chunk = store
                .read_chunk(&PeerChunkReq {
                    module: m.id.clone(),
                    version: m.version.clone(),
                    target: m.target.clone(),
                    sha256: m.sha256,
                    chunk_index: idx,
                    chunk_size: rep.chunk_size,
                })
                .unwrap();
            let check: [u8; 32] = Sha256::digest(&chunk.data.0).into();
            assert_eq!(check, chunk.chunk_sha256);
            reassembled.extend_from_slice(&chunk.data.0);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn put_rejette_sha256_invalide() {
        let dir = tempfile::tempdir().unwrap();
        let store = ModuleStore::open(dir.path().to_path_buf()).unwrap();
        let m = manifest_for(ModuleId::fleet(), b"expected");
        assert!(store.put(&m, b"tampered").is_err());
    }
}
