//! Chiffrement au repos de l'état de l'autorité (journal Raft, instantanés, clé d'autorité) — Contrats v11.
//!
//! XChaCha20-Poly1305 avec une clé de 32 octets fournie par `MESH_STATE_KEY_FILE` (secret monté, jamais écrit en clair
//! sur le disque de données). Format : `MRS1` + nonce (24 octets) + texte chiffré (étiquette Poly1305 incluse).
//! Le nonce est tiré au hasard pour chaque écriture (XChaCha : 192 bits, aucun risque de collision).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAGIC: &[u8; 4] = b"MRS1";

#[derive(Debug, thiserror::Error)]
pub enum AtRestError {
    #[error("clé d'état absente : MESH_STATE_KEY_FILE est obligatoire")]
    MissingKey,
    #[error("clé d'état invalide : {0}")]
    BadKey(String),
    #[error("générateur aléatoire indisponible : {0}")]
    Random(String),
    #[error("échec du chiffrement au repos")]
    Encrypt,
    #[error("données chiffrées illisibles ou clé d'état incorrecte")]
    Decrypt,
    #[error("données non chiffrées alors qu'une clé d'état est configurée")]
    NotEncrypted,
}

/// Clé de chiffrement de l'état (32 octets), effacée de la RAM au Drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StateKey([u8; 32]);

impl std::fmt::Debug for StateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StateKey(***)")
    }
}

impl StateKey {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    /// Lit un fichier contenant 32 octets bruts, ou 64 caractères hexadécimaux, ou 44 caractères base64 (espaces finaux ignorés).
    pub fn from_file(path: &std::path::Path) -> Result<Self, AtRestError> {
        let raw = Zeroizing::new(
            std::fs::read(path).map_err(|e| AtRestError::BadKey(format!("{} : {e}", path.display())))?,
        );
        Self::parse(&raw)
    }

    pub fn parse(raw: &[u8]) -> Result<Self, AtRestError> {
        if let Ok(b) = <[u8; 32]>::try_from(raw) {
            return Ok(Self(b));
        }
        let text = Zeroizing::new(String::from_utf8_lossy(raw).into_owned());
        let t = text.trim();
        if t.len() == 64 && let Ok(v) = hex::decode(t).map(Zeroizing::new) && let Ok(b) = <[u8; 32]>::try_from(v.as_slice()) {
            return Ok(Self(b));
        }
        if let Ok(v) = mesh_core::b64_decode(t).map(Zeroizing::new) && let Ok(b) = <[u8; 32]>::try_from(v.as_slice()) {
            return Ok(Self(b));
        }
        Err(AtRestError::BadKey("32 octets bruts, 64 caractères hexadécimaux ou 44 caractères base64 attendus".into()))
    }

    /// Clé de `MESH_STATE_KEY_FILE`, si la variable est définie.
    pub fn from_env() -> Result<Option<Self>, AtRestError> {
        match std::env::var("MESH_STATE_KEY_FILE").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            Some(p) => Self::from_file(std::path::Path::new(&p)).map(Some),
            None => Ok(None),
        }
    }

    /// Chiffre `plain` ; `aad` (par ex. le nom du fichier) est authentifié mais non stocké.
    pub fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, AtRestError> {
        let nonce = mesh_core::random_bytes::<24>().map_err(|e| AtRestError::Random(e.to_string()))?;
        let c = XChaCha20Poly1305::new((&self.0).into());
        let ct = c.encrypt((&nonce).into(), Payload { msg: plain, aad }).map_err(|_| AtRestError::Encrypt)?;
        let mut out = Vec::with_capacity(4 + 24 + ct.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&self, aad: &[u8], data: &[u8]) -> Result<Vec<u8>, AtRestError> {
        if !is_sealed(data) {
            return Err(AtRestError::NotEncrypted);
        }
        let c = XChaCha20Poly1305::new((&self.0).into());
        let nonce = XNonce::try_from(&data[4..28]).map_err(|_| AtRestError::Decrypt)?;
        c.decrypt(&nonce, Payload { msg: &data[28..], aad }).map_err(|_| AtRestError::Decrypt)
    }
}

/// Les données portent l'en-tête de chiffrement au repos.
pub fn is_sealed(data: &[u8]) -> bool {
    data.len() >= 4 + 24 + 16 && &data[..4] == MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_mauvaise_cle_et_aad() {
        let k = StateKey::from_bytes([7; 32]);
        let s = k.seal(b"f", b"secret").unwrap();
        assert!(is_sealed(&s) && !s.windows(6).any(|w| w == b"secret"));
        assert_eq!(k.open(b"f", &s).unwrap(), b"secret");
        assert!(matches!(StateKey::from_bytes([8; 32]).open(b"f", &s), Err(AtRestError::Decrypt)));
        assert!(matches!(k.open(b"g", &s), Err(AtRestError::Decrypt)));
        assert!(matches!(k.open(b"f", b"clair"), Err(AtRestError::NotEncrypted)));
    }

    #[test]
    fn formats_de_cle() {
        assert!(StateKey::parse(&[1u8; 32]).is_ok());
        assert!(StateKey::parse("ab".repeat(32).as_bytes()).is_ok());
        assert!(StateKey::parse(mesh_core::b64_encode(&[3u8; 32]).as_bytes()).is_ok());
        assert!(StateKey::parse(b"trop court").is_err());
    }
}
