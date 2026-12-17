//! Clé d'hôte SSH publique annoncée dans le Hello (Contrats v29) : analyse stricte d'une ligne `ssh-ed25519 AAAA… [commentaire]`
//! (format du fichier `ssh_host_ed25519_key.pub`). Jamais de clé privée : tout ce qui n'est pas une clé publique ed25519 est refusé.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

/// Algorithme de la seule clé d'hôte retenue.
pub const SSH_ED25519: &str = "ssh-ed25519";
/// Port SSH par défaut.
pub const DEFAULT_SSH_PORT: u16 = 22;
/// Taille maximale d'un fichier `.pub` lu (une clé ed25519 fait environ 100 octets).
pub const MAX_KEY_FILE: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SshKeyError {
    #[error("clé PRIVÉE refusée : seule la clé publique (.pub) est lue")]
    Private,
    #[error("format de clé publique invalide : {0}")]
    Invalid(&'static str),
    #[error("algorithme non pris en charge (ssh-ed25519 seulement)")]
    Algorithm,
}

/// Clé d'hôte publique ed25519, forme canonique `ssh-ed25519 <base64>` (sans commentaire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostKey {
    b64: String,
    blob: Vec<u8>,
}

impl SshHostKey {
    /// Analyse le contenu d'un fichier `.pub` (première ligne utile).
    pub fn parse(text: &str) -> Result<Self, SshKeyError> {
        if text.len() > MAX_KEY_FILE {
            return Err(SshKeyError::Invalid("trop long"));
        }
        let t = text.trim_start();
        if t.contains("PRIVATE KEY") || t.starts_with("-----BEGIN") || t.starts_with("openssh-key-v1") {
            return Err(SshKeyError::Private);
        }
        let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).ok_or(SshKeyError::Invalid("vide"))?;
        let mut it = line.split_whitespace();
        let algo = it.next().ok_or(SshKeyError::Invalid("vide"))?;
        if algo != SSH_ED25519 {
            return if algo.starts_with("ssh-") || algo.starts_with("ecdsa-") || algo.starts_with("sk-") { Err(SshKeyError::Algorithm) } else { Err(SshKeyError::Invalid("algorithme absent")) };
        }
        let b64 = it.next().ok_or(SshKeyError::Invalid("blob absent"))?;
        let blob = STANDARD.decode(b64).map_err(|_| SshKeyError::Invalid("base64"))?;
        // Blob SSH : chaîne « ssh-ed25519 » (u32 + 11 octets) puis clé (u32 = 32 + 32 octets).
        let mut want = Vec::with_capacity(51);
        want.extend_from_slice(&11u32.to_be_bytes());
        want.extend_from_slice(SSH_ED25519.as_bytes());
        want.extend_from_slice(&32u32.to_be_bytes());
        if blob.len() != 51 || blob[..19] != want[..] {
            return Err(SshKeyError::Invalid("blob ed25519 incorrect"));
        }
        // Forme canonique : réencodage (refuse un base64 non canonique ou avec rembourrage exotique).
        Ok(Self { b64: STANDARD.encode(&blob), blob })
    }

    /// Ligne `ssh-ed25519 AAAA…` (utilisable dans `known_hosts` après la liste des hôtes).
    pub fn line(&self) -> String {
        format!("{SSH_ED25519} {}", self.b64)
    }

    /// Empreinte `SHA256:…` (base64 sans rembourrage), comme `ssh-keygen -l`.
    pub fn fingerprint(&self) -> String {
        let d = Sha256::digest(&self.blob);
        format!("SHA256:{}", STANDARD.encode(d).trim_end_matches('='))
    }
}

/// Assainit une clé d'hôte reçue dans un Hello : forme canonique, ou `None` si invalide.
pub fn sanitize_host_key(s: &str) -> Option<String> {
    SshHostKey::parse(s).ok().map(|k| k.line())
}

/// Assainit un port SSH reçu : 1 à 65535.
pub fn sanitize_ssh_port(p: u16) -> Option<u16> {
    (p != 0).then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clé publique de test (jetable, générée pour ces tests ; aucune clé privée correspondante n'est conservée).
    pub(crate) fn sample() -> String {
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend((0..32u8).map(|i| i.wrapping_mul(7).wrapping_add(3)));
        format!("ssh-ed25519 {}", STANDARD.encode(blob))
    }

    #[test]
    fn cle_publique_valide_avec_commentaire() {
        let l = sample();
        let k = SshHostKey::parse(&format!("{l} root@machine\n")).unwrap();
        assert_eq!(k.line(), l);
        assert!(k.fingerprint().starts_with("SHA256:") && !k.fingerprint().ends_with('='));
        assert_eq!(sanitize_host_key(&format!("# c\n\n{l}\n")), Some(l));
    }

    #[test]
    fn cle_privee_refusee() {
        let p = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
        assert_eq!(SshHostKey::parse(p), Err(SshKeyError::Private));
        assert_eq!(SshHostKey::parse("openssh-key-v1\0xx"), Err(SshKeyError::Private));
        assert_eq!(SshHostKey::parse(&format!("{}\n{p}", sample())), Err(SshKeyError::Private), "clé privée collée à la suite");
    }

    #[test]
    fn formats_invalides_refuses() {
        assert!(SshHostKey::parse("").is_err());
        assert!(SshHostKey::parse("ssh-ed25519").is_err());
        assert!(SshHostKey::parse("ssh-ed25519 !!!pas-du-base64").is_err());
        assert!(SshHostKey::parse("ssh-ed25519 AAAA").is_err(), "blob trop court");
        assert_eq!(SshHostKey::parse("ssh-rsa AAAAB3NzaC1yc2E"), Err(SshKeyError::Algorithm));
        assert!(SshHostKey::parse("n-importe quoi").is_err());
        // blob d'un autre algorithme sous l'étiquette ed25519
        let mut b = vec![0, 0, 0, 7];
        b.extend_from_slice(b"ssh-rsa");
        b.extend(vec![1u8; 44]);
        assert!(SshHostKey::parse(&format!("ssh-ed25519 {}", STANDARD.encode(b))).is_err());
        assert!(SshHostKey::parse(&"a".repeat(MAX_KEY_FILE + 1)).is_err());
        assert_eq!(sanitize_host_key("zzz"), None);
        assert_eq!((sanitize_ssh_port(0), sanitize_ssh_port(2222)), (None, Some(2222)));
    }
}
