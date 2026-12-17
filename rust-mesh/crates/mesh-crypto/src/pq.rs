//! Échange de clé post-quantique hybride **ML-KEM-768** (NIST FIPS 203) pour dériver
//! une clé pré-partagée WireGuard 256 bits (`preshared_key` de `boringtun::Tunn`).
//!
//! En combinant le secret partagé ML-KEM-768 (résistant aux attaques quantiques *Harvest Now,
//! Decrypt Later*) avec l'échange X25519 natif du protocole WireGuard (`Noise_IKpsk2`), chaque
//! session tunnel bénéficie d'une sécurité hybride classique + post-quantique sans dépendance C
//! (Rust pur, compatible Linux/Windows/macOS/Android).

use crate::{CryptoError, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use mesh_core::{Key32, MeshId, NodeId};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Taille d'une clé d'encapsulation ML-KEM-768 (FIPS 203, 1184 octets).
pub const MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN;
/// Taille d'un texte chiffré ML-KEM-768 (FIPS 203, 1088 octets).
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN;
/// Taille de la clé pré-partagée WireGuard (256 bits).
pub const WG_PSK_LEN: usize = 32;

const WG_PSK_DOMAIN: &[u8] = b"rust-mesh/wg-psk-mlkem768/v1\0";

/// Paire de clés éphémères ML-KEM-768 (FIPS 203) côté initiateur.
/// La clé de décapsulation (`DecapsKey`) implémente `ZeroizeOnDrop` dans `fips203`.
pub struct PqKeyPair {
    ek: ml_kem_768::EncapsKey,
    dk: ml_kem_768::DecapsKey,
}

impl std::fmt::Debug for PqKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PqKeyPair(ML-KEM-768)")
    }
}

impl PqKeyPair {
    /// Génère une nouvelle paire éphémère ML-KEM-768 à partir du CSPRNG système.
    pub fn generate() -> Result<Self> {
        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|e| CryptoError::Format(format!("échec génération ML-KEM-768 : {e}")))?;
        Ok(Self { ek, dk })
    }

    /// Sérialise la clé publique d'encapsulation (1184 octets).
    pub fn encaps_key_bytes(&self) -> Vec<u8> {
        self.ek.clone().into_bytes().to_vec()
    }

    /// Décapsule un texte chiffré ML-KEM-768 (1088 octets) en un secret partagé 256 bits effacé au Drop.
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let arr: [u8; MLKEM768_CT_LEN] = ct_bytes
            .try_into()
            .map_err(|_| CryptoError::Format(format!("ciphertext ML-KEM-768 invalide ({} o)", ct_bytes.len())))?;
        let ct = ml_kem_768::CipherText::try_from_bytes(arr)
            .map_err(|e| CryptoError::Format(format!("ciphertext ML-KEM-768 corrompu : {e}")))?;
        let ss = self
            .dk
            .try_decaps(&ct)
            .map_err(|e| CryptoError::Format(format!("échec décapsulation ML-KEM-768 : {e}")))?;
        Ok(Zeroizing::new(ss.into_bytes()))
    }
}

/// Côté répondeur : encapsule un secret partagé aléatoire pour la clé publique `ek_bytes` (1184 octets).
/// Retourne `(ciphertext_1088_octets, secret_partagé_32_octets)`.
pub fn encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let arr: [u8; MLKEM768_EK_LEN] = ek_bytes
        .try_into()
        .map_err(|_| CryptoError::Format(format!("clé publique ML-KEM-768 invalide ({} o)", ek_bytes.len())))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(arr)
        .map_err(|e| CryptoError::Format(format!("clé publique ML-KEM-768 corrompue : {e}")))?;
    let (ss, ct) = ek
        .try_encaps()
        .map_err(|e| CryptoError::Format(format!("échec encapsulation ML-KEM-768 : {e}")))?;
    Ok((ct.into_bytes().to_vec(), Zeroizing::new(ss.into_bytes())))
}

/// Dérive la clé pré-partagée WireGuard 256 bits (`preshared_key`) à partir du secret ML-KEM-768
/// et du contexte de session (mesh, identités et clés WG triées canoniquement, époque de négociation).
///
/// L'ordre canonique garantit que les deux pairs dérivent la même clé indépendamment de l'ordre des arguments.
pub fn derive_wg_psk(
    shared_secret: &[u8; 32],
    mesh_id: &MeshId,
    node_a: &NodeId,
    wg_a: &Key32,
    node_b: &NodeId,
    wg_b: &Key32,
    epoch: u64,
) -> Zeroizing<[u8; WG_PSK_LEN]> {
    let ((n1, w1), (n2, w2)) = if node_a.0 <= node_b.0 {
        ((node_a, wg_a), (node_b, wg_b))
    } else {
        ((node_b, wg_b), (node_a, wg_a))
    };
    let mut h = Sha256::new();
    h.update(WG_PSK_DOMAIN);
    h.update(mesh_id.0);
    h.update(n1.0);
    h.update(w1.0);
    h.update(n2.0);
    h.update(w2.0);
    h.update(epoch.to_be_bytes());
    h.update(shared_secret);
    let digest = h.finalize();
    let mut out = Zeroizing::new([0u8; WG_PSK_LEN]);
    out.copy_from_slice(&digest);
    out
}

/// Session AEAD bidirectionnelle (XChaCha20-Poly1305) dérivée d'un échange hybride
/// X25519 + ML-KEM-768, avec clés directionnelles (`c2s`/`s2c`) effacées au Drop et
/// compteurs de nonce monotones (rejet automatique de tout rejeu, réordonnancement ou altération).
pub struct SessionCipher {
    tx_key: Zeroizing<[u8; 32]>,
    rx_key: Zeroizing<[u8; 32]>,
    tx_seq: u64,
    rx_seq: u64,
}

impl std::fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionCipher(XChaCha20-Poly1305/HybridPQ)")
    }
}

impl SessionCipher {
    /// Dérive les clés directionnelles `c2s` et `s2c` à partir des secrets partagés X25519 et ML-KEM-768
    /// ainsi que du transcript authentifié du handshake.
    pub fn from_hybrid_secrets(
        x25519_ss: &[u8; 32],
        mlkem_ss: &[u8; 32],
        transcript: &[u8],
        is_client: bool,
    ) -> Self {
        let derive = |label: &[u8]| -> Zeroizing<[u8; 32]> {
            let mut h = Sha256::new();
            h.update(label);
            h.update(x25519_ss);
            h.update(mlkem_ss);
            h.update(transcript);
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(&h.finalize());
            out
        };
        let c2s = derive(b"rust-mesh/raft-aead-c2s/v1\0");
        let s2c = derive(b"rust-mesh/raft-aead-s2c/v1\0");
        let (tx_key, rx_key) = if is_client { (c2s, s2c) } else { (s2c, c2s) };
        Self { tx_key, rx_key, tx_seq: 0, rx_seq: 0 }
    }

    fn nonce_of(seq: u64) -> XNonce {
        let mut n = [0u8; 24];
        n[16..24].copy_from_slice(&seq.to_be_bytes());
        XNonce::from(n)
    }

    /// Chiffre une trame avec le compteur monotone `tx_seq` (AAD = `tx_seq`).
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let seq = self.tx_seq;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| CryptoError::Format("compteur de trames AEAD saturé".into()))?;
        let cipher = XChaCha20Poly1305::new((&*self.tx_key).into());
        let nonce = Self::nonce_of(seq);
        let aad = seq.to_be_bytes();
        cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| CryptoError::Format("échec chiffrement AEAD de session".into()))
    }

    /// Déchiffre et authentifie une trame avec le compteur monotone attendu `rx_seq`.
    pub fn decrypt_frame(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let seq = self.rx_seq;
        let cipher = XChaCha20Poly1305::new((&*self.rx_key).into());
        let nonce = Self::nonce_of(seq);
        let aad = seq.to_be_bytes();
        let plain = cipher
            .decrypt(&nonce, Payload { msg: ciphertext, aad: &aad })
            .map_err(|_| CryptoError::BadSignature)?;
        self.rx_seq = self
            .rx_seq
            .checked_add(1)
            .ok_or_else(|| CryptoError::Format("compteur de trames AEAD saturé".into()))?;
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cipher_bidirectionnel_et_anti_rejeu() {
        let mut cli = SessionCipher::from_hybrid_secrets(&[1u8; 32], &[2u8; 32], b"tr", true);
        let mut srv = SessionCipher::from_hybrid_secrets(&[1u8; 32], &[2u8; 32], b"tr", false);

        let ct1 = cli.encrypt_frame(b"hello raft").unwrap();
        assert_ne!(ct1, b"hello raft");
        assert_eq!(srv.decrypt_frame(&ct1).unwrap(), b"hello raft");
        // Rejeu de la même trame : compteur rx_seq avancé -> rejeté.
        assert!(srv.decrypt_frame(&ct1).is_err());

        // Direction inverse
        let ct2 = srv.encrypt_frame(b"ack").unwrap();
        assert_eq!(cli.decrypt_frame(&ct2).unwrap(), b"ack");

        // Altération d'un octet -> rejeté.
        let mut ct3 = cli.encrypt_frame(b"snapshot").unwrap();
        ct3[0] ^= 0xff;
        assert!(srv.decrypt_frame(&ct3).is_err());
    }

    #[test]
    fn mlkem768_aller_retour_et_symetrie_psk() {
        let kp = PqKeyPair::generate().unwrap();
        let ek = kp.encaps_key_bytes();
        assert_eq!(ek.len(), MLKEM768_EK_LEN);

        let (ct, ss_resp) = encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), MLKEM768_CT_LEN);

        let ss_init = kp.decapsulate(&ct).unwrap();
        assert_eq!(*ss_init, *ss_resp);

        let mesh = MeshId([0x42; 16]);
        let a = NodeId([0x01; 16]);
        let b = NodeId([0x02; 16]);
        let wga = Key32([0xaa; 32]);
        let wgb = Key32([0xbb; 32]);

        let psk_ab = derive_wg_psk(&ss_init, &mesh, &a, &wga, &b, &wgb, 1);
        let psk_ba = derive_wg_psk(&ss_resp, &mesh, &b, &wgb, &a, &wga, 1);
        assert_eq!(*psk_ab, *psk_ba);

        // Séparation d'époque et de mesh
        let psk_ep2 = derive_wg_psk(&ss_init, &mesh, &a, &wga, &b, &wgb, 2);
        assert_ne!(*psk_ab, *psk_ep2);
        let psk_other_mesh = derive_wg_psk(&ss_init, &MeshId([0x99; 16]), &a, &wga, &b, &wgb, 1);
        assert_ne!(*psk_ab, *psk_other_mesh);
    }

    #[test]
    fn mlkem768_rejette_tailles_invalides() {
        let kp = PqKeyPair::generate().unwrap();
        assert!(encapsulate(&[0u8; 10]).is_err());
        assert!(kp.decapsulate(&[0u8; 10]).is_err());
    }
}
