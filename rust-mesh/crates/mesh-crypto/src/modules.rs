//! Signature Ed25519 des manifestes de modules sidecars et chiffrement Post-Quantique
//! (**ML-KEM-768 FIPS 203 + ChaCha20-Poly1305**) des artefacts téléchargés depuis `mesh-tower`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use mesh_core::{
    ByteBuf, Key32, ModuleManifest, PQ_ENVELOPE_VERSION, PqArtifactEnvelope, SignedModuleManifest,
    from_cbor, random_bytes, sig_context, to_cbor,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::pq::{MLKEM768_CT_LEN, PqKeyPair, encapsulate};
use crate::{CryptoError, DeviceIdentity, Result, verify};

const PQ_ARTIFACT_KEY_DOMAIN: &[u8] = b"rust-mesh/pq-artifact-key/v1\0";

/// Signe un [`ModuleManifest`] en CBOR canonique avec la clé de release Ed25519
/// (séparation de domaine [`sig_context::MODULE_MANIFEST`]).
pub fn sign_module_manifest(
    release_key: &DeviceIdentity,
    manifest: &ModuleManifest,
) -> Result<SignedModuleManifest> {
    let body = to_cbor(manifest)?;
    let signature = release_key.sign(sig_context::MODULE_MANIFEST, &body);
    Ok(SignedModuleManifest { body: ByteBuf(body), signature })
}

/// Vérifie la signature Ed25519 d'un [`SignedModuleManifest`] contre `release_pub_key`
/// puis décode le [`ModuleManifest`] vérifié.
pub fn verify_module_manifest(
    release_pub_key: &Key32,
    signed: &SignedModuleManifest,
) -> Result<ModuleManifest> {
    if signed.body.0.is_empty() {
        return Err(CryptoError::Format("corps SignedModuleManifest vide".into()));
    }
    verify(
        release_pub_key,
        sig_context::MODULE_MANIFEST,
        &signed.body.0,
        &signed.signature,
    )?;
    let manifest: ModuleManifest = from_cbor(&signed.body.0)?;
    if manifest.version.trim().is_empty() || manifest.target.trim().is_empty() {
        return Err(CryptoError::Format(
            "manifeste de module incomplet (version ou target vide)".into(),
        ));
    }
    Ok(manifest)
}

/// Extension ergonomique permettant d'appeler `signed.verify(&release_pub_key)` directement.
pub trait VerifyModuleManifest {
    fn verify(&self, release_pub_key: &Key32) -> Result<ModuleManifest>;
}

impl VerifyModuleManifest for SignedModuleManifest {
    fn verify(&self, release_pub_key: &Key32) -> Result<ModuleManifest> {
        verify_module_manifest(release_pub_key, self)
    }
}

fn derive_artifact_key(shared_secret: &[u8; 32], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(PQ_ARTIFACT_KEY_DOMAIN);
    h.update(shared_secret);
    h.update(aad);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&h.finalize());
    key
}

/// Scelle un binaire sidecar dans une [`PqArtifactEnvelope`] protégée par **ML-KEM-768**
/// (encapsulation vers `ek_bytes`) + **ChaCha20-Poly1305** avec AAD liant
/// `(module_id, version, target, sha256)`.
pub fn seal_artifact_pq(
    ek_bytes: &[u8],
    manifest: &ModuleManifest,
    plaintext: &[u8],
) -> Result<PqArtifactEnvelope> {
    let digest: [u8; 32] = Sha256::digest(plaintext).into();
    if digest != manifest.sha256 {
        return Err(CryptoError::Format(
            "empreinte SHA-256 du binaire incohérente avec le manifeste".into(),
        ));
    }
    if plaintext.len() as u64 != manifest.size_bytes {
        return Err(CryptoError::Format(
            "taille du binaire incohérente avec le manifeste".into(),
        ));
    }

    let (mlkem_ct, shared_secret) = encapsulate(ek_bytes)?;
    let aad = manifest.artifact_aad();
    let key = derive_artifact_key(&shared_secret, &aad);
    let nonce_bytes = random_bytes::<12>()?;

    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
        .map_err(|_| CryptoError::Format("échec chiffrement ChaCha20-Poly1305 de l'artefact".into()))?;

    Ok(PqArtifactEnvelope {
        version: PQ_ENVELOPE_VERSION,
        module_id: manifest.id.clone(),
        module_version: manifest.version.clone(),
        target: manifest.target.clone(),
        sha256: manifest.sha256,
        mlkem_ct: ByteBuf(mlkem_ct),
        nonce: nonce_bytes,
        ciphertext: ByteBuf(ciphertext),
    })
}

/// Ouvre une [`PqArtifactEnvelope`] côté nœud : décapsule le secret **ML-KEM-768** avec `kp`,
/// déchiffre et authentifie via **ChaCha20-Poly1305** (avec AAD lié aux métadonnées), puis
/// revérifie l'empreinte SHA-256 du binaire en clair.
pub fn open_artifact_pq(kp: &PqKeyPair, envelope: &PqArtifactEnvelope) -> Result<Vec<u8>> {
    if envelope.version != PQ_ENVELOPE_VERSION {
        return Err(CryptoError::Format(format!(
            "version d'enveloppe PQ non supportée : {}",
            envelope.version
        )));
    }
    if envelope.mlkem_ct.0.len() != MLKEM768_CT_LEN {
        return Err(CryptoError::Format(format!(
            "taille ciphertext ML-KEM-768 invalide ({} o)",
            envelope.mlkem_ct.0.len()
        )));
    }

    let shared_secret = kp.decapsulate(&envelope.mlkem_ct.0)?;
    let aad = envelope.artifact_aad();
    let key = derive_artifact_key(&shared_secret, &aad);

    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce = Nonce::from(envelope.nonce);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload { msg: &envelope.ciphertext.0, aad: &aad },
        )
        .map_err(|_| CryptoError::BadSignature)?;

    let digest: [u8; 32] = Sha256::digest(&plaintext).into();
    if digest != envelope.sha256 {
        return Err(CryptoError::BadSignature);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::ModuleId;

    fn sample_manifest(payload: &[u8]) -> ModuleManifest {
        let sha256: [u8; 32] = Sha256::digest(payload).into();
        ModuleManifest {
            id: ModuleId::remote(),
            version: "0.16.0".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            sha256,
            size_bytes: payload.len() as u64,
            min_core_version: "0.13.0".into(),
            published_at: 1_750_000_000,
            download_path: "/api/v1/modules/download/remote/0.16.0/x86_64-unknown-linux-gnu".into(),
        }
    }

    #[test]
    fn manifest_ed25519_sign_verify_et_detection_falsification() {
        let release_key = DeviceIdentity::generate().unwrap();
        let rogue_key = DeviceIdentity::generate().unwrap();
        let manifest = sample_manifest(b"ELF-sidecar-remote-v0.16.0");

        let signed = sign_module_manifest(&release_key, &manifest).unwrap();
        let verified = signed.verify(&release_key.public()).unwrap();
        assert_eq!(verified, manifest);

        // Mauvaise clé de release rejetée
        assert!(matches!(
            signed.verify(&rogue_key.public()),
            Err(CryptoError::BadSignature)
        ));

        // Corps altéré (1 bit) rejeté
        let mut tampered = signed.clone();
        let last = tampered.body.0.len() - 1;
        tampered.body.0[last] ^= 0x01;
        assert!(matches!(
            tampered.verify(&release_key.public()),
            Err(CryptoError::BadSignature)
        ));

        // Séparation de domaine : signature sous un autre contexte rejetée
        let wrong_ctx = SignedModuleManifest {
            body: signed.body.clone(),
            signature: release_key.sign(sig_context::CONTROL, &signed.body.0),
        };
        assert!(matches!(
            wrong_ctx.verify(&release_key.public()),
            Err(CryptoError::BadSignature)
        ));
    }

    #[test]
    fn enveloppe_pq_mlkem768_seal_open_et_rejets() {
        let payload = b"binaire-sidecar-officiel-protege-post-quantique-ml-kem-768";
        let manifest = sample_manifest(payload);
        let kp = PqKeyPair::generate().unwrap();
        let other_kp = PqKeyPair::generate().unwrap();

        let env = seal_artifact_pq(&kp.encaps_key_bytes(), &manifest, payload).unwrap();
        let opened = open_artifact_pq(&kp, &env).unwrap();
        assert_eq!(opened, payload);

        // Mauvaise clé de décapsulation rejetée
        assert!(open_artifact_pq(&other_kp, &env).is_err());

        // Ciphertext AEAD altéré rejeté
        let mut bad_ct = env.clone();
        bad_ct.ciphertext.0[0] ^= 0xff;
        assert!(open_artifact_pq(&kp, &bad_ct).is_err());

        // Ciphertext ML-KEM altéré rejeté (implicit rejection -> clé dérivée différente -> AEAD échoue)
        let mut bad_kem = env.clone();
        bad_kem.mlkem_ct.0[0] ^= 0x80;
        assert!(open_artifact_pq(&kp, &bad_kem).is_err());

        // AAD altéré (changement de version / target / module_id / sha256) rejeté
        let mut bad_ver = env.clone();
        bad_ver.module_version = "0.16.1".into();
        assert!(open_artifact_pq(&kp, &bad_ver).is_err());

        let mut bad_target = env.clone();
        bad_target.target = "aarch64-unknown-linux-gnu".into();
        assert!(open_artifact_pq(&kp, &bad_target).is_err());

        let mut bad_id = env.clone();
        bad_id.module_id = ModuleId::fleet();
        assert!(open_artifact_pq(&kp, &bad_id).is_err());

        let mut bad_sha = env.clone();
        bad_sha.sha256[0] ^= 1;
        assert!(open_artifact_pq(&kp, &bad_sha).is_err());
    }
}
