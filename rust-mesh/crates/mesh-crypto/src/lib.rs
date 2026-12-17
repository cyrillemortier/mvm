//! Primitives cryptographiques de rust-mesh.
//!
//! - Identité device : Ed25519 (signature des certificats, demandes, messages
//!   de contrôle).
//! - Transport : clés X25519 WireGuard (type ré-exporté par boringtun).
//!
//! Aucune primitive n'est implémentée ici : on assemble ed25519-dalek et les
//! types x25519 de boringtun, avec séparation de domaine systématique.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use mesh_core::{
    Invite, InviteBody, JoinRequest, NetworkPolicy, RemoteControlDecision, RemoteControlRequest,
    ReplaceProof, ReplaceStatement, RevocationList, SignedNetworkPolicy,
    SignedRemoteControlDecision, SignedRemoteControlRequest, SignedRevocationList,
    MAX_CRL_ENTRIES, JoinRequestBody, Key32, MeshParams, MemberCert, MeshId, NodeId, Sig64,
    SignedCert, ByteBuf, from_cbor, random_bytes, sig_context, to_cbor,
};

pub use boringtun::x25519;

pub mod atrest;
pub use atrest::{AtRestError, StateKey};
pub mod license;
pub mod modules;
pub use modules::{
    VerifyModuleManifest, open_artifact_pq, seal_artifact_pq, sign_module_manifest,
    verify_module_manifest,
};
pub mod pq;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("signature invalide")]
    BadSignature,
    #[error("clé publique invalide")]
    BadPublicKey,
    #[error("certificat d'un autre mesh")]
    WrongMesh,
    #[error("certificat expiré")]
    Expired,
    #[error("format : {0}")]
    Format(String),
}

impl From<mesh_core::CoreError> for CryptoError {
    fn from(e: mesh_core::CoreError) -> Self {
        CryptoError::Format(e.to_string())
    }
}

pub mod federation;
pub mod threshold;

pub type Result<T> = std::result::Result<T, CryptoError>;

fn with_ctx(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ctx.len() + msg.len());
    v.extend_from_slice(ctx);
    v.extend_from_slice(msg);
    v
}

// ---------------------------------------------------------------------------
// Identité device (Ed25519)
// ---------------------------------------------------------------------------

/// Clé d'identité persistante d'un device. Générée localement, jamais exportée.
pub struct DeviceIdentity {
    signing: SigningKey,
}

impl DeviceIdentity {
    pub fn generate() -> Result<Self> {
        let seed = random_bytes::<32>()?;
        Ok(Self::from_seed(seed))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { signing: SigningKey::from_bytes(&seed) }
    }

    /// Graine secrète (à stocker en 0600).
    pub fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn public(&self) -> Key32 {
        Key32(self.signing.verifying_key().to_bytes())
    }

    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Sig64 {
        let sig: Signature = self.signing.sign(&with_ctx(ctx, msg));
        Sig64(sig.to_bytes())
    }
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceIdentity({})", self.public())
    }
}

pub fn verify(public: &Key32, ctx: &[u8], msg: &[u8], sig: &Sig64) -> Result<()> {
    let vk = VerifyingKey::from_bytes(public.as_bytes()).map_err(|_| CryptoError::BadPublicKey)?;
    let sig = Signature::from_bytes(sig.as_bytes());
    vk.verify_strict(&with_ctx(ctx, msg), &sig)
        .map_err(|_| CryptoError::BadSignature)
}

// ---------------------------------------------------------------------------
// Clés WireGuard (X25519)
// ---------------------------------------------------------------------------

/// Paire de clés WireGuard. Rotative indépendamment de l'identité device.
pub struct WgKeys {
    secret: x25519::StaticSecret,
}

impl WgKeys {
    pub fn generate() -> Result<Self> {
        Ok(Self::from_bytes(random_bytes::<32>()?))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { secret: x25519::StaticSecret::from(bytes) }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    pub fn public(&self) -> Key32 {
        Key32(x25519::PublicKey::from(&self.secret).to_bytes())
    }

    pub fn static_secret(&self) -> x25519::StaticSecret {
        self.secret.clone()
    }
}

impl Clone for WgKeys {
    fn clone(&self) -> Self {
        Self { secret: self.secret.clone() }
    }
}

impl std::fmt::Debug for WgKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WgKeys({})", self.public())
    }
}

// ---------------------------------------------------------------------------
// Certificats de membre
// ---------------------------------------------------------------------------

/// Signe un certificat avec la clé de l'autorité du mesh.
pub fn sign_cert(authority: &DeviceIdentity, cert: &MemberCert) -> Result<SignedCert> {
    let body = to_cbor(cert)?;
    let signature = authority.sign(sig_context::MEMBER_CERT, &body);
    Ok(SignedCert { body: ByteBuf(body), signature })
}

/// Vérifie signature, mesh et expiration ; retourne le certificat décodé.
pub fn verify_cert(
    authority_key: &Key32,
    mesh_id: &MeshId,
    signed: &SignedCert,
    now_secs: u64,
) -> Result<MemberCert> {
    verify(authority_key, sig_context::MEMBER_CERT, &signed.body.0, &signed.signature)?;
    let cert: MemberCert = from_cbor(&signed.body.0)?;
    if &cert.mesh_id != mesh_id {
        return Err(CryptoError::WrongMesh);
    }
    if cert.is_expired(now_secs) {
        return Err(CryptoError::Expired);
    }
    Ok(cert)
}

// ---------------------------------------------------------------------------
// Demandes d'adhésion
// ---------------------------------------------------------------------------

pub fn sign_join_request(identity: &DeviceIdentity, body: &JoinRequestBody) -> Result<JoinRequest> {
    let bytes = to_cbor(body)?;
    let signature = identity.sign(sig_context::JOIN_REQUEST, &bytes);
    Ok(JoinRequest { body: ByteBuf(bytes), signature })
}

/// Vérifie la preuve de possession : la demande est signée par la clé
/// d'identité qu'elle déclare.
pub fn verify_join_request(req: &JoinRequest) -> Result<JoinRequestBody> {
    let body: JoinRequestBody = from_cbor(&req.body.0)?;
    verify(&body.identity_key, sig_context::JOIN_REQUEST, &req.body.0, &req.signature)?;
    Ok(body)
}

/// Texte à signer par l'ancienne identité pour un remplacement (Contrats v10).
fn replace_statement(old: &NodeId, new: &JoinRequestBody) -> Result<Vec<u8>> {
    Ok(to_cbor(&ReplaceStatement {
        old_node_id: *old,
        new_node_id: new.node_id,
        new_identity_key: new.identity_key,
        new_wg_key: new.wg_key,
        created_at: new.created_at,
    })?)
}

/// Preuve de remplacement : l'ancienne identité signe « l'ancien nœud `old` est remplacé par cette demande ».
/// `new.replaces` n'entre pas dans le texte signé (la preuve ne peut pas se contenir elle-même).
pub fn sign_replace_proof(old_identity: &DeviceIdentity, old: &NodeId, new: &JoinRequestBody) -> Result<ReplaceProof> {
    let signature = old_identity.sign(sig_context::REPLACE, &replace_statement(old, new)?);
    Ok(ReplaceProof { node_id: *old, signature })
}

/// Vérifie une preuve avec la clé d'identité de l'ancien certificat (registre de l'autorité).
pub fn verify_replace_proof(old_identity_key: &Key32, proof: &ReplaceProof, new: &JoinRequestBody) -> Result<()> {
    verify(old_identity_key, sig_context::REPLACE, &replace_statement(&proof.node_id, new)?, &proof.signature)
}

// ---------------------------------------------------------------------------
// Invitations
// ---------------------------------------------------------------------------

pub fn sign_invite(authority: &DeviceIdentity, body: &InviteBody) -> Result<Invite> {
    let bytes = to_cbor(body)?;
    let signature = authority.sign(sig_context::INVITE, &bytes);
    Ok(Invite { body: ByteBuf(bytes), signature })
}

/// Vérifie une invitation auto-portante : signature par `mesh.authority_key`
/// (déclarée dans le corps) et expiration. L'appelant doit encore comparer
/// la clé d'autorité à celle qu'il attend (`verify_invite_for`).
pub fn verify_invite(invite: &Invite, now_secs: u64) -> Result<InviteBody> {
    let body: InviteBody = from_cbor(&invite.body.0)?;
    verify(&body.mesh.authority_key, sig_context::INVITE, &invite.body.0, &invite.signature)?;
    if now_secs >= body.expires_at {
        return Err(CryptoError::Expired);
    }
    Ok(body)
}

/// Vérifie l'invitation ET qu'elle appartient au mesh `mesh` connu de l'appelant
/// (même mesh_id et même clé d'autorité).
pub fn verify_invite_for(invite: &Invite, mesh: &MeshParams, now_secs: u64) -> Result<InviteBody> {
    let body = verify_invite(invite, now_secs)?;
    if body.mesh.mesh_id != mesh.mesh_id || body.mesh.authority_key != mesh.authority_key {
        return Err(CryptoError::WrongMesh);
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// Listes de révocation
// ---------------------------------------------------------------------------

pub fn sign_revocations(authority: &DeviceIdentity, list: &RevocationList) -> Result<SignedRevocationList> {
    let body = to_cbor(list)?;
    let signature = authority.sign(sig_context::REVOCATION_LIST, &body);
    Ok(SignedRevocationList { body: ByteBuf(body), signature })
}

/// Vérifie signature (clé d'autorité du mesh), mesh_id et taille ; retourne la liste décodée.
/// La monotonie de `version` est vérifiée par l'appelant, qui connaît la version courante.
pub fn verify_revocations(
    authority_key: &Key32,
    mesh_id: &MeshId,
    signed: &SignedRevocationList,
) -> Result<RevocationList> {
    verify(authority_key, sig_context::REVOCATION_LIST, &signed.body.0, &signed.signature)?;
    let list: RevocationList = from_cbor(&signed.body.0)?;
    if &list.mesh_id != mesh_id {
        return Err(CryptoError::WrongMesh);
    }
    if list.entries.len() > MAX_CRL_ENTRIES {
        return Err(CryptoError::Format(format!("plus de {MAX_CRL_ENTRIES} entrées")));
    }
    Ok(list)
}

// ---------------------------------------------------------------------------
// Contexte du mesh (Contrats v13)
// ---------------------------------------------------------------------------

pub fn sign_context(authority: &DeviceIdentity, ctx: &mesh_core::MeshContext) -> Result<mesh_core::SignedContext> {
    let body = to_cbor(ctx)?;
    if body.len() > mesh_core::MAX_CONTEXT_BYTES {
        return Err(CryptoError::Format(format!("contexte de plus de {} octets", mesh_core::MAX_CONTEXT_BYTES)));
    }
    let signature = authority.sign(sig_context::MESH_CONTEXT, &body);
    Ok(mesh_core::SignedContext { body: ByteBuf(body), signature })
}

/// Vérifie signature (clé d'autorité du mesh), mesh_id, taille, et la liste de révocation embarquée.
pub fn verify_context(mesh: &MeshParams, signed: &mesh_core::SignedContext) -> Result<mesh_core::MeshContext> {
    if signed.body.0.len() > mesh_core::MAX_CONTEXT_BYTES {
        return Err(CryptoError::Format("contexte trop grand".into()));
    }
    verify(&mesh.authority_key, sig_context::MESH_CONTEXT, &signed.body.0, &signed.signature)?;
    let ctx: mesh_core::MeshContext = from_cbor(&signed.body.0)?;
    if ctx.mesh.mesh_id != mesh.mesh_id || ctx.mesh.authority_key != mesh.authority_key {
        return Err(CryptoError::WrongMesh);
    }
    if let Some(crl) = &ctx.crl {
        let l = verify_revocations(&mesh.authority_key, &mesh.mesh_id, crl)?;
        if l.version != ctx.crl_version {
            return Err(CryptoError::Format("version de la liste de révocation incohérente".into()));
        }
    }
    // Les accords de fédération sont affichés tels quels : un accord aux signatures invalides est ignoré à l'usage
    // (`federation::agreement_status`), pas une raison de rejeter tout le contexte (l'autorité l'a signé).
    Ok(ctx)
}

// ---------------------------------------------------------------------------
// Politique réseau distribuée & consentement prise de contrôle (v0.13.0)
// ---------------------------------------------------------------------------

/// Signe une [`NetworkPolicy`] avec la clé d'autorité (contexte `NETWORK_POLICY`).
pub fn sign_network_policy(authority: &DeviceIdentity, policy: &NetworkPolicy) -> Result<SignedNetworkPolicy> {
    let body = to_cbor(policy)?;
    let signature = authority.sign(sig_context::NETWORK_POLICY, &body);
    Ok(SignedNetworkPolicy { body: ByteBuf(body), signature })
}

/// Vérifie la signature d'une [`SignedNetworkPolicy`] et retourne la politique décodée.
pub fn verify_network_policy(authority_key: &Key32, signed: &SignedNetworkPolicy) -> Result<NetworkPolicy> {
    verify(authority_key, sig_context::NETWORK_POLICY, &signed.body.0, &signed.signature)?;
    Ok(from_cbor(&signed.body.0)?)
}

/// Signe une [`RemoteControlRequest`] avec la clé d'identité de l'`Admin` (contexte `REMOTE_CONTROL_REQ`).
pub fn sign_remote_control_request(admin: &DeviceIdentity, req: &RemoteControlRequest) -> Result<SignedRemoteControlRequest> {
    let body = to_cbor(req)?;
    let signature = admin.sign(sig_context::REMOTE_CONTROL_REQ, &body);
    Ok(SignedRemoteControlRequest { body: ByteBuf(body), signature })
}

/// Vérifie la signature, le rôle `Admin`, le `mesh_id`, l'émetteur et l'expiration d'une demande de prise de contrôle.
pub fn verify_remote_control_request(
    admin_cert: &MemberCert,
    expected_mesh: &MeshId,
    signed: &SignedRemoteControlRequest,
    now: u64,
) -> Result<RemoteControlRequest> {
    if !admin_cert.can_admin_mesh(expected_mesh) {
        return Err(CryptoError::WrongMesh);
    }
    verify(&admin_cert.identity_key, sig_context::REMOTE_CONTROL_REQ, &signed.body.0, &signed.signature)?;
    let req: RemoteControlRequest = from_cbor(&signed.body.0)?;
    if req.mesh_id != *expected_mesh || req.admin_node_id != admin_cert.node_id {
        return Err(CryptoError::WrongMesh);
    }
    if req.expires_at <= now {
        return Err(CryptoError::Expired);
    }
    Ok(req)
}

/// Signe une [`RemoteControlDecision`] avec la clé d'identité de l'`Endpoint` (contexte `REMOTE_CONTROL_DEC`).
pub fn sign_remote_control_decision(endpoint: &DeviceIdentity, dec: &RemoteControlDecision) -> Result<SignedRemoteControlDecision> {
    let body = to_cbor(dec)?;
    let signature = endpoint.sign(sig_context::REMOTE_CONTROL_DEC, &body);
    Ok(SignedRemoteControlDecision { body: ByteBuf(body), signature })
}

/// Vérifie la signature, le `mesh_id` et l'identité de l'`Endpoint` sur une décision de consentement.
pub fn verify_remote_control_decision(
    endpoint_cert: &MemberCert,
    expected_mesh: &MeshId,
    signed: &SignedRemoteControlDecision,
) -> Result<RemoteControlDecision> {
    if endpoint_cert.mesh_id != *expected_mesh {
        return Err(CryptoError::WrongMesh);
    }
    verify(&endpoint_cert.identity_key, sig_context::REMOTE_CONTROL_DEC, &signed.body.0, &signed.signature)?;
    let dec: RemoteControlDecision = from_cbor(&signed.body.0)?;
    if dec.mesh_id != *expected_mesh || dec.target_node_id != endpoint_cert.node_id {
        return Err(CryptoError::WrongMesh);
    }
    Ok(dec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::NodeId;
    use std::net::Ipv4Addr;

    fn cert(mesh_id: MeshId, expires_at: Option<u64>) -> MemberCert {
        MemberCert {
            version: 1,
            mesh_id,
            node_id: NodeId([2; 16]),
            name: "n".into(),
            identity_key: Key32([3; 32]),
            wg_key: Key32([4; 32]),
            mesh_ip: Ipv4Addr::new(10, 73, 0, 2),
            routes: vec![],
            roles: vec![],
            serial: 1,
            issued_at: 0,
            expires_at,
            owner: None,
            owner_sub: None,
        }
    }

    #[test]
    fn cert_sign_verify() {
        let auth = DeviceIdentity::generate().unwrap();
        let mesh = MeshId([1; 16]);
        let signed = sign_cert(&auth, &cert(mesh, None)).unwrap();
        assert!(verify_cert(&auth.public(), &mesh, &signed, 10).is_ok());

        let other = DeviceIdentity::generate().unwrap();
        assert!(verify_cert(&other.public(), &mesh, &signed, 10).is_err());
        assert!(matches!(
            verify_cert(&auth.public(), &MeshId([9; 16]), &signed, 10),
            Err(CryptoError::WrongMesh)
        ));

        let mut tampered = signed.clone();
        let last = tampered.body.0.len() - 1;
        tampered.body.0[last] ^= 1;
        assert!(verify_cert(&auth.public(), &mesh, &tampered, 10).is_err());
    }

    #[test]
    fn revocation_list_sign_verify() {
        use mesh_core::RevokedEntry;
        let auth = DeviceIdentity::generate().unwrap();
        let mesh = MeshId([1; 16]);
        let list = RevocationList {
            mesh_id: mesh,
            version: 3,
            entries: vec![RevokedEntry { node_id: NodeId([9; 16]), reason: "volé".into(), revoked_at: 5 }],
            issued_at: 5,
        };
        let signed = sign_revocations(&auth, &list).unwrap();
        let got = verify_revocations(&auth.public(), &mesh, &signed).unwrap();
        assert_eq!(got, list);
        assert!(got.is_revoked(&NodeId([9; 16])) && !got.is_revoked(&NodeId([8; 16])));
        // autorité étrangère
        let other = DeviceIdentity::generate().unwrap();
        assert!(verify_revocations(&other.public(), &mesh, &signed).is_err());
        let foreign = sign_revocations(&other, &list).unwrap();
        assert!(verify_revocations(&auth.public(), &mesh, &foreign).is_err());
        // autre mesh
        assert!(matches!(
            verify_revocations(&auth.public(), &MeshId([2; 16]), &signed),
            Err(CryptoError::WrongMesh)
        ));
        // altération
        let mut t = signed.clone();
        let last = t.body.0.len() - 1;
        t.body.0[last] ^= 1;
        assert!(verify_revocations(&auth.public(), &mesh, &t).is_err());
        // séparation de domaine : un certificat ne vaut pas une liste
        let as_cert_sig = SignedRevocationList {
            body: signed.body.clone(),
            signature: auth.sign(sig_context::MEMBER_CERT, &signed.body.0),
        };
        assert!(verify_revocations(&auth.public(), &mesh, &as_cert_sig).is_err());
        // trop d'entrées
        let big = RevocationList {
            entries: (0..=MAX_CRL_ENTRIES)
                .map(|i| RevokedEntry { node_id: NodeId([i as u8; 16]), reason: String::new(), revoked_at: 0 })
                .collect(),
            ..list
        };
        let signed_big = sign_revocations(&auth, &big).unwrap();
        assert!(verify_revocations(&auth.public(), &mesh, &signed_big).is_err());
    }

    #[test]
    fn cert_expiry() {
        let auth = DeviceIdentity::generate().unwrap();
        let mesh = MeshId([1; 16]);
        let signed = sign_cert(&auth, &cert(mesh, Some(100))).unwrap();
        assert!(verify_cert(&auth.public(), &mesh, &signed, 99).is_ok());
        assert!(matches!(
            verify_cert(&auth.public(), &mesh, &signed, 100),
            Err(CryptoError::Expired)
        ));
    }

    #[test]
    fn domain_separation() {
        let id = DeviceIdentity::generate().unwrap();
        let sig = id.sign(sig_context::CONTROL, b"x");
        assert!(verify(&id.public(), sig_context::CONTROL, b"x", &sig).is_ok());
        assert!(verify(&id.public(), sig_context::MEMBER_CERT, b"x", &sig).is_err());
    }

    #[test]
    fn identity_seed_roundtrip() {
        let id = DeviceIdentity::generate().unwrap();
        let again = DeviceIdentity::from_seed(id.seed());
        assert_eq!(id.public(), again.public());
        let wg = WgKeys::generate().unwrap();
        assert_eq!(WgKeys::from_bytes(wg.secret_bytes()).public(), wg.public());
    }

    fn invite_body(auth: &DeviceIdentity, expires_at: u64) -> InviteBody {
        InviteBody {
            version: 1,
            mesh: MeshParams {
                version: 1,
                mesh_id: MeshId([9; 16]),
                name: "m".into(),
                epoch: 0,
                address_space: "10.73.0.0/16".parse().unwrap(),
                authority_key: auth.public(),
                created_at: 0,
            },
            invite_id: mesh_core::InviteId([5; 16]),
            issuer: NodeId([1; 16]),
            seeds: vec!["1.2.3.4:51820".into()],
            roles: vec![],
            routes: vec![],
            max_uses: 1,
            created_at: 0,
            expires_at,
            cert_ttl_secs: None,
            requires_oidc: false,
            oidc_issuer: None,
            oidc_client_id: None,
        }
    }

    #[test]
    fn invite_sign_verify_and_failures() {
        let auth = DeviceIdentity::generate().unwrap();
        let body = invite_body(&auth, 100);
        let inv = sign_invite(&auth, &body).unwrap();
        assert_eq!(verify_invite(&inv, 50).unwrap(), body);
        assert!(matches!(verify_invite(&inv, 100), Err(CryptoError::Expired)));
        // corps altéré
        let mut bad = inv.clone();
        let n = bad.body.0.len() - 1;
        bad.body.0[n] ^= 1;
        assert!(verify_invite(&bad, 50).is_err());
        // signée par une autre clé que celle déclarée
        let other = DeviceIdentity::generate().unwrap();
        let forged = sign_invite(&other, &body).unwrap();
        assert!(verify_invite(&forged, 50).is_err());
        // mauvais mesh
        let mut mesh = body.mesh.clone();
        mesh.mesh_id = MeshId([8; 16]);
        assert!(matches!(verify_invite_for(&inv, &mesh, 50), Err(CryptoError::WrongMesh)));
        assert!(verify_invite_for(&inv, &body.mesh, 50).is_ok());
        // un certificat/une demande ne peut pas être rejoué comme invitation
        let sig = auth.sign(sig_context::MEMBER_CERT, &inv.body.0);
        let replay = Invite { body: inv.body.clone(), signature: sig };
        assert!(verify_invite(&replay, 50).is_err());
    }

    #[test]
    fn contexte_signature_mesh_et_liste_embarquee() {
        let auth = DeviceIdentity::generate().unwrap();
        let mesh = MeshParams {
            version: 1,
            mesh_id: MeshId([1; 16]),
            name: "t".into(),
            epoch: 0,
            address_space: "10.73.0.0/16".parse().unwrap(),
            authority_key: auth.public(),
            created_at: 0,
        };
        let ctx = mesh_core::MeshContext { mesh: mesh.clone(), version: 1, issued_at: 0, members: vec![], crl_version: 0, crl: None, voters: vec![], entry_points: Default::default(), dns: Default::default(), federation: Default::default(), policy: None };
        let signed = sign_context(&auth, &ctx).unwrap();
        assert_eq!(verify_context(&mesh, &signed).unwrap().version, 1);
        let thief = DeviceIdentity::generate().unwrap();
        assert!(verify_context(&mesh, &sign_context(&thief, &ctx).unwrap()).is_err());
        let other = MeshParams { mesh_id: MeshId([2; 16]), ..mesh.clone() };
        assert!(verify_context(&other, &signed).is_err());
        // Un contexte signé ne se confond pas avec une liste de révocation (séparation de domaine).
        let as_crl = SignedRevocationList { body: signed.body.clone(), signature: signed.signature };
        assert!(verify_revocations(&auth.public(), &mesh.mesh_id, &as_crl).is_err());
        // Liste embarquée dont la version ne correspond pas : refusé.
        let crl = sign_revocations(&auth, &RevocationList { mesh_id: mesh.mesh_id, version: 4, entries: vec![], issued_at: 0 }).unwrap();
        let bad = mesh_core::MeshContext { crl_version: 3, crl: Some(crl), ..ctx };
        assert!(verify_context(&mesh, &sign_context(&auth, &bad).unwrap()).is_err());
    }
}
