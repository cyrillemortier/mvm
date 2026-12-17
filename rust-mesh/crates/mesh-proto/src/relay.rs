//! Messages du relais WSS (Contrats v8) partagés par le serveur (`mesh-web`) et le client (`mesh-dataplane`).

use std::time::Duration;

use mesh_core::federation::SignedAgreement;
use mesh_core::{ByteBuf, MeshId, Sig64, SignedCert, from_cbor, to_cbor};
use mesh_crypto::DeviceIdentity;
use serde::{Deserialize, Serialize};

/// Contexte de signature du défi (distinct de tous les autres contextes).
pub const RELAY_CTX: &[u8] = b"rust-mesh/relay-auth/v1\0";
/// Taille maximale du premier message.
pub const MAX_HELLO_BYTES: usize = 8192;
/// Charge utile maximale d'une trame (un paquet WireGuard tient dans un MTU).
pub const MAX_PAYLOAD: usize = 2048;
pub const NODE_ID_LEN: usize = 16;
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(2);
pub const FRESHNESS_SECS: u64 = 30;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Premier message : certificat + défi signé.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientHello {
    pub cert: SignedCert,
    pub ts: u64,
    pub nonce: ByteBuf,
    pub sig: Sig64,
    /// Preuve d'un pair d'un AUTRE mesh (Contrats v35 E) : l'accord de fédération signé des deux côtés. Absente pour un membre du
    /// mesh du relais (clients antérieurs inchangés) ; un relais antérieur ignore le champ et refuse le certificat étranger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agreement: Option<SignedAgreement>,
}

pub fn challenge_bytes(mesh_id: &MeshId, ts: u64, nonce: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + 8 + nonce.len());
    v.extend_from_slice(&mesh_id.0);
    v.extend_from_slice(&ts.to_be_bytes());
    v.extend_from_slice(nonce);
    v
}

/// Construit le premier message (côté client).
pub fn build_hello(identity: &DeviceIdentity, cert: &SignedCert, mesh_id: &MeshId, ts: u64) -> mesh_core::Result<Vec<u8>> {
    let nonce = mesh_core::random_bytes::<16>()?.to_vec();
    let sig = identity.sign(RELAY_CTX, &challenge_bytes(mesh_id, ts, &nonce));
    to_cbor(&ClientHello { cert: cert.clone(), ts, nonce: ByteBuf(nonce), sig, agreement: None })
}

/// Premier message d'un pair d'un autre mesh : son certificat (signé par SON autorité), l'accord et le défi signé, lié à
/// l'identifiant du mesh du relais (`relay_mesh_id`).
pub fn build_hello_foreign(
    identity: &DeviceIdentity,
    cert: &SignedCert,
    relay_mesh_id: &MeshId,
    ts: u64,
    agreement: &SignedAgreement,
) -> mesh_core::Result<Vec<u8>> {
    let nonce = mesh_core::random_bytes::<16>()?.to_vec();
    let sig = identity.sign(RELAY_CTX, &challenge_bytes(relay_mesh_id, ts, &nonce));
    to_cbor(&ClientHello { cert: cert.clone(), ts, nonce: ByteBuf(nonce), sig, agreement: Some(agreement.clone()) })
}

/// Décode un premier message en contrôlant `MAX_HELLO_BYTES`.
pub fn decode_hello(raw: &[u8]) -> mesh_core::Result<ClientHello> {
    if raw.len() > MAX_HELLO_BYTES {
        return Err(mesh_core::CoreError::Decode("ClientHello trop volumineux".into()));
    }
    let h: ClientHello = from_cbor(raw)?;
    if h.nonce.0.len() > 64 {
        return Err(mesh_core::CoreError::Decode("nonce ClientHello trop long".into()));
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RelayFrame, encode_relay_frame, open_relay_frame};
    use mesh_core::NodeId;

    /// Compatibilité (Contrats v35 E) : un client antérieur (sans accord) se décode ; l'accord est facultatif et absent de
    /// l'encodage d'un membre ; un relais antérieur (structure sans ce champ) lit encore le message d'un pair étranger.
    #[test]
    fn client_hello_accord_facultatif() {
        #[derive(Serialize, Deserialize)]
        struct OldHello {
            cert: SignedCert,
            ts: u64,
            nonce: ByteBuf,
            sig: Sig64,
        }
        let id = DeviceIdentity::generate().unwrap();
        let cert = SignedCert { body: ByteBuf(vec![1]), signature: Sig64([0; 64]) };
        let mesh = MeshId([7; 16]);
        let member = build_hello(&id, &cert, &mesh, 5).unwrap();
        assert!(decode_hello(&member).unwrap().agreement.is_none());
        assert!(!member.windows(9).any(|w| w == b"agreement"));
        let old: OldHello = from_cbor(&member).unwrap();
        assert_eq!(old.ts, 5);
        let ag = SignedAgreement {
            body: ByteBuf::default(),
            agreement: mesh_core::federation::FederationAgreement {
                serial: 1,
                a: mesh_core::federation::MeshRef {
                    mesh_id: mesh,
                    name: "a".into(),
                    authority_key: mesh_core::Key32([1; 32]),
                    ipv4_range: "10.70.0.0/16".parse().unwrap(),
                    ula_prefix: "fd00:1::/48".parse().unwrap(),
                    seeds: vec![],
                    relay_url: String::new(),
                },
                b: mesh_core::federation::MeshRef {
                    mesh_id: MeshId([8; 16]),
                    name: "b".into(),
                    authority_key: mesh_core::Key32([2; 32]),
                    ipv4_range: "10.71.0.0/16".parse().unwrap(),
                    ula_prefix: "fd00:2::/48".parse().unwrap(),
                    seeds: vec![],
                    relay_url: String::new(),
                },
                exports_a: Default::default(),
                exports_b: Default::default(),
                not_before: 1,
                not_after: 2,
                signed_by_a: None,
                signed_by_b: None,
            },
            sig_a: None,
            sig_b: None,
        };
        let foreign = build_hello_foreign(&id, &cert, &mesh, 5, &ag).unwrap();
        assert!(decode_hello(&foreign).unwrap().agreement.is_some());
        let old: OldHello = from_cbor(&foreign).unwrap();
        assert_eq!(old.ts, 5, "un relais antérieur ignore l'accord (puis refuse le certificat étranger)");
        assert!(foreign.len() < MAX_HELLO_BYTES);
    }

    #[test]
    fn relay_frame_fail_fast() {
        let id = DeviceIdentity::generate().unwrap();
        let (me, a, b) = (NodeId([1; 16]), NodeId([2; 16]), NodeId([3; 16]));
        let now = mesh_core::now_millis();
        let f = RelayFrame { src: a, dest: b, payload: ByteBuf(b"opaque".to_vec()) };
        let pkt = encode_relay_frame(&id, me, now, &f).unwrap();
        let known = |n: &NodeId| (*n == me).then(|| id.public());
        let (sender, got) = open_relay_frame(&pkt, now, known).unwrap();
        assert_eq!((sender, got.src, got.dest, &got.payload.0[..]), (me, a, b, &b"opaque"[..]));
        // émetteur inconnu : rejet sans vérifier la signature ; horodatage périmé ; signature d'une autre clé ; trop gros
        assert!(open_relay_frame(&pkt, now, |_| None).is_err());
        assert!(open_relay_frame(&pkt, now + 10 * 60_000, known).is_err());
        let other = DeviceIdentity::generate().unwrap();
        assert!(open_relay_frame(&pkt, now, |n| (*n == me).then(|| other.public())).is_err());
        assert!(open_relay_frame(&vec![0xFF; 4096], now, known).is_err());
        let big = RelayFrame { src: a, dest: b, payload: ByteBuf(vec![0; crate::MAX_RELAY_PAYLOAD + 1]) };
        assert!(open_relay_frame(&encode_relay_frame(&id, me, now, &big).unwrap(), now, known).is_err());
    }
}
