//! Signature à seuil FROST(Ed25519, SHA-512) (Contrats v13) : la clé d'autorité n'existe jamais en entier.
//!
//! Les signatures produites sont des signatures Ed25519 ordinaires : les vérificateurs existants
//! ([`crate::verify`], [`crate::verify_cert`], [`crate::verify_revocations`], [`crate::verify_context`]) n'ont
//! aucun changement à subir. Les messages sont signés avec le même préfixe de contexte que [`crate::DeviceIdentity::sign`].
//!
//! Ce module fournit les primitives, indépendantes du transport :
//! - génération de clé distribuée (DKG, 3 tours) entre les votants ([`dkg_part1`], [`dkg_part2`], [`dkg_part3`]) ;
//! - signature à seuil en deux tours ([`sign_round1`], [`sign_round2`], [`aggregate`]) coordonnée par un des signataires ;
//! - **parts de secours** : une part supplémentaire délivrée à un appareil désigné, calculée par deux détenteurs de parts
//!   sans reconstituer la clé ([`backup_deltas`], [`backup_sigma`], [`backup_share`]) ;
//! - déclaration de « nouveau quorum » signée par deux parts de secours après une perte totale du quorum ([`sign_with`]).

use std::collections::BTreeMap;

pub use frost_ed25519 as frost;
use frost_ed25519::keys::{dkg, repairable, KeyPackage, PublicKeyPackage};
use frost_ed25519::round1::{SigningCommitments, SigningNonces};
use frost_ed25519::round2::SignatureShare;
use frost_ed25519::{Identifier, SigningPackage};
use mesh_core::{Key32, Sig64};
use frost_ed25519::rand_core::OsRng;

#[derive(Debug, thiserror::Error)]
pub enum ThresholdError {
    #[error("FROST : {0}")]
    Frost(String),
    #[error("signature agrégée invalide")]
    BadSignature,
}

type Res<T> = std::result::Result<T, ThresholdError>;

fn e(x: impl std::fmt::Display) -> ThresholdError {
    ThresholdError::Frost(x.to_string())
}

/// Identifiant FROST d'un participant (1, 2, 3 pour les votants ; 4 et plus pour les parts de secours).
pub fn id(n: u16) -> Res<Identifier> {
    Identifier::try_from(n).map_err(e)
}

/// Clé publique du groupe : clé d'autorité Ed25519 (celle des certificats), 32 octets.
pub fn group_key(p: &PublicKeyPackage) -> Res<Key32> {
    let b = p.verifying_key().serialize().map_err(e)?;
    Ok(Key32(b.as_slice().try_into().map_err(|_| e("clé de groupe : 32 octets attendus"))?))
}

// ------------------------------------------------------------------ DKG (3 tours, sans dépositaire de confiance)

pub struct DkgRound1 {
    pub secret: dkg::round1::SecretPackage,
    pub package: dkg::round1::Package,
}

/// Tour 1 : `me` publie son engagement à tous les autres participants.
pub fn dkg_part1(me: u16, max_signers: u16, min_signers: u16) -> Res<DkgRound1> {
    let (secret, package) = dkg::part1(id(me)?, max_signers, min_signers, OsRng).map_err(e)?;
    Ok(DkgRound1 { secret, package })
}

/// Tour 2 : reçoit les engagements des AUTRES ; produit un paquet secret par destinataire (à envoyer sur un canal
/// authentifié et chiffré : le tunnel WireGuard du mesh).
pub fn dkg_part2(
    secret: dkg::round1::SecretPackage,
    others: &BTreeMap<Identifier, dkg::round1::Package>,
) -> Res<(dkg::round2::SecretPackage, BTreeMap<Identifier, dkg::round2::Package>)> {
    dkg::part2(secret, others).map_err(e)
}

/// Tour 3 : part de signature définitive et paquet public du groupe.
pub fn dkg_part3(
    secret: &dkg::round2::SecretPackage,
    round1_others: &BTreeMap<Identifier, dkg::round1::Package>,
    round2_for_me: &BTreeMap<Identifier, dkg::round2::Package>,
) -> Res<(KeyPackage, PublicKeyPackage)> {
    dkg::part3(secret, round1_others, round2_for_me).map_err(e)
}

// ------------------------------------------------------------------ signature à seuil

/// Tour 1 de signature : engagement du signataire (les nonces restent chez lui, à usage unique).
pub fn sign_round1(key: &KeyPackage) -> (SigningNonces, SigningCommitments) {
    frost::round1::commit(key.signing_share(), &mut OsRng)
}

fn message(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ctx.len() + msg.len());
    v.extend_from_slice(ctx);
    v.extend_from_slice(msg);
    v
}

/// Paquet de signature construit par le coordinateur (le leader Raft) : engagements reçus + message à signer.
pub fn signing_package(commitments: BTreeMap<Identifier, SigningCommitments>, ctx: &[u8], msg: &[u8]) -> SigningPackage {
    SigningPackage::new(commitments, &message(ctx, msg))
}

/// Tour 2 de signature : part de signature du signataire (consomme `nonces` pour interdire toute réutilisation).
pub fn sign_round2(pkg: &SigningPackage, nonces: SigningNonces, key: &KeyPackage) -> Res<SignatureShare> {
    frost::round2::sign(pkg, &nonces, key).map_err(e)
}

/// Agrège les parts (au moins `min_signers`) en une signature Ed25519 standard de 64 octets.
pub fn aggregate(pkg: &SigningPackage, shares: &BTreeMap<Identifier, SignatureShare>, public: &PublicKeyPackage) -> Res<Sig64> {
    let sig = frost::aggregate(pkg, shares, public).map_err(e)?;
    let b = sig.serialize().map_err(e)?;
    Ok(Sig64(b.as_slice().try_into().map_err(|_| ThresholdError::BadSignature)?))
}

/// Signature à seuil complète en un appel, avec les parts de `signers` réunies dans le même processus (coordinateur
/// qui possède les paquets de clé : tests, ou procédure de récupération avec deux parts de secours sur un même poste).
pub fn sign_with(signers: &[&KeyPackage], public: &PublicKeyPackage, ctx: &[u8], msg: &[u8]) -> Res<Sig64> {
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for k in signers {
        let (n, c) = sign_round1(k);
        nonces.insert(*k.identifier(), n);
        commitments.insert(*k.identifier(), c);
    }
    let pkg = signing_package(commitments, ctx, msg);
    let mut shares = BTreeMap::new();
    for k in signers {
        let nonce = nonces
            .remove(k.identifier())
            .ok_or_else(|| ThresholdError::Frost("nonce FROST manquant ou signataire en double".into()))?;
        shares.insert(*k.identifier(), sign_round2(&pkg, nonce, k)?);
    }
    aggregate(&pkg, &shares, public)
}

// ------------------------------------------------------------------ parts de secours (partage réparable, RTS)

/// Étape 1, chez un détenteur de part : « deltas » à envoyer à chacun des `helpers` (lui compris) pour émettre la part
/// d'identifiant `backup`. Aucune part n'est révélée ; la somme des deltas ne dit rien de la clé.
pub fn backup_deltas(helpers: &[Identifier], mine: &KeyPackage, backup: Identifier) -> Res<BTreeMap<Identifier, repairable::Delta>> {
    repairable::repair_share_part1::<frost::Ed25519Sha512, _>(helpers, mine, &mut OsRng, backup).map_err(e)
}

/// Étape 2, chez chaque détenteur : somme des deltas reçus, à envoyer à l'appareil de secours.
pub fn backup_sigma(deltas: &[repairable::Delta]) -> repairable::Sigma {
    repairable::repair_share_part2(deltas)
}

/// Étape 3, sur l'appareil de secours : sa part, à ranger dans son dossier d'état (0600) et à ne plus jamais transmettre.
pub fn backup_share(sigmas: &[repairable::Sigma], backup: Identifier, public: &PublicKeyPackage) -> Res<KeyPackage> {
    repairable::repair_share_part3(sigmas, backup, public).map_err(e)
}

/// Ajoute la part publique de secours au paquet public du groupe (nécessaire pour vérifier ses parts de signature).
pub fn with_backup(public: &PublicKeyPackage, backup: &KeyPackage) -> PublicKeyPackage {
    let mut shares = public.verifying_shares().clone();
    shares.insert(*backup.identifier(), *backup.verifying_share());
    PublicKeyPackage::new(shares, *public.verifying_key(), public.min_signers())
}

/// Sérialise une part de clé FROST (`KeyPackage`).
pub fn encode_key_package(k: &KeyPackage) -> Res<Vec<u8>> {
    k.serialize().map_err(e)
}

/// Désérialise une part de clé FROST (`KeyPackage`).
pub fn decode_key_package(b: &[u8]) -> Res<KeyPackage> {
    KeyPackage::deserialize(b).map_err(e)
}

/// Sérialise le paquet public du groupe FROST (`PublicKeyPackage`).
pub fn encode_public_package(p: &PublicKeyPackage) -> Res<Vec<u8>> {
    p.serialize().map_err(e)
}

/// Désérialise le paquet public du groupe FROST (`PublicKeyPackage`).
pub fn decode_public_package(b: &[u8]) -> Res<PublicKeyPackage> {
    PublicKeyPackage::deserialize(b).map_err(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::{sig_context, MeshId, MeshParams};

    /// DKG complet 2 sur 3, chaque participant n'ayant accès qu'à ses propres secrets.
    fn dkg_2_of_3() -> (BTreeMap<u16, KeyPackage>, PublicKeyPackage) {
        let ids = [1u16, 2, 3];
        let r1: BTreeMap<u16, DkgRound1> = ids.iter().map(|i| (*i, dkg_part1(*i, 3, 2).unwrap())).collect();
        let mut r2s = BTreeMap::new();
        let mut inbox: BTreeMap<u16, BTreeMap<Identifier, dkg::round2::Package>> = BTreeMap::new();
        for i in ids {
            let others: BTreeMap<Identifier, _> = ids.iter().filter(|j| **j != i).map(|j| (id(*j).unwrap(), r1[j].package.clone())).collect();
            let (sec, out) = dkg_part2(r1[&i].secret.clone(), &others).unwrap();
            r2s.insert(i, sec);
            for (to, pkg) in out {
                let to_n = ids.iter().find(|n| id(**n).unwrap() == to).unwrap();
                inbox.entry(*to_n).or_default().insert(id(i).unwrap(), pkg);
            }
        }
        let mut keys = BTreeMap::new();
        let mut public = None;
        for i in ids {
            let others: BTreeMap<Identifier, _> = ids.iter().filter(|j| **j != i).map(|j| (id(*j).unwrap(), r1[j].package.clone())).collect();
            let (k, p) = dkg_part3(&r2s[&i], &others, &inbox[&i]).unwrap();
            keys.insert(i, k);
            public = Some(p);
        }
        (keys, public.unwrap())
    }

    fn mesh_with(group: Key32) -> MeshParams {
        MeshParams { version: 1, mesh_id: MeshId([9; 16]), name: "f".into(), epoch: 0, address_space: "10.73.0.0/16".parse().unwrap(), authority_key: group, created_at: 0 }
    }

    #[test]
    fn dkg_puis_signature_2_sur_3_verifiee_par_le_code_existant() {
        let (keys, public) = dkg_2_of_3();
        let group = group_key(&public).unwrap();
        // Signature avec les parts 1 et 3 : vérifiée par `crate::verify` tel quel (Ed25519 ordinaire).
        let sig = sign_with(&[&keys[&1], &keys[&3]], &public, sig_context::REVOCATION_LIST, b"liste").unwrap();
        crate::verify(&group, sig_context::REVOCATION_LIST, b"liste", &sig).unwrap();
        assert!(crate::verify(&group, sig_context::MEMBER_CERT, b"liste", &sig).is_err(), "séparation de domaine");
        assert!(crate::verify(&group, sig_context::REVOCATION_LIST, b"autre", &sig).is_err());
        // Toute paire de votants convient.
        for (a, b) in [(1, 2), (2, 3), (1, 3)] {
            let s = sign_with(&[&keys[&a], &keys[&b]], &public, b"c", b"m").unwrap();
            crate::verify(&group, b"c", b"m", &s).unwrap();
        }
        // Une signature à seuil passe aussi les vérifications de haut niveau (contexte du mesh signé par le groupe).
        let mesh = mesh_with(group);
        let ctx = mesh_core::MeshContext { mesh: mesh.clone(), version: 1, issued_at: 0, members: vec![], crl_version: 0, crl: None, voters: vec![], entry_points: Default::default(), dns: Default::default(), federation: Default::default(), policy: None };
        let body = mesh_core::to_cbor(&ctx).unwrap();
        let sig = sign_with(&[&keys[&2], &keys[&3]], &public, sig_context::MESH_CONTEXT, &body).unwrap();
        let signed = mesh_core::SignedContext { body: mesh_core::ByteBuf(body), signature: sig };
        assert_eq!(crate::verify_context(&mesh, &signed).unwrap().version, 1);
    }

    #[test]
    fn une_seule_part_ne_signe_pas() {
        let (keys, public) = dkg_2_of_3();
        let one = sign_with(&[&keys[&1]], &public, b"c", b"m");
        match one {
            Err(_) => {}
            Ok(sig) => assert!(crate::verify(&group_key(&public).unwrap(), b"c", b"m", &sig).is_err(), "une part a suffi à signer"),
        }
        // Une part forgée (clé tierce) avec une vraie ne donne pas de signature valide pour le groupe.
        let (other_keys, other_public) = dkg_2_of_3();
        let mixed = sign_with(&[&keys[&1], &other_keys[&2]], &public, b"c", b"m");
        assert!(mixed.is_err() || crate::verify(&group_key(&public).unwrap(), b"c", b"m", mixed.as_ref().unwrap()).is_err());
        assert_ne!(group_key(&public).unwrap(), group_key(&other_public).unwrap());
    }

    #[test]
    fn parts_de_secours_signent_sans_les_votants_apres_perte_du_quorum() {
        let (keys, public) = dkg_2_of_3();
        let group = group_key(&public).unwrap();
        // Deux votants (1 et 2) émettent deux parts de secours (identifiants 4 et 5) pour le PC et le téléphone.
        let helpers = [id(1).unwrap(), id(2).unwrap()];
        let mut backups = Vec::new();
        for b in [4u16, 5] {
            let bid = id(b).unwrap();
            let d1 = backup_deltas(&helpers, &keys[&1], bid).unwrap();
            let d2 = backup_deltas(&helpers, &keys[&2], bid).unwrap();
            // chaque détenteur additionne les deltas qui lui sont destinés puis envoie sigma à l'appareil de secours
            let sigma: Vec<_> = helpers.iter().map(|h| backup_sigma(&[d1[h], d2[h]])).collect();
            backups.push(backup_share(&sigma, bid, &public).unwrap());
        }
        // Les parts de secours sont distinctes des parts de votants.
        assert_ne!(backups[0].signing_share().serialize(), keys[&1].signing_share().serialize());
        // Perte totale du quorum : les trois votants sont perdus ; les deux parts de secours signent une déclaration de
        // nouveau quorum (contexte du mesh de version supérieure, nouveaux votants), vérifiée par le code existant.
        let pub2 = with_backup(&with_backup(&public, &backups[0]), &backups[1]);
        let mesh = mesh_with(group);
        let ctx = mesh_core::MeshContext {
            mesh: mesh.clone(),
            version: 42,
            issued_at: 0,
            members: vec![],
            crl_version: 0,
            crl: None,
            voters: vec!["00000000000000a1".into(), "00000000000000a2".into(), "00000000000000a3".into()],
            entry_points: Default::default(),
            dns: Default::default(),
            federation: Default::default(),
            policy: None,
        };
        let body = mesh_core::to_cbor(&ctx).unwrap();
        let sig = sign_with(&[&backups[0], &backups[1]], &pub2, sig_context::MESH_CONTEXT, &body).unwrap();
        let signed = mesh_core::SignedContext { body: mesh_core::ByteBuf(body), signature: sig };
        let ok = crate::verify_context(&mesh, &signed).unwrap();
        assert_eq!((ok.version, ok.voters.len()), (42, 3));
        // Une part de secours et une part de votant fonctionnent aussi (seuil 2) ; une part de secours seule ne suffit pas.
        let mix = sign_with(&[&backups[0], &keys[&3]], &pub2, b"c", b"m").unwrap();
        crate::verify(&group, b"c", b"m", &mix).unwrap();
        assert!(sign_with(&[&backups[0]], &pub2, b"c", b"m").map(|s| crate::verify(&group, b"c", b"m", &s).is_err()).unwrap_or(true));
    }
}
