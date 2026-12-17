//! Signatures et contrôles des accords de fédération (Contrats v32).
//!
//! Chaque autorité signe l'encodage CBOR canonique de l'accord (`FederationAgreement::encode`) avec sa clé Ed25519,
//! contexte `FEDERATION_AGREEMENT`. Un accord n'est valide qu'avec LES DEUX signatures, des plages IPv4 et ULA qui ne se
//! chevauchent pas et une période de validité ouverte. La révocation est signée par l'une OU l'autre autorité.

use mesh_core::federation::{
    AgreementRevocation, MigrationOrder, MigrationReport, SignedMigrationReport, MAX_MIGRATION_DETAIL, MAX_MIGRATION_LINK, MAX_MIGRATION_SECS, MIGRATION_STATES, FederationAgreement, FederationState, FederationView, MAX_AGREEMENT_SECS, MAX_EXPORT_ITEMS, MeshRef, SignedAgreement,
    SignedAgreementRevocation,
};
use mesh_core::{Key32, MeshId, Sig64, sig_context};

use crate::{CryptoError, DeviceIdentity, Result, verify};

fn bad(m: impl Into<String>) -> CryptoError {
    CryptoError::Format(m.into())
}

fn ranges_overlap_v4(a: &mesh_core::ipnet::Ipv4Net, b: &mesh_core::ipnet::Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}
fn ranges_overlap_v6(a: &mesh_core::ipnet::Ipv6Net, b: &mesh_core::ipnet::Ipv6Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Deux meshes peuvent-ils être fédérés ? (identifiants distincts, plages IPv4 et préfixes ULA disjoints)
pub fn check_meshes(a: &MeshRef, b: &MeshRef) -> Result<()> {
    if a.mesh_id == b.mesh_id || a.authority_key == b.authority_key {
        return Err(bad("un mesh ne se fédère pas avec lui-même"));
    }
    if ranges_overlap_v4(&a.ipv4_range, &b.ipv4_range) {
        return Err(bad(format!("plages IPv4 qui se chevauchent ({} et {})", a.ipv4_range, b.ipv4_range)));
    }
    if ranges_overlap_v6(&a.ula_prefix, &b.ula_prefix) {
        return Err(bad("préfixes ULA qui se chevauchent"));
    }
    Ok(())
}

/// Contrôles de forme d'un accord, sans signature : meshes, bornes, taille des exports. `now` : refus si la période est close.
pub fn check_agreement(ag: &FederationAgreement, now: Option<u64>) -> Result<()> {
    check_meshes(&ag.a, &ag.b)?;
    if ag.not_after <= ag.not_before || ag.not_after - ag.not_before > MAX_AGREEMENT_SECS {
        return Err(bad("période de validité invalide"));
    }
    if let Some(now) = now
        && ag.not_after <= now
    {
        return Err(bad("accord expiré"));
    }
    for e in [&ag.exports_a, &ag.exports_b] {
        if e.roles.len() > MAX_EXPORT_ITEMS || e.nodes.len() > MAX_EXPORT_ITEMS || e.subnets.len() > MAX_EXPORT_ITEMS {
            return Err(bad("trop d'éléments exportés"));
        }
    }
    for m in [&ag.a, &ag.b] {
        if m.name.is_empty() || m.name.chars().count() > 64 || m.name.chars().any(|c| c.is_control()) {
            return Err(bad("nom de mesh invalide"));
        }
        if m.seeds.len() > mesh_core::federation::MAX_SEEDS || m.seeds.iter().any(|s| !mesh_core::federation::valid_seed(s)) {
            return Err(bad("points d'entrée du mesh invalides"));
        }
        if !m.relay_url.is_empty() && !mesh_core::federation::valid_relay_url(&m.relay_url) {
            return Err(bad("URL de relais du mesh invalide"));
        }
    }
    Ok(())
}

/// Signature de l'autorité `identity` sur l'accord (octets CBOR canoniques).
pub fn sign_agreement(identity: &DeviceIdentity, ag: &FederationAgreement) -> Result<Sig64> {
    Ok(identity.sign(sig_context::FEDERATION_AGREEMENT, &ag.encode()?))
}

/// Signature de l'autorité `identity` sur des octets CBOR d'accord déjà figés (`body`).
pub fn sign_agreement_body(identity: &DeviceIdentity, body: &[u8]) -> Sig64 {
    identity.sign(sig_context::FEDERATION_AGREEMENT, body)
}

fn verify_side(s: &SignedAgreement, key: &Key32, sig: &Option<Sig64>) -> Result<()> {
    let sig = sig.as_ref().ok_or_else(|| bad("signature manquante"))?;
    if s.body.0.is_empty() {
        return Err(bad("corps signé (body) absent — format v2 requis"));
    }
    verify(key, sig_context::FEDERATION_AGREEMENT, &s.body.0, sig)?;
    let decoded: FederationAgreement = mesh_core::from_cbor(&s.body.0)?;
    if decoded != s.agreement {
        return Err(CryptoError::BadSignature);
    }
    Ok(())
}

/// Vérifie la signature du côté `a` (quand `b_side` est faux) ou `b`, sans exiger l'autre.
pub fn verify_agreement_side(s: &SignedAgreement, b_side: bool) -> Result<()> {
    if b_side {
        verify_side(s, &s.agreement.b.authority_key, &s.sig_b)
    } else {
        verify_side(s, &s.agreement.a.authority_key, &s.sig_a)
    }
}

/// Vérifie un accord complet : contrôles de forme, DEUX signatures valides. `now` : refus s'il est expiré.
pub fn verify_agreement(s: &SignedAgreement, now: Option<u64>) -> Result<()> {
    check_agreement(&s.agreement, now)?;
    verify_agreement_side(s, false)?;
    verify_agreement_side(s, true)
}

/// Révocation de l'accord (`mesh_id_a`/`mesh_id_b` dans l'ordre de l'accord) signée par `identity`.
pub fn sign_agreement_revocation(identity: &DeviceIdentity, ag: &FederationAgreement, now: u64) -> Result<SignedAgreementRevocation> {
    let revocation = AgreementRevocation { mesh_id_a: ag.a.mesh_id, mesh_id_b: ag.b.mesh_id, serial: ag.serial, revoked_at: now };
    let body = mesh_core::ByteBuf(revocation.encode()?);
    let sig = identity.sign(sig_context::FEDERATION_REVOKE, &body.0);
    Ok(SignedAgreementRevocation { revocation, body, signer: identity.public(), sig })
}

/// Vérifie qu'une révocation vise cet accord et qu'elle est signée par l'autorité de l'un des deux côtés (v2 strict sur `body`).
pub fn verify_agreement_revocation(r: &SignedAgreementRevocation, ag: &FederationAgreement) -> Result<()> {
    let v = &r.revocation;
    let same = v.serial == ag.serial
        && ((v.mesh_id_a == ag.a.mesh_id && v.mesh_id_b == ag.b.mesh_id) || (v.mesh_id_a == ag.b.mesh_id && v.mesh_id_b == ag.a.mesh_id));
    if !same {
        return Err(bad("révocation d'un autre accord"));
    }
    if r.signer != ag.a.authority_key && r.signer != ag.b.authority_key {
        return Err(CryptoError::BadSignature);
    }
    if r.body.0.is_empty() {
        return Err(bad("corps signé (body) absent — format v2 requis"));
    }
    verify(&r.signer, sig_context::FEDERATION_REVOKE, &r.body.0, &r.sig)?;
    let decoded: AgreementRevocation = mesh_core::from_cbor(&r.body.0)?;
    if decoded != *v {
        return Err(CryptoError::BadSignature);
    }
    Ok(())
}

/// État d'un accord vu depuis un mesh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgreementStatus {
    Active,
    /// Pas encore valide (`not_before` dans le futur).
    Pending,
    Expired,
    Revoked,
    /// Signatures invalides : ignoré.
    Invalid,
}

impl AgreementStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Pending => "pending",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Invalid => "invalid",
        }
    }
}

/// État d'un accord de `state` à l'instant `now` (signatures et révocation vérifiées).
pub fn agreement_status(state: &FederationState, s: &SignedAgreement, now: u64) -> AgreementStatus {
    if verify_agreement(s, None).is_err() {
        return AgreementStatus::Invalid;
    }
    if state.revocations.iter().any(|r| {
        r.revocation.mesh_id_a == s.agreement.a.mesh_id
            && r.revocation.mesh_id_b == s.agreement.b.mesh_id
            && r.revocation.serial == s.agreement.serial
            && verify_agreement_revocation(r, &s.agreement).is_ok()
    }) {
        return AgreementStatus::Revoked;
    }
    if s.agreement.not_after <= now {
        AgreementStatus::Expired
    } else if s.agreement.not_before > now {
        AgreementStatus::Pending
    } else {
        AgreementStatus::Active
    }
}

/// Contrôles d'un ordre de migration reçu dans le contexte (signé) du mesh `me` (Contrats v35). Le contexte est déjà
/// vérifié (signature de l'autorité) ; ici : l'ordre existe, n'est pas échu, a des bornes raisonnables, vise un mesh couvert
/// par un accord ACTIF (deux signatures, non révoqué, dans sa période) avec la même clé d'autorité, et son lien d'accueil
/// porte l'empreinte de cette clé. Refus sûr : toute différence est une erreur.
pub fn verify_migration_order<'a>(state: &'a FederationState, me: &MeshId, now: u64) -> Result<&'a MigrationOrder> {
    let o = state.migration.as_ref().ok_or_else(|| bad("aucun ordre de migration"))?;
    if o.deadline <= now {
        return Err(bad("ordre de migration échu"));
    }
    if o.issued_at > now.saturating_add(600) || o.deadline <= o.issued_at || o.deadline - o.issued_at > MAX_MIGRATION_SECS {
        return Err(bad("ordre de migration : dates invalides"));
    }
    if o.join_link.len() > MAX_MIGRATION_LINK
        || o.report_url.len() > MAX_MIGRATION_LINK
        || o.join_link.chars().any(|c| c.is_control() || c.is_whitespace())
        || o.report_url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad("ordre de migration : lien invalide"));
    }
    if &o.to_mesh.mesh_id == me {
        return Err(bad("ordre de migration vers le mesh lui-même"));
    }
    let ag = state
        .agreements
        .iter()
        .find(|s| s.agreement.peer_of(me).is_some_and(|p| p.same_mesh(&o.to_mesh)) && agreement_status(state, s, now) == AgreementStatus::Active)
        .ok_or_else(|| bad("aucun accord actif avec le mesh cible"))?;
    let peer = ag.agreement.peer_of(me).ok_or_else(|| bad("accord sans rapport avec ce mesh"))?;
    let fp = mesh_core::federation::link_fingerprint(&o.join_link).ok_or_else(|| bad("lien sans empreinte d'autorité"))?;
    if !fp.eq_ignore_ascii_case(&mesh_core::authority_fingerprint(&peer.authority_key)) {
        return Err(bad("l'empreinte du lien n'est pas celle de l'autorité de l'accord"));
    }
    Ok(o)
}

/// Rapport d'état signé par la clé d'identité du nœud (`cert` : son certificat courant, v2 strict sur `body`).
pub fn sign_migration_report(identity: &DeviceIdentity, cert: mesh_core::SignedCert, report: MigrationReport) -> Result<SignedMigrationReport> {
    let body = mesh_core::ByteBuf(report.encode()?);
    let sig = identity.sign(sig_context::MIGRATION_REPORT, &body.0);
    Ok(SignedMigrationReport { report, body, cert, sig })
}

/// Vérifie un rapport : certificat signé par `authority_key` pour `mesh_id` (et non expiré), rapport du même nœud, état et
/// détail bornés, signature de la clé d'identité du certificat directement sur `body` (v2 strict). Renvoie le certificat.
pub fn verify_migration_report(authority_key: &Key32, mesh_id: &MeshId, s: &SignedMigrationReport, now: u64) -> Result<mesh_core::MemberCert> {
    let cert = crate::verify_cert(authority_key, mesh_id, &s.cert, now)?;
    let r = &s.report;
    if &r.mesh_id != mesh_id || r.node_id != cert.node_id {
        return Err(bad("rapport d'un autre nœud ou d'un autre mesh"));
    }
    if !MIGRATION_STATES.contains(&r.state.as_str()) || r.detail.chars().count() > MAX_MIGRATION_DETAIL || r.detail.chars().any(|c| c.is_control()) {
        return Err(bad("rapport de migration invalide"));
    }
    if s.body.0.is_empty() {
        return Err(bad("corps signé (body) absent — format v2 requis"));
    }
    verify(&cert.identity_key, sig_context::MIGRATION_REPORT, &s.body.0, &s.sig)?;
    let decoded: MigrationReport = mesh_core::from_cbor(&s.body.0)?;
    if decoded != *r {
        return Err(CryptoError::BadSignature);
    }
    Ok(cert)
}

/// Vue des accords de `state` depuis le mesh `me` (affichage : console, statut des nœuds). Les accords qui ne concernent
/// pas `me` sont ignorés ; ceux aux signatures invalides sont marqués `invalid`.
pub fn views(state: &FederationState, me: &MeshId, now: u64) -> Vec<FederationView> {
    state
        .agreements
        .iter()
        .filter_map(|s| {
            let ag = &s.agreement;
            let peer = ag.peer_of(me)?;
            let (out, inn) = if &ag.a.mesh_id == me { (&ag.exports_a, &ag.exports_b) } else { (&ag.exports_b, &ag.exports_a) };
            let st = agreement_status(state, s, now);
            let revoked_by = state.revocation_of(ag).filter(|_| st == AgreementStatus::Revoked).map(|r| {
                if r.signer == ag.a.authority_key { ag.a.name.clone() } else { ag.b.name.clone() }
            });
            Some(FederationView {
                peer_name: peer.name.clone(),
                peer_mesh_id: peer.mesh_id.to_string(),
                peer_fingerprint: mesh_core::authority_fingerprint(&peer.authority_key),
                peer_ipv4_range: peer.ipv4_range.to_string(),
                serial: ag.serial,
                exports_out: out.clone(),
                exports_in: inn.clone(),
                not_before: ag.not_before,
                not_after: ag.not_after,
                state: st.as_str().to_string(),
                revoked_by,
                signed_by_local: if &ag.a.mesh_id == me { ag.signed_by_a.clone() } else { ag.signed_by_b.clone() },
                signed_by_peer: if &ag.a.mesh_id == me { ag.signed_by_b.clone() } else { ag.signed_by_a.clone() },
                traffic: Default::default(),
            })
        })
        .collect()
}

/// Le mesh `me` apparaît-il bien dans l'accord, avec la clé d'autorité donnée ? (côté local d'un accord stocké)
pub fn local_side<'a>(ag: &'a FederationAgreement, me: &MeshId, key: &Key32) -> Option<&'a MeshRef> {
    [&ag.a, &ag.b].into_iter().find(|m| &m.mesh_id == me && &m.authority_key == key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::federation::Exports;

    fn mref(seed: u8, name: &str, v4: &str, ula: &str) -> (MeshRef, DeviceIdentity) {
        let id = DeviceIdentity::from_seed([seed; 32]);
        (MeshRef { mesh_id: MeshId([seed; 16]), name: name.into(), authority_key: id.public(), ipv4_range: v4.parse().unwrap(), ula_prefix: ula.parse().unwrap(), seeds: vec![], relay_url: String::new() }, id)
    }

    fn agreement() -> (FederationAgreement, DeviceIdentity, DeviceIdentity) {
        let (a, ia) = mref(1, "maison", "10.73.0.0/16", "fd00:1::/48");
        let (b, ib) = mref(2, "atelier", "10.74.0.0/16", "fd00:2::/48");
        let ag = FederationAgreement {
            serial: 7,
            a,
            b,
            exports_a: Exports { roles: vec!["exit".into()], nodes: vec!["nas".into()], subnets: vec!["192.168.1.0/24".parse().unwrap()], exits: true },
            exports_b: Exports::default(),
            not_before: 1_000,
            not_after: 100_000,
            signed_by_a: None,
            signed_by_b: None,
        };
        (ag, ia, ib)
    }

    fn signed(ag: &FederationAgreement, ia: &DeviceIdentity, ib: &DeviceIdentity) -> SignedAgreement {
        SignedAgreement::from_parts(ag.clone(), Some(sign_agreement(ia, ag).unwrap()), Some(sign_agreement(ib, ag).unwrap())).unwrap()
    }

    #[test]
    fn encodage_canonique_stable() {
        let (ag, _, _) = agreement();
        let e1 = ag.encode().unwrap();
        assert_eq!(e1, ag.encode().unwrap());
        let back: FederationAgreement = mesh_core::from_cbor(&e1).unwrap();
        assert_eq!(back, ag);
        assert_eq!(back.encode().unwrap(), e1, "décoder puis réencoder redonne les mêmes octets");
        // `signed_by_*` vide n'apparaît pas : l'encodage d'un accord F2 ne change pas quand F6 ajoutera le champ.
        let mut with = ag.clone();
        with.signed_by_a = Some("alice".into());
        assert_ne!(with.encode().unwrap(), e1);
        assert!(!String::from_utf8_lossy(&e1).contains("signed_by"));
        // un champ de plus ou un exports différent change les octets signés
        let mut other = ag.clone();
        other.exports_b.exits = true;
        assert_ne!(other.encode().unwrap(), e1);
    }

    #[test]
    fn accord_complet_valide() {
        let (ag, ia, ib) = agreement();
        verify_agreement(&signed(&ag, &ia, &ib), Some(50_000)).unwrap();
    }

    #[test]
    fn signature_manquante_falsifiee_ou_mauvaise_cle() {
        let (ag, ia, ib) = agreement();
        let ok = signed(&ag, &ia, &ib);
        let mut s = ok.clone();
        s.sig_b = None;
        assert!(verify_agreement(&s, Some(5)).is_err());
        let mut s = ok.clone();
        s.sig_a = None;
        assert!(verify_agreement(&s, Some(5)).is_err());
        // accord modifié après signature
        let mut s = ok.clone();
        s.agreement.exports_b.exits = true;
        assert!(matches!(verify_agreement(&s, Some(5)), Err(CryptoError::BadSignature)));
        // signature de a faite avec une autre clé
        let thief = DeviceIdentity::from_seed([9; 32]);
        let mut s = ok.clone();
        s.sig_a = Some(sign_agreement(&thief, &ag).unwrap());
        assert!(verify_agreement(&s, Some(5)).is_err());
        // signatures échangées
        let s = SignedAgreement::from_parts(ag.clone(), ok.sig_b, ok.sig_a).unwrap();
        assert!(verify_agreement(&s, Some(5)).is_err());
    }

    #[test]
    fn chevauchement_refuse() {
        let (mut ag, ia, ib) = agreement();
        ag.b.ipv4_range = "10.73.128.0/17".parse().unwrap();
        assert!(check_agreement(&ag, None).unwrap_err().to_string().contains("IPv4"));
        assert!(verify_agreement(&signed(&ag, &ia, &ib), None).is_err());
        let (mut ag, _, _) = agreement();
        ag.b.ula_prefix = ag.a.ula_prefix;
        assert!(check_agreement(&ag, None).unwrap_err().to_string().contains("ULA"));
        let (mut ag, _, _) = agreement();
        ag.b.mesh_id = ag.a.mesh_id;
        assert!(check_agreement(&ag, None).is_err());
    }

    #[test]
    fn expiration_et_bornes() {
        let (ag, ia, ib) = agreement();
        let s = signed(&ag, &ia, &ib);
        assert!(verify_agreement(&s, Some(100_000)).is_err(), "not_after dépassé");
        assert!(verify_agreement(&s, Some(99_999)).is_ok());
        let mut bad = ag.clone();
        bad.not_after = bad.not_before;
        assert!(check_agreement(&bad, None).is_err());
        let mut bad = ag.clone();
        bad.not_after = bad.not_before + MAX_AGREEMENT_SECS + 1;
        assert!(check_agreement(&bad, None).is_err());
        let state = FederationState { agreements: vec![s.clone()], revocations: vec![], ..Default::default() };
        assert_eq!(agreement_status(&state, &s, 500), AgreementStatus::Pending);
        assert_eq!(agreement_status(&state, &s, 5_000), AgreementStatus::Active);
        assert_eq!(agreement_status(&state, &s, 100_001), AgreementStatus::Expired);
    }

    #[test]
    fn revocation_par_chaque_cote_et_par_aucun_tiers() {
        let (ag, ia, ib) = agreement();
        let s = signed(&ag, &ia, &ib);
        for who in [&ia, &ib] {
            let r = sign_agreement_revocation(who, &ag, 2_000).unwrap();
            verify_agreement_revocation(&r, &ag).unwrap();
            let state = FederationState { agreements: vec![s.clone()], revocations: vec![r], ..Default::default() };
            assert_eq!(agreement_status(&state, &s, 5_000), AgreementStatus::Revoked);
        }
        // un tiers ne peut pas révoquer
        let thief = DeviceIdentity::from_seed([9; 32]);
        let r = sign_agreement_revocation(&thief, &ag, 2_000).unwrap();
        assert!(verify_agreement_revocation(&r, &ag).is_err());
        let state = FederationState { agreements: vec![s.clone()], revocations: vec![r], ..Default::default() };
        assert_eq!(agreement_status(&state, &s, 5_000), AgreementStatus::Active);
        // un autre numéro de série n'est pas révoqué
        let mut other = ag.clone();
        other.serial = 8;
        let r = sign_agreement_revocation(&ia, &other, 2_000).unwrap();
        assert!(verify_agreement_revocation(&r, &ag).is_err());
        // signature falsifiée (date changée)
        let mut r = sign_agreement_revocation(&ia, &ag, 2_000).unwrap();
        r.revocation.revoked_at = 3;
        assert!(verify_agreement_revocation(&r, &ag).is_err());
    }

    #[test]
    fn url_de_relais_invalide_refusee() {
        let (mut a, _) = mref(1, "a", "10.70.0.0/16", "fd00:1::/48");
        let (b, _) = mref(2, "b", "10.71.0.0/16", "fd00:2::/48");
        a.relay_url = "wss://relais.example/relay".into();
        let mut ag = FederationAgreement { serial: 1, a, b, exports_a: Default::default(), exports_b: Default::default(), not_before: 1, not_after: 100, signed_by_a: None, signed_by_b: None };
        assert!(check_agreement(&ag, None).is_ok());
        ag.a.relay_url = "http://pas-un-relais".into();
        assert!(check_agreement(&ag, None).is_err());
        ag.a.relay_url = String::new();
        assert!(check_agreement(&ag, None).is_ok(), "pas de relais : accord v32 à v34");
    }

    #[test]
    fn points_d_entree_invalides_refuses() {
        let (mut a, _) = mref(1, "a", "10.70.0.0/16", "fd00:1::/48");
        let (b, _) = mref(2, "b", "10.71.0.0/16", "fd00:2::/48");
        let mut ag = FederationAgreement { serial: 1, a: a.clone(), b: b.clone(), exports_a: Default::default(), exports_b: Default::default(), not_before: 1, not_after: 100, signed_by_a: None, signed_by_b: None };
        a.seeds = vec!["ok.example:51820".into()];
        ag.a = a.clone();
        assert!(check_agreement(&ag, None).is_ok());
        ag.a.seeds = vec!["pas valide".into()];
        assert!(check_agreement(&ag, None).is_err());
        ag.a.seeds = (0..9).map(|i| format!("h{i}.example:1")).collect();
        assert!(check_agreement(&ag, None).is_err(), "trop de points d'entrée");
    }

    // --- Migration (Contrats v35) ---

    fn mig_state(link_fp: Option<&str>) -> (FederationState, MeshId, DeviceIdentity, DeviceIdentity) {
        let (ag, ia, ib) = agreement();
        let sa = signed(&ag, &ia, &ib);
        let fp = link_fp.map(String::from).unwrap_or_else(|| mesh_core::authority_fingerprint(&ag.a.authority_key));
        let order = MigrationOrder {
            serial: 1,
            to_mesh: ag.a.clone(),
            join_link: format!("https://maison.example/j/ABCD#ak={fp}"),
            issued_at: 2_000,
            deadline: 50_000,
            leave_after_join: true,
            report_url: "https://atelier.example".into(),
        };
        let st = FederationState { agreements: vec![sa], migration: Some(order), ..Default::default() };
        (st, ag.b.mesh_id, ia, ib)
    }

    #[test]
    fn ordre_de_migration_valide() {
        let (st, me, _, _) = mig_state(None);
        assert_eq!(verify_migration_order(&st, &me, 5_000).unwrap().serial, 1);
    }

    #[test]
    fn ordre_de_migration_refus_surs() {
        let (st, me, ia, ib) = mig_state(None);
        // échéance
        assert!(verify_migration_order(&st, &me, 50_000).unwrap_err().to_string().contains("échu"));
        // aucun ordre
        let none = FederationState { migration: None, ..st.clone() };
        assert!(verify_migration_order(&none, &me, 5_000).is_err());
        // accord absent
        let no_ag = FederationState { agreements: vec![], ..st.clone() };
        assert!(verify_migration_order(&no_ag, &me, 5_000).unwrap_err().to_string().contains("accord actif"));
        // accord révoqué (par l'autorité cible)
        let r = sign_agreement_revocation(&ia, &st.agreements[0].agreement, 3_000).unwrap();
        let revoked = FederationState { revocations: vec![r], ..st.clone() };
        assert!(verify_migration_order(&revoked, &me, 5_000).is_err());
        // accord pas encore valide / expiré
        assert!(verify_migration_order(&st, &me, 500).is_err());
        // empreinte différente
        let (other, me2, _, _) = mig_state(Some(&"ab".repeat(32)));
        assert!(verify_migration_order(&other, &me2, 5_000).unwrap_err().to_string().contains("empreinte"));
        // lien sans empreinte
        let mut nofp = st.clone();
        nofp.migration.as_mut().unwrap().join_link = "https://maison.example/j/ABCD".into();
        assert!(verify_migration_order(&nofp, &me, 5_000).is_err());
        // mesh cible qui n'est pas celui de l'accord (autre clé d'autorité)
        let mut wrong = st.clone();
        wrong.migration.as_mut().unwrap().to_mesh.authority_key = DeviceIdentity::from_seed([9; 32]).public();
        assert!(verify_migration_order(&wrong, &me, 5_000).is_err());
        // accord signé par une mauvaise clé : ignoré
        let mut forged = st.clone();
        forged.agreements[0].sig_b = Some(sign_agreement(&DeviceIdentity::from_seed([9; 32]), &forged.agreements[0].agreement).unwrap());
        assert!(verify_migration_order(&forged, &me, 5_000).is_err());
        // vers soi-même, échéance trop lointaine
        let mut me_self = st.clone();
        me_self.migration.as_mut().unwrap().to_mesh = st.agreements[0].agreement.b.clone();
        assert!(verify_migration_order(&me_self, &me, 5_000).is_err());
        let mut far = st.clone();
        far.migration.as_mut().unwrap().deadline = 2_000 + MAX_MIGRATION_SECS + 1;
        assert!(verify_migration_order(&far, &me, 5_000).is_err());
        let _ = ib;
    }

    #[test]
    fn rapport_de_migration_signe() {
        use mesh_core::{MemberCert, NodeId};
        let auth = DeviceIdentity::from_seed([2; 32]);
        let dev = DeviceIdentity::from_seed([5; 32]);
        let mesh_id = MeshId([2; 16]);
        let cert = MemberCert {
            version: 1,
            mesh_id,
            node_id: NodeId([5; 16]),
            name: "laptop".into(),
            identity_key: dev.public(),
            wg_key: Key32([7; 32]),
            mesh_ip: "10.74.0.5".parse().unwrap(),
            routes: vec![],
            roles: vec![],
            serial: 1,
            issued_at: 1,
            expires_at: None,
            owner: None,
            owner_sub: None,
        };
        let sc = crate::sign_cert(&auth, &cert).unwrap();
        let rep = MigrationReport { mesh_id, serial: 1, node_id: cert.node_id, state: "joined".into(), detail: "ok".into(), at: 10 };
        let s = sign_migration_report(&dev, sc.clone(), rep.clone()).unwrap();
        assert_eq!(verify_migration_report(&auth.public(), &mesh_id, &s, 20).unwrap().name, "laptop");
        // état inconnu, rapport modifié, signé par une autre clé, autre nœud, mauvaise autorité
        let mut bad_state = s.clone();
        bad_state.report.state = "hacked".into();
        assert!(verify_migration_report(&auth.public(), &mesh_id, &bad_state, 20).is_err());
        let mut tampered = s.clone();
        tampered.report.detail = "autre".into();
        assert!(verify_migration_report(&auth.public(), &mesh_id, &tampered, 20).is_err());
        let thief = DeviceIdentity::from_seed([6; 32]);
        let forged = sign_migration_report(&thief, sc.clone(), rep.clone()).unwrap();
        assert!(verify_migration_report(&auth.public(), &mesh_id, &forged, 20).is_err());
        let mut other_node = rep.clone();
        other_node.node_id = NodeId([6; 16]);
        assert!(verify_migration_report(&auth.public(), &mesh_id, &sign_migration_report(&dev, sc.clone(), other_node).unwrap(), 20).is_err());
        assert!(verify_migration_report(&thief.public(), &mesh_id, &s, 20).is_err());
    }
}
