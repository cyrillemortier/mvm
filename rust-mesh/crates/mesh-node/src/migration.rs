//! Campagne de migration d'un mesh vers un mesh fédéré (Contrats v35, fédération F7).
//!
//! Côté autorité (le mesh qui disparaît) : l'ordre ([`MigrationOrder`]) est une commande du journal répliqué
//! (`AuthCmd::MigrationSet`), stockée dans `authority/federation.toml` puis diffusée dans le contexte signé. Les rapports
//! d'état des nœuds (`AuthCmd::MigrationReport`, signés par la clé d'identité du nœud) y sont aussi gardés.
//! Côté nœud : le démon (`mesh-daemon::fleet`) lit l'ordre dans le contexte, le revérifie (`check`), rejoint le mesh cible
//! puis quitte le mesh d'origine si l'ordre le demande, et rapporte chaque étape à l'URL du portail d'origine.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use mesh_core::federation::{MigrationNodeStatus, MigrationOrder, MigrationReport, SignedMigrationReport, MAX_MIGRATION_DETAIL, MAX_MIGRATION_LINK, MAX_MIGRATION_SECS, MIGRATION_STATES};
use mesh_core::MeshParams;
use mesh_crypto::federation as fed;
use serde::{Deserialize, Serialize};

use crate::federation::{load_store, FEDERATION_FILE};
use crate::{MESH_FILE, load_authority_key, read_toml, write_toml};

/// Préfixe du jeton portant un rapport entre un nœud et le portail de son autorité.
pub const REPORT_PREFIX: &str = "rmmig1.";
/// Chemin public (portail de l'autorité d'origine) où les nœuds rapportent.
pub const REPORT_PATH: &str = "/api/federation/migration/report";
/// État local d'un nœud : dernier ordre traité.
pub const LOCAL_FILE: &str = "migration.toml";

// ---------------------------------------------------------------------------
// Autorité
// ---------------------------------------------------------------------------

/// Applique `AuthCmd::MigrationSet` (déterministe) : pose ou retire l'ordre.
pub(crate) fn set_order(dir: &Path, order: Option<MigrationOrder>, now: u64) -> Result<()> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let mut store = load_store(dir);
    match order {
        None => store.state.migration = None,
        Some(o) => {
            if o.serial <= store.last_migration_serial {
                bail!("numéro d'ordre déjà utilisé");
            }
            store.state.migration = Some(o.clone());
            // Mêmes contrôles que ceux des nœuds : un ordre que personne n'accepterait n'est pas enregistré.
            fed::verify_migration_order(&store.state, &mesh.mesh_id, now).map_err(|e| anyhow!("ordre refusé : {e}"))?;
            store.last_migration_serial = o.serial;
            store.migration_reports.clear();
        }
    }
    write_toml(&dir.join(FEDERATION_FILE), &store)
}

/// Applique `AuthCmd::MigrationReport` : le rapport doit viser l'ordre en cours, venir d'un membre non révoqué, être signé
/// par lui et plus récent que le précédent.
pub(crate) fn add_report(dir: &Path, signed: SignedMigrationReport, now: u64) -> Result<()> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let cert = fed::verify_migration_report(&mesh.authority_key, &mesh.mesh_id, &signed, now).map_err(|e| anyhow!("rapport refusé : {e}"))?;
    let mut store = load_store(dir);
    let order = store.state.migration.as_ref().ok_or_else(|| anyhow!("aucune migration en cours"))?;
    if signed.report.serial != order.serial {
        bail!("rapport d'un autre ordre");
    }
    let key = cert.node_id.to_string();
    let ipam = crate::load_ipam(dir)?;
    let (crl, _) = crate::load_revocations(dir, &mesh);
    if !ipam.nodes.contains_key(&key) || crl.is_revoked(&cert.node_id) {
        bail!("nœud inconnu ou révoqué");
    }
    if signed.report.at > now.saturating_add(300) {
        bail!("rapport daté du futur");
    }
    if store.migration_reports.get(&key).is_some_and(|p| p.serial == order.serial && p.at >= signed.report.at) {
        bail!("rapport plus ancien que le précédent");
    }
    store.migration_reports.insert(
        key,
        MigrationNodeStatus { name: cert.name.clone(), serial: order.serial, state: signed.report.state.clone(), detail: signed.report.detail.clone(), at: signed.report.at },
    );
    write_toml(&dir.join(FEDERATION_FILE), &store)
}

/// Ordre à diffuser pour `join_link` : le mesh cible est celui de l'accord ACTIF dont l'autorité porte l'empreinte du lien.
/// `deadline` : instant (epoch) ; au plus 30 jours. `report_url` : URL publique du portail de CE mesh.
pub fn build_order(dir: &Path, join_link: &str, deadline: u64, leave_after_join: bool, report_url: &str, now: u64) -> Result<MigrationOrder> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let join_link = join_link.trim();
    let parsed = crate::parse_join_url(join_link).context("lien d'accueil")?;
    if join_link.len() > MAX_MIGRATION_LINK || join_link.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("lien d'accueil invalide");
    }
    let report_url = report_url.trim().trim_end_matches('/');
    if !(report_url.starts_with("https://") || report_url.starts_with("http://")) || report_url.len() > MAX_MIGRATION_LINK || report_url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("URL de rapport invalide (https://hôte attendu)");
    }
    if deadline <= now || deadline - now > MAX_MIGRATION_SECS {
        bail!("échéance invalide (dans le futur, au plus 30 jours)");
    }
    let store = load_store(dir);
    let peer = store
        .state
        .agreements
        .iter()
        .filter(|s| fed::agreement_status(&store.state, s, now) == fed::AgreementStatus::Active)
        .filter_map(|s| s.agreement.peer_of(&mesh.mesh_id))
        .find(|p| mesh_core::authority_fingerprint(&p.authority_key).eq_ignore_ascii_case(&parsed.ak))
        .cloned()
        .ok_or_else(|| anyhow!("aucun accord de fédération actif avec le mesh de ce lien (empreinte {}…)", &parsed.ak[..parsed.ak.len().min(12)]))?;
    Ok(MigrationOrder {
        serial: store.last_migration_serial + 1,
        to_mesh: peer,
        join_link: join_link.to_string(),
        issued_at: now,
        deadline,
        leave_after_join,
        report_url: report_url.to_string(),
    })
}

/// Lance la migration par le journal répliqué (la console de l'autorité d'origine).
pub fn start(dir: &Path, join_link: &str, deadline: u64, leave_after_join: bool, report_url: &str) -> Result<MigrationOrder> {
    let now = mesh_core::now_secs();
    let order = build_order(dir, join_link, deadline, leave_after_join, report_url, now)?;
    submit(dir, Some(order.clone()))?;
    Ok(order)
}

/// Annule la migration (retire l'ordre du contexte ; les nœuds déjà passés restent dans le mesh cible).
pub fn cancel(dir: &Path) -> Result<()> {
    submit(dir, None)
}

fn submit(dir: &Path, order: Option<MigrationOrder>) -> Result<()> {
    load_authority_key(dir, &read_toml::<MeshParams>(&dir.join(MESH_FILE))?).map_err(|_| anyhow!("ce nœud n'est pas l'autorité du mesh"))?;
    let reply = crate::authority::submit(dir, crate::AuthCmd::MigrationSet { order, now: mesh_core::now_secs() }).map_err(|e| anyhow!("{e}"))?;
    reply.error.map_or(Ok(()), |e| Err(anyhow!("{e}")))
}

/// Enregistre le rapport d'un nœud (portail public) par le journal répliqué.
pub fn submit_report(dir: &Path, signed: SignedMigrationReport) -> Result<()> {
    let reply = crate::authority::submit(dir, crate::AuthCmd::MigrationReport { signed: Box::new(signed), now: mesh_core::now_secs() }).map_err(|e| anyhow!("{e}"))?;
    reply.error.map_or(Ok(()), |e| Err(anyhow!("{e}")))
}

/// Vue de la console : ordre en cours et état de chaque membre (`pending` tant qu'il n'a rien rapporté).
pub fn overview(dir: &Path) -> Result<serde_json::Value> {
    let store = load_store(dir);
    let Some(o) = &store.state.migration else { return Ok(serde_json::json!({ "order": null })) };
    let mut nodes = Vec::new();
    let mut counts = std::collections::BTreeMap::<String, u32>::new();
    for n in crate::list_nodes(dir)?.into_iter().filter(|n| !n.revoked) {
        let st = store.migration_reports.get(&n.node_id.to_string()).filter(|s| s.serial == o.serial);
        let state = st.map(|s| s.state.clone()).unwrap_or_else(|| "pending".into());
        *counts.entry(state.clone()).or_default() += 1;
        nodes.push(serde_json::json!({ "name": n.name, "node_id": n.node_id.to_string(), "state": state, "detail": st.map(|s| s.detail.clone()).unwrap_or_default(), "at": st.map(|s| s.at).unwrap_or(0) }));
    }
    Ok(serde_json::json!({
        "order": { "serial": o.serial, "to_mesh": o.to_mesh.name, "to_fingerprint": mesh_core::authority_fingerprint(&o.to_mesh.authority_key), "issued_at": o.issued_at, "deadline": o.deadline, "leave_after_join": o.leave_after_join },
        "nodes": nodes,
        "counts": counts,
    }))
}

// ---------------------------------------------------------------------------
// Nœud
// ---------------------------------------------------------------------------

/// Dernier ordre traité par ce nœud (`migration.toml`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalMigration {
    pub serial: u64,
    /// `pending`, `joined`, `failed` ou `left`.
    pub state: String,
    pub detail: String,
    pub at: u64,
    pub to_mesh: String,
}

pub fn local_state(dir: &Path) -> Option<LocalMigration> {
    read_toml(&dir.join(LOCAL_FILE)).ok()
}

pub fn set_local_state(dir: &Path, order: &MigrationOrder, state: &str, detail: &str) -> Result<LocalMigration> {
    if !MIGRATION_STATES.contains(&state) {
        bail!("état de migration inconnu");
    }
    let detail: String = detail.chars().filter(|c| !c.is_control()).take(MAX_MIGRATION_DETAIL).collect();
    let l = LocalMigration { serial: order.serial, state: state.into(), detail, at: mesh_core::now_secs(), to_mesh: order.to_mesh.name.clone() };
    write_toml(&dir.join(LOCAL_FILE), &l)?;
    Ok(l)
}

/// Ce nœud accepte-t-il une migration ? `MESH_ALLOW_MIGRATION=on|off` l'emporte sur `node.toml` `allow_migration` ; sans
/// réglage : oui, sauf s'il offre une sortie Internet (un serveur de fait) ou s'il porte la clé d'autorité.
pub fn allowed(dir: &Path) -> bool {
    if crate::is_authority(dir) {
        return false;
    }
    match std::env::var("MESH_ALLOW_MIGRATION").ok().as_deref().map(str::trim) {
        Some("on" | "true" | "1") => return true,
        Some("off" | "false" | "0") => return false,
        _ => {}
    }
    let cfg = read_toml::<crate::NodeConfig>(&dir.join("node.toml")).ok();
    match cfg {
        Some(c) => c.allow_migration.unwrap_or(!c.exit_offer),
        None => false,
    }
}

/// Décision d'un nœud devant le contexte de son mesh.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Rien à faire (pas d'ordre, ou ordre déjà traité).
    Idle,
    /// Ordre vérifié : à exécuter.
    Run(Box<MigrationOrder>),
    /// Ordre refusé (ordre lu dans le contexte signé, raison) : à rapporter `failed` une fois.
    Refuse(Box<MigrationOrder>, String),
}

/// Lit le contexte signé du répertoire et décide. Refus sûr : tout ce qui ne correspond pas (signature du contexte déjà
/// vérifiée par `load_context`, accord actif, empreinte du lien, échéance) est un refus, jamais une exécution partielle.
pub fn check(dir: &Path, now: u64) -> Decision {
    let Some((ctx, _)) = crate::load_context(dir) else { return Decision::Idle };
    let Some(o) = ctx.federation.migration.as_ref() else { return Decision::Idle };
    if local_state(dir).is_some_and(|l| l.serial >= o.serial) {
        return Decision::Idle;
    }
    if !allowed(dir) {
        return Decision::Refuse(Box::new(o.clone()), "refusée par la configuration de ce nœud (allow_migration)".into());
    }
    match fed::verify_migration_order(&ctx.federation, &ctx.mesh.mesh_id, now) {
        Ok(o) => Decision::Run(Box::new(o.clone())),
        Err(e) => Decision::Refuse(Box::new(o.clone()), e.to_string()),
    }
}

/// Rapport signé avec l'identité de ce nœud dans son mesh d'origine.
pub fn build_report(dir: &Path, serial: u64, state: &str, detail: &str) -> Result<SignedMigrationReport> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let cfg: crate::NodeConfig = read_toml(&dir.join("node.toml"))?;
    let cert: mesh_core::SignedCert = read_toml(&dir.join("cert.toml"))?;
    let identity = crate::load_identity(dir)?;
    let detail: String = detail.chars().filter(|c| !c.is_control()).take(MAX_MIGRATION_DETAIL).collect();
    let report = MigrationReport { mesh_id: mesh.mesh_id, serial, node_id: cfg.node_id, state: state.into(), detail, at: mesh_core::now_secs() };
    Ok(fed::sign_migration_report(&identity, cert, report)?)
}

/// Envoie un rapport au portail de l'autorité d'origine (`report_url` de l'ordre). Bloquant (à appeler hors du runtime).
pub fn send_report(report_url: &str, signed: &SignedMigrationReport) -> Result<()> {
    let tok = mesh_core::encode_token(REPORT_PREFIX, signed).map_err(|e| anyhow!("{e}"))?;
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(std::time::Duration::from_secs(10))).build().into();
    let resp = agent
        .post(&format!("{}{REPORT_PATH}", report_url.trim_end_matches('/')))
        .header("Content-Type", "application/json")
        .send(serde_json::json!({ "report": tok }).to_string())
        .map_err(|e| anyhow!("{e}"))?;
    if resp.status().as_u16() != 200 {
        bail!("le portail a répondu HTTP {}", resp.status());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AdmitOptions, InitOptions, init_mesh};
    use mesh_core::NodeId;
    use mesh_core::federation::{Exports, FederationAgreement, MeshRef};
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-mig-{tag}-{}", NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn authority(name: &str, cidr: &str) -> PathBuf {
        let d = tmp(name);
        init_mesh(&d, &InitOptions { mesh_name: name.into(), cidr: cidr.parse().unwrap(), node_name: format!("{name}-auth"), listen_port: 51820, routes: vec![] }).unwrap();
        d
    }

    /// Accord actif A (offrant) <-> B, signé par les deux autorités et enregistré des deux côtés.
    fn agree(a: &Path, b: &Path) -> FederationAgreement {
        let now = mesh_core::now_secs();
        let (ra, rb) = (crate::federation::local_ref(a).unwrap(), crate::federation::local_ref(b).unwrap());
        let ag = FederationAgreement {
            serial: 1,
            a: ra,
            b: rb,
            exports_a: Exports::default(),
            exports_b: Exports::default(),
            not_before: now - 10,
            not_after: now + 86_400,
            signed_by_a: None,
            signed_by_b: None,
        };
        let s = mesh_core::federation::SignedAgreement::from_parts(ag.clone(), Some(crate::federation::sign(a, &ag).unwrap()), Some(crate::federation::sign(b, &ag).unwrap())).unwrap();
        crate::federation::submit_agreement(a, s.clone(), vec![]).unwrap();
        crate::federation::submit_agreement(b, s, vec![]).unwrap();
        ag
    }

    fn link_of(m: &MeshRef) -> String {
        format!("http://a.example/j/ABCDEFGH#ak={}", mesh_core::authority_fingerprint(&m.authority_key))
    }

    /// Un appareil membre du mesh `auth`, avec son contexte à jour.
    fn member(auth: &Path, name: &str) -> PathBuf {
        let d = tmp(name);
        let req = crate::create_join_request(&d, name, 51820).unwrap();
        let (_, bundle) = crate::admit(auth, &req, &AdmitOptions::default()).unwrap();
        crate::join(&d, &bundle).unwrap();
        sync_context(auth, &d);
        d
    }

    fn sync_context(auth: &Path, dev: &Path) {
        let (_, signed) = crate::load_context(auth).expect("contexte de l'autorité");
        crate::save_context(dev, &signed).unwrap();
    }

    fn start_order(b: &Path, link: &str) -> MigrationOrder {
        let now = mesh_core::now_secs();
        start(b, link, now + 3600, true, "http://b.example").unwrap()
    }

    #[test]
    fn ordre_diffuse_dans_le_contexte_et_verifie_par_le_noeud() {
        let (a, b) = (authority("maison", "10.73.0.0/16"), authority("atelier", "10.74.0.0/16"));
        let ag = agree(&a, &b);
        let dev = member(&b, "portable");
        let now = mesh_core::now_secs();
        assert_eq!(check(&dev, now), Decision::Idle, "pas d'ordre");
        let o = start_order(&b, &link_of(&ag.a));
        assert_eq!(o.serial, 1);
        assert_eq!(o.to_mesh.name, "maison");
        sync_context(&b, &dev);
        match check(&dev, now) {
            Decision::Run(r) => assert_eq!((r.serial, r.leave_after_join), (1, true)),
            d => panic!("ordre attendu, obtenu {d:?}"),
        }
        // même numéro déjà traité : plus rien à faire
        set_local_state(&dev, &o, "joined", "").unwrap();
        assert_eq!(check(&dev, now), Decision::Idle);
    }

    #[test]
    fn lancement_refuse_sans_accord_actif_ou_avec_une_autre_empreinte() {
        let (a, b) = (authority("maison", "10.73.0.0/16"), authority("atelier", "10.74.0.0/16"));
        let now = mesh_core::now_secs();
        let ra = crate::federation::local_ref(&a).unwrap();
        // pas d'accord
        let e = start(&b, &link_of(&ra), now + 3600, true, "http://b.example").unwrap_err().to_string();
        assert!(e.contains("aucun accord"), "{e}");
        agree(&a, &b);
        // empreinte d'un autre mesh
        let other = format!("http://a.example/j/ABCDEFGH#ak={}", "cd".repeat(32));
        assert!(start(&b, &other, now + 3600, true, "http://b.example").is_err());
        // échéance dépassée ou trop lointaine ; URL de rapport invalide
        assert!(start(&b, &link_of(&ra), now - 1, true, "http://b.example").is_err());
        assert!(start(&b, &link_of(&ra), now + 31 * 86_400, true, "http://b.example").is_err());
        assert!(start(&b, &link_of(&ra), now + 3600, true, "ftp://b").is_err());
        // un lien sans empreinte est refusé
        assert!(start(&b, "http://a.example/j/ABCDEFGH", now + 3600, true, "http://b.example").is_err());
        start(&b, &link_of(&ra), now + 3600, true, "http://b.example").unwrap();
    }

    #[test]
    fn numero_d_ordre_jamais_reutilise_et_annulation() {
        let (a, b) = (authority("maison", "10.73.0.0/16"), authority("atelier", "10.74.0.0/16"));
        let ag = agree(&a, &b);
        let o1 = start_order(&b, &link_of(&ag.a));
        let o2 = start_order(&b, &link_of(&ag.a));
        assert_eq!(o2.serial, o1.serial + 1);
        // rejouer l'ordre précédent par le journal est refusé
        let r = crate::authority::submit(&b, crate::AuthCmd::MigrationSet { order: Some(o1), now: mesh_core::now_secs() }).unwrap();
        assert!(r.error.is_some_and(|e| e.contains("déjà utilisé")));
        cancel(&b).unwrap();
        assert!(crate::load_context(&b).unwrap().0.federation.migration.is_none());
        assert_eq!(start_order(&b, &link_of(&ag.a)).serial, o2.serial + 1);
    }

    #[test]
    fn noeud_refuse_ordre_accord_revoque_echu_ou_empreinte_modifiee() {
        let (a, b) = (authority("maison", "10.73.0.0/16"), authority("atelier", "10.74.0.0/16"));
        let ag = agree(&a, &b);
        let dev = member(&b, "portable");
        let o = start_order(&b, &link_of(&ag.a));
        sync_context(&b, &dev);
        let now = mesh_core::now_secs();
        // échéance dépassée
        assert!(matches!(check(&dev, o.deadline + 1), Decision::Refuse(ref o, ref m) if o.serial == 1 && m.contains("échu")));
        // accord révoqué par A : l'ordre n'est plus exécutable (le contexte de B porte la révocation)
        crate::federation::revoke_agreement(&a, &ag.b.mesh_id.to_string(), 1).unwrap();
        let rev = crate::federation::load_federation(&a).revocations[0].clone();
        crate::federation::submit_revocation(&b, rev).unwrap();
        sync_context(&b, &dev);
        assert!(matches!(check(&dev, now), Decision::Refuse(ref o, ref m) if o.serial == 1 && m.contains("accord actif")), "{:?}", check(&dev, now));
    }

    #[test]
    fn noeud_refuse_par_configuration_et_serveur_par_defaut() {
        let (a, b) = (authority("maison", "10.73.0.0/16"), authority("atelier", "10.74.0.0/16"));
        let ag = agree(&a, &b);
        let dev = member(&b, "portable");
        start_order(&b, &link_of(&ag.a));
        sync_context(&b, &dev);
        let now = mesh_core::now_secs();
        assert!(allowed(&dev), "poste : migration permise par défaut");
        assert!(matches!(check(&dev, now), Decision::Run(_)));
        // allow_migration = false
        crate::update_node_config(&dev, |c| c.allow_migration = Some(false)).unwrap();
        assert!(!allowed(&dev));
        assert!(matches!(check(&dev, now), Decision::Refuse(ref o, ref m) if o.serial == 1 && m.contains("allow_migration")));
        // sans réglage, un nœud qui offre une sortie Internet (serveur de fait) refuse
        crate::update_node_config(&dev, |c| {
            c.allow_migration = None;
            c.exit_offer = true;
        })
        .unwrap();
        assert!(!allowed(&dev));
        // une réplique d'autorité ne migre jamais, même avec allow_migration = true
        crate::update_node_config(&b, |c| c.allow_migration = Some(true)).unwrap();
        assert!(!allowed(&b));
    }

    #[test]
    fn etat_remonte_a_l_autorite_et_affiche() {
        let (a, b) = (authority("maison", "10.73.0.0/16"), authority("atelier", "10.74.0.0/16"));
        let ag = agree(&a, &b);
        let dev = member(&b, "portable");
        let dev2 = member(&b, "tablette");
        let o = start_order(&b, &link_of(&ag.a));
        let ov = overview(&b).unwrap();
        assert_eq!(ov["counts"]["pending"], 3, "autorité + 2 appareils : tous en attente : {ov}");
        // rapport « joined » du premier appareil
        let r = build_report(&dev, o.serial, "joined", "mesh maison joint").unwrap();
        submit_report(&b, r.clone()).unwrap();
        let ov = overview(&b).unwrap();
        assert_eq!(ov["counts"]["joined"], 1);
        let n = ov["nodes"].as_array().unwrap().iter().find(|n| n["name"] == "portable").unwrap().clone();
        assert_eq!((n["state"].as_str(), n["detail"].as_str()), (Some("joined"), Some("mesh maison joint")));
        // rejeu du même rapport refusé (pas plus récent)
        assert!(submit_report(&b, r.clone()).is_err());
        // rapport falsifié (état changé) refusé
        let mut bad = build_report(&dev2, o.serial, "failed", "x").unwrap();
        bad.report.state = "joined".into();
        assert!(submit_report(&b, bad).is_err());
        // rapport d'un autre ordre refusé
        assert!(submit_report(&b, build_report(&dev2, o.serial + 5, "joined", "").unwrap()).is_err());
        // rapport d'un nœud d'un autre mesh refusé (certificat de A signé par A)
        let stranger = member(&a, "intrus");
        assert!(submit_report(&b, build_report(&stranger, o.serial, "joined", "").unwrap()).is_err());
        // nœud révoqué refusé
        let id = read_toml::<crate::NodeConfig>(&dev2.join("node.toml")).unwrap().node_id;
        crate::revoke(&b, &id.to_string(), "test").unwrap();
        assert!(submit_report(&b, build_report(&dev2, o.serial, "joined", "").unwrap()).is_err());
    }
}
