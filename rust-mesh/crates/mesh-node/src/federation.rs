//! Accords de fédération stockés par l'autorité (Contrats v32).
//!
//! Stockage : `authority/federation.toml`, à côté de la liste de révocation, dans les fichiers d'état répliqués par Raft
//! (instantané) ; chaque écriture est une commande `AuthCmd::FedAdd` / `AuthCmd::FedRevoke` appliquée à l'identique par
//! chaque réplique (Ed25519 déterministe, `now` dans la commande). L'accord et ses révocations sont ensuite repris dans le
//! contexte signé du mesh (`MeshContext.federation`), donc diffusés à tous les nœuds comme la liste de révocation.
//! La confiance croisée dans le plan de données (Contrats v33) est dans `mesh-dataplane::fedlink` ; l'autorité crée aussi la liste de révocation initiale. 

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use mesh_core::federation::{FederationAgreement, FederationState, MAX_AGREEMENTS, MeshRef, SignedAgreement, SignedAgreementRevocation};
use mesh_core::{MeshParams, Sig64};
use mesh_crypto::federation as fed;
use serde::{Deserialize, Serialize};

use crate::{AuthCmd, MESH_FILE, load_authority_key, read_toml, write_toml};

pub const FEDERATION_FILE: &str = "authority/federation.toml";

/// Fichier d'état : accords et révocations (repris dans le contexte) et URL connues des autorités voisines (local).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationStore {
    #[serde(default)]
    pub state: FederationState,
    /// `mesh_id` (hexadécimal) du pair -> URL du portail (publique, puis privée), pour lui notifier une révocation.
    #[serde(default)]
    pub peer_urls: BTreeMap<String, Vec<String>>,
    /// Dernier numéro d'ordre de migration émis (Contrats v35) : jamais réutilisé.
    #[serde(default)]
    pub last_migration_serial: u64,
    /// Dernier état rapporté par chaque nœud (`node_id` hexadécimal) pour l'ordre en cours (Contrats v35).
    #[serde(default)]
    pub migration_reports: BTreeMap<String, mesh_core::federation::MigrationNodeStatus>,
}

pub fn load_store(dir: &Path) -> FederationStore {
    read_toml(&dir.join(FEDERATION_FILE)).unwrap_or_default()
}

/// Accords et révocations de ce mesh.
pub fn load_federation(dir: &Path) -> FederationState {
    load_store(dir).state
}

/// Identité de CE mesh dans un accord : paramètres du mesh, préfixe ULA déduit du `mesh_id`.
pub fn local_ref(dir: &Path) -> Result<MeshRef> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let mut r = mesh_ref(&mesh);
    r.seeds = federation_seeds(dir);
    r.relay_url = federation_relay_url(dir);
    Ok(r)
}

/// URL du relais WSS annoncée dans un accord (Contrats v35 E) : `MESH_FEDERATION_RELAY_URL`, sinon `node.toml`
/// `federation_relay_url`. Vide si absente ou invalide : pas de relais entre meshes (comportement des accords v32 à v34).
pub fn federation_relay_url(dir: &Path) -> String {
    let raw = match std::env::var("MESH_FEDERATION_RELAY_URL") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => read_toml::<crate::NodeConfig>(&dir.join("node.toml")).map(|c| c.federation_relay_url).unwrap_or_default(),
    };
    if mesh_core::federation::valid_relay_url(&raw) { raw } else { String::new() }
}

/// Points d'entrée annoncés dans un accord (Contrats v33) : `MESH_FEDERATION_SEEDS` (virgules), sinon `node.toml`
/// `federation_seeds`. Les entrées invalides sont ignorées, au plus `MAX_SEEDS`.
pub fn federation_seeds(dir: &Path) -> Vec<String> {
    let raw: Vec<String> = match std::env::var("MESH_FEDERATION_SEEDS") {
        Ok(v) if !v.trim().is_empty() => v.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect(),
        _ => read_toml::<crate::NodeConfig>(&dir.join("node.toml")).map(|c| c.federation_seeds).unwrap_or_default(),
    };
    let mut v: Vec<String> = Vec::new();
    for s in raw {
        if mesh_core::federation::valid_seed(&s) && !v.contains(&s) {
            v.push(s);
        }
    }
    v.truncate(mesh_core::federation::MAX_SEEDS);
    v
}

/// Initialise une liste de révocation signée vide (version 1) si le mesh n'en a jamais eu (Contrats v33) : un nœud d'un mesh
/// fédéré ne peut pas prouver « je ne suis pas révoqué » sans liste signée, et refuse sinon les pairs étrangers. Sans effet
/// si une liste existe ou si ce nœud n'a pas la clé d'autorité.
pub fn ensure_initial_crl(dir: &Path, now: u64) -> Result<()> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let (cur, _) = crate::load_revocations(dir, &mesh);
    if cur.version > 0 {
        return Ok(());
    }
    let id = load_authority_key(dir, &mesh).map_err(|_| anyhow!("ce nœud n'est pas l'autorité du mesh"))?;
    let list = mesh_core::RevocationList { mesh_id: mesh.mesh_id, version: 1, entries: Vec::new(), issued_at: now };
    let signed = mesh_crypto::sign_revocations(&id, &list)?;
    write_toml(&dir.join(crate::REVOCATIONS_FILE), &signed)
}

pub fn mesh_ref(mesh: &MeshParams) -> MeshRef {
    MeshRef {
        mesh_id: mesh.mesh_id,
        name: mesh.name.clone(),
        authority_key: mesh.authority_key,
        ipv4_range: mesh.address_space,
        ula_prefix: mesh_core::ipv6::mesh_prefix(&mesh.mesh_id),
        seeds: Vec::new(),
        relay_url: String::new(),
    }
}

/// Signature de l'accord par l'autorité de CE mesh (la clé d'autorité doit être présente : réplique d'autorité).
pub fn sign(dir: &Path, ag: &FederationAgreement) -> Result<Sig64> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let id = load_authority_key(dir, &mesh).map_err(|_| anyhow!("ce nœud n'est pas l'autorité du mesh"))?;
    if fed::local_side(ag, &mesh.mesh_id, &mesh.authority_key).is_none() {
        bail!("cet accord ne concerne pas ce mesh");
    }
    Ok(fed::sign_agreement(&id, ag)?)
}

/// Enregistre un accord complet (deux signatures valides, ce mesh d'un côté, aucun chevauchement avec les autres accords).
pub fn add_agreement(dir: &Path, signed: SignedAgreement, peer_urls: Vec<String>, now: u64) -> Result<()> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    fed::verify_agreement(&signed, Some(now)).map_err(|e| anyhow!("accord refusé : {e}"))?;
    let ag = &signed.agreement;
    let local = fed::local_side(ag, &mesh.mesh_id, &mesh.authority_key).ok_or_else(|| anyhow!("accord refusé : ce mesh n'en est pas une des parties"))?;
    if !local.same_mesh(&mesh_ref(&mesh)) {
        bail!("accord refusé : la description de ce mesh ne correspond pas à son état");
    }
    let peer = ag.peer_of(&mesh.mesh_id).ok_or_else(|| anyhow!("accord sans pair"))?.clone();
    let mut store = load_store(dir);
    // Les accords vivants ne se doublent pas et leurs pairs ne se chevauchent pas entre eux.
    for other in &store.state.agreements {
        let o = &other.agreement;
        if o.a == ag.a && o.b == ag.b && o.serial == ag.serial {
            bail!("accord déjà enregistré");
        }
        if fed::agreement_status(&store.state, other, now) == fed::AgreementStatus::Active
            && let Some(op) = o.peer_of(&mesh.mesh_id)
            && op.mesh_id != peer.mesh_id
        {
            fed::check_meshes(op, &peer).map_err(|e| anyhow!("accord refusé : chevauche un autre accord ({e})"))?;
        }
    }
    if store.state.agreements.len() >= MAX_AGREEMENTS {
        // on fait de la place avec les accords expirés ou révoqués les plus anciens
        let st = store.state.clone();
        store.state.agreements.retain(|a| matches!(fed::agreement_status(&st, a, now), fed::AgreementStatus::Active | fed::AgreementStatus::Pending));
        if store.state.agreements.len() >= MAX_AGREEMENTS {
            bail!("trop d'accords ({MAX_AGREEMENTS}) : révoquez-en avant d'en créer");
        }
        let keep: Vec<_> = store.state.agreements.iter().map(|a| a.agreement.clone()).collect();
        store.state.revocations.retain(|r| keep.iter().any(|a| fed::verify_agreement_revocation(r, a).is_ok()));
    }
    store.state.agreements.push(signed);
    store.state.agreements.sort_by_key(|a| (a.agreement.not_before, a.agreement.serial));
    if !peer_urls.is_empty() {
        store.peer_urls.insert(peer.mesh_id.to_string(), peer_urls);
    }
    write_toml(&dir.join(FEDERATION_FILE), &store)
}

/// Enregistre la révocation d'un accord connu, signée par l'une ou l'autre autorité (idempotent).
pub fn add_revocation(dir: &Path, rev: SignedAgreementRevocation) -> Result<()> {
    let mut store = load_store(dir);
    let ag = store
        .state
        .agreements
        .iter()
        .find(|a| {
            let r = &rev.revocation;
            a.agreement.serial == r.serial
                && ((a.agreement.a.mesh_id == r.mesh_id_a && a.agreement.b.mesh_id == r.mesh_id_b) || (a.agreement.a.mesh_id == r.mesh_id_b && a.agreement.b.mesh_id == r.mesh_id_a))
        })
        .map(|a| a.agreement.clone())
        .ok_or_else(|| anyhow!("accord inconnu"))?;
    fed::verify_agreement_revocation(&rev, &ag).map_err(|e| anyhow!("révocation refusée : {e}"))?;
    if store.state.revocation_of(&ag).is_some() {
        return Ok(());
    }
    store.state.revocations.push(rev);
    write_toml(&dir.join(FEDERATION_FILE), &store)
}

/// Applique `AuthCmd::FedAdd` / `FedRevoke` (déterministe).
pub(crate) fn apply(dir: &Path, cmd: AuthCmd) -> crate::AuthReply {
    let r = match cmd {
        AuthCmd::FedAdd { signed, peer_urls, now } => add_agreement(dir, *signed, peer_urls, now).inspect(|_| {
            if let Err(e) = ensure_initial_crl(dir, now) {
                tracing::warn!(error = %e, "liste de révocation initiale non créée");
            }
        }),
        AuthCmd::FedRevoke { rev, .. } => add_revocation(dir, rev),
        AuthCmd::MigrationSet { order, now } => crate::migration::set_order(dir, order, now),
        AuthCmd::MigrationReport { signed, now } => crate::migration::add_report(dir, *signed, now),
        _ => Err(anyhow!("commande inattendue")),
    };
    match r {
        Ok(()) => crate::AuthReply::default(),
        Err(e) => crate::AuthReply::err(e),
    }
}

/// Enregistre un accord complet par le journal répliqué (ou localement en autorité unique).
pub fn submit_agreement(dir: &Path, signed: SignedAgreement, peer_urls: Vec<String>) -> Result<()> {
    let reply = crate::authority::submit(dir, AuthCmd::FedAdd { signed: Box::new(signed), peer_urls, now: mesh_core::now_secs() }).map_err(|e| anyhow!("{e}"))?;
    match reply.error {
        Some(e) => Err(anyhow!("{e}")),
        None => Ok(()),
    }
}

pub fn submit_revocation(dir: &Path, rev: SignedAgreementRevocation) -> Result<()> {
    let reply = crate::authority::submit(dir, AuthCmd::FedRevoke { rev, now: mesh_core::now_secs() }).map_err(|e| anyhow!("{e}"))?;
    match reply.error {
        Some(e) => Err(anyhow!("{e}")),
        None => Ok(()),
    }
}

/// Signe (autorité de CE mesh) puis enregistre la révocation de l'accord `peer_mesh_id` / `serial`.
pub fn revoke_agreement(dir: &Path, peer_mesh_id: &str, serial: u64) -> Result<SignedAgreementRevocation> {
    let mesh: MeshParams = read_toml(&dir.join(MESH_FILE))?;
    let store = load_store(dir);
    let ag = store
        .state
        .agreements
        .iter()
        .find(|a| a.agreement.serial == serial && a.agreement.peer_of(&mesh.mesh_id).is_some_and(|p| p.mesh_id.to_string() == peer_mesh_id))
        .ok_or_else(|| anyhow!("accord inconnu"))?
        .agreement
        .clone();
    let id = load_authority_key(dir, &mesh).map_err(|_| anyhow!("ce nœud n'est pas l'autorité du mesh"))?;
    let rev = fed::sign_agreement_revocation(&id, &ag, mesh_core::now_secs())?;
    submit_revocation(dir, rev.clone())?;
    Ok(rev)
}
