//! Écritures de l'autorité sous forme de commandes déterministes (Contrats v11).
//!
//! Chaque modification de l'état de l'autorité (admission, révocation, renouvellement, usage d'une invitation, fichiers
//! importés) est une [`AuthCmd`]. En autorité unique la commande est appliquée localement ; avec plusieurs répliques,
//! un [`AuthorityBackend`] (crate `mesh-raft`) la propose au journal Raft et CHAQUE réplique l'applique avec
//! [`apply_cmd`] : le résultat ne dépend que de l'état et de la commande (l'heure `now` vient de la commande, la
//! signature Ed25519 est déterministe), donc toutes les répliques convergent.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use ipnet::Ipv4Net;
use mesh_core::{AdmissionBundle, JoinRequestBody, MemberCert, RevokedEntry, SignedCert, SignedRevocationList};
use serde::{Deserialize, Serialize};

use super::{
    admit_core, read_toml, renew_core, revoke_core, write_atomic, InviteStore, AdmitOptions, AUTHORITY_KEY_FILE, AUTHORITY_KEY_SEALED, INVITES_FILE,
    OIDC_FILE, REVOCATIONS_FILE, IPAM_FILE,
};

/// Options d'admission portées par la commande (durée de vie déjà résolue : aucune lecture de `node.toml` à l'application).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AdmitSpec {
    pub ip: Option<Ipv4Addr>,
    pub routes: Vec<Ipv4Net>,
    pub roles: Vec<String>,
    pub seeds: Vec<String>,
    pub ttl_secs: Option<u64>,
    pub owner: Option<(String, String)>,
    /// Contrats v14 : nom de pod vérifié dont les identités précédentes sont remplacées.
    #[serde(default)]
    pub replace_name: Option<String>,
}

impl From<&AdmitOptions> for AdmitSpec {
    fn from(o: &AdmitOptions) -> Self {
        Self {
            ip: o.ip,
            routes: o.routes.clone(),
            roles: o.roles.clone(),
            seeds: o.seeds.clone(),
            ttl_secs: o.ttl_secs.or(o.ttl_days.map(|d| d * 86_400)),
            owner: o.owner.clone(),
            replace_name: o.replace_name.clone(),
        }
    }
}

impl AdmitSpec {
    fn options(&self) -> AdmitOptions {
        AdmitOptions {
            ip: self.ip,
            routes: self.routes.clone(),
            roles: self.roles.clone(),
            seeds: self.seeds.clone(),
            ttl_days: None,
            ttl_secs: self.ttl_secs,
            owner: self.owner.clone(),
            replace_name: self.replace_name.clone(),
        }
    }
}

/// Usage d'une invitation en ligne (comptabilisé avec l'admission, dans la même commande).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteUseSpec {
    pub invite_id: String,
    pub expires_at: u64,
    pub max_uses: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AuthCmd {
    /// Admission d'un nœud (et révocation des identités remplacées).
    Admit { body: JoinRequestBody, spec: AdmitSpec, invite: Option<InviteUseSpec>, now: u64 },
    Revoke { target: String, reason: String, now: u64 },
    Renew { cert: MemberCert, now: u64 },
    /// Accorde ou retire un rôle (`exit`, `invite`) dans l'IPAM (Contrats v12) ; effectif au renouvellement du nœud.
    SetRole { target: String, role: String, grant: bool, now: u64 },
    /// Votants du quorum et points d'entrée publics, à inscrire dans le contexte du mesh (Contrats v13).
    SetContext { voters: Vec<String>, entry_points: mesh_core::EntryPoints, now: u64 },
    /// Écrit des fichiers d'état (import de l'état d'une autorité unique, `authority/authority.key` compris).
    Files { files: BTreeMap<String, Vec<u8>> },
    /// Purge des identités révoquées depuis au moins `days` jours (Contrats v26) ; `now` et `days` viennent de la commande.
    PruneRevoked { days: u64, now: u64 },
    /// Commande d'un module tiers (codes du portail) : routée vers l'[`ExtApplier`] enregistré.
    Ext { kind: String, payload: Vec<u8> },
    /// Accord de fédération complet (deux signatures) et URL du portail du pair (Contrats v32).
    FedAdd { signed: Box<mesh_core::federation::SignedAgreement>, peer_urls: Vec<String>, now: u64 },
    /// Révocation d'un accord de fédération, signée par l'une ou l'autre autorité (Contrats v32).
    FedRevoke { rev: mesh_core::federation::SignedAgreementRevocation, now: u64 },
    /// Ordre de migration des membres vers un mesh fédéré (ou son retrait avec `None`) (Contrats v35).
    MigrationSet { order: Option<mesh_core::federation::MigrationOrder>, now: u64 },
    /// Rapport d'état d'un nœud pendant la migration, signé par le nœud (Contrats v35).
    MigrationReport { signed: Box<mesh_core::federation::SignedMigrationReport>, now: u64 },
    /// Politique réseau distribuée & répliquée par Raft AEAD PQ (`v0.13.0`).
    SetNetworkPolicy { policy: Box<mesh_core::NetworkPolicy>, actor_mesh_id: mesh_core::MeshId, now: u64 },
    /// Mise à jour atomique de la politique Egress & Multi-Sites répliquée par Raft AEAD PQ (`v0.15.0`).
    SetEgressPolicy {
        egress: Box<mesh_core::EgressPolicy>,
        actor_mesh_id: mesh_core::MeshId,
        updated_by: Option<mesh_core::NodeId>,
        now: u64,
    },
    /// Commande dont les signatures d'autorité (certificat, liste de révocation, contexte) ont été calculées par seuil
    /// AVANT la proposition Raft (Contrats v13/v37) : chaque réplique applique la commande de façon déterministe sans
    /// détenir la clé d'autorité complète.
    PreSigned {
        cmd: Box<AuthCmd>,
        sigs: Vec<(Vec<u8>, mesh_core::Sig64)>,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuthReply {
    pub error: Option<String>,
    pub bundle: Option<AdmissionBundle>,
    pub crl: Option<SignedRevocationList>,
    pub revoked: Option<RevokedEntry>,
    pub cert: Option<SignedCert>,
    pub ext: Vec<u8>,
}

impl AuthReply {
    pub fn err(e: impl std::fmt::Display) -> Self {
        Self { error: Some(format!("{e:#}")), ..Default::default() }
    }
    fn check(&self) -> anyhow::Result<()> {
        match &self.error {
            Some(e) => Err(anyhow::anyhow!("{e}")),
            None => Ok(()),
        }
    }
    pub fn into_admission(self) -> anyhow::Result<(AdmissionBundle, Option<SignedRevocationList>)> {
        self.check()?;
        Ok((self.bundle.ok_or_else(|| anyhow::anyhow!("réponse d'admission vide"))?, self.crl))
    }
    pub fn into_revocation(self) -> anyhow::Result<(RevokedEntry, SignedRevocationList)> {
        self.check()?;
        match (self.revoked, self.crl) {
            (Some(e), Some(c)) => Ok((e, c)),
            _ => Err(anyhow::anyhow!("réponse de révocation vide")),
        }
    }
    pub fn into_cert(self) -> anyhow::Result<SignedCert> {
        self.check()?;
        self.cert.ok_or_else(|| anyhow::anyhow!("réponse de renouvellement vide"))
    }
}

/// Soumet une commande au journal répliqué (bloquant) et rend la réponse de l'application sur le leader.
pub trait AuthorityBackend: Send + Sync {
    fn submit(&self, cmd: AuthCmd) -> Result<AuthReply, String>;
}

/// Module tiers appliquant des commandes `Ext` (déterministes) et rechargeant son état après un instantané.
pub trait ExtApplier: Send + Sync {
    fn apply(&self, kind: &str, payload: &[u8]) -> Result<Vec<u8>, String>;
    fn reload(&self) {}
}

static BACKENDS: RwLock<Option<HashMap<PathBuf, Arc<dyn AuthorityBackend>>>> = RwLock::new(None);
static EXTS: RwLock<Option<HashMap<PathBuf, Arc<dyn ExtApplier>>>> = RwLock::new(None);
/// Sérialise application, instantané et restauration (un répertoire d'état à la fois, par processus).
static STATE_LOCK: Mutex<()> = Mutex::new(());

fn canon(dir: &Path) -> PathBuf {
    dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf())
}

pub fn set_backend(dir: &Path, b: Option<Arc<dyn AuthorityBackend>>) {
    let mut g = BACKENDS.write().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    match b {
        Some(b) => m.insert(canon(dir), b),
        None => m.remove(&canon(dir)),
    };
}

pub fn set_ext_applier(dir: &Path, a: Option<Arc<dyn ExtApplier>>) {
    let mut g = EXTS.write().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    match a {
        Some(a) => m.insert(canon(dir), a),
        None => m.remove(&canon(dir)),
    };
}

pub fn ext_applier(dir: &Path) -> Option<Arc<dyn ExtApplier>> {
    EXTS.read().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&canon(dir)).cloned())
}

/// Une autorité répliquée est active pour ce répertoire.
pub fn has_backend(dir: &Path) -> bool {
    BACKENDS.read().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|m| m.contains_key(&canon(dir)))
}

/// Point d'entrée des écritures : backend répliqué s'il y en a un pour ce répertoire, sinon application locale.
pub fn submit(dir: &Path, cmd: AuthCmd) -> Result<AuthReply, String> {
    let backend = BACKENDS.read().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(&canon(dir)).cloned());
    match backend {
        Some(b) => {
            let cmd = super::frost::presign_if_needed(dir, cmd)?;
            b.submit(cmd)
        }
        None => Ok(apply_cmd(dir, cmd)),
    }
}

/// Fichiers d'état de l'autorité, répliqués (instantané Raft, import).
const STATE_FILES: [&str; 10] = [
    IPAM_FILE,
    REVOCATIONS_FILE,
    INVITES_FILE,
    OIDC_FILE,
    "authority/portal-codes.json",
    super::context::CONTEXT_FILE,
    super::context::CONTEXT_INFO_FILE,
    super::federation::FEDERATION_FILE,
    super::frost::FROST_PUBLIC_FILE,
    super::policy::NETWORK_POLICY_FILE,
];

/// Applique une commande à l'état local. Déterministe ; une erreur métier (nœud révoqué, invitation épuisée…) donne
/// une réponse `error` sans modifier l'état.
pub fn apply_cmd(dir: &Path, cmd: AuthCmd) -> AuthReply {
    let _g = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (cmd, presigned) = match cmd {
        AuthCmd::PreSigned { cmd, sigs } => (*cmd, Some(sigs)),
        other => (other, None),
    };
    let _presigned = presigned.map(super::frost::install_presigned);
    let now = match &cmd {
        AuthCmd::Admit { now, .. } | AuthCmd::Revoke { now, .. } | AuthCmd::Renew { now, .. } | AuthCmd::SetRole { now, .. } | AuthCmd::SetContext { now, .. } | AuthCmd::PruneRevoked { now, .. } | AuthCmd::FedAdd { now, .. } | AuthCmd::FedRevoke { now, .. } | AuthCmd::MigrationSet { now, .. } | AuthCmd::MigrationReport { now, .. } | AuthCmd::SetNetworkPolicy { now, .. } | AuthCmd::SetEgressPolicy { now, .. } => Some(*now),
        AuthCmd::Files { .. } | AuthCmd::Ext { .. } | AuthCmd::PreSigned { .. } => None,
    };
    let reply = apply_inner(dir, cmd);
    // Le contexte du mesh suit chaque changement d'état (Contrats v13) ; une erreur ici n'invalide pas la commande.
    if reply.error.is_none()
        && let Some(now) = now
        && let Err(e) = super::context::rebuild_context(dir, now)
    {
        tracing::warn!(error = %e, "contexte du mesh non reconstruit");
    }
    reply
}

fn apply_inner(dir: &Path, cmd: AuthCmd) -> AuthReply {
    match cmd {
        AuthCmd::PreSigned { cmd, sigs } => {
            let _presigned = super::frost::install_presigned(sigs);
            apply_inner(dir, *cmd)
        }
        AuthCmd::SetContext { voters, entry_points, now: _ } => {
            let info = super::context::ContextInfo { voters, entry_points, dns: super::context::load_context_info(dir).dns };
            match super::write_toml(&dir.join(super::context::CONTEXT_INFO_FILE), &info) {
                Ok(()) => AuthReply::default(),
                Err(e) => AuthReply::err(e),
            }
        }
        AuthCmd::Admit { body, spec, invite, now } => {
            let o = spec.options();
            if let Some(inv) = &invite
                && let Err(e) = invite_precheck(dir, inv, &body, now)
            {
                return AuthReply::err(e);
            }
            match admit_core(dir, &body, &o, now) {
                Ok((bundle, crl)) => {
                    if let Some(inv) = &invite
                        && let Err(e) = invite_commit(dir, inv, &body, now)
                    {
                        return AuthReply::err(e);
                    }
                    AuthReply { bundle: Some(bundle), crl, ..Default::default() }
                }
                Err(e) => AuthReply::err(e),
            }
        }
        AuthCmd::Revoke { target, reason, now } => match revoke_core(dir, &target, &reason, now) {
            Ok((entry, crl)) => AuthReply { revoked: Some(entry), crl: Some(crl), ..Default::default() },
            Err(e) => AuthReply::err(e),
        },
        AuthCmd::SetRole { target, role, grant, now: _ } => crate::apply_set_role(dir, &target, &role, grant),
        AuthCmd::Renew { cert, now } => match renew_core(dir, &cert, now) {
            Ok(c) => AuthReply { cert: Some(c), ..Default::default() },
            Err(e) => AuthReply::err(e),
        },
        AuthCmd::PruneRevoked { days, now } => match super::prune::prune_core(dir, days, now) {
            Ok((report, crl)) => AuthReply { crl, ext: serde_json::to_vec(&report).unwrap_or_default(), ..Default::default() },
            Err(e) => AuthReply::err(e),
        },
        AuthCmd::Files { files } => match restore_files(dir, &files) {
            Ok(()) => AuthReply::default(),
            Err(e) => AuthReply::err(e),
        },
        c @ (AuthCmd::FedAdd { .. } | AuthCmd::FedRevoke { .. } | AuthCmd::MigrationSet { .. } | AuthCmd::MigrationReport { .. }) => super::federation::apply(dir, c),
        AuthCmd::SetNetworkPolicy { policy, actor_mesh_id, now } => super::policy::apply_set_network_policy(dir, *policy, actor_mesh_id, now),
        AuthCmd::SetEgressPolicy { egress, actor_mesh_id, updated_by, now } => {
            super::policy::apply_set_egress_policy(dir, *egress, actor_mesh_id, updated_by, now)
        }
        AuthCmd::Ext { kind, payload } => match ext_applier(dir) {
            Some(a) => match a.apply(&kind, &payload) {
                Ok(ext) => AuthReply { ext, ..Default::default() },
                Err(e) => AuthReply::err(e),
            },
            None => AuthReply::err("aucun module pour cette commande"),
        },
    }
}

fn load_invites(dir: &Path) -> anyhow::Result<InviteStore> {
    let p = dir.join(INVITES_FILE);
    Ok(if p.exists() { read_toml(&p)? } else { InviteStore::default() })
}

fn invite_precheck(dir: &Path, inv: &InviteUseSpec, body: &JoinRequestBody, now: u64) -> anyhow::Result<()> {
    let store = load_invites(dir)?;
    let live = store.used.get(&inv.invite_id).filter(|u| u.expires_at == 0 || u.expires_at > now);
    let (already, used) = live.map(|u| (u.nodes.contains(&body.node_id.to_string()), u.nodes.len() as u32)).unwrap_or((false, 0));
    if !already && used >= inv.max_uses {
        anyhow::bail!("invitation épuisée");
    }
    Ok(())
}

fn invite_commit(dir: &Path, inv: &InviteUseSpec, body: &JoinRequestBody, now: u64) -> anyhow::Result<()> {
    let mut store = load_invites(dir)?;
    store.used.retain(|_, u| u.expires_at == 0 || u.expires_at > now);
    let entry = store.used.entry(inv.invite_id.clone()).or_default();
    entry.expires_at = inv.expires_at;
    let node_key = body.node_id.to_string();
    if !entry.nodes.contains(&node_key) {
        entry.nodes.push(node_key);
    }
    super::write_toml(&dir.join(INVITES_FILE), &store)
}

/// Fichiers d'état à répliquer (instantané), clé d'autorité comprise (lue en clair : l'instantané n'est conservé que
/// dans le magasin Raft chiffré ; sur le réseau il circule dans le tunnel WireGuard authentifié).
pub fn snapshot_files(dir: &Path) -> anyhow::Result<BTreeMap<String, Vec<u8>>> {
    let _g = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = BTreeMap::new();
    for f in STATE_FILES {
        if let Ok(b) = std::fs::read(dir.join(f)) {
            out.insert(f.to_string(), b);
        }
    }
    let mesh: mesh_core::MeshParams = read_toml(&dir.join(super::MESH_FILE))?;
    if let Ok(id) = super::load_authority_key(dir, &mesh) {
        out.insert(AUTHORITY_KEY_FILE.to_string(), id.seed().to_vec());
    }
    Ok(out)
}

/// Remplace l'état local par `files` (instantané reçu, import). La clé d'autorité est rechiffrée avec la clé d'état locale.
pub fn restore_files(dir: &Path, files: &BTreeMap<String, Vec<u8>>) -> anyhow::Result<()> {
    for f in STATE_FILES {
        match files.get(f) {
            Some(b) => write_atomic(&dir.join(f), &String::from_utf8_lossy(b))?,
            None => {
                let _ = std::fs::remove_file(dir.join(f));
            }
        }
    }
    if let Some(seed) = files.get(AUTHORITY_KEY_FILE) {
        let seed: [u8; 32] = seed.as_slice().try_into().map_err(|_| anyhow::anyhow!("clé d'autorité : 32 octets attendus"))?;
        // Le fondateur dont identity.key EST la clé d'autorité n'a pas besoin d'un second exemplaire.
        let own = super::load_identity(dir).map(|i| i.seed() == seed).unwrap_or(false);
        if !own {
            super::store_authority_key(dir, &seed)?;
        }
    }
    let _ = AUTHORITY_KEY_SEALED;
    if let Some(a) = ext_applier(dir) {
        a.reload();
    }
    Ok(())
}
