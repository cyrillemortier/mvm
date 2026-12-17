//! Ancre publique du mesh Kubernetes (Contrats v15).
//!
//! Le quorum Raft vit en RAM : si deux pods sur trois tombent ensemble, l'état entier (donc le `mesh_id` et la clé d'autorité) est
//! perdu. Sans trace persistante, le fondateur relancé fonderait un NOUVEAU mesh et abandonnerait en silence tous les appareils
//! enrôlés. L'ancre est un ConfigMap (`rust-mesh-ancre`) écrit par le leader dès qu'un mesh existe : uniquement des données
//! PUBLIQUES (identifiant, nom, clé publique d'autorité, date de fondation), aucun secret. Elle sert à deux choses :
//!
//! 1. le fondateur (`MESH_INIT_NODE`) ne fonde QUE si l'ancre n'existe pas ; si elle existe et qu'aucune réplique ne porte le mesh,
//!    il attend en état « quorum perdu : récupération nécessaire » au lieu de fonder ;
//! 2. un pod admis par jeton vérifie que le mesh rejoint correspond à l'ancre (identifiant ET clé d'autorité) et refuse sinon.
//!
//! Récupération volontaire : supprimer le ConfigMap (tous les appareils devront se réenrôler dans le nouveau mesh).

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use mesh_core::MeshParams;

pub const ANCHOR_NAME: &str = "rust-mesh-ancre";
/// Message affiché (statut, journaux, disponibilité) tant que le mesh est perdu et l'ancre présente.
pub const RECOVERY_MESSAGE: &str = "quorum perdu : récupération nécessaire";

/// Contenu (public) de l'ancre.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// Identifiant du mesh (hexadécimal, 32 caractères).
    pub mesh_id: String,
    pub uuid: String,
    pub name: String,
    /// Clé publique d'autorité (hexadécimal, 64 caractères).
    pub authority_key: String,
    pub founded_at: u64,
}

impl Anchor {
    pub fn from_params(p: &MeshParams, now: u64) -> Self {
        Self {
            mesh_id: p.mesh_id.to_string(),
            uuid: p.mesh_id.uuid(),
            name: p.name.clone(),
            authority_key: mesh_core::authority_fingerprint(&p.authority_key),
            founded_at: now,
        }
    }

    /// Vérifie qu'un mesh est celui de l'ancre : même identifiant ET même clé d'autorité.
    pub fn check(&self, p: &MeshParams) -> Result<()> {
        let (id, key) = (p.mesh_id.to_string(), mesh_core::authority_fingerprint(&p.authority_key));
        if !id.eq_ignore_ascii_case(&self.mesh_id) || !key.eq_ignore_ascii_case(&self.authority_key) {
            bail!(
                "le mesh rejoint ({}) ne correspond pas à l'ancre {ANCHOR_NAME} (mesh {}, fondé à {}) : admission refusée. \
                 Pour repartir volontairement d'un nouveau mesh, supprimez le ConfigMap {ANCHOR_NAME}",
                p.mesh_id.uuid(),
                self.uuid,
                self.founded_at
            );
        }
        Ok(())
    }

    /// Clés du ConfigMap.
    pub fn to_data(&self) -> BTreeMap<String, String> {
        [("mesh_id", &self.mesh_id), ("uuid", &self.uuid), ("name", &self.name), ("authority_key", &self.authority_key)]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .chain([("founded_at".to_string(), self.founded_at.to_string())])
            .collect()
    }

    pub fn from_data(d: &BTreeMap<String, String>) -> Result<Self> {
        let get = |k: &str| d.get(k).cloned().filter(|v| !v.is_empty()).ok_or_else(|| anyhow!("ancre illisible : clé « {k} » absente"));
        Ok(Self {
            mesh_id: get("mesh_id")?,
            uuid: get("uuid")?,
            name: get("name")?,
            authority_key: get("authority_key")?,
            founded_at: get("founded_at")?.parse().map_err(|_| anyhow!("ancre illisible : founded_at"))?,
        })
    }
}

/// Résultat d'une lecture de l'ancre.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorLookup {
    Absent,
    Present(Anchor),
    /// API Kubernetes injoignable ou ancre illisible : dans le doute, on ne fonde jamais.
    Unknown(String),
}

/// Stockage de l'ancre (ConfigMap en production, simulé dans les tests).
pub trait AnchorStore: Send + Sync {
    fn get(&self) -> Result<Option<Anchor>>;
    /// Création seule : `Ok(false)` si l'ancre existe déjà (409).
    fn create(&self, a: &Anchor) -> Result<bool>;
}

/// Lecture de l'ancre, utilisable depuis un fil bloquant.
pub type AnchorFn = Arc<dyn Fn() -> AnchorLookup + Send + Sync>;

pub fn lookup(store: &dyn AnchorStore) -> AnchorLookup {
    match store.get() {
        Ok(None) => AnchorLookup::Absent,
        Ok(Some(a)) => AnchorLookup::Present(a),
        Err(e) => AnchorLookup::Unknown(format!("{e:#}")),
    }
}

/// Résultat d'un tour d'écriture de l'ancre par le leader.
#[derive(Debug, PartialEq, Eq)]
pub enum Ensure {
    Created,
    Unchanged,
}

/// Le leader écrit l'ancre si elle n'existe pas ; si elle existe, elle doit correspondre au mesh courant (jamais écrasée : une ancre
/// divergente est une erreur à traiter par un humain).
pub fn ensure(store: &dyn AnchorStore, params: &MeshParams, now: u64) -> Result<Ensure> {
    match store.get()? {
        Some(a) => a.check(params).map(|()| Ensure::Unchanged),
        None => {
            let a = Anchor::from_params(params, now);
            if store.create(&a)? {
                return Ok(Ensure::Created);
            }
            // Course : quelqu'un l'a créée entre-temps ; elle doit correspondre.
            match store.get()? {
                Some(a) => a.check(params).map(|()| Ensure::Unchanged),
                None => bail!("ancre : création refusée puis introuvable"),
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Ancre en mémoire.
    #[derive(Default)]
    pub struct MemStore(pub Mutex<Option<Anchor>>, pub Mutex<Option<String>>);

    impl AnchorStore for MemStore {
        fn get(&self) -> Result<Option<Anchor>> {
            if let Some(e) = self.1.lock().unwrap().clone() {
                bail!("{e}");
            }
            Ok(self.0.lock().unwrap().clone())
        }
        fn create(&self, a: &Anchor) -> Result<bool> {
            let mut g = self.0.lock().unwrap();
            if g.is_some() {
                return Ok(false);
            }
            *g = Some(a.clone());
            Ok(true)
        }
    }

    pub fn params(name: &str) -> MeshParams {
        let dir = std::env::temp_dir().join(format!("mesh-anchor-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&dir).unwrap();
        mesh_node::init_mesh(&dir, &mesh_node::InitOptions { mesh_name: name.into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "n".into(), listen_port: 51820, routes: vec![] }).unwrap();
        mesh_node::load(&dir).unwrap().mesh
    }

    #[test]
    fn le_leader_ecrit_l_ancre_une_fois_et_ne_l_ecrase_jamais() {
        let (st, p, autre) = (MemStore::default(), params("m"), params("m"));
        assert_eq!(ensure(&st, &p, 100).unwrap(), Ensure::Created);
        let a = st.0.lock().unwrap().clone().unwrap();
        assert_eq!((a.uuid.as_str(), a.name.as_str(), a.founded_at), (p.mesh_id.uuid().as_str(), "m", 100));
        assert_eq!(a.authority_key, mesh_core::authority_fingerprint(&p.authority_key));
        assert_eq!(ensure(&st, &p, 200).unwrap(), Ensure::Unchanged);
        assert_eq!(st.0.lock().unwrap().as_ref().unwrap().founded_at, 100, "ancre inchangée");
        // Un autre mesh (autre identifiant, autre clé) ne remplace jamais l'ancre.
        assert!(ensure(&st, &autre, 300).unwrap_err().to_string().contains("ne correspond pas"));
        assert_eq!(st.0.lock().unwrap().as_ref().unwrap().mesh_id, p.mesh_id.to_string());
    }

    #[test]
    fn ancre_aller_retour_et_lecture_stricte() {
        let a = Anchor::from_params(&params("m"), 42);
        assert_eq!(Anchor::from_data(&a.to_data()).unwrap(), a);
        let mut d = a.to_data();
        d.remove("authority_key");
        assert!(Anchor::from_data(&d).is_err());
        let st = MemStore::default();
        assert_eq!(lookup(&st), AnchorLookup::Absent);
        *st.1.lock().unwrap() = Some("API hors service".into());
        assert!(matches!(lookup(&st), AnchorLookup::Unknown(m) if m.contains("API")));
    }
}
