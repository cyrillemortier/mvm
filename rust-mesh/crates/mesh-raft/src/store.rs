//! Magasin Raft (journal, vote, instantané) et machine à états de l'autorité : en mémoire (défaut, Contrats v13) ou
//! chiffrés au repos sur disque.
//!
//! Tout l'état Raft tient dans un seul fichier `raft/raft.state`, réécrit atomiquement (tmp + rename) à chaque
//! changement : le journal est borné par les instantanés (quelques centaines d'entrées au plus). Avec une clé d'état
//! (`MESH_STATE_KEY_FILE`) le fichier est scellé en XChaCha20-Poly1305 ; sans clé il est en JSON clair (autorité unique).

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::Cursor;
use std::ops::RangeBounds;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mesh_crypto::StateKey;
use mesh_node::authority::{apply_cmd, restore_files, snapshot_files, AuthReply};
use openraft::storage::{LogState, RaftLogReader, RaftSnapshotBuilder, RaftStorage, Snapshot};
use openraft::{
    Entry, EntryPayload, LogId, SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use serde::{Deserialize, Serialize};

use crate::TC;

type Nid = u64;

const AAD: &[u8] = b"mesh-raft/store/v1";
pub const STORE_FILE: &str = "raft/raft.state";

#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    vote: Option<Vote<Nid>>,
    committed: Option<LogId<Nid>>,
    log: BTreeMap<u64, Entry<TC>>,
    last_purged: Option<LogId<Nid>>,
    last_applied: Option<LogId<Nid>>,
    membership: StoredMembership<Nid, openraft::BasicNode>,
    snapshot: Option<(SnapshotMeta<Nid, openraft::BasicNode>, Vec<u8>)>,
}

struct Inner {
    p: Persisted,
    /// `None` : stockage en mémoire (rien n'est écrit : journal, vote et instantanés restent dans la RAM).
    path: Option<PathBuf>,
    key: Option<StateKey>,
    dir: PathBuf,
}

/// Magasin partagé (clonable : lecteur de journal et constructeur d'instantané en sont des copies).
#[derive(Clone)]
pub struct Store {
    inner: Arc<Mutex<Inner>>,
}

/// Alias explicite du magasin Raft en mémoire partageable entre redémarrages intra-processus (`v0.16.4`).
pub type MemStore = Store;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0}")]
    Key(#[from] mesh_crypto::AtRestError),
    #[error("magasin Raft illisible : {0}")]
    Corrupt(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

fn io_err<E: std::error::Error + 'static>(e: E) -> StorageError<Nid> {
    StorageIOError::write(&e).into()
}

impl Store {
    /// Ouvre (ou crée) le magasin de `dir`. Un fichier scellé sans clé, ou avec une mauvaise clé, est refusé.
    pub fn open(dir: &Path, key: Option<StateKey>) -> Result<Self, StoreError> {
        let path = dir.join(STORE_FILE);
        let p = match std::fs::read(&path) {
            Ok(raw) if mesh_crypto::atrest::is_sealed(&raw) => {
                let k = key.as_ref().ok_or(mesh_crypto::AtRestError::MissingKey)?;
                let plain = k.open(AAD, &raw)?;
                serde_json::from_slice(&plain).map_err(|e| StoreError::Corrupt(e.to_string()))?
            }
            Ok(_) if key.is_some() => return Err(mesh_crypto::AtRestError::NotEncrypted.into()),
            Ok(raw) => serde_json::from_slice(&raw).map_err(|e| StoreError::Corrupt(e.to_string()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Persisted::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self { inner: Arc::new(Mutex::new(Inner { p, path: Some(path), key, dir: dir.to_path_buf() })) })
    }

    /// Magasin en mémoire (Contrats v13) : une réplique relancée repart vide et rattrape le leader par instantané.
    pub fn memory(dir: &Path) -> Self {
        Self { inner: Arc::new(Mutex::new(Inner { p: Persisted::default(), path: None, key: None, dir: dir.to_path_buf() })) }
    }

    /// Met à jour le répertoire d'état associé à la machine à états lors d'un redémarrage sur `SharedMemory`.
    pub fn set_dir(&self, dir: &Path) {
        self.lock().dir = dir.to_path_buf();
    }

    /// Vrai si les deux poignées désignent la même instance de magasin en mémoire.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Dernier `(term, node_id)` voté dans le `HardState` Raft (`None` si aucun vote enregistré).
    pub fn vote_term(&self) -> Option<(u64, u64)> {
        self.lock().p.vote.map(|v| (v.leader_id.term, v.leader_id.node_id))
    }

    /// Nombre d'entrées actuellement présentes dans le journal Raft en mémoire.
    pub fn log_len(&self) -> usize {
        self.lock().p.log.len()
    }

    pub fn is_empty(&self) -> bool {
        let g = self.lock();
        g.p.vote.is_none() && g.p.log.is_empty() && g.p.last_applied.is_none() && g.p.snapshot.is_none()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Inner {
    #[allow(clippy::result_large_err)]
    fn save(&self) -> Result<(), StorageError<Nid>> {
        let Some(path) = &self.path else { return Ok(()) };
        let plain = serde_json::to_vec(&self.p).map_err(io_err)?;
        let data = match &self.key {
            Some(k) => k.seal(AAD, &plain).map_err(io_err)?,
            None => plain,
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io_err)?;
        }
        let tmp = path.with_extension("tmp");
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp).map_err(io_err)?;
            f.write_all(&data).map_err(io_err)?;
            f.sync_all().map_err(io_err)?;
        }
        std::fs::rename(&tmp, path).map_err(io_err)
    }

    fn last_log_id(&self) -> Option<LogId<Nid>> {
        self.p.log.values().next_back().map(|e| e.log_id).or(self.p.last_purged)
    }
}

impl RaftLogReader<TC> for Store {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + Send>(&mut self, range: RB) -> Result<Vec<Entry<TC>>, StorageError<Nid>> {
        Ok(entries_in(&self.lock().p.log, range))
    }
}

/// Entrées du journal dans `range`, sans jamais paniquer : `BTreeMap::range` panique (btree/search.rs) quand le début
/// dépasse la fin, ou quand les deux bornes sont égales et exclues. Openraft produit de telles bornes quand un apprenant
/// qui vient d'être ajouté réclame des entrées en deçà du dernier index purgé (journal compacté par un instantané) :
/// l'intervalle vide est alors la réponse correcte, l'apprenant recevra l'instantané.
fn entries_in<RB: RangeBounds<u64>>(log: &BTreeMap<u64, Entry<TC>>, range: RB) -> Vec<Entry<TC>> {
    use std::ops::Bound::{Excluded, Included, Unbounded};
    let start = match range.start_bound() {
        Included(s) => *s,
        Excluded(s) => s.saturating_add(1),
        Unbounded => 0,
    };
    let end_incl = match range.end_bound() {
        Included(e) => *e,
        Excluded(0) => return Vec::new(),
        Excluded(e) => *e - 1,
        Unbounded => u64::MAX,
    };
    if start > end_incl {
        return Vec::new();
    }
    log.range(start..=end_incl).map(|(_, e)| e.clone()).collect()
}

impl RaftSnapshotBuilder<TC> for Store {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TC>, StorageError<Nid>> {
        let (last, membership, dir) = {
            let g = self.lock();
            (g.p.last_applied, g.p.membership.clone(), g.dir.clone())
        };
        let files = snapshot_files(&dir).map_err(|e| StorageIOError::read_state_machine(&std::io::Error::other(e.to_string())))?;
        let data = serde_json::to_vec(&files).map_err(io_err)?;
        let id = last.map(|l| format!("{}-{}-{}", l.leader_id.term, l.leader_id.node_id, l.index)).unwrap_or_else(|| "0-0-0".into());
        let meta = SnapshotMeta { last_log_id: last, last_membership: membership, snapshot_id: id };
        let mut g = self.lock();
        g.p.snapshot = Some((meta.clone(), data.clone()));
        g.save()?;
        Ok(Snapshot { meta, snapshot: Box::new(Cursor::new(data)) })
    }
}

impl RaftStorage<TC> for Store {
    type LogReader = Store;
    type SnapshotBuilder = Store;

    async fn save_vote(&mut self, vote: &Vote<Nid>) -> Result<(), StorageError<Nid>> {
        let mut g = self.lock();
        g.p.vote = Some(*vote);
        g.save()
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<Nid>>, StorageError<Nid>> {
        Ok(self.lock().p.vote)
    }

    async fn save_committed(&mut self, committed: Option<LogId<Nid>>) -> Result<(), StorageError<Nid>> {
        let mut g = self.lock();
        g.p.committed = committed;
        g.save()
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<Nid>>, StorageError<Nid>> {
        Ok(self.lock().p.committed)
    }

    async fn get_log_state(&mut self) -> Result<LogState<TC>, StorageError<Nid>> {
        let g = self.lock();
        Ok(LogState { last_purged_log_id: g.p.last_purged, last_log_id: g.last_log_id() })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn append_to_log<I>(&mut self, entries: I) -> Result<(), StorageError<Nid>>
    where I: IntoIterator<Item = Entry<TC>> + Send {
        let mut g = self.lock();
        for e in entries {
            g.p.log.insert(e.log_id.index, e);
        }
        g.save()
    }

    async fn delete_conflict_logs_since(&mut self, log_id: LogId<Nid>) -> Result<(), StorageError<Nid>> {
        let mut g = self.lock();
        g.p.log.split_off(&log_id.index);
        g.save()
    }

    async fn purge_logs_upto(&mut self, log_id: LogId<Nid>) -> Result<(), StorageError<Nid>> {
        let mut g = self.lock();
        g.p.last_purged = Some(log_id);
        g.p.log = g.p.log.split_off(&(log_id.index + 1));
        g.save()
    }

    async fn last_applied_state(&mut self) -> Result<(Option<LogId<Nid>>, StoredMembership<Nid, openraft::BasicNode>), StorageError<Nid>> {
        let g = self.lock();
        Ok((g.p.last_applied, g.p.membership.clone()))
    }

    async fn apply_to_state_machine(&mut self, entries: &[Entry<TC>]) -> Result<Vec<AuthReply>, StorageError<Nid>> {
        let dir = self.lock().dir.clone();
        let mut out = Vec::with_capacity(entries.len());
        let mut last = None;
        let mut membership = None;
        for e in entries {
            last = Some(e.log_id);
            match &e.payload {
                EntryPayload::Blank => out.push(AuthReply::default()),
                EntryPayload::Normal(cmd) => out.push(apply_cmd(&dir, cmd.clone())),
                EntryPayload::Membership(m) => {
                    membership = Some(StoredMembership::new(Some(e.log_id), m.clone()));
                    out.push(AuthReply::default());
                }
            }
        }
        let mut g = self.lock();
        if let Some(l) = last {
            g.p.last_applied = Some(l);
        }
        if let Some(m) = membership {
            g.p.membership = m;
        }
        g.save()?;
        Ok(out)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<Cursor<Vec<u8>>>, StorageError<Nid>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(&mut self, meta: &SnapshotMeta<Nid, openraft::BasicNode>, snapshot: Box<Cursor<Vec<u8>>>) -> Result<(), StorageError<Nid>> {
        let data = snapshot.into_inner();
        let files: BTreeMap<String, Vec<u8>> = serde_json::from_slice(&data).map_err(io_err)?;
        let dir = self.lock().dir.clone();
        restore_files(&dir, &files).map_err(|e| io_err(std::io::Error::other(e.to_string())))?;
        let mut g = self.lock();
        g.p.last_applied = meta.last_log_id;
        g.p.membership = meta.last_membership.clone();
        g.p.snapshot = Some((meta.clone(), data));
        g.save()
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<Snapshot<TC>>, StorageError<Nid>> {
        let g = self.lock();
        Ok(g.p.snapshot.as_ref().map(|(m, d)| Snapshot { meta: m.clone(), snapshot: Box::new(Cursor::new(d.clone())) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ops::Bound;

    fn log_de(indices: &[u64]) -> BTreeMap<u64, Entry<TC>> {
        indices.iter().map(|i| (*i, Entry { log_id: LogId { leader_id: openraft::LeaderId { term: 1, node_id: 1 }, index: *i }, payload: EntryPayload::Blank })).collect()
    }

    #[test]
    fn intervalles_degeneres_sans_panique() {
        // Journal compacté : les entrées 1..=10 sont purgées, il reste 11..=15.
        let log = log_de(&[11, 12, 13, 14, 15]);
        let idx = |r: Vec<Entry<TC>>| r.iter().map(|e| e.log_id.index).collect::<Vec<_>>();
        assert_eq!(idx(entries_in(&log, 11..14)), vec![11, 12, 13]);
        assert_eq!(idx(entries_in(&log, 12..=13)), vec![12, 13]);
        assert_eq!(idx(entries_in(&log, ..)), vec![11, 12, 13, 14, 15]);
        // Début au-delà de la fin (apprenant en deçà de la purge) : vide, pas de panique.
        assert!(entries_in(&log, (Bound::Included(5), Bound::Excluded(3))).is_empty());
        assert!(entries_in(&log, (Bound::Included(20), Bound::Excluded(10))).is_empty());
        // Bornes égales et exclues (panique « range start and end are equal and excluded »).
        assert!(entries_in(&log, (Bound::Excluded(12), Bound::Excluded(12))).is_empty());
        assert!(entries_in(&log, (Bound::Included(0), Bound::Excluded(0))).is_empty());
        assert!(entries_in(&log, (Bound::Excluded(14), Bound::Included(14))).is_empty());
        assert!(entries_in(&log, (Bound::Included(u64::MAX), Bound::Unbounded)).is_empty());
    }

    #[tokio::test]
    async fn lecteur_du_magasin_apres_purge_sans_panique() {
        let dir = std::env::temp_dir().join("mesh-raft-store-test");
        let mut st = Store::memory(&dir);
        {
            let mut g = st.lock();
            g.p.log = log_de(&[11, 12, 13]);
            g.p.last_purged = Some(LogId { leader_id: openraft::LeaderId { term: 1, node_id: 1 }, index: 10 });
        }
        assert!(st.try_get_log_entries((Bound::Included(8), Bound::Excluded(3))).await.unwrap().is_empty());
        assert_eq!(st.try_get_log_entries(10..13).await.unwrap().len(), 2);
    }
}
