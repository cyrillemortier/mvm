//! Autorité répliquée par Raft (Contrats v11) : 3 répliques identiques, chacune votante, état chiffré au repos.
//!
//! - [`store`] : journal / vote / instantané Raft (`raft/raft.state`, XChaCha20-Poly1305) et machine à états, qui applique
//!   les [`mesh_node::authority::AuthCmd`] à l'état de l'autorité (IPAM, révocations, invitations, codes, OIDC, clé d'autorité).
//! - [`net`] : transport TCP sur l'IP mesh, authentification mutuelle par certificat de rôle `authority`.
//! - [`node`] : démarrage, amorçage (autorité unique, import d'un état existant), ajout des répliques par le leader,
//!   écritures (le suiveur transmet au leader), élection exposée au démon à la place du Lease Kubernetes.

pub mod net;
pub mod node;
pub mod store;

use std::io::Cursor;

pub use node::{position_from, raft_id, PeerAddr, Position, RaftAuthority, RaftSettings, Storage};
pub use store::MemStore;

openraft::declare_raft_types!(
    /// Types Raft de l'autorité : commandes `AuthCmd`, réponses `AuthReply`, nœuds `BasicNode` (adresse `ip:port`).
    pub TC:
        D = mesh_node::authority::AuthCmd,
        R = mesh_node::authority::AuthReply,
        NodeId = u64,
        Node = openraft::BasicNode,
        SnapshotData = Cursor<Vec<u8>>,
);
