//! Chemins de données.
//!  * `linux` (cfg linux) : chemin rapide « v3-offload » du spike — TUN offload (virtio-net hdr),
//!    2 threads de données bloquants (TUN→UDP en GSO + sendmmsg, UDP GRO + recvmmsg→TUN en
//!    GROTable), `Mutex<Tunn>` par pair pris par lot.
//!  * portable : boucle monotâche de `engine.rs` (paquet par paquet), utilisée partout ailleurs
//!    et en repli sous Linux si l'offload TUN n'est pas disponible.

use std::net::SocketAddr;

use mesh_core::NodeId;

#[cfg(target_os = "linux")]
mod batch;
#[cfg(target_os = "linux")]
pub mod linux;

/// Événements des threads de données vers le thread de contrôle (émis seulement par le chemin rapide Linux).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum Event {
    /// Datagramme UDP non traité par le chemin rapide (contrôle Hello/Join, handshake WG).
    Udp { src: SocketAddr, data: Vec<u8> },
    /// Itinérance : l'endpoint du pair a changé après un déchiffrement authentifié.
    Roam { id: NodeId, src: SocketAddr },
    /// Paquet IP/UDP vers le résolveur du mesh, lu sur la TUN par le chemin rapide (Contrats v20) : traité par le contrôle.
    Dns(Vec<u8>),
    /// Erreur fatale d'un thread de données.
    Fatal(String),
}
