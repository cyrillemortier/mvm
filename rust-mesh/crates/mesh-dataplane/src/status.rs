//! Types de statut et écriture atomique.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Status {
    /// Version de l'agent local (`env!("CARGO_PKG_VERSION")`, `v0.16.4`).
    #[serde(default)]
    pub version: String,
    pub mesh_name: String,
    /// Identifiant du mesh en UUID (Contrats v10) : sert à nommer l'hôte public `<uuid>.<domaine>`.
    #[serde(default)]
    pub mesh_uuid: String,
    pub node_id: String,
    pub node_name: String,
    pub mesh_ip: Option<Ipv4Addr>,
    /// IPv6 de CE nœud dans le mesh (Contrats v21) ; absent : IPv6 coupé (`ipv6 = false`).
    #[serde(default)]
    pub mesh_ip6: Option<Ipv6Addr>,
    pub listen_port: u16,
    /// Type de NAT IPv4 de ce nœud, d'après les adresses vues par les pairs (Contrats v22).
    #[serde(default)]
    pub nat_type: crate::nat::NatKind,
    /// Endpoints publics (IPv4 vues par les pairs ou publique locale, IPv6 globales) : ceux qu'un pair peut viser.
    #[serde(default)]
    pub public_endpoints: Vec<SocketAddr>,
    pub observed_endpoints: Vec<SocketAddr>,
    pub local_endpoints: Vec<SocketAddr>,
    pub peers: Vec<PeerStatus>,
    pub updated_at: u64,
    /// Version de la liste de révocation appliquée (0 = aucune).
    #[serde(default)]
    pub crl_version: u64,
    /// Version du contexte du mesh connu de cet appareil (0 = aucun, Contrats v13).
    #[serde(default)]
    pub ctx_version: u64,
    /// Série et expiration du certificat de CE nœud (suit les renouvellements).
    #[serde(default)]
    pub cert_serial: u64,
    #[serde(default)]
    pub cert_expires_at: Option<u64>,
    /// Arêtes connues du mesh (liens locaux + liens annoncés par les pairs), dédupliquées (a < b).
    #[serde(default)]
    pub topology: Vec<Edge>,
    /// IP mesh de l'autorité (la nôtre si nous le sommes), si elle est connue (Contrats v7).
    #[serde(default)]
    pub authority_ip: Option<Ipv4Addr>,
    /// Le certificat de CE nœud porte le droit d'inviter (rôle `invite`, `admin` ou `authority`).
    #[serde(default)]
    pub can_invite: bool,
    /// Ce nœud est dans le réseau interne (Contrats v9) : il publie le relais, pas son endpoint public.
    #[serde(default)]
    pub internal_network: bool,
    /// Ce nœud offre une sortie Internet (rôle `exit` + opt-in local, Contrats v12).
    #[serde(default)]
    pub exit_offering: bool,
    /// Ce nœud offre aussi la sortie Internet en IPv6 (NAT66, Contrats v36).
    #[serde(default)]
    pub exit_offering_v6: bool,
    /// Capacités offertes par CE nœud (Contrats v28), propriétaire de son certificat.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Rôle structurel (`admin` ou `endpoint`) de CE nœud dans son réseau (`v0.13.0`).
    #[serde(default)]
    pub node_role: mesh_core::NodeRole,
    /// Consentements de prise de contrôle en attente et actifs sur cet `Endpoint` (`v0.13.0`).
    #[serde(default)]
    pub consents: crate::consent::ConsentSnapshot,
    /// Capacité `ssh` de CE nœud (Contrats v29) : port du serveur SSH du système et clé d'hôte publique annoncée.
    #[serde(default)]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub ssh_host_key: Option<String>,
    /// Capacité `screen` de CE nœud (Contrats v30) : protocole (`vnc`/`rdp`) et port du serveur de bureau à distance du système.
    #[serde(default)]
    pub screen_proto: Option<String>,
    #[serde(default)]
    pub screen_port: Option<u16>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub owner_sub: Option<String>,
    /// Nœuds de sortie connus (annonce valide d'un pair dont le certificat porte le rôle `exit`).
    #[serde(default)]
    pub exit_nodes: Vec<ExitNodeStatus>,
    /// `node_id` de la sortie choisie sur ce client.
    #[serde(default)]
    pub exit_selected: Option<String>,
    /// Mode de choix (Contrats v26) : `fixe`, `auto` ou `repartition`.
    #[serde(default)]
    pub exit_mode: String,
    /// Noms des sorties choisies (vide avec `exit_all` : toutes).
    #[serde(default)]
    pub exit_set: Vec<String>,
    #[serde(default)]
    pub exit_all: bool,
    /// `node_id` de la sortie élue (fixe ou auto) ; absent en répartition.
    #[serde(default)]
    pub exit_elected: Option<String>,
    /// La route par défaut du système passe par le tunnel (sortie joignable, ou kill switch).
    #[serde(default)]
    pub exit_route_on: bool,
    /// La route par défaut IPv6 passe actuellement par le tunnel vers une sortie IPv6.
    #[serde(default)]
    pub exit_route_v6: bool,
    #[serde(default)]
    pub exit_kill_switch: bool,
    #[serde(default)]
    pub exit_allow_lan: bool,
    /// DNS du mesh actif sur cet appareil (Contrats v20) : suffixe et adresse du résolveur.
    #[serde(default)]
    pub dns_enabled: bool,
    #[serde(default)]
    pub dns_suffix: String,
    #[serde(default)]
    pub dns_ip: Option<Ipv4Addr>,
    /// Adresse IPv6 du résolveur (`<préfixe>::53`, Contrats v21) ; absente si le DNS ou l'IPv6 est coupé.
    #[serde(default)]
    pub dns_ip6: Option<Ipv6Addr>,
    /// DNS partagés annoncés par CE nœud, après validation (Contrats v25).
    #[serde(default)]
    pub dns_share_own: Vec<mesh_core::dns::DnsRoute>,
    /// DNS partagés configurés sur CE nœud (`node.toml`, `MESH_DNS_SHARE`), avant validation : l'écart avec `dns_share_own`
    /// signale un rôle `dns` manquant ou un serveur injoignable.
    #[serde(default)]
    pub dns_share_cfg: Vec<mesh_core::dns::DnsRoute>,
    /// Utilisation des DNS partagés des pairs activée sur cet appareil.
    #[serde(default)]
    pub dns_use_shared: bool,
    /// DNS partagés reçus des pairs (validés), avec celui qui est utilisé pour chaque domaine.
    #[serde(default)]
    pub dns_shared: Vec<SharedDnsStatus>,
    /// Accords de fédération connus de ce mesh, d'après le contexte signé (Contrats v32) : affichage seulement.
    #[serde(default)]
    pub federations: Vec<mesh_core::federation::FederationView>,
    /// Instantané de la politique et des compteurs Egress (`v0.15.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<mesh_core::EgressStatusSnapshot>,
}

/// Un DNS partagé reçu d'un pair (`mesh dns status`, `/api/status`, console, Android).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedDnsStatus {
    pub domain: String,
    pub node_id: String,
    pub node: String,
    pub servers: Vec<std::net::IpAddr>,
    /// Ce nœud est celui que ce moteur interroge pour ce domaine (utilisation activée, pair préféré).
    pub used: bool,
}

/// Un nœud de sortie dans la liste (`mesh exit list`, `/api/status`, page web, Android).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ExitNodeStatus {
    pub node_id: String,
    pub name: String,
    pub mesh_ip: Option<Ipv4Addr>,
    /// Joignable : handshake récent et signe de vie (faux : grisé).
    pub online: bool,
    /// `lan`, `internet`, `relay` ou `inconnu`.
    pub path: String,
    pub rtt_ms: Option<u32>,
    pub last_handshake_secs: Option<u64>,
    pub dns: Option<std::net::IpAddr>,
    /// La sortie annonce relayer aussi l'IPv6 vers Internet (NAT66, Contrats v36).
    #[serde(default)]
    pub v6: bool,
    /// Dans le choix de ce client (nom retenu, ou toutes les sorties).
    pub selected: bool,
    /// Porte actuellement la route par défaut (élue, ou en ligne en répartition).
    #[serde(default)]
    pub elected: bool,
    /// Mesh d'origine d'une sortie PARTAGÉE par un accord de fédération (Contrats v33) ; `name` est alors `nom@mesh`.
    #[serde(default)]
    pub mesh: Option<String>,
}

/// Arête de la topologie : `a` < `b` (node_id hexadécimaux).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Edge {
    pub a: String,
    pub b: String,
    /// `lan`, `internet` ou `inconnu`.
    pub path: String,
    pub rtt_ms: Option<u32>,
    /// `local` (mesuré par ce nœud) ou `annonce` (annoncé par un pair).
    pub source: String,
}

/// Réseau local (RFC 1918, CGNAT, lien local, boucle) ou Internet.
pub fn path_kind(endpoint: Option<std::net::SocketAddr>) -> &'static str {
    use std::net::IpAddr;
    match endpoint.map(|e| e.ip()) {
        None => "inconnu",
        Some(IpAddr::V4(ip)) => {
            let o = ip.octets();
            if ip.is_private() || ip.is_loopback() || ip.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1])) {
                "lan"
            } else {
                "internet"
            }
        }
        Some(IpAddr::V6(ip)) => {
            if ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00 || (ip.segments()[0] & 0xffc0) == 0xfe80 {
                "lan"
            } else {
                "internet"
            }
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerStatus {
    pub node_id: String,
    pub name: String,
    pub mesh_ip: Option<Ipv4Addr>,
    /// IPv6 du pair dans le mesh, déduite de son IPv4 (Contrats v21).
    #[serde(default)]
    pub mesh_ip6: Option<Ipv6Addr>,
    pub endpoint: Option<SocketAddr>,
    pub state: String,
    pub last_handshake_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    /// Paquets de données échangés depuis le démarrage (Contrats v34).
    #[serde(default)]
    pub tx_packets: u64,
    #[serde(default)]
    pub rx_packets: u64,
    pub rtt_ms: Option<u32>,
    pub routes: Vec<Ipv4Net>,
    /// `lan`, `internet`, `relay` ou `inconnu` (vide chez les anciens statuts : déduit de `endpoint`).
    #[serde(default)]
    pub path: String,
    /// Aucun signe de vie depuis plus de 10 minutes (ni Hello, ni paquet, ni lien annoncé par un autre pair) :
    /// à griser, à ne pas compter parmi les pairs joignables (Contrats v10).
    #[serde(default)]
    pub offline: bool,
    /// Secondes depuis le dernier signe de vie.
    #[serde(default)]
    pub last_seen_secs: Option<u64>,
    /// Rôles du certificat du pair (Contrats v11 : `authority` = réplique d'autorité).
    #[serde(default)]
    pub roles: Vec<String>,
    /// Type de NAT annoncé par le pair (Contrats v22).
    #[serde(default)]
    pub nat: crate::nat::NatKind,
    /// Capacités annoncées par le pair (Contrats v28) : `files`, …
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Port SSH et clé d'hôte publique annoncés par le pair (Contrats v29).
    #[serde(default)]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub ssh_host_key: Option<String>,
    /// Protocole et port d'écran annoncés par le pair (Contrats v30).
    #[serde(default)]
    pub screen_proto: Option<String>,
    #[serde(default)]
    pub screen_port: Option<u16>,
    /// Propriétaire humain du pair (certificat, Contrats v4) : sert aux services entre appareils (même propriétaire).
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub owner_sub: Option<String>,
    /// Mesh d'origine d'un pair ÉTRANGER accepté par un accord de fédération (Contrats v33) ; absent pour un pair du mesh.
    #[serde(default)]
    pub mesh: Option<String>,
    /// Identifiant (UUID) du mesh d'origine d'un pair étranger.
    #[serde(default)]
    pub mesh_uuid: Option<String>,
    /// Session WireGuard protégée par une clé pré-partagée post-quantique hybride ML-KEM-768 (FIPS 203).
    #[serde(default)]
    pub pq_active: bool,
    /// Version de l'agent annoncée par le pair dans son `Hello` (`v0.16.4` ; absente si pair `<= 0.16.3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Écrit tmp puis renomme.
pub fn write_status_file(path: &Path, status: &Status) -> std::io::Result<()> {
    let json = serde_json::to_vec_pretty(status).map_err(std::io::Error::other)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_roundtrip() {
        let dir = std::env::temp_dir().join(format!("mesh-dp-status-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("status.json");
        let s = Status { mesh_name: "m".into(), ..Default::default() };
        write_status_file(&p, &s).unwrap();
        let back: Status = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(back.mesh_name, "m");
        assert!(!dir.join("status.json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
