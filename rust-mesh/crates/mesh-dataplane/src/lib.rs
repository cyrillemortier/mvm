//! Moteur de données userspace : WireGuard (boringtun) + plan de contrôle Hello.

pub mod bandwidth;
pub mod consent;
pub mod dns;
pub mod dnsshare;
mod engine;
pub mod exit;
pub mod fedlink;
pub mod ingress;
pub mod nat;
mod peer;
mod pump;
mod relay;
mod routing;
pub mod services;
mod state;
mod status;
mod table;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

pub use consent::{ActiveConsent, ConsentManager, ConsentSnapshot, PendingConsent};
pub use dns::DnsConfig;
pub use engine::Engine;
pub use exit::{ExitMode, ExitRouting, ExitSelection};
pub use ingress::{OutboundFlowTable, PeerIngressFilter};

/// Callback invoqué lorsqu'une trame `P2pChatWire` authentifiée Ed25519 est réassemblée depuis un pair (`v0.16.6`).
pub type ChatSink = Arc<dyn Fn(mesh_core::NodeId, mesh_core::Key32, Vec<u8>) + Send + Sync>;
pub use mesh_proto::ExitOffer;
pub use relay::RelayOut;
pub use services::{SVC_SCREEN, SVC_SSH, ScreenConfig, ServiceGuard, SshConfig};
pub use status::{Edge, ExitNodeStatus, PeerStatus, SharedDnsStatus, Status, path_kind};

pub struct EngineConfig {
    pub mesh: mesh_core::MeshParams,
    pub node_id: mesh_core::NodeId,
    pub identity: Arc<mesh_crypto::DeviceIdentity>,
    pub wg: mesh_crypto::WgKeys,
    pub cert: mesh_core::SignedCert,
    pub seeds: Vec<String>,
    pub persistent_keepalive: u16,
    pub status_file: Option<PathBuf>,
    /// Présent uniquement sur l'autorité : traite les JoinRequest en ligne.
    pub admission: Option<Arc<dyn Admission>>,
    /// Liste de révocation persistée au démarrage (déjà vérifiée par l'appelant ; revérifiée ici).
    pub revocations: Option<mesh_core::SignedRevocationList>,
    /// Persistance des listes de révocation / certificats renouvelés reçus à chaud.
    pub persist: Option<Arc<dyn Persist>>,
    /// Commandes du démon vers le moteur (poussée d'une nouvelle liste sur l'autorité).
    pub commands: Option<tokio::sync::mpsc::UnboundedReceiver<EngineCmd>>,
    /// URL du relais WSS (`wss://hôte/relay`, `MESH_RELAY_URL`) : chemin de repli sans UDP.
    pub relay_url: Option<String>,
    /// URL publique du relais WSS que CE nœud annonce dans ses Hello (autorité : dérivée de `MESH_PUBLIC_URL`, Contrats v9).
    pub announce_relay_url: Option<String>,
    /// Certificat de l'autorité connu dès le départ (bundle d'admission, Contrats v9) : l'autorité est un pair d'emblée.
    pub authority_cert: Option<mesh_core::SignedCert>,
    /// Réseaux internes (Contrats v9) : un nœud dont une adresse locale y tombe ne publie pas son endpoint public.
    pub internal_cidrs: Vec<ipnet::Ipv4Net>,
    /// Relais WSS hébergé par CE nœud (démon avec `MESH_RELAY_WS=on`).
    pub relay_out: Option<Arc<dyn RelayOut>>,
    /// Offre de sortie locale (Contrats v12) : annoncée dans le Hello seulement si le certificat porte le rôle `exit`.
    pub exit_offer: Option<ExitOffer>,
    /// Sortie choisie sur ce client (persistée dans `node.toml`).
    pub exit: ExitSelection,
    /// La route par défaut vers la sortie est déjà en place au démarrage (Android : `VpnService` construit avec `0.0.0.0/0`) :
    /// le moteur ne la retire qu'après le délai de grâce sans sortie joignable (sans kill switch).
    pub exit_route_assumed: bool,
    /// Réplique d'autorité (Contrats v11) : clé d'autorité qui signe JoinResponse et RenewResponse à la place de l'identité du nœud
    /// (chaque réplique garde sa propre identité de nœud). Absent : l'identité du nœud signe (autorité unique, membres).
    pub authority_signer: Option<Arc<mesh_crypto::DeviceIdentity>>,
    /// DNS du mesh (Contrats v20) : résolveur intégré sur l'adresse magique, décidé par `mesh-node` (défaut : désactivé).
    pub dns: DnsConfig,
    /// IPv6 dans le mesh (Contrats v21) : routage des paquets IPv6 vers les adresses déduites des pairs, AAAA du DNS. `false` : IPv4 seul.
    pub ipv6: bool,
    /// Capacités annoncées dans le Hello (Contrats v28) : `files`, … Décidé par `mesh-node` (`node.toml` `[capabilities]`).
    pub capabilities: Vec<String>,
    /// Capacité SSH (Contrats v29) : port, clé d'hôte publique, nœuds autorisés. `None` : ni annonce ni filtrage.
    pub ssh: Option<SshConfig>,
    /// Capacité écran (Contrats v30) : protocole, port, nœuds autorisés. `None` : ni annonce ni filtrage.
    pub screen: Option<ScreenConfig>,
    /// Moteur de filtrage Egress sans MITM TLS (`v0.15.0`) : actif uniquement si le nœud porte `egress-gateway`.
    pub egress_filter: Option<Arc<mesh_egress::EgressFilterEngine>>,
}

pub enum EngineCmd {
    /// Nouvelle liste (déjà signée et persistée par l'autorité) : l'appliquer et la pousser à tous les pairs.
    Revocations(mesh_core::SignedRevocationList),
    /// Trame d'un client accroché à notre relais WSS, à destination d'un autre nœud (ou de nous : `dest` nul ou notre id).
    RelayFromClient {
        src: mesh_core::NodeId,
        dest: mesh_core::NodeId,
        payload: Vec<u8>,
    },
    /// Choix de la sortie, appliqué à chaud (routes du moteur et du système) sans redémarrage.
    SetExit(ExitSelection),
    /// Redemande un certificat à l'autorité tout de suite (après `mesh grant` : prise en compte d'un nouveau rôle).
    RenewNow,
    /// Recharge le certificat propre déjà écrit sur disque (auto-attribution d'un rôle sur l'autorité locale).
    ReloadCert(mesh_core::SignedCert),
    /// Met à jour à chaud la limite de débit (Kbit/s : `0` = illimité, `512` = mode dégradé licence).
    SetBandwidthLimit(u32),
    /// Configure le mode sans écran (`unattended`) pour la prise de contrôle à distance (`v0.13.0`).
    SetUnattended(bool),
    /// Applique à chaud une politique de micro-segmentation Ingress / quarantaine anti-ransomware.
    SetIngressPolicy(Option<mesh_core::IngressPolicy>),
    /// Applique à chaud la politique Egress & Multi-Sites (`site_gateways` + `EgressFilterEngine`).
    SetEgressPolicy(Option<mesh_core::EgressPolicy>),
    /// Émet une demande signée de prise de contrôle à distance (`Admin → Endpoint`, `v0.13.0`).
    ConsentRequest {
        target: String,
        kind: mesh_core::RemoteControlKind,
        ttl_secs: u64,
        reply: tokio::sync::oneshot::Sender<Result<String, String>>,
    },
    /// Accepte une demande de consentement en attente (`Endpoint`, `v0.13.0`).
    ConsentAccept {
        id: String,
        ttl_secs: Option<u64>,
        reply: tokio::sync::oneshot::Sender<Result<ConsentSnapshot, String>>,
    },
    /// Refuse une demande de consentement en attente (`Endpoint`, `v0.13.0`).
    ConsentDeny {
        id: String,
        reply: tokio::sync::oneshot::Sender<Result<ConsentSnapshot, String>>,
    },
    /// Révoque une session de consentement active ou toutes (`Endpoint`, `v0.13.0`).
    ConsentRevoke {
        id: Option<String>,
        reply: tokio::sync::oneshot::Sender<Result<usize, String>>,
    },
    /// Vérifie qu'une session de prise en main active existe avec `peer` pour autoriser un ping support (`v0.16.0`).
    RemoteSupportPingCheck {
        peer: mesh_core::NodeId,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// Adopte et pousse immédiatement un nouveau `MeshContext` signé à tous les pairs connectés (`< 1 s`, `v0.16.6`).
    SetContext(mesh_core::SignedContext),
    /// Installe le callback de réception des trames `P2pChatWire` déchiffrées et vérifiées (`v0.16.6`).
    SetChatSink(ChatSink),
    /// Envoie une trame `P2pChatWire` sérialisée vers un pair (`Some(node_id)`) ou tous les pairs du mesh (`None`) (`v0.16.6`).
    SendChatWire {
        target: Option<mesh_core::NodeId>,
        payload: Vec<u8>,
    },
}

/// Stockage durable côté nœud (écrit avant d'appliquer, pour survivre à un redémarrage).
pub trait Persist: Send + Sync + 'static {
    fn save_revocations(&self, crl: &mesh_core::SignedRevocationList) -> Result<(), String>;
    fn save_cert(&self, cert: &mesh_core::SignedCert) -> Result<(), String>;
    /// Contexte du mesh persisté (Contrats v13), relu au démarrage et, sur l'autorité, à chaque tick. Défaut : aucun.
    fn load_context(&self) -> Option<mesh_core::SignedContext> {
        None
    }
    /// Contexte du mesh plus récent, déjà vérifié par le moteur (Contrats v13). Défaut : rien.
    fn save_context(&self, _ctx: &mesh_core::SignedContext) -> Result<(), String> {
        Ok(())
    }
    /// Certificat de l'autorité appris (Hello) alors que le bundle n'en portait pas (Contrats v9).
    fn save_authority_cert(&self, _cert: &mesh_core::SignedCert) -> Result<(), String> {
        Ok(())
    }
    /// URL de relais apprise de l'autorité (Contrats v9) ; à écrire dans `node.toml` si aucune n'y figure.
    fn save_relay_url(&self, _url: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Erreur renvoyée par `Engine::run` quand ce nœud apprend qu'il est lui-même révoqué.
#[derive(Debug)]
pub struct Revoked {
    pub reason: String,
}

impl std::fmt::Display for Revoked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ce nœud a été révoqué par l'autorité (motif : {})",
            self.reason
        )
    }
}

impl std::error::Error for Revoked {}

pub trait Admission: Send + Sync + 'static {
    /// Appelé par le moteur de l'AUTORITÉ sur réception d'un JoinRequest valide
    /// (enveloppe et preuve de possession vérifiées ; l'invitation reste à vérifier).
    fn admit_online(
        &self,
        body: &mesh_core::JoinRequestBody,
        join: &mesh_proto::OnlineJoin,
    ) -> Result<mesh_core::AdmissionBundle, String>;

    /// Renouvellement : `cert` est le certificat courant, déjà vérifié (signature, mesh,
    /// non expiré, preuve de possession de la clé d'identité). Refuse les nœuds révoqués ou inconnus.
    fn renew(&self, _cert: &mesh_core::MemberCert) -> Result<mesh_core::SignedCert, String> {
        Err("renouvellement non supporté".into())
    }

    /// Liste de révocation courante de l'autorité (persistée) : après une admission qui a remplacé d'anciennes
    /// identités (Contrats v10), le moteur l'applique et la diffuse. Défaut : rien.
    fn current_revocations(&self) -> Option<mesh_core::SignedRevocationList> {
        None
    }
}

pub trait RouteSink: Send + Sync + 'static {
    /// Ensemble complet des sous-réseaux joignables via le mesh.
    fn set_routes(&self, routes: &[ipnet::Ipv4Net]);
    /// Sous-réseaux IPv6 joignables via le mesh (préfixes ULA /64 des meshes voisins fédérés, Contrats v36).
    fn set_routes6(&self, _routes: &[ipnet::Ipv6Net]) {}
    /// Route par défaut et DNS de la sortie choisie (Contrats v12). Par défaut : sans effet (Android : Kotlin).
    fn set_exit(&self, _routing: &ExitRouting) {}
    /// Domaines des DNS partagés des pairs utilisés par ce moteur (Contrats v25), ensemble complet, trié ; appelé quand il change.
    /// Par défaut : sans effet (Android : tout passe déjà par le résolveur du moteur).
    fn set_dns_domains(&self, _domains: &[String]) {}
}

/// Appelé sur chaque socket TCP sortant du démon (relais WSS) AVANT la connexion : le socket doit contourner le
/// tunnel, sinon il boucle dedans quand une sortie est active. Linux : `SO_MARK` ; Android : `VpnService.protect`.
#[cfg(unix)]
pub type SocketProtect = Arc<dyn Fn(std::os::fd::RawFd) -> bool + Send + Sync>;

#[cfg(unix)]
static PROTECT: std::sync::OnceLock<SocketProtect> = std::sync::OnceLock::new();

/// Installe le crochet de protection des sockets (une seule fois par processus).
#[cfg(unix)]
pub fn set_socket_protect(f: SocketProtect) {
    let _ = PROTECT.set(f);
}

/// Protège `fd` si un crochet est installé ; faux si le crochet a échoué.
#[cfg(unix)]
pub(crate) fn protect_fd(fd: std::os::fd::RawFd) -> bool {
    PROTECT.get().is_none_or(|f| f(fd))
}

/// Vrai si un crochet de protection de socket (ex. `VpnService.protect` ou `SO_MARK`) est actif.
#[cfg(unix)]
pub(crate) fn has_socket_protect() -> bool {
    PROTECT.get().is_some()
}

#[cfg(not(unix))]
pub(crate) fn has_socket_protect() -> bool {
    false
}

pub struct NoRoutes;
impl RouteSink for NoRoutes {
    fn set_routes(&self, _routes: &[ipnet::Ipv4Net]) {}
}

/// Adresse IPv4 -> IPv4-mappée (`::ffff:a.b.c.d`) pour émettre sur un socket double pile (Contrats v22).
pub fn to_wire(a: SocketAddr, v6_socket: bool) -> SocketAddr {
    match a {
        SocketAddr::V4(v) if v6_socket => SocketAddr::V6(std::net::SocketAddrV6::new(
            v.ip().to_ipv6_mapped(),
            v.port(),
            0,
            0,
        )),
        o => o,
    }
}

/// Inverse : une adresse IPv4-mappée reçue sur un socket double pile redevient IPv4 (le reste du moteur ne voit
/// que des adresses canoniques).
pub fn from_wire(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v) => match v.ip().to_ipv4_mapped() {
            Some(ip4) => SocketAddr::new(IpAddr::V4(ip4), v.port()),
            None => a,
        },
        o => o,
    }
}

/// Adresses locales sortantes (sans envoi), port remplacé par `port` : l'IPv4 de la route par défaut, puis
/// l'IPv6 **globale** de la route IPv6 (Contrats v22 ; ni lien local, ni ULA, ni adresse du mesh).
/// Les sockets de sonde sont protégés (`protect_fd` : `VpnService.protect` sous Android, `SO_MARK` sous Linux)
/// pour toujours interroger l'interface physique sous-jacente (4G, Wi-Fi, Ethernet) et non le tunnel `tun0`/`mesh0`.
pub fn local_endpoints(port: u16) -> Vec<SocketAddr> {
    let probe4 = || -> std::io::Result<IpAddr> {
        let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let _ = protect_fd(s.as_raw_fd());
        }
        s.connect("192.0.2.1:9")?;
        Ok(s.local_addr()?.ip())
    };
    let probe6 = || -> std::io::Result<IpAddr> {
        let s = std::net::UdpSocket::bind("[::]:0")?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let _ = protect_fd(s.as_raw_fd());
        }
        s.connect("[2001:4860:4860::8888]:9")?;
        Ok(s.local_addr()?.ip())
    };
    let mut v = Vec::new();
    if let Ok(ip) = probe4()
        && !ip.is_unspecified()
    {
        v.push(SocketAddr::new(ip, port));
    }
    if let Ok(ip) = probe6()
        && nat::is_global_ip(ip)
    {
        v.push(SocketAddr::new(ip, port));
    }
    v
}

/// Comme [`local_endpoints`], sans IPv6 quand le socket du moteur est IPv4 seul (il ne pourrait ni les émettre ni les recevoir).
pub fn local_endpoints_for(port: u16, v6_socket: bool) -> Vec<SocketAddr> {
    let mut v = local_endpoints(port);
    if !v6_socket {
        v.retain(SocketAddr::is_ipv4);
    }
    v
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn adresses_ipv4_mappees_sur_socket_double_pile() {
        let v4: SocketAddr = "192.0.2.7:51820".parse().unwrap();
        let v6: SocketAddr = "[2606:4700::7]:51820".parse().unwrap();
        // socket IPv4 seul : rien ne change ; double pile : IPv4 mappée, IPv6 inchangée
        assert_eq!(to_wire(v4, false), v4);
        assert_eq!(to_wire(v4, true).to_string(), "[::ffff:192.0.2.7]:51820");
        assert_eq!(to_wire(v6, true), v6);
        // aller-retour : le moteur ne voit que des adresses canoniques
        assert_eq!(from_wire(to_wire(v4, true)), v4);
        assert_eq!(from_wire(v6), v6);
        assert_eq!(from_wire(v4), v4);
        // sans IPv6 sur le socket, l'IPv6 locale n'est pas annoncée
        assert!(
            local_endpoints_for(1000, false)
                .iter()
                .all(SocketAddr::is_ipv4)
        );
    }
}
