//! État du moteur (propriété exclusive de la tâche) et gestionnaires de paquets.
//! Les E/S passent par le trait `PacketIo` : testable sans TUN ni socket.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use ipnet::{Ipv4Net, Ipv6Net};
use mesh_core::{MemberCert, MeshParams, NodeId, RevocationList, SignedCert, SignedRevocationList};
use mesh_crypto::DeviceIdentity;
use mesh_crypto::x25519::{PublicKey, StaticSecret};
use mesh_proto::{
    Hello, LINK_INTERNET, LINK_LAN, LINK_UNKNOWN, LinkInfo, MAX_ENDPOINTS, MAX_HINTS, MAX_LINKS,
    PeerHint, VerifiedHello,
};
use tracing::{debug, info, warn};

use crate::exit::{self, ExitRouting, ExitSelection};
use crate::peer::{
    Peer, PunchSet, ReplayGuard, Shared, UpsertAction, alloc_index, decide_upsert, handshake_age,
    plan_hints, rekey_due, valid_endpoint,
};
use crate::routing::{RouteTable, compute_sink_routes, ip_allowed};
use crate::status::{Edge, ExitNodeStatus, PeerStatus, Status, path_kind};
use crate::table::{DataPeer, DataTable, Publish};
use crate::{EngineConfig, RouteSink};

pub trait PacketIo {
    fn udp(&mut self, dst: SocketAddr, data: &[u8]);
    fn tun(&mut self, data: &[u8]);
    /// Relais (Contrats v8) : livre `payload` venant de `src` au socket virtuel de ce nœud (traité comme reçu du relais).
    fn relay_inject(&mut self, _src: NodeId, _payload: &[u8]) {}
    /// Livre une trame à un client accroché au relais WSS de CE nœud ; faux s'il n'y est pas.
    fn relay_hub_deliver(&mut self, _dest: NodeId, _src: NodeId, _payload: &[u8]) -> bool {
        false
    }
    /// Envoie une trame au relais WSS distant (client) ; faux si la connexion n'est pas établie.
    fn relay_wss(&mut self, _dest: NodeId, _payload: &[u8]) -> bool {
        false
    }
    /// Envoie une trame au relais WSS d'un mesh voisin (Contrats v35 E) ; faux si la connexion à ce relais n'est pas établie.
    fn relay_wss_foreign(
        &mut self,
        _mesh: mesh_core::MeshId,
        _dest: NodeId,
        _payload: &[u8],
    ) -> bool {
        false
    }
}

/// Connexion à tenir vers le relais d'un mesh voisin (Contrats v35 E) : le moteur la démarre, la remplace ou l'arrête.
#[derive(Clone, Debug)]
pub struct FedRelayWant {
    pub mesh_id: mesh_core::MeshId,
    pub url: String,
    pub agreement: mesh_core::federation::SignedAgreement,
    pub cert: SignedCert,
    /// Numéro de série de notre certificat : un renouvellement relance la connexion (l'ancien certificat expirerait).
    pub cert_serial: u64,
}

/// Destinataire spécial : « n'importe quel nœud du relais » (amorçage d'un client sans pair connu).
pub const RELAY_ANY: NodeId = NodeId([0; 16]);
/// Sans réception directe depuis ce délai, le trafic bascule sur le relais.
pub const RELAY_AFTER: Duration = Duration::from_secs(8);
const CARRIER_TTL: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Init,
    Response,
    Cookie,
    Data,
}

enum Classified {
    Peer(NodeId, Kind),
    Cookie(Vec<u8>),
    Drop,
}

pub struct State {
    mesh: MeshParams,
    node_id: NodeId,
    identity: Arc<DeviceIdentity>,
    wg_secret: StaticSecret,
    wg_public: PublicKey,
    /// mac1 / cookies WireGuard (fail fast, Contrats v8) : vérifiés AVANT tout DH sur les initiations.
    wg_rl: Arc<RateLimiter>,
    /// Initiations rejetées avant tout DH (mac1 faux, ou sous charge sans cookie valide).
    dropped_inits: u64,
    own_cert: SignedCert,
    own: MemberCert,
    keepalive: Option<u16>,
    /// Âge de session déclenchant la renégociation proactive (réglable pour les tests).
    rekey_after: Duration,
    listen_port: u16,
    peers: HashMap<NodeId, Peer>,
    by_index: HashMap<u32, NodeId>,
    by_wg: HashMap<[u8; 32], NodeId>,
    table: RouteTable,
    publish: Arc<Publish>,
    replay: ReplayGuard,
    punch: PunchSet,
    next_index: u32,
    observed: Vec<SocketAddr>,
    /// Adresse publique IPv4 vue par chaque pair (Contrats v22) : sert à classer le NAT.
    nat_obs: crate::nat::NatObservations,
    local_eps: Vec<SocketAddr>,
    seed_addrs: Vec<SocketAddr>,
    last_ts: u64,
    sink: Arc<dyn RouteSink>,
    sink_routes: Option<Vec<Ipv4Net>>,
    sink_routes6: Option<Vec<Ipv6Net>>,
    admission: Option<Arc<dyn crate::Admission>>,
    /// Signataire des réponses d'autorité (clé d'autorité d'une réplique, sinon l'identité du nœud).
    signer: Arc<mesh_crypto::DeviceIdentity>,
    join_limits: HashMap<SocketAddr, (Instant, u32)>,
    /// Sémaphore bornant les tâches concurrentes de transfert DNS (anti-épuisement FD / DoS).
    dns_sem: Arc<tokio::sync::Semaphore>,
    /// Limiteur de débit dynamique reconfigurable à chaud (`0` = illimité, `512` = mode dégradé licence).
    bandwidth: Arc<crate::bandwidth::BandwidthLimiter>,
    /// Liste de révocation appliquée (vide = version 0) et sa forme signée (à relayer).
    crl: RevocationList,
    crl_signed: Option<SignedRevocationList>,
    crl_sent: HashMap<NodeId, Instant>,
    /// Contexte du mesh (Contrats v13) : version appliquée, forme signée à relayer, réassemblage en cours, envois récents `(version, instant)`.
    ctx_version: u64,
    ctx_signed: Option<mesh_core::SignedContext>,
    ctx_asm: mesh_proto::ContextAssembler,
    ctx_sent: HashMap<NodeId, (u64, Instant)>,
    last_ctx_poll: Instant,
    persist: Option<Arc<dyn crate::Persist>>,
    self_revoked: Option<String>,
    renew_next: Instant,
    renew_backoff: u64,
    /// Rang de l'adresse visée par la prochaine demande de renouvellement (une adresse par essai, à tour de rôle).
    renew_rr: usize,
    /// Relais (Contrats v8) : adresse virtuelle -> nœud, nœud -> adresse virtuelle, connexion WSS établie.
    relay_addrs: HashMap<SocketAddr, NodeId>,
    relay_eps: HashMap<NodeId, SocketAddr>,
    relay_up: bool,
    /// Nœud porteur (pod) par lequel passent les trames d'un nœud distant, appris des RelayFrame reçues.
    carriers: HashMap<NodeId, (NodeId, Instant)>,
    /// Clients accrochés à notre relais WSS (annoncés dans le Hello).
    my_relay_clients: Vec<NodeId>,
    relay_probed: HashMap<NodeId, Instant>,
    relay_boot: Instant,
    /// URL de relais de ce nœud (config, ou apprise de l'autorité) et URL à annoncer dans les Hello (Contrats v9).
    relay_url: Option<String>,
    announce_relay_url: Option<String>,
    /// URL apprise à chaud, pas encore reprise par le moteur (démarrage du client WSS).
    learned_relay_url: Option<String>,
    /// Réseaux internes (Contrats v9) et état « à l'intérieur » : une adresse locale y tombe.
    internal_cidrs: Vec<Ipv4Net>,
    inside: bool,
    /// Le certificat de l'autorité est connu et stocké (bundle ou Hello déjà persisté).
    authority_known: bool,
    /// Hello d'amorçage envoyés par le relais (journal INFO espacé).
    boot_hellos: u32,
    /// Premier paquet échangé par le relais, par pair (journal INFO unique).
    relay_tx_logged: std::collections::HashSet<NodeId>,
    relay_rx_logged: std::collections::HashSet<NodeId>,
    /// Contrats v12 : offre locale (annoncée si le certificat porte `exit`), choix de sortie, état des routes système.
    exit_offer: Option<mesh_proto::ExitOffer>,
    exit_sel: ExitSelection,
    /// Contrats v26 : élection (mode auto) et pairs qui portent la route par défaut (un seul, ou tous les en-ligne en répartition).
    exit_elector: exit::Elector,
    exit_active: Vec<NodeId>,
    exit_down_since: Option<Instant>,
    exit_route_on: bool,
    exit_applied: Option<ExitRouting>,
    renew_now: bool,
    /// DNS du mesh (Contrats v20).
    dns: crate::DnsConfig,
    /// Préfixe ULA /48 du mesh quand l'IPv6 est actif (Contrats v21) ; `None` : IPv4 seul.
    ip6: Option<Ipv6Net>,
    /// Réponses DNS relayées (tâches asynchrones), à réécrire dans la TUN par le moteur.
    dns_back: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    /// Domaines des DNS partagés déjà signalés à la plateforme (Contrats v25) ; `None` : rien signalé.
    sink_dns_domains: Option<Vec<String>>,
    /// Port des serveurs DNS partagés (53 ; modifiable par les tests pour viser un serveur local).
    dns_share_port: u16,
    /// Capacités annoncées par CE nœud (Contrats v28).
    capabilities: Vec<String>,
    /// Capacité SSH de CE nœud (Contrats v29) : port, clé d'hôte publique, nœuds autorisés.
    ssh: Option<crate::services::SshConfig>,
    /// Capacité écran de CE nœud (Contrats v30) : protocole, port, nœuds autorisés.
    screen: Option<crate::services::ScreenConfig>,
    /// Filtre SSH appliqué aux paquets reçus (Contrats v29) ; recalculé avec les routes.
    guard: Option<crate::services::ServiceGuard>,
    /// Politique de micro-segmentation Ingress distribuée et quarantaine anti-ransomware active.
    ingress_policy: Option<mesh_core::IngressPolicy>,
    /// Profils ACL métiers Santé (`v0.14.0`) propagés depuis `NetworkPolicy.health_acl`.
    health_acl: Option<mesh_core::HealthAclPolicy>,
    /// Politique Egress & Topologie Multi-Sites (`v0.15.0`) propagée depuis `NetworkPolicy.egress`.
    egress_policy: Option<Arc<mesh_core::EgressPolicy>>,
    /// Moteur de filtrage Egress sans MITM TLS (`v0.15.0`) : actif uniquement si ce nœud porte `egress-gateway`.
    egress_filter: Option<Arc<mesh_egress::EgressFilterEngine>>,
    /// Gestionnaire de consentement explicite pour la prise de contrôle à distance (`v0.13.0`).
    consent: crate::consent::ConsentManager,
    /// Consentements accordés par des Endpoints distants à ce nœud Admin (`target_node_id -> ActiveConsent`).
    remote_grants: HashMap<NodeId, crate::consent::ActiveConsent>,
    /// Membres du dernier contexte du mesh adopté (noms connus même sans pair établi).
    ctx_members: Vec<mesh_core::ContextMember>,
    /// Accords de fédération du dernier contexte adopté (Contrats v32).
    ctx_federation: mesh_core::federation::FederationState,
    /// Accords ACTIFS et revérifiés (Contrats v33) : clé d'autorité du mesh voisin, exports dans les deux sens.
    fed_links: Vec<crate::fedlink::Link>,
    /// Instant (secondes) où un accord devient actif ou expire : les liens sont alors recalculés.
    fed_recheck_at: Option<u64>,
    /// Dernière liste de révocation signée de chaque mesh voisin (mémoire seulement : sans elle, aucun pair étranger n'est accepté).
    fed_crls: HashMap<mesh_core::MeshId, (RevocationList, SignedRevocationList)>,
    /// Dernier envoi de notre liste à une adresse étrangère (instant, version) : au plus un envoi par 30 s et par version.
    fed_crl_sent: HashMap<SocketAddr, (Instant, u64)>,
    /// Points d'entrée résolus des meshes voisins, et adresses indiquées par leurs nœuds exportés (Hello étrangers, 60 s).
    fed_seed_addrs: Vec<(SocketAddr, mesh_core::MeshId)>,
    fed_punch: Vec<(SocketAddr, mesh_core::MeshId, Instant)>,
    /// Points d'entrée à résoudre, partagés avec la tâche de résolution du moteur.
    fed_seeds: Arc<crate::fedlink::FedSeeds>,
    /// Refus déjà journalisés (au plus un message par nœud et par minute).
    fed_refused: HashMap<NodeId, Instant>,
    /// Relais entre meshes (Contrats v35 E) : meshes dont la connexion au relais du voisin est établie.
    fed_relay_up: std::collections::HashSet<mesh_core::MeshId>,
    /// Depuis quand aucun pair du mesh voisin n'est connecté (le relais n'est tenté qu'après un délai : repli seulement).
    fed_relay_wait: HashMap<mesh_core::MeshId, Instant>,
    /// Dernier Hello d'amorçage envoyé par le relais du voisin.
    fed_relay_boot: HashMap<mesh_core::MeshId, Instant>,
    /// Dernière vue publiée au relais de ce nœud.
    fed_view_last: Option<crate::fedlink::FedView>,
    /// Nœuds vus par un relais comme appartenant à un mesh voisin (message vérifié avec la clé de l'accord) : routés vers
    /// le relais de ce mesh, même avant d'être des pairs (liste de révocation, Hello de réponse).
    fed_relay_nodes: HashMap<NodeId, mesh_core::MeshId>,
    /// Handover réseau ou reconnexion relais : émettre immédiatement un Hello via le relais et les candidats directs.
    handover_hello_pending: bool,
    /// Horodatage du dernier changement d'endpoints locaux, pour basculer les pairs vers le relais si WSS se reconnecte après coup.
    last_network_change: Option<Instant>,
    /// Identifiant aléatoire non nul de cette instance moteur (`v0.16.3`), annoncé dans chaque `Hello`.
    boot_id: u64,
    /// Callback optionnel remontant les trames `P2pChatWire` vérifiées au démon (`v0.16.6`).
    chat_sink: Option<crate::ChatSink>,
    /// Réassembleurs bornés de fragments `ChatChunk` par pair émetteur (`v0.16.6`).
    chat_asm: HashMap<NodeId, mesh_proto::ChatAssembler>,
    /// Compteur monotone de messages `ChatChunk` sortants (`v0.16.6`).
    chat_nonce: u64,
}

/// Délai sans pair connecté d'un mesh voisin avant de tenter son relais (le direct a eu sa chance).
const FED_RELAY_AFTER: Duration = Duration::from_secs(8);
/// Écart entre deux Hello d'amorçage par le relais d'un voisin.
const FED_RELAY_BOOT_GAP: Duration = Duration::from_secs(2);

/// Nombre maximal de pairs étrangers simultanés.
const MAX_FOREIGN_PEERS: usize = 256;

/// Vrai si l'une des adresses locales appartient à un réseau interne (jamais pour une liste vide).
pub fn is_inside(local_eps: &[SocketAddr], internal: &[Ipv4Net]) -> bool {
    local_eps.iter().any(|a| match a.ip() {
        std::net::IpAddr::V4(v4) => internal.iter().any(|n| n.contains(&v4)),
        _ => false,
    })
}

/// URL de relais acceptable : `ws(s)://`, taille bornée, sans espace ni caractère de contrôle.
pub fn valid_relay_url(u: &str) -> bool {
    u.len() <= 256
        && (u.starts_with("wss://") || u.starts_with("ws://"))
        && u.len() > 6
        && u.chars().all(|c| c.is_ascii_graphic())
}

/// Fusionne liens locaux et liens annoncés en arêtes dédupliquées (a < b) ; le local l'emporte.
pub fn build_topology(
    own: NodeId,
    local: &[(NodeId, &'static str, Option<u32>)],
    announced: &[(NodeId, &[LinkInfo])],
) -> Vec<Edge> {
    let mut edges: HashMap<(NodeId, NodeId), Edge> = HashMap::new();
    let mut put = |x: NodeId, y: NodeId, path: &str, rtt: Option<u32>, source: &str| {
        if x == y {
            return;
        }
        let (a, b) = if x < y { (x, y) } else { (y, x) };
        edges.entry((a, b)).or_insert_with(|| Edge {
            a: a.to_string(),
            b: b.to_string(),
            path: path.to_string(),
            rtt_ms: rtt,
            source: source.to_string(),
        });
    };
    for (id, path, rtt) in local {
        put(own, *id, path, *rtt, "local");
    }
    for (from, links) in announced {
        for l in links.iter().take(MAX_LINKS) {
            let path = match l.1 {
                LINK_LAN => "lan",
                LINK_INTERNET => "internet",
                mesh_proto::LINK_RELAY => "relay",
                _ => "inconnu",
            };
            put(*from, l.0, path, l.2, "annonce");
        }
    }
    let mut v: Vec<Edge> = edges.into_values().collect();
    v.sort_by(|x, y| x.a.cmp(&y.a).then(x.b.cmp(&y.b)));
    v
}

/// Initiations WG par seconde au-delà desquelles un cookie (mac2) est exigé.
const WG_INIT_LIMIT_PER_SEC: u64 = 50;
const RENEW_BACKOFF_MIN: u64 = 5;
const RENEW_BACKOFF_MAX: u64 = 300;

/// Paquet IP de réponse DNS, dans la famille de la requête.
fn reply_packet(server: IpAddr, client: IpAddr, sport: u16, payload: &[u8]) -> Vec<u8> {
    match (server, client) {
        (IpAddr::V4(s), IpAddr::V4(c)) => crate::dns::build_reply_packet(s, c, sport, payload),
        (IpAddr::V6(s), IpAddr::V6(c)) => crate::dns::build_reply_packet6(s, c, sport, payload),
        _ => Vec::new(), // jamais : la famille du client est celle du serveur
    }
}

fn is_cookie_reply(d: &[u8]) -> bool {
    d.len() == 64 && d[0] == 3
}

impl State {
    pub fn new(
        cfg: EngineConfig,
        sink: Arc<dyn RouteSink>,
        listen_port: u16,
        local_eps: Vec<SocketAddr>,
    ) -> anyhow::Result<Self> {
        let own = cfg
            .cert
            .decode_unverified()
            .map_err(|e| anyhow::anyhow!("certificat local illisible : {e}"))?;
        let mut crl = RevocationList::empty(cfg.mesh.mesh_id);
        let mut crl_signed = None;
        if let Some(sc) = cfg.revocations
            && let Ok(l) =
                mesh_crypto::verify_revocations(&cfg.mesh.authority_key, &cfg.mesh.mesh_id, &sc)
        {
            crl = l;
            crl_signed = Some(sc);
        }
        let self_revoked = crl.get(&cfg.node_id).map(|e| e.reason.clone());
        let wg_secret = cfg.wg.static_secret();
        let wg_public = PublicKey::from(&wg_secret);
        let authority_cert = cfg.authority_cert;
        let signer = cfg
            .authority_signer
            .clone()
            .unwrap_or_else(|| cfg.identity.clone());
        let ip6 = cfg
            .ipv6
            .then(|| mesh_core::ipv6::mesh_prefix(&cfg.mesh.mesh_id));
        let local_eps = Self::filter_underlay_eps(local_eps, &cfg.mesh.address_space, ip6);
        let mut st = Self {
            mesh: cfg.mesh,
            node_id: cfg.node_id,
            identity: cfg.identity,
            wg_secret,
            wg_rl: Arc::new(RateLimiter::new(&wg_public, WG_INIT_LIMIT_PER_SEC)),
            dropped_inits: 0,
            wg_public,
            own_cert: cfg.cert,
            own,
            rekey_after: crate::peer::REKEY_AFTER,
            keepalive: if cfg.persistent_keepalive == 0 {
                None
            } else {
                Some(cfg.persistent_keepalive)
            },
            listen_port,
            peers: HashMap::new(),
            by_index: HashMap::new(),
            by_wg: HashMap::new(),
            table: RouteTable::default(),
            publish: Arc::new(Publish::default()),
            replay: ReplayGuard::default(),
            punch: PunchSet::default(),
            next_index: 1,
            observed: Vec::new(),
            nat_obs: crate::nat::NatObservations::default(),
            seed_addrs: Vec::new(),
            last_ts: 0,
            sink,
            sink_routes: None,
            sink_routes6: None,
            signer,
            admission: cfg.admission,
            join_limits: HashMap::new(),
            dns_sem: Arc::new(tokio::sync::Semaphore::new(64)),
            bandwidth: Arc::new(crate::bandwidth::BandwidthLimiter::new(0)),
            crl,
            crl_signed,
            crl_sent: HashMap::new(),
            ctx_version: 0,
            ctx_signed: None,
            ctx_asm: Default::default(),
            ctx_sent: HashMap::new(),
            last_ctx_poll: Instant::now(),
            persist: cfg.persist,
            self_revoked,
            renew_next: Instant::now(),
            renew_backoff: RENEW_BACKOFF_MIN,
            renew_rr: 0,
            relay_addrs: HashMap::new(),
            relay_eps: HashMap::new(),
            relay_up: false,
            carriers: HashMap::new(),
            my_relay_clients: Vec::new(),
            relay_probed: HashMap::new(),
            relay_boot: Instant::now() - Duration::from_secs(60),
            relay_url: cfg.relay_url,
            announce_relay_url: cfg.announce_relay_url,
            learned_relay_url: None,
            inside: is_inside(&local_eps, &cfg.internal_cidrs),
            internal_cidrs: cfg.internal_cidrs,
            local_eps,
            authority_known: false,
            boot_hellos: 0,
            relay_tx_logged: std::collections::HashSet::new(),
            relay_rx_logged: std::collections::HashSet::new(),
            exit_offer: cfg.exit_offer,
            exit_sel: cfg.exit.clone(),
            exit_elector: exit::Elector::default(),
            exit_active: Vec::new(),
            exit_down_since: Some(Instant::now()),
            exit_route_on: cfg.exit_route_assumed && cfg.exit.wanted(),
            exit_applied: None,
            renew_now: false,
            dns: cfg.dns,
            ip6,
            dns_back: None,
            sink_dns_domains: None,
            dns_share_port: 53,
            capabilities: {
                let mut c = cfg.capabilities.clone();
                if cfg.ssh.is_some() {
                    c.push(mesh_proto::CAP_SSH.to_string());
                }
                if cfg.screen.is_some() {
                    c.push(mesh_proto::CAP_SCREEN.to_string());
                }
                mesh_proto::sanitize_capabilities(&c)
            },
            ssh: cfg.ssh.clone().map(|mut s| {
                s.host_key = s
                    .host_key
                    .as_deref()
                    .and_then(mesh_proto::ssh::sanitize_host_key);
                s.port = mesh_proto::ssh::sanitize_ssh_port(s.port)
                    .unwrap_or(mesh_proto::ssh::DEFAULT_SSH_PORT);
                s
            }),
            screen: cfg.screen.clone().map(|mut s| {
                let (p, port) = mesh_proto::screen::sanitize_screen(Some(&s.proto), Some(s.port))
                    .unwrap_or((
                        mesh_proto::screen::PROTO_VNC,
                        mesh_proto::screen::DEFAULT_VNC_PORT,
                    ));
                s.proto = p.to_string();
                s.port = port;
                s
            }),
            guard: None,
            ingress_policy: None,
            health_acl: None,
            egress_policy: None,
            egress_filter: cfg.egress_filter,
            consent: crate::consent::ConsentManager::default(),
            remote_grants: HashMap::new(),
            ctx_members: Vec::new(),
            ctx_federation: Default::default(),
            fed_links: Vec::new(),
            fed_recheck_at: None,
            fed_crls: HashMap::new(),
            fed_crl_sent: HashMap::new(),
            fed_seed_addrs: Vec::new(),
            fed_punch: Vec::new(),
            fed_seeds: Arc::new(Default::default()),
            fed_refused: HashMap::new(),
            fed_relay_up: Default::default(),
            fed_relay_wait: HashMap::new(),
            fed_relay_boot: HashMap::new(),
            fed_view_last: None,
            fed_relay_nodes: HashMap::new(),
            handover_hello_pending: false,
            last_network_change: None,
            boot_id: {
                let v = mesh_core::random_bytes::<8>()
                    .map(u64::from_le_bytes)
                    .unwrap_or(0);
                if v == 0 {
                    mesh_core::now_millis().max(1)
                } else {
                    v
                }
            },
            chat_sink: None,
            chat_asm: HashMap::new(),
            chat_nonce: 0,
        };
        if st.exit_offer.is_some() && !st.own.can_exit() {
            warn!(
                "offre de sortie demandée mais le certificat n'a pas le rôle `exit` : rien n'est annoncé (`mesh grant <nœud> exit` sur l'autorité)"
            );
        }
        if !st.dns.share.is_empty() {
            let (ok, warns) = crate::dnsshare::validate(&st.own, &st.dns.share);
            for w in warns {
                warn!("{w}");
            }
            if !ok.is_empty() {
                info!(domaines = ?ok.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(), "DNS partagés annoncés");
            }
        }
        if let Some(sc) = authority_cert {
            st.seed_authority(&sc);
        }
        if let Some(c) = st.persist.as_ref().and_then(|p| p.load_context())
            && let Ok(ctx) = mesh_crypto::verify_context(&st.mesh, &c)
        {
            st.ctx_version = ctx.version;
            st.ctx_members = ctx.project_for(&st.own).members;
            st.ctx_federation = ctx.federation;
            st.apply_network_policy(ctx.policy.as_ref());
            st.ctx_signed = Some(c);
            st.fed_refresh();
            st.refresh_routes();
        }
        Ok(st)
    }

    /// Contrats v9 : l'autorité est un pair dès le démarrage (certificat du bundle d'admission), sans attendre un Hello.
    /// Sans endpoint ni candidat, elle passe sur le relais dès qu'il est disponible (`relay_fallback`).
    /// Certificat d'une autorité : la clé d'autorité elle-même (autorité unique) ou une réplique portant le rôle `authority`
    /// (le certificat a déjà été vérifié : signé par l'autorité, donc ses rôles sont fiables).
    fn is_authority_cert(&self, c: &MemberCert) -> bool {
        c.mesh_id == self.mesh.mesh_id
            && (c.identity_key == self.mesh.authority_key
                || c.roles.iter().any(|r| r == "authority"))
    }

    fn seed_authority(&mut self, sc: &SignedCert) {
        let Ok(cert) = mesh_crypto::verify_cert(
            &self.mesh.authority_key,
            &self.mesh.mesh_id,
            sc,
            mesh_core::now_secs(),
        ) else {
            warn!("certificat de l'autorité (bundle) invalide : ignoré");
            return;
        };
        if cert.node_id == self.node_id
            || !self.is_authority_cert(&cert)
            || !self.mesh.address_space.contains(&cert.mesh_ip)
            || self.crl.is_revoked(&cert.node_id)
            || self.peers.contains_key(&cert.node_id)
        {
            return;
        }
        let index = self.alloc_index();
        let tunn = self.new_tunn(&cert.wg_key.0, None, index);
        info!(peer = %cert.node_id.short(), name = %cert.name, ip = %cert.mesh_ip, "autorité connue dès l'enrôlement");
        self.by_index.insert(index, cert.node_id);
        self.by_wg.insert(cert.wg_key.0, cert.node_id);
        let id = cert.node_id;
        self.peers.insert(id, Peer::new(cert, index, tunn));
        self.authority_known = true;
        self.refresh_routes();
    }

    /// Motif si ce nœud a appris qu'il est révoqué (le moteur doit alors s'arrêter).
    pub fn self_revoked(&self) -> Option<&str> {
        self.self_revoked.as_deref()
    }

    #[cfg(test)]
    pub fn crl_version(&self) -> u64 {
        self.crl.version
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn publish(&self) -> Arc<Publish> {
        self.publish.clone()
    }

    /// Itinérance constatée par un thread de données : mémorise le candidat.
    pub fn on_roam(&mut self, id: NodeId, src: SocketAddr) {
        if let Some(p) = self.peers.get_mut(&id) {
            info!(peer = %id.short(), endpoint = %src, "endpoint du pair mis à jour");
            p.add_candidate(src);
        }
    }

    // ------------------------------------------------------------ relais

    pub fn peer_ids(&self) -> Vec<NodeId> {
        self.peers
            .values()
            .filter(|p| p.foreign.is_none())
            .map(|p| p.node_id)
            .collect()
    }

    pub fn is_relay_addr(&self, a: &SocketAddr) -> bool {
        self.relay_addrs.contains_key(a)
    }

    /// Enregistre l'adresse virtuelle (socket local du relais) d'un nœud distant.
    pub fn register_relay_shim(&mut self, id: NodeId, addr: SocketAddr) {
        self.relay_addrs.insert(addr, id);
        self.relay_eps.insert(id, addr);
        if let Some(p) = self.peers.get(&id) {
            p.shared.set_relay_ep(Some(addr));
        }
    }

    pub fn set_relay_up(&mut self, up: bool) {
        if up != self.relay_up {
            info!(up, "relais WSS");
        }
        self.relay_up = up;
    }

    /// URL de relais apprise de l'autorité et pas encore reprise (le moteur démarre alors le client WSS).
    pub fn take_learned_relay_url(&mut self) -> Option<String> {
        self.learned_relay_url.take()
    }

    /// Contrats v9 : un nœud retient l'URL de relais que l'AUTORITÉ annonce dans son Hello (jamais celle d'un autre pair).
    /// Contrats v24 : elle remplace aussi une URL différente déjà enregistrée (écrite à l'enrôlement d'après l'hôte du
    /// lien) : l'autorité fait foi pour son nom public, ce qui permet de retirer un ancien nom (alias `mesh.*`).
    fn learn_relay_url(&mut self, sender_is_authority: bool, url: Option<&str>) {
        let Some(u) = url else { return };
        if !sender_is_authority || !valid_relay_url(u) || self.relay_url.as_deref() == Some(u) {
            return;
        }
        if let Some(p) = &self.persist
            && let Err(e) = p.save_relay_url(u)
        {
            warn!(error = %e, "relay_url apprise de l'autorité : écriture impossible");
        }
        info!(url = %u, ancienne = ?self.relay_url, "URL de relais apprise de l'autorité");
        self.relay_url = Some(u.to_string());
        self.learned_relay_url = Some(u.to_string());
    }

    pub fn set_my_relay_clients(&mut self, mut v: Vec<NodeId>) {
        v.sort();
        v.dedup();
        if self.my_relay_clients != v {
            self.my_relay_clients = v;
            self.handover_hello_pending = true;
        }
    }

    /// Chemin affiché pour un endpoint : `relay` pour une adresse virtuelle.
    fn path_of(&self, ep: Option<SocketAddr>) -> &'static str {
        match ep {
            Some(a) if self.relay_addrs.contains_key(&a) => "relay",
            other => path_kind(other),
        }
    }

    /// Pair joignable par un vrai chemin UDP (pas l'adresse virtuelle d'un relais : une trame envoyée à un socket
    /// virtuel reboucle dans le moteur et se perd).
    fn direct_peer(&self, id: &NodeId) -> bool {
        self.peers
            .get(id)
            .and_then(|p| p.endpoint())
            .is_some_and(|e| !self.relay_addrs.contains_key(&e))
    }

    /// Pair par lequel passer pour joindre `dest` (Contrats v26) : d'abord un pair qui annonce `dest` parmi les
    /// clients de son relais WSS (annonce rafraîchie à chaque Hello, donc suit un client qui change de réplique),
    /// sinon le porteur appris d'une trame reçue. Le porteur doit être joignable en direct.
    fn carrier_for(&self, dest: &NodeId) -> Option<NodeId> {
        let now = Instant::now();
        if let Some(c) = self
            .peers
            .values()
            .find(|p| p.relay_clients.contains(dest) && self.direct_peer(&p.node_id))
            .map(|p| p.node_id)
        {
            return Some(c);
        }
        match self.carriers.get(dest) {
            Some((c, t))
                if now.saturating_duration_since(*t) < CARRIER_TTL && self.direct_peer(c) =>
            {
                Some(*c)
            }
            _ => None,
        }
    }

    /// Envoie une trame `src -> dest` portée par le pair `carrier` (UDP du mesh, enveloppe signée).
    fn send_relay_frame<I: PacketIo>(
        &mut self,
        carrier: NodeId,
        src: NodeId,
        dest: NodeId,
        payload: &[u8],
        io: &mut I,
    ) -> bool {
        let Some(ep) = self.peers.get(&carrier).and_then(|p| p.endpoint()) else {
            return false;
        };
        let ts = self.next_ts();
        let f = mesh_proto::RelayFrame {
            src,
            dest,
            payload: mesh_core::ByteBuf(payload.to_vec()),
        };
        match mesh_proto::encode_relay_frame(&self.identity, self.node_id, ts, &f) {
            Ok(pkt) => {
                io.udp(ep, &pkt);
                true
            }
            Err(e) => {
                debug!(error = %e, "encode RelayFrame");
                false
            }
        }
    }

    /// Paquet écrit par ce nœud vers l'adresse virtuelle de `dest` : choisit le transport.
    pub fn route_out<I: PacketIo>(&mut self, dest: NodeId, data: &[u8], io: &mut I) {
        let me = self.node_id;
        // Pair d'un autre mesh (Contrats v35 E) : jamais par le relais du mesh local ni par un porteur ; relais de ce nœud
        // s'il y est accroché, sinon relais du mesh voisin.
        let foreign_mesh = self
            .peers
            .get(&dest)
            .and_then(|p| p.foreign.as_ref().map(|f| f.mesh_id))
            .or_else(|| self.fed_relay_nodes.get(&dest).copied());
        if let Some(mesh) = foreign_mesh {
            let sent =
                io.relay_hub_deliver(dest, me, data) || io.relay_wss_foreign(mesh, dest, data);
            if sent && self.relay_tx_logged.insert(dest) {
                info!(peer = %dest.short(), "premier paquet envoyé par le relais (mesh voisin)");
            }
            return;
        }
        // Ordre (Contrats v26) : client accroché à CE relais, puis réplique qui détient le client (lien direct entre
        // répliques, même LAN), puis relais WSS distant. Un relais WSS derrière un répartiteur de charge peut
        // aboutir sur une réplique qui n'a pas le destinataire : il passe donc après le porteur connu.
        let sent = if io.relay_hub_deliver(dest, me, data) {
            true
        } else if let Some(c) = self.carrier_for(&dest) {
            self.send_relay_frame(c, me, dest, data, io) || io.relay_wss(dest, data)
        } else {
            io.relay_wss(dest, data)
        };
        if sent && self.relay_tx_logged.insert(dest) {
            info!(peer = %dest.short(), "premier paquet envoyé par le relais");
        }
    }

    /// Envoie un paquet de contrôle applicatif (`RemoteControl*`, `ChatChunk`, `ContextChunk`) à `peer_id`
    /// à la fois en UDP P2P direct (endpoint actif ou candidats directs hors relais) ET via `route_out`
    /// (relais WSS / porteur multi-répliques) afin de fonctionner aussi bien en P2P pur sans relais qu'en CGNAT.
    pub fn send_control_to_peer<I: PacketIo>(&mut self, peer_id: NodeId, pkt: &[u8], io: &mut I) {
        let mut direct_eps: Vec<SocketAddr> = Vec::new();
        if let Some(p) = self.peers.get(&peer_id) {
            if let Some(ep) = p.endpoint()
                && !self.relay_addrs.contains_key(&ep)
                && !self.local_eps.contains(&ep)
            {
                direct_eps.push(ep);
            }
            if direct_eps.is_empty() {
                for c in p.candidates.iter().take(4) {
                    if !self.relay_addrs.contains_key(c)
                        && !self.local_eps.contains(c)
                        && !direct_eps.contains(c)
                    {
                        direct_eps.push(*c);
                    }
                }
            }
        }
        for ep in direct_eps {
            io.udp(ep, pkt);
        }
        self.route_out(peer_id, pkt, io);
    }

    /// Trame venant d'un client accroché à NOTRE relais WSS (commande du démon).
    pub fn forward_from_client<I: PacketIo>(
        &mut self,
        src: NodeId,
        dest: NodeId,
        payload: &[u8],
        io: &mut I,
    ) {
        // Jamais vers un pair d'un autre mesh : ni un client local ni un étranger n'en fait un relais (Contrats v35 E).
        if self.peers.get(&dest).is_some_and(|p| p.foreign.is_some()) {
            return;
        }
        if dest == self.node_id || dest == RELAY_ANY {
            io.relay_inject(src, payload);
        } else if self.direct_peer(&dest) {
            self.send_relay_frame(dest, src, dest, payload, io);
        } else if let Some(c) = self.carrier_for(&dest) {
            // Destinataire accroché au relais d'une AUTRE réplique : un seul saut, par le lien direct entre répliques.
            self.send_relay_frame(c, src, dest, payload, io);
        }
    }

    fn on_relay_frame<I: PacketIo>(&mut self, src_addr: SocketAddr, data: &[u8], io: &mut I) {
        let peers = &self.peers;
        let Ok((carrier, f)) = mesh_proto::open_relay_frame(data, mesh_core::now_millis(), |id| {
            peers
                .get(id)
                .filter(|p| p.foreign.is_none())
                .map(|p| p.cert.identity_key)
        }) else {
            debug!(%src_addr, "RelayFrame rejetée");
            return;
        };
        if self.peers.get(&f.src).is_some_and(|p| p.foreign.is_some()) {
            debug!(%src_addr, src = %f.src, "RelayFrame d'un pair étranger rejetée");
            return;
        }
        if f.dest == self.node_id {
            let now = Instant::now();
            self.carriers.insert(f.src, (carrier, now));
            for (pid, p) in &mut self.peers {
                if *pid != carrier {
                    p.relay_clients.retain(|x| *x != f.src);
                }
            }
            io.relay_inject(f.src, &f.payload.0);
        } else if !io.relay_hub_deliver(f.dest, f.src, &f.payload.0) && carrier == f.src {
            // Le destinataire vient de quitter NOTRE hub WSS (reconnexion sur une autre réplique ou joignable en UDP/IPv6 direct) :
            // transfert borné à un seul saut (`carrier == f.src` garantit que la trame provient directement du client source, sans boucle possible).
            if let Some(c) = self
                .carrier_for(&f.dest)
                .filter(|c| *c != self.node_id && *c != carrier)
            {
                self.send_relay_frame(c, f.src, f.dest, &f.payload.0, io);
            } else if self.direct_peer(&f.dest) {
                self.send_relay_frame(f.dest, f.src, f.dest, &f.payload.0, io);
            }
        }
    }

    /// Bascule sur le relais quand aucun trafic direct authentifié n'est arrivé depuis `RELAY_AFTER`.
    fn relay_fallback(&mut self, now: Instant) {
        if !self.relay_up {
            return;
        }
        for p in self.peers.values().filter(|p| p.foreign.is_none()) {
            let Some(rep) = p.shared.relay_ep() else {
                continue;
            };
            if p.endpoint() == Some(rep) {
                continue;
            }
            // Pair connu mais sans aucun endpoint ni candidat (autorité du bundle, UDP inutilisable) : relais d'emblée.
            if p.endpoint().is_none() && p.candidates.is_empty() {
                info!(peer = %p.node_id.short(), name = %p.cert.name, "aucun endpoint direct connu : passage par le relais");
                p.shared.set_endpoint(Some(rep));
                continue;
            }
            // Silence normal sur un lien au repos (keepalives toutes les ~25 s) : on ne bascule que si une
            // initiation de handshake directe est restée sans réponse directe depuis RELAY_AFTER.
            if p.direct_unanswered(now, RELAY_AFTER) {
                info!(peer = %p.node_id.short(), "initiation directe sans réponse : bascule sur le relais");
                p.shared.set_endpoint(Some(rep));
            }
        }
    }

    pub fn set_seed_addrs(&mut self, a: Vec<SocketAddr>) {
        self.seed_addrs = a;
    }

    pub fn set_local_endpoints(&mut self, a: Vec<SocketAddr>) {
        let a = Self::filter_underlay_eps(a, &self.mesh.address_space, self.ip6);
        let inside = is_inside(&a, &self.internal_cidrs);
        if inside != self.inside {
            info!(
                inside,
                "réseau interne : {}",
                if inside {
                    "endpoint public non publié, entrée par le relais"
                } else {
                    "hors réseau interne : endpoint public publié"
                }
            );
        }
        self.inside = inside;
        let ips = |v: &[SocketAddr]| -> std::collections::BTreeSet<std::net::IpAddr> {
            v.iter().map(|x| x.ip()).collect()
        };
        let changed = ips(&self.local_eps) != ips(&a);
        self.local_eps = a;
        if changed {
            self.on_network_change();
        }
    }

    /// Les adresses locales ont changé (Wi-Fi <-> 4G, retour à la maison) : l'adresse publique vue par les pairs, la
    /// classification du NAT et les perçages en cours ne valent plus (Contrats v22). Les pairs en direct repassent par
    /// le relais le temps de retrouver un chemin ; les sondages directs (LAN, IPv6, public) repartent à zéro.
    fn on_network_change(&mut self) {
        let now = Instant::now();
        info!(
            "réseau local changé : endpoints observés et NAT réinitialisés, sondages directs relancés"
        );
        self.observed.clear();
        self.nat_obs.clear();
        self.punch = PunchSet::default();
        self.handover_hello_pending = true;
        self.last_network_change = Some(now);
        let relay_up = self.relay_up;
        for p in self.peers.values_mut() {
            p.probe.reset();
            p.shared.clear_direct_rx();
            if relay_up
                && let Some(rep) = p.shared.relay_ep()
                && p.endpoint() != Some(rep)
            {
                p.shared.set_endpoint(Some(rep));
            }
        }
    }

    /// Appelée par le moteur dès que le relais WSS passe à `up = true` (ou se reconnecte sur une nouvelle génération) :
    /// réarme les sondages directs, bascule les pairs affectés par une bascule réseau récente vers le relais et programme un Hello immédiat.
    pub fn on_relay_connected(&mut self, now: Instant) {
        self.relay_up = true;
        self.handover_hello_pending = true;
        for p in self.peers.values_mut().filter(|p| p.foreign.is_none()) {
            p.probe.reset();
            if let Some(rep) = p.shared.relay_ep()
                && p.endpoint() != Some(rep)
            {
                let stale_after_change = self
                    .last_network_change
                    .is_some_and(|chg| p.shared.last_direct_rx().is_none_or(|rx| rx < chg));
                if stale_after_change || !p.endpoint_active(now) {
                    p.shared.set_endpoint(Some(rep));
                    p.shared.clear_direct_rx();
                }
            }
        }
    }

    /// Émet immédiatement les Hello de bascule (via les shims / relais WSS et vers les candidats directs des pairs actifs)
    /// lorsqu'un changement d'endpoints locaux ou une reconnexion WSS vient de survenir.
    pub fn flush_handover_hellos<I: PacketIo>(&mut self, _now: Instant, io: &mut I) -> bool {
        if !self.handover_hello_pending {
            return false;
        }
        self.handover_hello_pending = false;
        let Some(pkt) = self.build_hello(false, None) else {
            return false;
        };
        let mut direct_targets: Vec<SocketAddr> = Vec::new();
        let mut push_direct = |a: SocketAddr| {
            if !self.relay_addrs.contains_key(&a)
                && !self.local_eps.contains(&a)
                && !direct_targets.contains(&a)
            {
                direct_targets.push(a);
            }
        };
        let mut sent_relay_shim = false;
        let mut direct_wss_peers: Vec<NodeId> = Vec::new();
        for p in self.peers.values_mut().filter(|p| p.foreign.is_none()) {
            p.probe.reset();
            if self.relay_up {
                if let Some(rep) = p.shared.relay_ep() {
                    io.udp(rep, &pkt);
                    sent_relay_shim = true;
                } else {
                    direct_wss_peers.push(p.node_id);
                }
            }
            if let Some(ep) = p.endpoint() {
                push_direct(ep);
            }
            for c in &p.candidates {
                push_direct(*c);
            }
        }
        for a in &self.seed_addrs {
            push_direct(*a);
        }
        for dst in direct_targets {
            io.udp(dst, &pkt);
        }
        if self.relay_up {
            for id in direct_wss_peers {
                io.relay_wss(id, &pkt);
            }
            if !sent_relay_shim && self.peers.values().all(|p| p.foreign.is_some()) {
                io.relay_wss(RELAY_ANY, &pkt);
            }
        }
        true
    }

    /// Type de NAT IPv4 de ce nœud (Contrats v22).
    pub fn nat_kind(&self, now: Instant) -> crate::nat::NatKind {
        self.nat_obs.classify(&self.local_eps, now)
    }

    /// Endpoints publics de ce nœud : IPv4 vues par les pairs (ou locale publique) et IPv6 globales locales.
    pub fn public_endpoints(&self, now: Instant) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self
            .local_eps
            .iter()
            .filter(|a| crate::nat::is_global_ip(a.ip()))
            .copied()
            .collect();
        for a in self.nat_obs.public_v4(now) {
            if !v.contains(&a) {
                v.push(a);
            }
        }
        v
    }

    pub fn any_relayed(&self) -> bool {
        self.peers
            .values()
            .any(|p| p.shared.relay_ep().is_some() && p.endpoint() == p.shared.relay_ep())
    }

    pub fn any_connected(&self) -> bool {
        let now = Instant::now();
        self.peers
            .values()
            .any(|p| p.foreign.is_none() && p.is_connected(now))
    }

    #[cfg(test)]
    pub fn own_serial(&self) -> u64 {
        self.own.serial
    }

    #[cfg(test)]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    // ------------------------------------------------------------------ TUN

    /// Met à jour à chaud la limite de débit du plan de données (`0` = illimité, `512` = 512 Kbit/s).
    pub fn set_bandwidth_limit_kbps(&self, kbps: u32) {
        self.bandwidth.set_limit_kbps(kbps);
        info!(kbps, "limite de débit dataplane mise à jour");
    }

    /// Configure le mode sans écran (`unattended`) pour les serveurs headless (`v0.13.0`).
    pub fn set_unattended(&mut self, unattended: bool) {
        self.consent.unattended = unattended;
        self.refresh_routes();
    }

    /// Applique à chaud la politique de micro-segmentation Ingress et de quarantaine anti-ransomware.
    pub fn set_ingress_policy(&mut self, policy: Option<mesh_core::IngressPolicy>) {
        self.ingress_policy = policy;
        self.refresh_routes();
    }

    /// Applique à chaud la politique Egress & Multi-Sites (`site_gateways` + `EgressFilterEngine`).
    pub fn set_egress_policy(&mut self, egress: Option<mesh_core::EgressPolicy>) {
        if let Some(ref ep) = egress
            && let Some(ref engine) = self.egress_filter
        {
            engine.update_policy(ep.filter.clone());
        }
        self.egress_policy = egress.map(Arc::new);
        self.refresh_routes();
    }

    fn apply_network_policy(&mut self, policy: Option<&mesh_core::NetworkPolicy>) {
        let Some(pol) = policy else {
            return;
        };
        self.ingress_policy = pol.ingress.clone();
        self.health_acl = pol.health_acl.clone();
        self.consent.set_health_acl(pol.health_acl.clone());
        self.egress_policy = pol.egress.clone().map(Arc::new);
        if let Some(ref ep) = pol.egress
            && let Some(ref engine) = self.egress_filter
        {
            engine.update_policy(ep.filter.clone());
        }
    }

    fn site_id_for_node(&self, node_name: &str, node_id: NodeId) -> Option<String> {
        let ep = self.egress_policy.as_ref()?;
        let id_str = node_id.to_string();
        ep.site_gateways
            .iter()
            .find(|s| {
                s.gateway_node.eq_ignore_ascii_case(node_name)
                    || s.gateway_node.eq_ignore_ascii_case(&id_str)
            })
            .map(|s| s.site_id.clone())
    }

    fn local_site_id(&self) -> Option<String> {
        self.site_id_for_node(&self.own.name, self.node_id)
    }

    /// Reçoit et vérifie une demande de prise de contrôle signée par un `Admin` (`v0.13.0`).
    fn on_remote_control_request(&mut self, data: &[u8]) {
        let peers = &self.peers;
        let Ok((sender, signed)) =
            mesh_proto::open_remote_control_request(data, mesh_core::now_millis(), |id| {
                peers
                    .get(id)
                    .filter(|p| p.foreign.is_none())
                    .map(|p| p.cert.identity_key)
            })
        else {
            return;
        };
        let Some(peer) = self.peers.get(&sender).filter(|p| p.foreign.is_none()) else {
            return;
        };
        let now = mesh_core::now_secs();
        let Ok(req) = mesh_crypto::verify_remote_control_request(
            &peer.cert,
            &self.mesh.mesh_id,
            &signed,
            now,
        ) else {
            warn!(peer = %sender.short(), "demande de prise de contrôle rejetée (signature, rôle ou mesh_id invalide)");
            return;
        };
        match self
            .consent
            .receive_request(&self.own, &peer.cert, req, now)
        {
            Ok(p) => info!(
                request_id = %p.request_id,
                admin = %p.admin_name,
                kind = %p.kind,
                ttl = p.requested_ttl_secs,
                "demande de prise de contrôle reçue (en attente de consentement)"
            ),
            Err(e) => {
                warn!(peer = %sender.short(), error = %e, "demande de prise de contrôle refusée")
            }
        }
    }

    /// Reçoit une décision de consentement signée par un `Endpoint` (`v0.13.0`).
    fn on_remote_control_decision(&mut self, data: &[u8]) {
        let peers = &self.peers;
        let Ok((sender, signed)) =
            mesh_proto::open_remote_control_decision(data, mesh_core::now_millis(), |id| {
                peers
                    .get(id)
                    .filter(|p| p.foreign.is_none())
                    .map(|p| p.cert.identity_key)
            })
        else {
            return;
        };
        let Some(peer) = self.peers.get(&sender).filter(|p| p.foreign.is_none()) else {
            return;
        };
        if let Ok(dec) =
            mesh_crypto::verify_remote_control_decision(&peer.cert, &self.mesh.mesh_id, &signed)
        {
            if dec.target_node_id != peer.node_id || dec.admin_node_id != self.node_id {
                return;
            }
            if dec.accepted {
                let grant = crate::consent::ActiveConsent {
                    request_id: dec.request_id.clone(),
                    admin_node_id: dec.admin_node_id,
                    admin_name: peer.cert.name.clone(),
                    kind: dec.kind,
                    granted_at: dec.decided_at,
                    expires_at: dec.expires_at,
                };
                self.remote_grants.insert(peer.node_id, grant);
            } else {
                self.remote_grants.retain(|pid, g| {
                    !(*pid == peer.node_id
                        && (g.request_id == dec.request_id || g.kind == dec.kind))
                });
            }
            info!(
                request_id = %dec.request_id,
                target = %peer.cert.name,
                kind = %dec.kind,
                accepted = dec.accepted,
                ttl = dec.granted_ttl_secs,
                "décision de consentement reçue de l'Endpoint"
            );
        }
    }

    /// Envoie une demande signée de prise de contrôle à un `Endpoint` du même réseau (`Admin` requis).
    pub fn request_remote_control<I: PacketIo>(
        &mut self,
        target: &str,
        kind: mesh_core::RemoteControlKind,
        ttl_secs: u64,
        io: &mut I,
    ) -> std::result::Result<String, String> {
        if !self.own.can_admin_mesh(&self.mesh.mesh_id) {
            return Err("seul un nœud Admin du réseau peut initier une prise de contrôle".into());
        }
        let target_l = target.trim().to_ascii_lowercase();
        let peer_id = self
            .peers
            .values()
            .find(|p| {
                p.foreign.is_none()
                    && (p.cert.name.eq_ignore_ascii_case(&target_l)
                        || p.node_id.to_string().starts_with(&target_l))
            })
            .map(|p| p.node_id)
            .ok_or_else(|| format!("pair « {target} » introuvable dans ce réseau"))?;
        let now = mesh_core::now_secs();
        let rand = mesh_core::random_bytes::<8>().map_err(|e| e.to_string())?;
        let request_id = hex::encode(rand);
        let req = mesh_core::RemoteControlRequest {
            request_id: request_id.clone(),
            mesh_id: self.mesh.mesh_id,
            admin_node_id: self.node_id,
            admin_name: self.own.name.clone(),
            target_node_id: peer_id,
            kind,
            requested_ttl_secs: ttl_secs.clamp(60, crate::consent::MAX_CONSENT_TTL_SECS),
            created_at: now,
            expires_at: now.saturating_add(300),
        };
        let signed = mesh_crypto::sign_remote_control_request(&self.identity, &req)
            .map_err(|e| e.to_string())?;
        let ts = self.next_ts();
        let pkt =
            mesh_proto::encode_remote_control_request(&self.identity, self.node_id, ts, signed)
                .map_err(|e| e.to_string())?;
        self.send_control_to_peer(peer_id, &pkt, io);
        Ok(request_id)
    }

    /// Accepte une demande de consentement en attente, informe l'`Admin` et ouvre `ServiceGuard`.
    pub fn accept_consent<I: PacketIo>(
        &mut self,
        id: &str,
        ttl_secs: Option<u64>,
        io: &mut I,
    ) -> std::result::Result<crate::consent::ConsentSnapshot, String> {
        let now = mesh_core::now_secs();
        let (_active, dec) = self.consent.accept(&self.own, id, ttl_secs, now)?;
        let admin_id = dec.admin_node_id;
        let ts = self.next_ts();
        if let Ok(signed) = mesh_crypto::sign_remote_control_decision(&self.identity, &dec)
            && let Ok(pkt) =
                mesh_proto::encode_remote_control_decision(&self.identity, self.node_id, ts, signed)
        {
            self.send_control_to_peer(admin_id, &pkt, io);
        }
        self.refresh_routes();
        Ok(self.consent.snapshot(now))
    }

    /// Refuse une demande de consentement en attente et informe l'`Admin`.
    pub fn deny_consent<I: PacketIo>(
        &mut self,
        id: &str,
        io: &mut I,
    ) -> std::result::Result<crate::consent::ConsentSnapshot, String> {
        let now = mesh_core::now_secs();
        let dec = self.consent.deny(&self.own, id, now)?;
        let admin_id = dec.admin_node_id;
        let ts = self.next_ts();
        if let Ok(signed) = mesh_crypto::sign_remote_control_decision(&self.identity, &dec)
            && let Ok(pkt) =
                mesh_proto::encode_remote_control_decision(&self.identity, self.node_id, ts, signed)
        {
            self.send_control_to_peer(admin_id, &pkt, io);
        }
        self.refresh_routes();
        Ok(self.consent.snapshot(now))
    }

    /// Révoque immédiatement un ou tous les consentements actifs, notifie chaque `Admin` distant
    /// avec un `SignedRemoteControlDecision { accepted: false }` et referme `ServiceGuard`.
    pub fn revoke_consent<I: PacketIo>(&mut self, id: Option<&str>, io: &mut I) -> usize {
        let now = mesh_core::now_secs();
        let decisions = self.consent.revoke_decisions(&self.own, id, now);
        let n = decisions.len();
        for dec in decisions {
            let admin_id = dec.admin_node_id;
            let ts = self.next_ts();
            if let Ok(signed) = mesh_crypto::sign_remote_control_decision(&self.identity, &dec)
                && let Ok(pkt) = mesh_proto::encode_remote_control_decision(
                    &self.identity,
                    self.node_id,
                    ts,
                    signed,
                )
            {
                self.send_control_to_peer(admin_id, &pkt, io);
            }
        }
        match id {
            Some(req_id) => self.remote_grants.retain(|_, g| g.request_id != req_id),
            None => self.remote_grants.clear(),
        }
        if n > 0 {
            self.refresh_routes();
        }
        n
    }

    /// Installe le callback remontant les trames `P2pChatWire` vérifiées vers le démon (`v0.16.6`).
    pub fn set_chat_sink(&mut self, sink: crate::ChatSink) {
        self.chat_sink = Some(sink);
    }

    /// Découpe, signe et envoie une trame `P2pChatWire` vers `target` (`Some(peer)` ou `None` = diffusion mesh local).
    pub fn send_chat_wire<I: PacketIo>(
        &mut self,
        target: Option<NodeId>,
        payload: &[u8],
        io: &mut I,
    ) {
        self.chat_nonce = self.chat_nonce.wrapping_add(1).max(1);
        let nonce = self.chat_nonce;
        let base_ts = self.next_ts();
        let Ok(chunks) =
            mesh_proto::encode_chat_chunks(&self.identity, self.node_id, base_ts, nonce, payload)
        else {
            return;
        };
        if chunks.len() > 1 {
            for _ in 1..chunks.len() {
                let _ = self.next_ts();
            }
        }
        let targets: Vec<NodeId> = match target {
            Some(id) if id != self.node_id => vec![id],
            Some(_) => return,
            None => self
                .peers
                .values()
                .filter(|p| p.foreign.is_none())
                .map(|p| p.node_id)
                .collect(),
        };
        for peer_id in targets {
            for pkt in &chunks {
                self.send_control_to_peer(peer_id, pkt, io);
            }
        }
    }

    fn on_chat_chunk(&mut self, data: &[u8]) {
        let peers = &self.peers;
        let Ok((sender, chunk)) =
            mesh_proto::open_chat_chunk(data, mesh_core::now_millis(), |id| {
                peers
                    .get(id)
                    .filter(|p| p.foreign.is_none())
                    .map(|p| p.cert.identity_key)
            })
        else {
            return;
        };
        if self.crl.is_revoked(&sender) {
            return;
        }
        let Some(sender_key) = self
            .peers
            .get(&sender)
            .filter(|p| p.foreign.is_none())
            .map(|p| p.cert.identity_key)
        else {
            return;
        };
        if self.chat_asm.len() >= 256 && !self.chat_asm.contains_key(&sender) {
            self.chat_asm.clear();
        }
        let completed = self.chat_asm.entry(sender).or_default().push(chunk);
        if let (Some(payload), Some(sink)) = (completed, self.chat_sink.as_ref()) {
            sink(sender, sender_key, payload);
        }
    }

    /// Vérifie qu'un consentement actif (ou le mode `unattended`) autorise une action de support distant avec `peer`.
    pub fn verify_remote_support_consent(
        &mut self,
        peer: NodeId,
    ) -> std::result::Result<(), String> {
        let now = mesh_core::now_secs();
        self.consent.purge_expired(now);
        self.remote_grants.retain(|_, g| g.expires_at > now);
        if self.consent.unattended {
            return Ok(());
        }
        let snap = self.consent.snapshot(now);
        let inbound_ok = snap
            .active
            .iter()
            .any(|c| c.admin_node_id == peer && c.expires_at > now);
        let outbound_ok = self
            .remote_grants
            .get(&peer)
            .is_some_and(|g| g.expires_at > now);
        if inbound_ok || outbound_ok {
            Ok(())
        } else {
            Err(format!(
                "aucun consentement actif pour la session de support avec {peer}"
            ))
        }
    }

    pub fn on_tun<I: PacketIo>(&mut self, pkt: &[u8], out: &mut [u8], io: &mut I) {
        let dst: IpAddr = match pkt.first().map(|b| b >> 4) {
            Some(4) if pkt.len() >= 20 => Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).into(),
            // IPv6 (Contrats v21) : en-tête fixe de 40 octets, destination aux octets 24..40.
            Some(6) if pkt.len() >= 40 && self.ip6.is_some() => {
                let d: [u8; 16] = pkt[24..40].try_into().expect("16 octets");
                Ipv6Addr::from(d).into()
            }
            _ => return, // IPv6 coupé, ou paquet invalide
        };
        // DNS du mesh (Contrats v20, v21) : intercepté avant la table de routage (la route par défaut d'une sortie l'avalerait).
        if self.dns_targets().is_dns(pkt) {
            self.on_dns(pkt, io);
            return;
        }
        if let Some(ref ep) = self.egress_policy
            && !ep.site_gateways.is_empty()
        {
            let local_site = self.local_site_id();
            if !crate::routing::allow_intersite_ipv4_or_ipv6_packet(ep, local_site.as_deref(), pkt)
            {
                debug!(%dst, "ACL inter-sites : flux sortant bloqué");
                return;
            }
        }
        let found = match dst {
            IpAddr::V4(d) => self.table.lookup_flow(d, || exit::flow_hash(pkt)),
            IpAddr::V6(d) => self.table.lookup6_flow(d, || exit::flow_hash(pkt)),
        };
        let Some(id) = found else {
            debug!(%dst, "pas de route");
            return;
        };
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        if peer.ingress.as_ref().is_some_and(|f| f.blocks_outbound()) {
            debug!(%dst, "quarantaine active : flux sortant bloqué");
            return;
        }
        let Some(ep) = peer.endpoint() else {
            debug!(%dst, "pair sans endpoint");
            return;
        };
        if !self.bandwidth.allow(pkt.len()) {
            return;
        }
        peer.shared.note_outbound_ip(pkt);
        let enc = peer.shared.tunn().encapsulate(pkt, out);
        match enc {
            TunnResult::WriteToNetwork(d) => {
                peer.shared.count_tx_pkt();
                peer.note_tx(ep, d, Instant::now());
                io.udp(ep, d)
            }
            TunnResult::Err(e) => debug!(?e, "encapsulate"),
            _ => {}
        }
    }

    // ------------------------------------------------------------------ DNS du mesh (v20)

    /// Canal par lequel les tâches de relais renvoient leur réponse (paquet IP complet) au moteur.
    pub fn set_dns_back(&mut self, tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) {
        self.dns_back = Some(tx);
    }

    /// Résolveurs à intercepter dans les threads de données : l'adresse magique IPv4 et, IPv6 actif, `<préfixe>::53`.
    pub fn dns_targets(&self) -> crate::dns::DnsTargets {
        let v4 = self.dns.active_ip();
        let v6 = self
            .dns
            .enabled
            .then(|| self.ip6.as_ref().map(mesh_core::ipv6::dns_ip6))
            .flatten();
        crate::dns::DnsTargets { v4, v6 }
    }

    /// IPv6 d'un nœud du mesh (`None` : IPv6 coupé).
    fn ip6_of(&self, ip4: Ipv4Addr) -> Option<Ipv6Addr> {
        self.ip6.as_ref().map(|p| mesh_core::ipv6::node_ip6(p, ip4))
    }

    /// IPv6 d'un pair : celle de son mesh (préfixe ULA du mesh voisin pour un pair étranger).
    fn peer_ip6(&self, p: &Peer) -> Option<Ipv6Addr> {
        match &p.foreign {
            Some(f) => f.ip6,
            None => self.ip6_of(p.cert.mesh_ip),
        }
    }

    /// Noms connus : soi-même, les pairs et le contexte du mesh, hors révoqués.
    pub fn dns_zone(&self) -> crate::dns::Zone {
        use crate::dns::ZoneEntry;
        let mut v = vec![ZoneEntry {
            node_id: self.node_id,
            name: self.own.name.clone(),
            ip: self.own.mesh_ip,
            ip6: self.ip6_of(self.own.mesh_ip),
            serial: self.own.serial,
        }];
        v.extend(
            self.peers
                .values()
                .filter(|p| p.foreign.is_none())
                .map(|p| ZoneEntry {
                    node_id: p.node_id,
                    name: p.cert.name.clone(),
                    ip: p.cert.mesh_ip,
                    ip6: self.ip6_of(p.cert.mesh_ip),
                    serial: p.cert.serial,
                }),
        );
        v.extend(
            self.ctx_members
                .iter()
                .filter(|m| !self.crl.is_revoked(&m.node_id))
                .map(|m| ZoneEntry {
                    node_id: m.node_id,
                    name: m.name.clone(),
                    ip: m.mesh_ip,
                    ip6: self.ip6_of(m.mesh_ip),
                    serial: m.serial,
                }),
        );
        crate::dns::Zone::build(&self.dns.suffix, v)
    }

    /// DNS à joindre par le tunnel quand la route par défaut passe par la sortie choisie : celui qu'elle annonce (IPv4 : le
    /// moteur ne porte pas IPv6), sinon 1.1.1.1 (comme `DEFAULT_EXIT_DNS` côté Android).
    fn exit_dns(&self) -> Option<Ipv4Addr> {
        if !self.exit_route_on {
            return None;
        }
        let peer = self.exit_active.first().and_then(|id| self.peers.get(id))?;
        match peer.exit.as_ref().and_then(|o| o.dns) {
            Some(std::net::IpAddr::V4(ip)) => Some(ip),
            Some(_) | None => Some(crate::dns::FALLBACK_UPSTREAM),
        }
    }

    /// Résolveurs amont d'un relais et protection du socket. Sortie Internet active avec sa DNS : elle seule, par le tunnel
    /// (socket non protégé : la requête suit la route par défaut vers la sortie). Sinon : DNS du réseau sous-jacent fournis
    /// par l'application, puis 1.1.1.1, socket protégé (hors tunnel).
    fn dns_upstreams(&self) -> (Vec<SocketAddr>, bool) {
        if let Some(ip) = self.exit_dns() {
            return (vec![SocketAddr::new(ip.into(), 53)], false);
        }
        let mut v: Vec<SocketAddr> = self
            .dns
            .upstream
            .iter()
            .map(|ip| SocketAddr::new(*ip, 53))
            .collect();
        v.push(SocketAddr::new(crate::dns::FALLBACK_UPSTREAM.into(), 53));
        v.dedup();
        (v, true)
    }

    /// Routes DNS annoncées par les pairs (hors soi-même), avec l'état de la liaison (Contrats v25).
    fn dns_share_offers(&self, now: Instant) -> Vec<crate::dnsshare::Offer> {
        let mut v = Vec::new();
        for p in self.peers.values().filter(|p| !p.dns_share.is_empty()) {
            let rtt_ms = p.shared.tunn().stats().4;
            for r in &p.dns_share {
                v.push(crate::dnsshare::Offer {
                    node_id: p.node_id,
                    name: p.cert.name.clone(),
                    domain: r.domain.clone(),
                    servers: r.servers.clone(),
                    connected: p.is_connected(now),
                    rtt_ms,
                });
            }
        }
        v
    }

    /// Signale à la plateforme l'ensemble des domaines partagés utilisés (Linux : `resolvectl`, Windows : NRPT, macOS :
    /// `/etc/resolver`) quand il change. Rien si le DNS du mesh ou l'utilisation des DNS partagés est coupé.
    fn refresh_dns_domains(&mut self) {
        let mut domains: Vec<String> = if self.dns.use_shared && self.dns.active_ip().is_some() {
            self.peers
                .values()
                .flat_map(|p| p.dns_share.iter().map(|r| r.domain.clone()))
                .collect()
        } else {
            Vec::new()
        };
        domains.sort();
        domains.dedup();
        if self.sink_dns_domains.is_none() && domains.is_empty() {
            return; // rien n'a jamais été posé : pas d'appel inutile
        }
        if self.sink_dns_domains.as_ref() != Some(&domains) {
            self.sink.set_dns_domains(&domains);
            self.sink_dns_domains = Some(domains);
        }
    }

    /// Paquet UDP vers le résolveur du mesh : répond depuis la zone, ou relaie (hors suffixe, si autorisé : Android, ou
    /// sortie Internet avec DNS, dont la configuration système n'envoie alors tout qu'à ce résolveur).
    pub fn on_dns<I: PacketIo>(&mut self, pkt: &[u8], io: &mut I) {
        let t = self.dns_targets();
        // Requête reçue en IPv4 ou en IPv6 (Contrats v21) : la réponse repart dans la même famille.
        let (server, client, sport, payload): (IpAddr, IpAddr, u16, Vec<u8>) =
            match pkt.first().map(|b| b >> 4) {
                Some(4) => {
                    let Some(ip) = t.v4 else { return };
                    let Some(q) = crate::dns::intercept(pkt, ip) else {
                        return;
                    };
                    (ip.into(), q.src.into(), q.sport, q.payload)
                }
                Some(6) => {
                    let Some(ip) = t.v6 else { return };
                    let Some(q) = crate::dns::intercept6(pkt, ip) else {
                        return;
                    };
                    (ip.into(), q.src.into(), q.sport, q.payload)
                }
                _ => return,
            };
        let relay = self.dns.relay || self.exit_dns().is_some();
        let zone = self.dns_zone();
        // Contrats v25 : un nom hors du mesh sous un domaine partagé par un pair va à ses serveurs, à travers le tunnel,
        // AVANT le relais générique (DNS du réseau ou de la sortie).
        if self.dns.use_shared
            && let Some(q) = crate::dns::parse_query(&payload)
            && q.flags & 0x7800 == 0
            && !zone.covers(&q.name)
        {
            let servers =
                crate::dnsshare::servers_for(&self.dns_share_offers(Instant::now()), &q.name);
            if !servers.is_empty()
                && let Some(back) = self.dns_back.clone()
            {
                let port = self.dns_share_port;
                let ups: Vec<SocketAddr> = servers
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect();
                // Socket NON protégé : les serveurs sont dans une route du mesh (IP mesh ou route annoncée), la requête suit
                // les routes du système vers le tunnel, puis le moteur la chiffre vers le pair qui annonce.
                let Ok(permit) = self.dns_sem.clone().try_acquire_owned() else {
                    tracing::debug!(nom = %q.name, "DNS partagé : limite de concurrence atteinte");
                    return;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(r) = crate::dns::forward(&ups, &payload, false).await {
                        let _ = back.send(reply_packet(server, client, sport, &r));
                    } else {
                        tracing::debug!(nom = %q.name, "DNS partagé : aucun serveur n'a répondu");
                    }
                });
                return;
            }
        }
        match crate::dns::answer(&zone, &payload, relay) {
            crate::dns::Resolution::Reply(r) => io.tun(&reply_packet(server, client, sport, &r)),
            crate::dns::Resolution::Ignore => {}
            crate::dns::Resolution::Forward => {
                let Some(back) = self.dns_back.clone() else {
                    return;
                };
                let Ok(permit) = self.dns_sem.clone().try_acquire_owned() else {
                    tracing::debug!("DNS : limite de concurrence atteinte");
                    return;
                };
                let (ups, protect) = self.dns_upstreams();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(r) = crate::dns::forward(&ups, &payload, protect).await {
                        let _ = back.send(reply_packet(server, client, sport, &r));
                    }
                });
            }
        }
    }

    // ------------------------------------------------------------------ UDP

    pub fn on_udp<I: PacketIo>(
        &mut self,
        src: SocketAddr,
        data: &[u8],
        out: &mut [u8],
        io: &mut I,
    ) {
        if let Some(id) = self.relay_addrs.get(&src).copied()
            && self.relay_rx_logged.insert(id)
        {
            info!(peer = %id.short(), "premier paquet reçu par le relais");
        }
        if mesh_proto::is_control(data) {
            self.on_control(src, data, out, io);
        } else {
            self.on_wireguard(src, data, out, io);
        }
    }

    /// Classe un datagramme WireGuard. Une initiation est d'abord filtrée par mac1 (BLAKE2s, sans DH)
    /// puis par le limiteur de charge (cookie) ; seule une initiation au mac1 valide coûte un DH.
    fn classify(&mut self, src: SocketAddr, data: &[u8]) -> Classified {
        let Ok(pkt) = Tunn::parse_incoming_packet(data) else {
            return Classified::Drop;
        };
        let found = match pkt {
            Packet::HandshakeInit(init) => {
                let mut cb = [0u8; 64];
                match self.wg_rl.verify_packet(Some(src.ip()), data, &mut cb) {
                    Ok(_) => {}
                    Err(TunnResult::WriteToNetwork(c)) => return Classified::Cookie(c.to_vec()),
                    Err(_) => {
                        self.dropped_inits += 1;
                        return Classified::Drop;
                    }
                }
                let Ok(half) = parse_handshake_anon(&self.wg_secret, &self.wg_public, &init) else {
                    return Classified::Drop;
                };
                self.by_wg
                    .get(&half.peer_static_public)
                    .map(|id| (*id, Kind::Init))
            }
            Packet::HandshakeResponse(p) => self
                .by_index
                .get(&(p.receiver_idx >> 8))
                .map(|id| (*id, Kind::Response)),
            Packet::PacketCookieReply(p) => self
                .by_index
                .get(&(p.receiver_idx >> 8))
                .map(|id| (*id, Kind::Cookie)),
            Packet::PacketData(p) => self
                .by_index
                .get(&(p.receiver_idx >> 8))
                .map(|id| (*id, Kind::Data)),
        };
        found.map_or(Classified::Drop, |(id, k)| Classified::Peer(id, k))
    }

    fn on_wireguard<I: PacketIo>(
        &mut self,
        src: SocketAddr,
        data: &[u8],
        out: &mut [u8],
        io: &mut I,
    ) {
        let (id, kind) = match self.classify(src, data) {
            Classified::Peer(id, k) => (id, k),
            Classified::Cookie(c) => {
                io.udp(src, &c);
                return;
            }
            Classified::Drop => {
                debug!(%src, "paquet WG rejeté ou inconnu");
                return;
            }
        };
        let peer_ip6 = self.peers.get(&id).and_then(|p| match &p.foreign {
            Some(f) => f.ip6,
            None => self.ip6_of(p.cert.mesh_ip),
        });
        let v6_exit_ok = self.ip6.is_some()
            && self.exit_active.contains(&id)
            && self
                .peers
                .get(&id)
                .and_then(|p| p.exit.as_ref())
                .is_some_and(|o| o.v6);
        let guard = self.guard;
        let egress_hook = self.egress_hook();
        let egress_policy = self.egress_policy.clone();
        let peer_site_id = self
            .peers
            .get(&id)
            .and_then(|p| self.site_id_for_node(&p.cert.name, p.node_id));
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let ip = src.ip();
        let mut authed = false;
        let mut handshake_done = false;
        for i in 0..64 {
            let first = i == 0;
            let dg: &[u8] = if first { data } else { &[] };
            match peer.shared.tunn().decapsulate(Some(ip), dg, out) {
                TunnResult::Done => {
                    if first && kind == Kind::Data {
                        authed = true; // keepalive
                    }
                    break;
                }
                TunnResult::Err(e) => {
                    debug!(%src, ?e, "decapsulate");
                    break;
                }
                TunnResult::WriteToNetwork(d) => {
                    if first && !is_cookie_reply(d) {
                        authed = true;
                        // Init reçu (réponse émise) ou réponse reçue (keepalive émis) : handshake abouti.
                        handshake_done = matches!(kind, Kind::Init | Kind::Response);
                    }
                    io.udp(src, d);
                }
                TunnResult::WriteToTunnelV4(pkt, sip) => {
                    authed = true;
                    if !ip_allowed(&peer.allowed, sip) {
                        debug!(peer = %id.short(), %sip, "source usurpée, paquet rejeté");
                    } else if peer
                        .ingress
                        .as_ref()
                        .is_some_and(|f| f.denies_with_flows(pkt, peer.shared.outbound_flows()))
                    {
                        debug!(peer = %id.short(), %sip, "micro-segmentation Ingress / quarantaine : paquet abandonné");
                    } else if peer.foreign.as_ref().is_some_and(|f| f.policy.denies(pkt)) {
                        debug!(peer = %id.short(), %sip, "pair étranger : destination non exportée par l'accord, paquet abandonné");
                    } else if guard.is_some_and(|g| g.denies(peer.svc_ok, pkt)) {
                        debug!(peer = %id.short(), %sip, "service protégé (SSH, écran) : pair non autorisé, paquet abandonné");
                    } else if egress_hook
                        .as_ref()
                        .is_some_and(|h| h.denies(&id.to_string(), pkt))
                    {
                        debug!(peer = %id.short(), %sip, "ceinture egress : paquet IPv4 bloqué");
                    } else if egress_policy.as_ref().is_some_and(|ep| {
                        !ep.site_gateways.is_empty()
                            && !crate::routing::allow_intersite_ipv4_or_ipv6_packet(
                                ep,
                                peer_site_id.as_deref(),
                                pkt,
                            )
                    }) {
                        debug!(peer = %id.short(), %sip, "ACL inter-sites : paquet IPv4 bloqué");
                    } else {
                        peer.shared.count_rx_pkt();
                        io.tun(pkt);
                    }
                    break;
                }
                TunnResult::WriteToTunnelV6(pkt, sip) => {
                    authed = true;
                    // Anti-usurpation IPv6 (Contrats v21/v36) : l'IPv6 déduite du certificat du pair, ou une source publique
                    // renvoyée par une sortie IPv6 active ; IPv6 coupé : paquet ignoré.
                    let src_ok =
                        peer_ip6 == Some(sip) || (v6_exit_ok && crate::fedlink::is_public_v6(sip));
                    if !src_ok {
                        debug!(peer = %id.short(), %sip, "source IPv6 usurpée, paquet rejeté");
                    } else if peer
                        .ingress
                        .as_ref()
                        .is_some_and(|f| f.denies_with_flows(pkt, peer.shared.outbound_flows()))
                    {
                        debug!(peer = %id.short(), %sip, "micro-segmentation Ingress / quarantaine IPv6 : paquet abandonné");
                    } else if peer.foreign.as_ref().is_some_and(|f| f.policy.denies(pkt)) {
                        debug!(peer = %id.short(), %sip, "pair étranger : destination non exportée par l'accord, paquet abandonné");
                    } else if guard.is_some_and(|g| g.denies(peer.svc_ok, pkt)) {
                        debug!(peer = %id.short(), %sip, "service protégé (SSH, écran) : pair non autorisé, paquet abandonné");
                    } else if egress_hook
                        .as_ref()
                        .is_some_and(|h| h.denies(&id.to_string(), pkt))
                    {
                        debug!(peer = %id.short(), %sip, "ceinture egress : paquet IPv6 bloqué");
                    } else if egress_policy.as_ref().is_some_and(|ep| {
                        !ep.site_gateways.is_empty()
                            && !crate::routing::allow_intersite_ipv4_or_ipv6_packet(
                                ep,
                                peer_site_id.as_deref(),
                                pkt,
                            )
                    }) {
                        debug!(peer = %id.short(), %sip, "ACL inter-sites : paquet IPv6 bloqué");
                    } else {
                        peer.shared.count_rx_pkt();
                        io.tun(pkt);
                    }
                    break;
                }
            }
        }
        if authed {
            let now = Instant::now();
            if handshake_done {
                peer.shared.touch_handshake(now);
            }
            if peer.shared.rx_authed(src, now) {
                info!(peer = %id.short(), endpoint = %src, "endpoint du pair mis à jour");
            }
            peer.add_candidate(src);
        }
    }

    // -------------------------------------------------------------- contrôle

    /// Limite : 5 demandes par fenêtre de 10 s et par endpoint source (distingue chaque client derrière le relais `127.0.0.1:<port>`).
    fn join_allowed(&mut self, src: SocketAddr) -> bool {
        const MAX_JOIN_LIMITS: usize = 1024;
        let now = Instant::now();
        if self.join_limits.len() >= MAX_JOIN_LIMITS {
            self.join_limits
                .retain(|_, (t, _)| now.duration_since(*t).as_secs() < 10);
            if self.join_limits.len() >= MAX_JOIN_LIMITS && !self.join_limits.contains_key(&src) {
                return false;
            }
        }
        let e = self.join_limits.entry(src).or_insert((now, 0));
        if now.duration_since(e.0).as_secs() >= 10 {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= 5
    }

    fn on_join_request<I: PacketIo>(&mut self, src: SocketAddr, data: &[u8], io: &mut I) {
        let Some(adm) = self.admission.clone() else {
            return;
        };
        if !self.join_allowed(src) {
            debug!(%src, "JoinRequest : limite de débit");
            return;
        }
        let now = mesh_core::now_millis();
        let (body, join) = match mesh_proto::open_join_request(data, now) {
            Ok(v) => v,
            Err(e) => {
                debug!(%src, error = %e, "JoinRequest rejeté");
                return;
            }
        };
        let result = match adm.admit_online(&body, &join) {
            Ok(bundle) => {
                info!(node = %body.node_id.short(), name = %body.name, "adhésion en ligne acceptée");
                // Contrats v10 : une admission qui remplace d'anciennes identités a fait monter la liste de révocation.
                if let Some(crl) = adm.current_revocations()
                    && crl
                        .decode_unverified()
                        .is_ok_and(|l| l.version > self.crl.version)
                {
                    self.apply_crl(crl, None, io);
                }
                mesh_proto::JoinResult {
                    bundle: Some(bundle),
                    error: None,
                }
            }
            Err(e) => {
                info!(node = %body.node_id.short(), error = %e, "adhésion en ligne refusée");
                mesh_proto::JoinResult {
                    bundle: None,
                    error: Some(e),
                }
            }
        };
        match mesh_proto::encode_join_response(&self.signer, self.node_id, now, &result) {
            Ok(pkt) => io.udp(src, &pkt),
            Err(e) => debug!(error = %e, "JoinResponse"),
        }
    }

    fn on_control<I: PacketIo>(
        &mut self,
        src: SocketAddr,
        data: &[u8],
        out: &mut [u8],
        io: &mut I,
    ) {
        match mesh_proto::peek_kind(data) {
            Some(mesh_proto::Kind::Hello) => {}
            Some(mesh_proto::Kind::JoinRequest) => {
                self.on_join_request(src, data, io);
                return;
            }
            Some(mesh_proto::Kind::Revocations) => {
                match mesh_proto::open_revocations(data, &self.mesh, mesh_core::now_millis()) {
                    Ok((_, signed)) => self.apply_crl(signed, Some(src), io),
                    // Pas une liste de ce mesh : peut-être celle d'un mesh voisin (Contrats v33), vérifiée avec la clé de l'accord.
                    Err(e) => match mesh_proto::open_revocations_any(data, mesh_core::now_millis())
                    {
                        Ok(signed) if !self.fed_links.is_empty() => {
                            self.apply_foreign_crl(signed, src, io)
                        }
                        _ => debug!(%src, error = %e, "Revocations rejeté"),
                    },
                }
                return;
            }
            Some(mesh_proto::Kind::RenewRequest) => {
                self.on_renew_request(src, data, io);
                return;
            }
            Some(mesh_proto::Kind::RenewResponse) => {
                self.on_renew_response(data);
                return;
            }
            Some(mesh_proto::Kind::RelayFrame) => {
                self.on_relay_frame(src, data, io);
                return;
            }
            Some(mesh_proto::Kind::ContextChunk) => {
                let peers = &self.peers;
                if let Ok(c) =
                    mesh_proto::open_context_chunk_from(data, mesh_core::now_millis(), |id| {
                        peers
                            .get(id)
                            .filter(|p| p.foreign.is_none())
                            .map(|p| p.cert.identity_key)
                    })
                    && let Some(signed) = self.ctx_asm.push(c)
                {
                    self.adopt_context(signed, Some(src), true, io);
                }
                return;
            }
            Some(mesh_proto::Kind::PqKex) => {
                self.on_pq_kex(src, data, out, io);
                return;
            }
            Some(mesh_proto::Kind::RemoteControlRequest) => {
                self.on_remote_control_request(data);
                return;
            }
            Some(mesh_proto::Kind::RemoteControlDecision) => {
                self.on_remote_control_decision(data);
                return;
            }
            Some(mesh_proto::Kind::ChatChunk) => {
                self.on_chat_chunk(data);
                return;
            }
            _ => return,
        }
        let links = &self.fed_links;
        let foreign_key = |id: &mesh_core::MeshId| {
            links
                .iter()
                .find(|l| &l.peer.mesh_id == id)
                .map(|l| l.peer.authority_key)
        };
        let v = match mesh_proto::open_with(data, &self.mesh, mesh_core::now_millis(), foreign_key)
        {
            Ok(v) => v,
            Err(e) => {
                if self.relay_addrs.contains_key(&src) {
                    warn!(%src, error = %e, "contrôle reçu par le relais rejeté (horloge de l'appareil décalée ?)");
                } else {
                    debug!(%src, error = %e, "contrôle rejeté");
                }
                return;
            }
        };
        if v.sender == self.node_id {
            return;
        }
        if !self.replay.accept(v.sender, v.timestamp_ms) {
            debug!(%src, sender = %v.sender.short(), "contrôle rejoué");
            return;
        }
        if v.cert.mesh_id != self.mesh.mesh_id {
            self.handle_foreign_hello(src, v, out, io);
            return;
        }
        self.handle_hello(src, v, out, io);
    }

    // ----------------------------------------------------------- révocation

    fn remove_peer(&mut self, id: &NodeId) -> bool {
        self.replay.remove(id);
        self.chat_asm.remove(id);
        match self.peers.remove(id) {
            Some(p) => {
                self.by_index.remove(&p.index);
                self.by_wg.remove(&p.cert.wg_key.0);
                true
            }
            None => false,
        }
    }

    /// Envoie notre contexte signé, fragmenté, à un pair plus ancien (au plus une fois par 20 s pour une MÊME version).
    fn send_context<I: PacketIo>(&mut self, dst: SocketAddr, to: NodeId, io: &mut I) {
        let Some(ctx) = self.ctx_signed.clone() else {
            return;
        };
        let cur_ver = self.ctx_version;
        let now = Instant::now();
        if self.ctx_sent.len() > 1024 {
            self.ctx_sent
                .retain(|_, (_, t)| now.duration_since(*t).as_secs() < 20);
        }
        if self
            .ctx_sent
            .get(&to)
            .is_some_and(|(v, t)| *v >= cur_ver && now.duration_since(*t).as_secs() < 20)
        {
            return;
        }
        self.ctx_sent.insert(to, (cur_ver, now));
        for c in mesh_proto::split_context(&ctx, cur_ver) {
            let ts = self.next_ts();
            match mesh_proto::encode_context_chunk(&self.identity, self.node_id, ts, &c) {
                Ok(pkt) => io.udp(dst, &pkt),
                Err(e) => debug!(error = %e, "encode fragment de contexte"),
            }
        }
    }

    /// Pousse immédiatement le nouveau `MeshContext` signé à tous les pairs du mesh local (UDP direct + relais WSS, `< 1 s`).
    fn push_context_to_peers<I: PacketIo>(&mut self, io: &mut I) {
        let Some(ctx) = self.ctx_signed.clone() else {
            return;
        };
        let cur_ver = self.ctx_version;
        let chunks = mesh_proto::split_context(&ctx, cur_ver);
        if chunks.is_empty() {
            return;
        }
        let mut encoded = Vec::with_capacity(chunks.len());
        for c in &chunks {
            let ts = self.next_ts();
            if let Ok(pkt) = mesh_proto::encode_context_chunk(&self.identity, self.node_id, ts, c) {
                encoded.push(pkt);
            }
        }
        let peer_ids: Vec<NodeId> = self
            .peers
            .values()
            .filter(|p| p.foreign.is_none())
            .map(|p| p.node_id)
            .collect();
        for peer_id in peer_ids {
            for pkt in &encoded {
                self.send_control_to_peer(peer_id, pkt, io);
            }
        }
    }

    /// Adopte et diffuse immédiatement un contexte signé fourni par le démon local (`Quarantine`, `PolicySet`, etc.).
    pub fn set_context<I: PacketIo>(&mut self, signed: mesh_core::SignedContext, io: &mut I) {
        let prev = self.ctx_version;
        self.adopt_context(signed, None, false, io);
        if self.ctx_version > prev {
            self.push_context_to_peers(io);
        }
    }

    /// Adopte un contexte signé plus récent que le nôtre : signature d'autorité, mesh et monotonie vérifiés ;
    /// persisté (`persist`), puis la liste de révocation embarquée est appliquée.
    fn adopt_context<I: PacketIo>(
        &mut self,
        signed: mesh_core::SignedContext,
        from: Option<SocketAddr>,
        persist: bool,
        io: &mut I,
    ) {
        let ctx = match mesh_crypto::verify_context(&self.mesh, &signed) {
            Ok(c) => c,
            Err(e) => {
                debug!(error = %e, "contexte du mesh rejeté");
                return;
            }
        };
        if ctx.version <= self.ctx_version {
            return;
        }
        if persist
            && let Some(p) = &self.persist
            && let Err(e) = p.save_context(&signed)
        {
            warn!(error = %e, "écriture de context.toml");
        }
        info!(
            version = ctx.version,
            members = ctx.members.len(),
            "contexte du mesh mis à jour"
        );
        self.ctx_version = ctx.version;
        self.ctx_members = ctx.project_for(&self.own).members;
        self.ctx_federation = ctx.federation;
        self.apply_network_policy(ctx.policy.as_ref());
        self.ctx_signed = Some(signed);
        if let Some(crl) = ctx.crl {
            self.apply_crl(crl, from, io);
        }
        self.fed_refresh();
        self.refresh_routes();
    }

    fn send_crl<I: PacketIo>(&mut self, dst: SocketAddr, to: NodeId, io: &mut I) {
        let Some(crl) = self.crl_signed.clone() else {
            return;
        };
        let now = Instant::now();
        if self.crl_sent.len() > 1024 {
            self.crl_sent
                .retain(|_, t| now.duration_since(*t).as_secs() < 3);
        }
        if self
            .crl_sent
            .get(&to)
            .is_some_and(|t| now.duration_since(*t).as_secs() < 3)
        {
            return;
        }
        self.crl_sent.insert(to, now);
        let ts = self.next_ts();
        match mesh_proto::encode_revocations(&self.identity, self.node_id, ts, &crl) {
            Ok(pkt) => io.udp(dst, &pkt),
            Err(e) => debug!(error = %e, "encode revocations"),
        }
    }

    /// Applique une liste de révocation signée si elle est valide ET strictement plus récente :
    /// persiste, relaie aux pairs, puis applique (pairs révoqués retirés, ou arrêt si c'est nous).
    pub fn apply_crl<I: PacketIo>(
        &mut self,
        signed: SignedRevocationList,
        from: Option<SocketAddr>,
        io: &mut I,
    ) {
        let list = match mesh_crypto::verify_revocations(
            &self.mesh.authority_key,
            &self.mesh.mesh_id,
            &signed,
        ) {
            Ok(l) => l,
            Err(e) => {
                debug!(error = %e, "liste de révocation rejetée");
                return;
            }
        };
        if list.version <= self.crl.version {
            return;
        }
        if let Some(p) = &self.persist
            && let Err(e) = p.save_revocations(&signed)
        {
            tracing::warn!(error = %e, "écriture de revocations.toml");
        }
        info!(
            version = list.version,
            entries = list.entries.len(),
            "liste de révocation mise à jour"
        );
        self.crl = list;
        self.crl_signed = Some(signed.clone());
        // Diffusion d'abord (le révoqué doit apprendre sa révocation), puis application.
        let ts = self.next_ts();
        if let Ok(pkt) = mesh_proto::encode_revocations(&self.identity, self.node_id, ts, &signed) {
            let targets: Vec<SocketAddr> = self
                .peers
                .values()
                .filter_map(|p| p.endpoint())
                .filter(|e| Some(*e) != from)
                .collect();
            for t in targets {
                io.udp(t, &pkt);
            }
        }
        if let Some(e) = self.crl.get(&self.node_id) {
            tracing::error!(reason = %e.reason, "ce nœud est révoqué");
            self.self_revoked = Some(e.reason.clone());
        }
        let revoked: Vec<NodeId> = self
            .peers
            .keys()
            .filter(|id| self.crl.is_revoked(id))
            .copied()
            .collect();
        if !revoked.is_empty() {
            for id in revoked {
                if self.remove_peer(&id) {
                    info!(peer = %id.short(), "pair révoqué retiré");
                }
            }
            self.refresh_routes();
        }
    }

    // ----------------------------------------------------------- renouvellement

    fn needs_renewal(&self, now_s: u64) -> bool {
        if self.renew_now && self.identity.public() != self.mesh.authority_key {
            return true;
        }
        let Some(exp) = self.own.expires_at else {
            return false;
        };
        if self.identity.public() == self.mesh.authority_key {
            return false;
        }
        let life = exp.saturating_sub(self.own.issued_at).max(1);
        exp.saturating_sub(now_s).saturating_mul(3) < life
    }

    fn maybe_renew<I: PacketIo>(&mut self, io: &mut I) {
        let now = Instant::now();
        if now < self.renew_next || !self.needs_renewal(mesh_core::now_secs()) {
            return;
        }
        self.renew_next = now + std::time::Duration::from_secs(self.renew_backoff);
        self.renew_backoff = (self.renew_backoff * 2).min(RENEW_BACKOFF_MAX);
        let mut targets: Vec<SocketAddr> = Vec::new();
        for p in self
            .peers
            .values()
            .filter(|p| p.foreign.is_none() && self.is_authority_cert(&p.cert))
        {
            targets.extend(p.endpoint());
            targets.extend(p.candidates.iter().copied());
        }
        targets.extend(self.seed_addrs.iter().copied());
        targets.retain(|a| !self.local_eps.contains(a));
        // Pair joint par le relais et jamais handshaké (ex. autorité du bundle) : initiation WG par le relais, toutes les 5 s.
        if self.relay_up {
            let mut buf = vec![0u8; 256];
            for p in self.peers.values_mut().filter(|p| p.foreign.is_none()) {
                let on_relay = p.shared.relay_ep().is_some() && p.endpoint() == p.shared.relay_ep();
                if on_relay
                    && p.shared.last_handshake().is_none()
                    && !p.is_connected(now)
                    && p.last_upgrade
                        .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(5))
                {
                    p.last_upgrade = Some(now);
                    let init = p.shared.tunn().format_handshake_initiation(&mut buf, false);
                    if let (TunnResult::WriteToNetwork(d), Some(ep)) = (init, p.endpoint()) {
                        debug!(peer = %p.node_id.short(), "initiation WG par le relais");
                        io.udp(ep, d);
                    }
                }
            }
        }
        targets.dedup();
        if targets.is_empty() {
            return;
        }
        let ts = self.next_ts();
        match mesh_proto::encode_renew_request(&self.identity, self.node_id, ts, &self.own_cert) {
            Ok(pkt) => {
                // Une seule adresse par essai (à tour de rôle ; l'essai suivant suit le recul exponentiel) : chaque
                // réplique d'autorité qui répond émet un certificat, et viser toutes les adresses en produisait 4 à la fois.
                let t = targets[self.renew_rr % targets.len()];
                self.renew_rr = self.renew_rr.wrapping_add(1);
                info!(%t, "demande de renouvellement du certificat");
                io.udp(t, &pkt);
            }
            Err(e) => debug!(error = %e, "encode renew"),
        }
    }

    fn on_renew_request<I: PacketIo>(&mut self, src: SocketAddr, data: &[u8], io: &mut I) {
        let Some(adm) = self.admission.clone() else {
            return;
        };
        if !self.join_allowed(src) {
            debug!(%src, "RenewRequest : limite de débit");
            return;
        }
        let now = mesh_core::now_millis();
        let cert = match mesh_proto::open_renew_request(data, &self.mesh, now) {
            Ok(c) => c,
            Err(e) => {
                debug!(%src, error = %e, "RenewRequest rejeté");
                return;
            }
        };
        let result = if self.crl.is_revoked(&cert.node_id) {
            Err("nœud révoqué".to_string())
        } else {
            adm.renew(&cert)
        };
        let result = match result {
            Ok(c) => {
                info!(node = %cert.node_id.short(), name = %cert.name, "certificat renouvelé");
                mesh_proto::RenewResult {
                    cert: Some(c),
                    error: None,
                }
            }
            Err(e) => {
                info!(node = %cert.node_id.short(), error = %e, "renouvellement refusé");
                mesh_proto::RenewResult {
                    cert: None,
                    error: Some(e),
                }
            }
        };
        match mesh_proto::encode_renew_response(&self.signer, self.node_id, now, &result) {
            Ok(pkt) => io.udp(src, &pkt),
            Err(e) => debug!(error = %e, "RenewResponse"),
        }
    }

    fn on_renew_response(&mut self, data: &[u8]) {
        let r = match mesh_proto::open_renew_response(
            data,
            &self.mesh.authority_key,
            mesh_core::now_millis(),
        ) {
            Ok(r) => r,
            Err(e) => {
                debug!(error = %e, "RenewResponse rejeté");
                return;
            }
        };
        let Some(signed) = r.cert else {
            tracing::warn!(
                error = r.error.as_deref().unwrap_or("?"),
                "renouvellement refusé par l'autorité"
            );
            return;
        };
        let m = match mesh_crypto::verify_cert(
            &self.mesh.authority_key,
            &self.mesh.mesh_id,
            &signed,
            mesh_core::now_secs(),
        ) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "certificat renouvelé invalide");
                return;
            }
        };
        if m.node_id != self.node_id
            || m.identity_key != self.identity.public()
            || m.wg_key != self.own.wg_key
            || m.mesh_ip != self.own.mesh_ip
            || m.serial <= self.own.serial
        {
            debug!("certificat renouvelé incohérent ou ancien : ignoré");
            return;
        }
        if let Some(p) = &self.persist
            && let Err(e) = p.save_cert(&signed)
        {
            tracing::warn!(error = %e, "écriture de cert.toml");
        }
        self.install_cert(signed, m);
    }

    fn install_cert(&mut self, signed: SignedCert, m: MemberCert) {
        info!(serial = m.serial, expires_at = ?m.expires_at, "nouveau certificat en service");
        self.own_cert = signed;
        self.own = m;
        self.renew_now = false;
        self.renew_backoff = RENEW_BACKOFF_MIN;
        self.renew_next = Instant::now();
        if !self.fed_links.is_empty() {
            self.fed_refresh(); // rôles et routes de ce nœud : ce qu'il exporte aux voisins peut changer
        }
    }

    /// Recharge le certificat propre déjà écrit sur disque (auto-attribution d'un rôle par l'autorité locale) :
    /// mêmes contrôles qu'un renouvellement, sans redémarrage du moteur. Rend `false` si le certificat est refusé.
    pub fn reload_cert(&mut self, signed: SignedCert) -> bool {
        let Ok(m) = mesh_crypto::verify_cert(
            &self.mesh.authority_key,
            &self.mesh.mesh_id,
            &signed,
            mesh_core::now_secs(),
        ) else {
            return false;
        };
        if m.node_id != self.node_id
            || m.identity_key != self.identity.public()
            || m.wg_key != self.own.wg_key
            || m.mesh_ip != self.own.mesh_ip
            || m.serial <= self.own.serial
        {
            return false;
        }
        self.install_cert(signed, m);
        true
    }

    fn note_observed(&mut self, a: SocketAddr) {
        if !self.is_underlay_endpoint(&a) || self.observed.contains(&a) {
            return;
        }
        self.observed.insert(0, a);
        self.observed.truncate(4);
    }

    /// Écarte toute adresse appartenant au tunnel overlay du mesh (IPv4 du mesh ou préfixe IPv6 ULA).
    fn filter_underlay_eps(
        eps: Vec<SocketAddr>,
        space: &Ipv4Net,
        ip6: Option<ipnet::Ipv6Net>,
    ) -> Vec<SocketAddr> {
        eps.into_iter()
            .filter(|a| match a.ip() {
                IpAddr::V4(v4) => !space.contains(&v4),
                IpAddr::V6(v6) => !ip6.is_some_and(|p| p.contains(&v6)),
            })
            .collect()
    }

    /// Vrai si `a` est un endpoint UDP sous-jacent valide hors du tunnel overlay du mesh.
    fn is_underlay_endpoint(&self, a: &SocketAddr) -> bool {
        valid_endpoint(a)
            && match a.ip() {
                IpAddr::V4(v4) => !self.mesh.address_space.contains(&v4),
                IpAddr::V6(v6) => !self.ip6.is_some_and(|p| p.contains(&v6)),
            }
    }

    fn new_tunn(&self, wg_key: &[u8; 32], psk: Option<[u8; 32]>, index: u32) -> Tunn {
        Tunn::new(
            self.wg_secret.clone(),
            PublicKey::from(*wg_key),
            psk,
            self.keepalive,
            index,
            Some(self.wg_rl.clone()),
        )
    }

    /// Détecte un redémarrage à chaud du moteur d'un pair via son `boot_id` (`v0.16.3`).
    /// Quand le pair a redémarré (nouveau `boot_id` non nul différent du précédent), sa session WireGuard et sa PSK
    /// ML-KEM-768 en RAM ont été effacées : on recrée notre `Tunn` sans PSK et on réarme l'état PQ pour renégocier en 1 RTT.
    fn note_peer_boot_id(&mut self, peer_id: NodeId, boot_id: u64) -> bool {
        if boot_id == 0 {
            return false;
        }
        let needs_reset = {
            let Some(p) = self.peers.get_mut(&peer_id) else {
                return false;
            };
            let prev = p.peer_boot_id;
            p.peer_boot_id = boot_id;
            prev != 0 && prev != boot_id
        };
        if !needs_reset {
            return false;
        }
        let Some(wg_key) = self.peers.get(&peer_id).map(|p| p.cert.wg_key.0) else {
            return false;
        };
        let index = self.alloc_index();
        let tunn = self.new_tunn(&wg_key, None, index);
        if let Some(p) = self.peers.get_mut(&peer_id) {
            info!(
                peer = %peer_id.short(),
                name = %p.cert.name,
                boot_id,
                "redémarrage du moteur pair détecté : réinitialisation WG + renégociation PSK ML-KEM-768"
            );
            self.by_index.remove(&p.index);
            self.by_index.insert(index, peer_id);
            p.index = index;
            let ep = p.shared.endpoint();
            let rep = p.shared.relay_ep();
            let flows = p.shared.outbound_flows_arc();
            p.shared = Arc::new(Shared::with_flows(tunn, flows));
            p.shared.set_endpoint(ep);
            p.shared.set_relay_ep(rep);
            p.pq_active = false;
            p.pq_psk = None;
            p.pq_pending = None;
            p.pq_last_sent = None;
            p.pq_established_at = None;
            p.pq_asm = mesh_proto::PqKexAssembler::default();
            if self.node_id.0 > peer_id.0 {
                // Rôle répondeur : l'initiateur redémarré repart à `epoch = 1`.
                p.pq_epoch = 0;
            }
        }
        self.refresh_routes();
        true
    }

    /// Lance (ou relance / fait tourner) l'échange ML-KEM-768 côté initiateur (`self.node_id < peer_id`) si le pair le supporte.
    fn maybe_send_pq_init<I: PacketIo>(
        &mut self,
        peer_id: NodeId,
        dst: SocketAddr,
        now: Instant,
        io: &mut I,
    ) {
        /// Période de rotation de la PSK ML-KEM-768 (Post-Quantum Forward Secrecy continue).
        const PQ_ROTATE_AFTER: Duration = Duration::from_secs(3600);
        if self.node_id.0 >= peer_id.0 {
            return;
        }
        let Some(p) = self.peers.get_mut(&peer_id) else {
            return;
        };
        let rotate_due = p.pq_active
            && p.pq_established_at
                .is_some_and(|t| now.saturating_duration_since(t) >= PQ_ROTATE_AFTER);
        if !p.pq_supported || (p.pq_active && !rotate_due) {
            return;
        }
        if p.pq_last_sent
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(2))
        {
            return;
        }
        let (epoch, ek_bytes) = if let Some((ep, ref kp, _)) = p.pq_pending {
            (ep, kp.encaps_key_bytes())
        } else {
            let Ok(kp) = mesh_crypto::pq::PqKeyPair::generate() else {
                warn!(peer = %peer_id.short(), "ML-KEM-768 : échec de génération de clé éphémère");
                return;
            };
            let ep = p.pq_epoch.saturating_add(1).max(1);
            let ek = kp.encaps_key_bytes();
            p.pq_pending = Some((ep, kp, now));
            (ep, ek)
        };
        p.pq_last_sent = Some(now);
        let ts = self.next_ts();
        if let Ok(chunks) = mesh_proto::encode_pq_kex_chunks(
            &self.identity,
            self.node_id,
            peer_id,
            ts,
            epoch,
            true,
            &ek_bytes,
        ) {
            for pkt in chunks {
                io.udp(dst, &pkt);
            }
        }
    }

    /// Applique la clé pré-partagée post-quantique ML-KEM-768 au tunnel WireGuard du pair (recréation atomique du `Tunn`).
    fn apply_pq_psk<I: PacketIo>(
        &mut self,
        peer_id: NodeId,
        epoch: u64,
        psk: zeroize::Zeroizing<[u8; 32]>,
        initiate_wg: bool,
        out: &mut [u8],
        io: &mut I,
    ) {
        let Some(wg_key) = self.peers.get(&peer_id).map(|p| p.cert.wg_key.0) else {
            return;
        };
        let index = self.alloc_index();
        let tunn = self.new_tunn(&wg_key, Some(*psk), index);
        let mut init_ep = None;
        if let Some(p) = self.peers.get_mut(&peer_id) {
            self.by_index.remove(&p.index);
            self.by_index.insert(index, peer_id);
            p.index = index;
            let ep = p.shared.endpoint();
            let rep = p.shared.relay_ep();
            let flows = p.shared.outbound_flows_arc();
            p.shared = Arc::new(Shared::with_flows(tunn, flows));
            p.shared.set_endpoint(ep);
            p.shared.set_relay_ep(rep);
            p.pq_psk = Some(psk);
            p.pq_epoch = epoch;
            p.pq_active = true;
            p.pq_established_at = Some(Instant::now());
            p.pq_pending = None;
            init_ep = p.endpoint();
            info!(peer = %peer_id.short(), name = %p.cert.name, epoch, "PSK post-quantique ML-KEM-768 active");
        }
        self.refresh_routes();
        if initiate_wg
            && let Some(ep) = init_ep
            && let Some(p) = self.peers.get(&peer_id)
        {
            let now = Instant::now();
            if let TunnResult::WriteToNetwork(d) =
                p.shared.tunn().format_handshake_initiation(out, false)
            {
                p.note_tx(ep, d, now);
                io.udp(ep, d);
            }
        }
    }

    /// Traite un fragment d'échange ML-KEM-768 authentifié (`Kind::PqKex`).
    fn on_pq_kex<I: PacketIo>(&mut self, src: SocketAddr, data: &[u8], out: &mut [u8], io: &mut I) {
        let peers = &self.peers;
        let Ok((sender, chunk)) =
            mesh_proto::open_pq_kex_chunk(data, mesh_core::now_millis(), |id| {
                peers.get(id).map(|p| p.cert.identity_key)
            })
        else {
            debug!(%src, "PqKex rejeté");
            return;
        };
        if chunk.recipient != self.node_id {
            return;
        }
        let completed = {
            let Some(p) = self.peers.get_mut(&sender) else {
                return;
            };
            p.pq_asm.push(chunk)
        };
        let Some((epoch, is_init, payload)) = completed else {
            return;
        };
        let Some(peer_wg) = self.peers.get(&sender).map(|p| p.cert.wg_key) else {
            return;
        };
        let own_wg = self.own.wg_key;
        let ctx_mesh = self
            .peers
            .get(&sender)
            .and_then(|p| p.foreign.as_ref())
            .map(|f| {
                // Pour une fédération, ordre canonique entre les deux MeshId afin que les deux côtés dérivent la même PSK.
                if self.mesh.mesh_id.0 <= f.mesh_id.0 {
                    self.mesh.mesh_id
                } else {
                    f.mesh_id
                }
            })
            .unwrap_or(self.mesh.mesh_id);

        if is_init {
            // Rôle répondeur : seul le pair de plus grand NodeId répond à un Init.
            if self.node_id.0 <= sender.0 {
                return;
            }
            if self
                .peers
                .get(&sender)
                .is_some_and(|p| p.pq_active && epoch <= p.pq_epoch)
            {
                return;
            }
            let Ok((ct, ss)) = mesh_crypto::pq::encapsulate(&payload) else {
                debug!(peer = %sender.short(), "ML-KEM-768 : encapsulation refusée");
                return;
            };
            let psk = mesh_crypto::pq::derive_wg_psk(
                &ss,
                &ctx_mesh,
                &self.node_id,
                &own_wg,
                &sender,
                &peer_wg,
                epoch,
            );
            self.apply_pq_psk(sender, epoch, psk, false, out, io);
            let ts = self.next_ts();
            if let Ok(chunks) = mesh_proto::encode_pq_kex_chunks(
                &self.identity,
                self.node_id,
                sender,
                ts,
                epoch,
                false,
                &ct,
            ) {
                for pkt in chunks {
                    io.udp(src, &pkt);
                }
            }
        } else {
            // Rôle initiateur : décapsule la réponse correspondant à notre échange en attente.
            let kp = {
                let Some(p) = self.peers.get_mut(&sender) else {
                    return;
                };
                match p.pq_pending.take() {
                    Some((ep, kp, _)) if ep == epoch => kp,
                    other => {
                        p.pq_pending = other;
                        return;
                    }
                }
            };
            let Ok(ss) = kp.decapsulate(&payload) else {
                debug!(peer = %sender.short(), "ML-KEM-768 : décapsulation refusée");
                return;
            };
            let psk = mesh_crypto::pq::derive_wg_psk(
                &ss,
                &ctx_mesh,
                &self.node_id,
                &own_wg,
                &sender,
                &peer_wg,
                epoch,
            );
            self.apply_pq_psk(sender, epoch, psk, true, out, io);
        }
    }

    fn handle_hello<I: PacketIo>(
        &mut self,
        src: SocketAddr,
        v: VerifiedHello,
        out: &mut [u8],
        io: &mut I,
    ) {
        let now = Instant::now();
        let VerifiedHello {
            sender,
            cert,
            hello,
            ..
        } = v;
        // Le pair a une liste plus ancienne : on lui envoie la nôtre (même s'il est révoqué :
        // c'est ainsi qu'il apprend sa révocation).
        if hello.crl_version < self.crl.version {
            self.send_crl(src, sender, io);
        }
        // Contexte du mesh plus ancien chez le pair (qui sait en recevoir : le champ est absent chez les 0.4.x).
        if hello.ctx_version.is_some_and(|v| v < self.ctx_version) && !self.crl.is_revoked(&sender)
        {
            self.send_context(src, sender, io);
        }
        if self.crl.is_revoked(&sender) {
            debug!(peer = %sender.short(), "Hello d'un pair révoqué rejeté");
            if self.remove_peer(&sender) {
                self.refresh_routes();
            }
            return;
        }
        let from_authority = self.is_authority_cert(&cert);
        self.learn_relay_url(from_authority, hello.relay_url.as_deref());
        if !self.authority_known && from_authority && cert.node_id != self.node_id {
            self.authority_known = true;
            if let Some(p) = &self.persist
                && let Err(e) = p.save_authority_cert(&hello.cert)
            {
                warn!(error = %e, "certificat de l'autorité : écriture impossible");
            }
        }
        if !self.mesh.address_space.contains(&cert.mesh_ip) || cert.mesh_ip == self.own.mesh_ip {
            debug!(peer = %sender.short(), "mesh_ip invalide");
            return;
        }
        let via_relay = self.is_relay_addr(&src);
        if let Some(a) = hello.observed_addr
            && !via_relay
        {
            self.note_observed(a);
            self.nat_obs.note(sender, a, now);
        }
        self.punch.remove(&src);

        let existing = self
            .peers
            .get(&sender)
            .map(|p| (p.cert.serial, p.cert.wg_key));
        let action = decide_upsert(existing, &cert);
        if action != UpsertAction::Ignore {
            let conflict = self.by_wg.get(&cert.wg_key.0).is_some_and(|o| *o != sender)
                || self
                    .peers
                    .values()
                    .any(|p| p.node_id != sender && p.cert.mesh_ip == cert.mesh_ip);
            if conflict {
                debug!(peer = %sender.short(), "conflit de clé WG ou d'IP");
                return;
            }
        }
        let mut fresh = false;
        match action {
            UpsertAction::Create => {
                let index = self.alloc_index();
                let tunn = self.new_tunn(&cert.wg_key.0, None, index);
                info!(peer = %sender.short(), name = %cert.name, ip = %cert.mesh_ip, "nouveau pair");
                self.by_index.insert(index, sender);
                self.by_wg.insert(cert.wg_key.0, sender);
                let peer = Peer::new(cert, index, tunn);
                peer.shared
                    .set_relay_ep(self.relay_eps.get(&sender).copied());
                self.peers.insert(sender, peer);
                fresh = true;
                self.refresh_routes();
            }
            UpsertAction::Recreate => {
                let index = self.alloc_index();
                let tunn = self.new_tunn(&cert.wg_key.0, None, index);
                if let Some(old) = self.peers.get_mut(&sender) {
                    info!(peer = %sender.short(), "clé WG changée, tunnel recréé");
                    self.by_index.remove(&old.index);
                    self.by_wg.remove(&old.cert.wg_key.0);
                    self.by_index.insert(index, sender);
                    self.by_wg.insert(cert.wg_key.0, sender);
                    old.index = index;
                    let ep = old.shared.endpoint();
                    let flows = old.shared.outbound_flows_arc();
                    old.shared = Arc::new(Shared::with_flows(tunn, flows));
                    old.shared.set_endpoint(ep);
                    old.shared
                        .set_relay_ep(self.relay_eps.get(&sender).copied());
                    old.allowed = crate::routing::allowed_ips(&cert);
                    old.cert = cert;
                    old.pq_active = false;
                    old.pq_psk = None;
                    old.pq_pending = None;
                    fresh = true;
                }
                self.refresh_routes();
            }
            UpsertAction::UpdateCert => {
                if let Some(p) = self.peers.get_mut(&sender) {
                    p.allowed = crate::routing::allowed_ips(&cert);
                    p.cert = cert;
                }
                self.refresh_routes();
            }
            UpsertAction::Ignore => {}
        }
        if self.note_peer_boot_id(sender, hello.boot_id) {
            fresh = true;
        }

        // Contrats v12 : l'offre n'est retenue que si le certificat vérifié porte le rôle `exit`.
        if let Some(p) = self.peers.get_mut(&sender) {
            let offer = exit::accept_offer(&p.cert, hello.exit.as_ref());
            if p.exit != offer {
                if offer.is_some() {
                    info!(peer = %sender.short(), name = %p.cert.name, "nœud de sortie");
                }
                p.exit = offer;
                self.refresh_routes();
                self.update_exit(now);
            }
        }

        // Contrats v28 : capacités annoncées par le pair (assainies ; informatives).
        if let Some(p) = self.peers.get_mut(&sender) {
            let caps = mesh_proto::sanitize_capabilities(&hello.capabilities);
            if p.capabilities != caps {
                p.capabilities = caps;
            }
            // Contrats v29 : port SSH et clé d'hôte publique (assainis ; clé invalide ignorée).
            p.ssh_port = hello.ssh_port.and_then(mesh_proto::ssh::sanitize_ssh_port);
            p.ssh_host_key = hello
                .ssh_host_key
                .as_deref()
                .and_then(mesh_proto::ssh::sanitize_host_key);
            // Contrats v30 : protocole et port d'écran (annonce incomplète ou inconnue ignorée).
            let scr = mesh_proto::screen::sanitize_screen(
                hello.screen_proto.as_deref(),
                hello.screen_port,
            );
            p.screen_proto = scr.map(|(a, _)| a.to_string());
            p.screen_port = scr.map(|(_, b)| b);
            p.pq_supported = hello.pq_mlkem768;
            p.version = mesh_proto::sanitize_agent_version(hello.agent_version.as_deref());
        }

        // Contrats v25 : DNS partagés, retenus si le certificat porte `dns` et si les serveurs sont joignables par ce pair.
        if let Some(p) = self.peers.get_mut(&sender) {
            let (share, warns) = crate::dnsshare::validate(&p.cert, &hello.dns_share);
            if p.dns_share_raw != hello.dns_share {
                for w in warns {
                    warn!(peer = %sender.short(), name = %p.cert.name, "{w}");
                }
                p.dns_share_raw = hello.dns_share.clone();
            }
            if p.dns_share != share {
                if !share.is_empty() {
                    info!(peer = %sender.short(), name = %p.cert.name, domaines = ?share.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(), "DNS partagés reçus");
                }
                p.dns_share = share;
                self.refresh_dns_domains();
            }
        }

        // Endpoints
        let overlay_v4 = self.mesh.address_space;
        let overlay_v6 = self.ip6;
        let is_underlay = |a: &SocketAddr| {
            valid_endpoint(a)
                && match a.ip() {
                    IpAddr::V4(v4) => !overlay_v4.contains(&v4),
                    IpAddr::V6(v6) => !overlay_v6.is_some_and(|p| p.contains(&v6)),
                }
        };
        {
            let Some(peer) = self.peers.get_mut(&sender) else {
                return;
            };
            let active = peer.endpoint_active(now);
            if !via_relay && is_underlay(&src) {
                peer.add_candidate(src);
            }
            peer.nat = crate::nat::NatKind::from_u8(hello.nat);
            for e in hello.local_endpoints.iter().take(MAX_ENDPOINTS) {
                if is_underlay(e) && !self.local_eps.contains(e) {
                    peer.add_candidate(*e);
                }
            }
            let new_relay_clients: Vec<NodeId> =
                hello.relay_clients.iter().take(64).copied().collect();
            peer.relay_clients = new_relay_clients.clone();
            // Perçage coordonné : un Hello reçu par le relais révèle les endpoints publics du pair ; on les
            // sonde tout de suite (le pair fait de même en recevant le nôtre : envoi quasi simultané).
            // Seulement pendant une fenêtre de sondage du pair (recul exponentiel, `nat::ProbeSchedule`), ou toujours
            // pour une adresse IPv6 globale tant que le lien est sur le relais : un lien IPv4 qui reste sur le relais
            // (CGNAT) ne coûte plus un perçage permanent, tandis qu'une paire IPv6 globale perce toujours en phase.
            let mut on_relay =
                peer.shared.relay_ep().is_some() && peer.endpoint() == peer.shared.relay_ep();
            let mut switched_to_relay = false;
            if via_relay
                && !on_relay
                && let Some(cur) = peer.endpoint()
                && !hello.local_endpoints.contains(&cur)
            {
                // Le pair distant annonce par le relais des endpoints qui ne contiennent plus l'endpoint direct en cache
                // (ex: mobile passé de Wi-Fi LAN IPv4 à 4G IPv6 face à un pair LAN IPv4, ou perte de l'IPv6 4G au passage Wi-Fi IPv4) :
                // bascule immédiate sur le relais sur tout Hello authentifié (même `reply = true`) et réarmement du perçage.
                info!(peer = %sender.short(), old = %cur, relay = %src, reply = hello.reply, "endpoint distant absent du Hello relayé : bascule immédiate sur le relais");
                peer.shared.set_endpoint(Some(src));
                peer.shared.clear_direct_rx();
                peer.probe.reset();
                on_relay = true;
                switched_to_relay = true;
            }
            let mut punch_now: Vec<SocketAddr> = Vec::new();
            let probe_open = via_relay && peer.probe.window(now);
            if via_relay {
                for e in hello.local_endpoints.iter().take(MAX_ENDPOINTS) {
                    if is_underlay(e) && !self.local_eps.contains(e) {
                        let global_v6 = e.is_ipv6() && crate::nat::is_global_ip(e.ip());
                        if probe_open || (on_relay && global_v6) {
                            self.punch.add(*e, now);
                            if !hello.reply && !punch_now.contains(e) {
                                punch_now.push(*e);
                            }
                        }
                    }
                }
            }
            // Un Hello DIRECT alors que le trafic passe par le relais : on tente le handshake direct.
            if !via_relay
                && on_relay
                && peer
                    .last_upgrade
                    .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(3))
            {
                peer.last_upgrade = Some(now);
                if let TunnResult::WriteToNetwork(d) =
                    peer.shared.tunn().format_handshake_initiation(out, true)
                {
                    info!(peer = %sender.short(), endpoint = %src, "chemin direct possible : handshake direct");
                    peer.note_tx(src, d, now);
                    io.udp(src, d);
                }
            }
            if !active {
                if peer.endpoint() != Some(src) {
                    info!(peer = %sender.short(), endpoint = %src, "endpoint du pair");
                }
                peer.shared.set_endpoint(Some(src));
            } else if !via_relay
                && !on_relay
                && crate::nat::better_path(peer.endpoint(), true, peer.shared.relay_ep(), src)
            {
                // Un Hello authentifié reçu par un meilleur chemin direct (IPv6 global, ou LAN) : on y passe.
                info!(peer = %sender.short(), endpoint = %src, "meilleur chemin direct : changement d'endpoint");
                peer.shared.set_endpoint(Some(src));
            }
            if !via_relay && peer.endpoint() == Some(src) {
                peer.probe.reset();
            }
            if peer.endpoint() == Some(src) {
                peer.shared.touch_seen(now);
            }
            peer.links = hello
                .links
                .iter()
                .filter(|l| l.0 != sender)
                .take(MAX_LINKS)
                .cloned()
                .collect();
            peer.links_at = Some(now);
            if fresh
                && let Some(ep) = peer.endpoint()
                && let TunnResult::WriteToNetwork(d) =
                    peer.shared.tunn().format_handshake_initiation(out, false)
            {
                peer.note_tx(ep, d, now);
                io.udp(ep, d);
            } else if switched_to_relay {
                if peer.shared.tunn().time_since_last_handshake().is_some() {
                    if let TunnResult::WriteToNetwork(d) = peer.shared.tunn().encapsulate(&[], out)
                    {
                        io.udp(src, d);
                    }
                } else if let TunnResult::WriteToNetwork(d) =
                    peer.shared.tunn().format_handshake_initiation(out, true)
                {
                    peer.note_tx(src, d, now);
                    io.udp(src, d);
                }
            }
            if !punch_now.is_empty()
                && let Some(pkt) = self.build_hello(false, None)
            {
                for dst in punch_now {
                    io.udp(dst, &pkt);
                }
            }
        }
        // Synchronisation multi-répliques du porteur relais (`v0.16.5`) :
        // - Tout client annoncé dans `hello.relay_clients` par `sender` est retiré des listes obsolètes des autres répliques
        //   et met à jour `self.carriers` ;
        // - Tout client dont `sender` était le porteur mémorisé mais qui ne figure plus dans `hello.relay_clients` est invalidé
        //   immédiatement (évite d'envoyer des RelayFrame vers une ancienne réplique pendant `CARRIER_TTL`).
        let announced_clients: Vec<NodeId> = hello.relay_clients.iter().take(64).copied().collect();
        self.carriers
            .retain(|cid, (c, _)| *c != sender || announced_clients.contains(cid));
        for cid in &announced_clients {
            for (pid, p) in &mut self.peers {
                if *pid != sender {
                    p.relay_clients.retain(|x| x != cid);
                }
            }
            self.carriers.insert(*cid, (sender, now));
        }

        // Hints
        let plan = plan_hints(&hello.hints, &self.node_id, &sender, |id| {
            self.peers.contains_key(id)
        });
        for (id, eps) in plan.known {
            if let Some(p) = self.peers.get_mut(&id) {
                for e in eps {
                    if is_underlay(&e) && !self.local_eps.contains(&e) {
                        p.add_candidate(e);
                    }
                }
            }
        }
        for a in plan.unknown {
            if is_underlay(&a) && !self.local_eps.contains(&a) {
                self.punch.add(a, now);
            }
        }
        // Pairs inconnus cités en hints : on les sonde par le relais (Hello opaque, 10 s entre deux essais par nœud).
        if self.relay_up {
            let unknown: Vec<NodeId> = hello
                .hints
                .iter()
                .take(MAX_HINTS)
                .map(|h| h.node_id)
                .filter(|id| *id != self.node_id && !self.peers.contains_key(id))
                .collect();
            for id in unknown {
                if self
                    .relay_probed
                    .get(&id)
                    .is_none_or(|t| now.saturating_duration_since(*t) >= Duration::from_secs(10))
                {
                    self.relay_probed.insert(id, now);
                    if let Some(pkt) = self.build_hello(false, None) {
                        io.relay_wss(id, &pkt);
                    }
                }
            }
            if self.relay_probed.len() > 256 {
                self.relay_probed
                    .retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(60));
            }
        }

        if !hello.reply
            && let Some(pkt) = self.build_hello(true, if via_relay { None } else { Some(src) })
        {
            io.udp(src, &pkt);
        }
        self.maybe_send_pq_init(sender, src, now, io);
    }

    // ------------------------------------------------------ fédération (Contrats v33)

    /// Poignée sur les points d'entrée des meshes voisins, à résoudre par la tâche de résolution du moteur.
    pub fn fed_seeds_handle(&self) -> Arc<crate::fedlink::FedSeeds> {
        self.fed_seeds.clone()
    }

    /// Points d'entrée des meshes voisins résolus (un mesh par adresse).
    pub fn set_fed_seed_addrs(&mut self, a: Vec<(mesh_core::MeshId, SocketAddr)>) {
        let keep: Vec<mesh_core::MeshId> = self.fed_links.iter().map(|l| l.peer.mesh_id).collect();
        self.fed_seed_addrs = a
            .into_iter()
            .filter(|(m, _)| keep.contains(m))
            .map(|(m, s)| (s, m))
            .collect();
    }

    fn fed_link(&self, id: &mesh_core::MeshId) -> Option<&crate::fedlink::Link> {
        self.fed_links.iter().find(|l| &l.peer.mesh_id == id)
    }

    fn fed_policy(&self, l: &crate::fedlink::Link) -> Arc<crate::fedlink::Policy> {
        Arc::new(crate::fedlink::Policy::new(
            l,
            &self.own,
            self.mesh.address_space,
            self.ip6_of(self.own.mesh_ip),
            self.ip6,
            self.exit_offer.is_some(),
        ))
    }

    /// Recalcule les accords actifs (contexte adopté ou échéance atteinte) puis réévalue chaque pair étranger : un pair dont
    /// l'accord est révoqué, expiré ou modifié, ou qui n'est plus exporté, est retiré tout de suite (ses routes aussi).
    fn fed_refresh(&mut self) {
        let now = mesh_core::now_secs();
        self.fed_links = crate::fedlink::links(
            &self.ctx_federation,
            &self.mesh.mesh_id,
            &self.mesh.authority_key,
            now,
        );
        self.fed_recheck_at = self
            .ctx_federation
            .agreements
            .iter()
            .flat_map(|s| [s.agreement.not_before, s.agreement.not_after])
            .filter(|t| *t > now)
            .min();
        let alive: Vec<mesh_core::MeshId> = self.fed_links.iter().map(|l| l.peer.mesh_id).collect();
        self.fed_crls.retain(|m, _| alive.contains(m));
        self.fed_seed_addrs.retain(|(_, m)| alive.contains(m));
        self.fed_punch.retain(|(_, m, _)| alive.contains(m));
        self.fed_relay_wait.retain(|m, _| alive.contains(m));
        self.fed_relay_boot.retain(|m, _| alive.contains(m));
        self.fed_relay_nodes.retain(|_, m| alive.contains(m));
        let seeds: Vec<(mesh_core::MeshId, String)> = self
            .fed_links
            .iter()
            .flat_map(|l| l.peer.seeds.iter().map(|s| (l.peer.mesh_id, s.clone())))
            .collect();
        {
            let mut cur = self
                .fed_seeds
                .list
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if *cur != seeds {
                *cur = seeds;
                self.fed_seeds.changed.notify_one();
            }
        }
        self.fed_reevaluate();
    }

    /// Réévalue les pairs étrangers contre les accords et les listes de révocation courants.
    fn fed_reevaluate(&mut self) {
        let ids: Vec<NodeId> = self
            .peers
            .values()
            .filter(|p| p.foreign.is_some())
            .map(|p| p.node_id)
            .collect();
        let mut changed = false;
        for id in ids {
            let Some(p) = self.peers.get(&id) else {
                continue;
            };
            let Some(mesh_id) = p.foreign.as_ref().map(|f| f.mesh_id) else {
                continue;
            };
            let verdict = match self.fed_link(&mesh_id) {
                None => Err(None),
                Some(l) => {
                    crate::fedlink::admit(l, self.fed_crls.get(&mesh_id).map(|(c, _)| c), &p.cert)
                        .map_err(Some)
                }
            };
            match verdict {
                Err(why) => {
                    info!(peer = %id.short(), mesh = %p.foreign.as_ref().map_or("", |f| f.mesh_name.as_str()), raison = %why.map_or("accord absent, expiré ou révoqué".to_string(), |r| r.to_string()), "pair étranger retiré");
                    self.remove_peer(&id);
                    changed = true;
                }
                Ok(()) => {
                    let l = self.fed_link(&mesh_id).cloned().expect("lien présent");
                    let pol = self.fed_policy(&l);
                    let ip6 = self
                        .ip6
                        .map(|_| crate::fedlink::peer_ip6(&l, p.cert.mesh_ip));
                    let mesh_name = l.peer.name.clone();
                    if let Some(p) = self.peers.get_mut(&id) {
                        if !l.exports_in.exits && p.exit.is_some() {
                            p.exit = None;
                        }
                        if let Some(f) = p.foreign.as_mut() {
                            f.policy = pol;
                            f.ip6 = ip6;
                            f.mesh_name = mesh_name;
                        }
                    }
                    changed = true;
                }
            }
        }
        if changed {
            self.refresh_routes();
        }
    }

    // ---------------------------------------------- relais entre meshes (Contrats v35 E)

    /// Relais des meshes voisins à joindre : un par accord actif dont le voisin annonce une URL de relais (signée dans l'accord).
    pub fn fed_relay_wants(&self) -> Vec<FedRelayWant> {
        self.fed_links
            .iter()
            .filter(|l| valid_relay_url(&l.peer.relay_url))
            .filter_map(|l| {
                let ag = self.ctx_federation.agreements.iter().find(|s| {
                    s.agreement.serial == l.serial
                        && s.agreement
                            .peer_of(&self.mesh.mesh_id)
                            .is_some_and(|p| p.mesh_id == l.peer.mesh_id)
                })?;
                Some(FedRelayWant {
                    mesh_id: l.peer.mesh_id,
                    url: l.peer.relay_url.clone(),
                    agreement: ag.clone(),
                    cert: self.own_cert.clone(),
                    cert_serial: self.own.serial,
                })
            })
            .collect()
    }

    /// Meshes voisins dont la connexion au relais est établie (mise à jour par le moteur à chaque tick).
    pub fn set_fed_relay_up(&mut self, up: std::collections::HashSet<mesh_core::MeshId>) {
        self.fed_relay_up = up;
    }

    /// Pairs étrangers dont le mesh a un relais joignable : leur socket virtuel est créé d'avance.
    pub fn fed_relay_peer_ids(&self) -> Vec<NodeId> {
        self.peers
            .values()
            .filter(|p| {
                p.foreign
                    .as_ref()
                    .is_some_and(|f| self.fed_relay_up.contains(&f.mesh_id))
            })
            .map(|p| p.node_id)
            .collect()
    }

    /// Vue de la fédération pour le relais WSS de CE nœud, seulement si elle a changé depuis la dernière publication.
    pub fn fed_view(&mut self) -> Option<Arc<crate::fedlink::FedView>> {
        let hosting: Vec<&crate::fedlink::Link> = self
            .fed_links
            .iter()
            .filter(|l| !l.own_relay_url.is_empty())
            .collect();
        if hosting.is_empty() && self.fed_view_last.is_none() {
            return None;
        }
        let exported = |l: &crate::fedlink::Link, c: &MemberCert| {
            l.exports_out.covers_node(&c.name, &c.roles)
                || (l.exports_out.exits && c.can_exit())
                || c.routes.iter().any(|r| l.exports_out.covers_subnet(r))
        };
        let mut v = crate::fedlink::FedView {
            own_mesh: Some(self.mesh.mesh_id),
            own_key: Some(self.mesh.authority_key),
            ..Default::default()
        };
        for l in hosting {
            let mut set: std::collections::BTreeSet<NodeId> = self
                .peers
                .values()
                .filter(|p| p.foreign.is_none() && exported(l, &p.cert))
                .map(|p| p.node_id)
                .collect();
            if exported(l, &self.own) {
                set.insert(self.node_id);
            }
            v.exported.push((l.peer.mesh_id, set));
            if let Some((crl, _)) = self.fed_crls.get(&l.peer.mesh_id) {
                v.crls.push((l.peer.mesh_id, crl.clone()));
            }
            v.links.push(l.clone());
        }
        if self.fed_view_last.as_ref() == Some(&v) {
            return None;
        }
        self.fed_view_last = Some(v.clone());
        Some(Arc::new(v))
    }

    /// Hello d'amorçage par le relais d'un mesh voisin : seulement quand le relais est connecté, qu'aucun pair de ce mesh n'est
    /// connecté et que le direct a eu `FED_RELAY_AFTER` pour aboutir (le relais est un repli).
    fn fed_relay_bootstrap<I: PacketIo>(&mut self, io: &mut I) {
        let now = Instant::now();
        let meshes: Vec<mesh_core::MeshId> = self.fed_relay_up.iter().copied().collect();
        for m in meshes {
            let Some(l) = self.fed_link(&m).cloned() else {
                continue;
            };
            let connected = self
                .peers
                .values()
                .any(|p| p.foreign.as_ref().is_some_and(|f| f.mesh_id == m) && p.is_connected(now));
            if connected {
                self.fed_relay_wait.remove(&m);
                continue;
            }
            let since = *self.fed_relay_wait.entry(m).or_insert(now);
            if now.saturating_duration_since(since) < FED_RELAY_AFTER
                || self
                    .fed_relay_boot
                    .get(&m)
                    .is_some_and(|t| now.saturating_duration_since(*t) < FED_RELAY_BOOT_GAP)
            {
                continue;
            }
            if let Some(pkt) = self.build_hello_foreign(&l, false, None) {
                self.fed_relay_boot.insert(m, now);
                let sent = io.relay_wss_foreign(m, RELAY_ANY, &pkt);
                debug!(mesh = %l.peer.name, sent, "amorçage par le relais du mesh voisin : Hello envoyé");
            }
        }
    }

    /// Envoie notre liste de révocation signée à une adresse étrangère (information publique signée) : au plus une fois par
    /// 30 s et par version. C'est ainsi que le voisin sait qu'un nœud de ce mesh est révoqué (Contrats v33).
    fn send_fed_crl<I: PacketIo>(&mut self, dst: SocketAddr, io: &mut I) {
        let Some(crl) = self.crl_signed.clone() else {
            return;
        };
        let now = Instant::now();
        if self.fed_crl_sent.len() > 1024 {
            self.fed_crl_sent
                .retain(|_, (t, _)| now.duration_since(*t).as_secs() < 30);
        }
        if self
            .fed_crl_sent
            .get(&dst)
            .is_some_and(|(t, v)| *v == self.crl.version && now.duration_since(*t).as_secs() < 30)
        {
            return;
        }
        self.fed_crl_sent.insert(dst, (now, self.crl.version));
        let ts = self.next_ts();
        match mesh_proto::encode_revocations(&self.identity, self.node_id, ts, &crl) {
            Ok(pkt) => io.udp(dst, &pkt),
            Err(e) => debug!(error = %e, "encode revocations (voisin)"),
        }
    }

    /// Liste de révocation d'un mesh voisin : signature vérifiée avec la clé d'autorité DE L'ACCORD, version strictement plus
    /// récente. Retenue en mémoire, relayée aux pairs du mesh local, puis les pairs étrangers sont réévalués.
    fn apply_foreign_crl<I: PacketIo>(
        &mut self,
        signed: SignedRevocationList,
        from: SocketAddr,
        io: &mut I,
    ) {
        let Ok(body) = signed.decode_unverified() else {
            return;
        };
        let Some(link) = self.fed_link(&body.mesh_id) else {
            debug!(%from, "liste de révocation d'un mesh sans accord actif : ignorée");
            return;
        };
        let list = match mesh_crypto::verify_revocations(
            &link.peer.authority_key,
            &link.peer.mesh_id,
            &signed,
        ) {
            Ok(l) => l,
            Err(e) => {
                debug!(error = %e, "liste de révocation du mesh voisin rejetée");
                return;
            }
        };
        let name = link.peer.name.clone();
        // Une liste reçue par le relais (Contrats v35 E) est aussi rendue par le relais : le voisin en a besoin pour nous accepter.
        let reply_ok = self.is_fed_addr(&from) || self.fed_relay_addr(&from);
        if let Some(id) = self
            .relay_addrs
            .get(&from)
            .copied()
            .filter(|_| self.fed_relay_addr(&from))
        {
            self.fed_note_relay_node(id, list.mesh_id);
        }
        if self
            .fed_crls
            .get(&list.mesh_id)
            .is_some_and(|(c, _)| c.version >= list.version)
        {
            if reply_ok {
                self.send_fed_crl(from, io);
            }
            return;
        }
        info!(mesh = %name, version = list.version, entries = list.entries.len(), "liste de révocation du mesh voisin mise à jour");
        self.fed_crls.insert(list.mesh_id, (list, signed.clone()));
        // Diffusion aux pairs du mesh local (les autres appareils n'ont peut-être aucun lien avec le voisin) ; jamais en boucle :
        // seule une version strictement plus récente est relayée.
        let ts = self.next_ts();
        if let Ok(pkt) = mesh_proto::encode_revocations(&self.identity, self.node_id, ts, &signed) {
            let targets: Vec<SocketAddr> = self
                .peers
                .values()
                .filter(|p| p.foreign.is_none())
                .filter_map(|p| p.endpoint())
                .filter(|e| *e != from)
                .collect();
            for t in targets {
                io.udp(t, &pkt);
            }
        }
        // En retour, notre liste à celui qui nous a envoyé la sienne (il en a besoin pour nous accepter).
        if reply_ok {
            self.send_fed_crl(from, io);
        }
        self.fed_reevaluate();
    }

    fn fed_note_relay_node(&mut self, id: NodeId, mesh: mesh_core::MeshId) {
        if self.fed_relay_nodes.len() >= 1024 {
            self.fed_relay_nodes.clear();
        }
        self.fed_relay_nodes.insert(id, mesh);
    }

    /// Adresse virtuelle d'un relais utilisable pour un mesh voisin (au moins un accord actif prévoit un relais).
    fn fed_relay_addr(&self, a: &SocketAddr) -> bool {
        self.is_relay_addr(a)
            && self
                .fed_links
                .iter()
                .any(|l| !l.own_relay_url.is_empty() || !l.peer.relay_url.is_empty())
    }

    /// Adresse d'un voisin connu : point d'entrée, adresse citée par un de ses nœuds, ou endpoint d'un pair étranger.
    fn is_fed_addr(&self, a: &SocketAddr) -> bool {
        !self.is_relay_addr(a)
            && (self.fed_seed_addrs.iter().any(|(x, _)| x == a)
                || self.fed_punch.iter().any(|(x, _, _)| x == a)
                || self.peers.values().any(|p| {
                    p.foreign.is_some() && (p.endpoint() == Some(*a) || p.candidates.contains(a))
                }))
    }

    fn fed_note_refused(&mut self, id: NodeId, mesh: &str, why: &crate::fedlink::Refusal) {
        let now = Instant::now();
        if self.fed_refused.len() > 512 {
            self.fed_refused
                .retain(|_, t| now.duration_since(*t).as_secs() < 60);
        }
        if self
            .fed_refused
            .get(&id)
            .is_none_or(|t| now.duration_since(*t).as_secs() >= 60)
        {
            self.fed_refused.insert(id, now);
            info!(peer = %id.short(), mesh, raison = %why, "pair étranger refusé");
        }
    }

    fn fed_punch_add(&mut self, a: SocketAddr, mesh: mesh_core::MeshId, now: Instant) {
        self.fed_punch
            .retain(|(_, _, t)| now.duration_since(*t).as_secs() < 60);
        if let Some(e) = self.fed_punch.iter_mut().find(|(x, _, _)| *x == a) {
            e.2 = now;
        } else if self.fed_punch.len() < 32 {
            self.fed_punch.push((a, mesh, now));
        }
    }

    /// Hello d'un pair d'un AUTRE mesh (certificat vérifié avec la clé d'autorité de l'accord). Tout refus laisse l'état intact.
    fn handle_foreign_hello<I: PacketIo>(
        &mut self,
        src: SocketAddr,
        v: VerifiedHello,
        out: &mut [u8],
        io: &mut I,
    ) {
        let now = Instant::now();
        let VerifiedHello {
            sender,
            cert,
            hello,
            ..
        } = v;
        let Some(link) = self.fed_link(&cert.mesh_id).cloned() else {
            return;
        };
        // Par un relais (Contrats v35 E) : seulement si l'accord en prévoit un (le nôtre ou celui du voisin) et si l'identité
        // que le relais impose à la trame est celle du certificat (un Hello rejoué sous une autre identité est refusé).
        let via_relay = self.is_relay_addr(&src);
        if via_relay
            && ((link.own_relay_url.is_empty() && link.peer.relay_url.is_empty())
                || self.relay_addrs.get(&src) != Some(&sender))
        {
            return;
        }
        if via_relay {
            self.fed_note_relay_node(sender, link.peer.mesh_id);
        }
        // Notre liste de révocation d'abord (ce Hello est authentique : certificat signé par l'autorité de l'accord).
        self.send_fed_crl(src, io);
        if sender == self.node_id || self.peers.get(&sender).is_some_and(|p| p.foreign.is_none()) {
            debug!(peer = %sender.short(), "identité étrangère en collision avec un nœud local : refusée");
            return;
        }
        if let Err(why) = crate::fedlink::admit(
            &link,
            self.fed_crls.get(&link.peer.mesh_id).map(|(c, _)| c),
            &cert,
        ) {
            self.fed_note_refused(sender, &link.peer.name, &why);
            if self.remove_peer(&sender) {
                self.refresh_routes();
            }
            return;
        }
        let existing = self
            .peers
            .get(&sender)
            .map(|p| (p.cert.serial, p.cert.wg_key));
        let action = decide_upsert(existing, &cert);
        if existing.is_none()
            && self.peers.values().filter(|p| p.foreign.is_some()).count() >= MAX_FOREIGN_PEERS
        {
            debug!("trop de pairs étrangers");
            return;
        }
        if action != UpsertAction::Ignore {
            let conflict = self.by_wg.get(&cert.wg_key.0).is_some_and(|o| *o != sender)
                || self
                    .peers
                    .values()
                    .any(|p| p.node_id != sender && p.cert.mesh_ip == cert.mesh_ip);
            if conflict {
                debug!(peer = %sender.short(), "conflit de clé WG ou d'IP (pair étranger)");
                return;
            }
        }
        let mut fresh = false;
        let foreign = crate::peer::Foreign {
            mesh_id: link.peer.mesh_id,
            mesh_name: link.peer.name.clone(),
            policy: self.fed_policy(&link),
            ip6: self
                .ip6
                .map(|_| crate::fedlink::peer_ip6(&link, cert.mesh_ip)),
        };
        match action {
            UpsertAction::Create | UpsertAction::Recreate => {
                self.remove_peer(&sender);
                let index = self.alloc_index();
                let tunn = self.new_tunn(&cert.wg_key.0, None, index);
                info!(peer = %sender.short(), name = %cert.name, mesh = %link.peer.name, ip = %cert.mesh_ip, "nouveau pair étranger");
                self.by_index.insert(index, sender);
                self.by_wg.insert(cert.wg_key.0, sender);
                let mut peer = Peer::new(cert, index, tunn);
                peer.shared
                    .set_relay_ep(self.relay_eps.get(&sender).copied());
                peer.foreign = Some(foreign);
                self.peers.insert(sender, peer);
                fresh = true;
            }
            UpsertAction::UpdateCert => {
                if let Some(p) = self.peers.get_mut(&sender) {
                    p.cert = cert;
                    p.foreign = Some(foreign);
                }
            }
            UpsertAction::Ignore => {}
        }
        if self.note_peer_boot_id(sender, hello.boot_id) {
            fresh = true;
        }
        if let Some(p) = self.peers.get_mut(&sender) {
            p.pq_supported = hello.pq_mlkem768;
            p.version = mesh_proto::sanitize_agent_version(hello.agent_version.as_deref());
        }
        // Sortie partagée : retenue seulement si l'accord exporte les sorties ET si le certificat porte le rôle `exit`.
        if let Some(p) = self.peers.get_mut(&sender) {
            let mut offer = if link.exports_in.exits {
                exit::accept_offer(&p.cert, hello.exit.as_ref())
            } else {
                None
            };
            if let Some(o) = offer.as_mut()
                && o.dns.is_some_and(|d| {
                    !matches!(d, IpAddr::V4(a) if crate::fedlink::is_public_v4(a))
                        && !matches!(d, IpAddr::V6(a) if crate::fedlink::is_public_v6(a))
                })
            {
                o.dns = None; // un résolveur privé du voisin n'est pas joignable (et n'a pas à l'être) : DNS par défaut
            }
            if p.exit != offer {
                if offer.is_some() {
                    info!(peer = %sender.short(), name = %p.display_name(), "sortie partagée par le mesh voisin");
                }
                p.exit = offer;
            }
        }
        if let Some(a) = hello.observed_addr
            && !via_relay
        {
            self.note_observed(a);
            self.nat_obs.note(sender, a, now);
        }
        {
            let Some(peer) = self.peers.get_mut(&sender) else {
                return;
            };
            let relay_ep = peer.shared.relay_ep();
            // Un endpoint sur le relais ne compte pas comme un chemin direct actif : le direct reprend dès qu'il répond.
            let on_relay = relay_ep.is_some() && peer.endpoint() == relay_ep;
            let active = peer.endpoint_active(now) && !on_relay;
            if !via_relay {
                peer.add_candidate(src);
            }
            peer.nat = crate::nat::NatKind::from_u8(hello.nat);
            for e in hello.local_endpoints.iter().take(MAX_ENDPOINTS) {
                if valid_endpoint(e) {
                    peer.add_candidate(*e);
                }
            }
            if via_relay {
                // Repli seulement : le relais ne remplace jamais un chemin direct qui répond.
                if !active && peer.endpoint() != Some(src) {
                    info!(peer = %sender.short(), "pair étranger joint par le relais");
                    peer.shared.set_endpoint(Some(src));
                }
            } else if !active {
                if peer.endpoint() != Some(src) {
                    info!(peer = %sender.short(), endpoint = %src, "endpoint du pair étranger");
                }
                peer.shared.set_endpoint(Some(src));
            } else if crate::nat::better_path(peer.endpoint(), true, relay_ep, src) {
                info!(peer = %sender.short(), endpoint = %src, "meilleur chemin direct (pair étranger)");
                peer.shared.set_endpoint(Some(src));
            }
            if peer.endpoint() == Some(src) {
                if !via_relay {
                    peer.probe.reset();
                }
                peer.shared.touch_seen(now);
            }
            if fresh
                && let Some(ep) = peer.endpoint()
                && let TunnResult::WriteToNetwork(d) =
                    peer.shared.tunn().format_handshake_initiation(out, false)
            {
                peer.note_tx(ep, d, now);
                io.udp(ep, d);
            }
        }
        // Adresses d'autres nœuds du voisin (exportés vers nous : il ne cite que ceux-là) : sondées avec un Hello étranger.
        for h in hello.hints.iter().take(MAX_HINTS) {
            if h.node_id == self.node_id
                || self
                    .peers
                    .get(&h.node_id)
                    .is_some_and(|p| p.endpoint_active(now))
            {
                continue;
            }
            for e in h.endpoints.iter().take(2) {
                if valid_endpoint(e) && !self.local_eps.contains(e) {
                    self.fed_punch_add(*e, link.peer.mesh_id, now);
                }
            }
        }
        self.refresh_routes();
        if !hello.reply
            && let Some(pkt) = self.build_hello_foreign(&link, true, (!via_relay).then_some(src))
        {
            io.udp(src, &pkt);
        }
        self.maybe_send_pq_init(sender, src, now, io);
    }

    /// Hello à destination d'un mesh voisin : le strict nécessaire. Ni liens, ni relais, ni DNS partagés, ni capacités, ni
    /// version de contexte ; des indications seulement sur les nœuds de CE mesh que l'accord exporte vers ce voisin.
    fn build_hello_foreign(
        &mut self,
        link: &crate::fedlink::Link,
        reply: bool,
        observed: Option<SocketAddr>,
    ) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut local: Vec<SocketAddr> = Vec::new();
        let reflexive: &[SocketAddr] = if self.inside { &[] } else { &self.observed };
        for a in reflexive.iter().take(2).chain(self.local_eps.iter()) {
            if !local.contains(a) {
                local.push(*a);
            }
        }
        local.truncate(MAX_ENDPOINTS);
        let hints: Vec<PeerHint> = self
            .peers
            .values()
            .filter(|p| {
                p.foreign.is_none()
                    && p.endpoint_active(now)
                    && (link.exports_out.covers_node(&p.cert.name, &p.cert.roles)
                        || (link.exports_out.exits && p.cert.can_exit()))
            })
            .take(MAX_HINTS)
            .map(|p| {
                let mut eps: Vec<SocketAddr> = p
                    .endpoint()
                    .into_iter()
                    .filter(|e| !self.relay_addrs.contains_key(e))
                    .collect();
                for c in &p.candidates {
                    if !eps.contains(c) {
                        eps.push(*c);
                    }
                }
                eps.truncate(2);
                PeerHint {
                    node_id: p.node_id,
                    endpoints: eps,
                }
            })
            .collect();
        let msg = Hello {
            cert: self.own_cert.clone(),
            reply,
            observed_addr: observed,
            local_endpoints: local,
            hints,
            crl_version: 0,
            ctx_version: None,
            links: Vec::new(),
            relay_clients: Vec::new(),
            relay_url: None,
            exit: self
                .exit_offer
                .clone()
                .filter(|_| self.own.can_exit() && link.exports_out.exits),
            nat: Some(self.nat_kind(now).as_u8()).filter(|n| *n != mesh_proto::NAT_UNKNOWN),
            dns_share: Vec::new(),
            capabilities: Vec::new(),
            ssh_port: None,
            ssh_host_key: None,
            screen_proto: None,
            screen_port: None,
            pq_mlkem768: true,
            boot_id: self.boot_id,
            agent_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        };
        let ts = self.next_ts();
        match mesh_proto::encode_hello(&self.identity, self.node_id, ts, msg) {
            Ok(p) => Some(p),
            Err(e) => {
                debug!(error = %e, "encode hello (voisin)");
                None
            }
        }
    }

    fn alloc_index(&mut self) -> u32 {
        let by_index = &self.by_index;
        alloc_index(&mut self.next_index, |i| by_index.contains_key(&i))
    }

    fn refresh_routes(&mut self) {
        // Contrats v12 : la sortie choisie (annonce valide) devient la route de 0.0.0.0/0 ; les routes plus
        // spécifiques (CIDR du mesh, sous-réseaux des pairs) gardent leur pair (plus long préfixe).
        let active = self.exit_active.clone();
        let (space, fed_links) = (self.mesh.address_space, self.fed_links.clone());
        for p in self.peers.values_mut() {
            p.allowed = match (
                &p.foreign,
                fed_links.iter().find(|l| {
                    p.foreign
                        .as_ref()
                        .is_some_and(|f| f.mesh_id == l.peer.mesh_id)
                }),
            ) {
                // pair étranger : son adresse mesh, et seulement les sous-réseaux que l'accord exporte (Contrats v33)
                (Some(_), Some(l)) => {
                    let mut v: Vec<Ipv4Net> =
                        Ipv4Net::new(p.cert.mesh_ip, 32).into_iter().collect();
                    v.extend(crate::fedlink::kept_routes(l, &space, &p.cert));
                    v
                }
                (Some(_), None) => Vec::new(),
                (None, _) => crate::routing::allowed_ips(&p.cert),
            };
            if active.contains(&p.node_id) && p.exit.is_some() {
                p.allowed.push(exit::default_net());
            }
        }
        let mut entries = Vec::new();
        for p in self.peers.values() {
            for n in &p.allowed {
                let skip_down = n.prefix_len() > 0
                    && n.prefix_len() < 32
                    && !p.up
                    && self.peers.values().any(|q| q.up && q.allowed.contains(n));
                if !skip_down {
                    entries.push((*n, p.node_id));
                }
            }
        }
        // Contrats v29/v30 + v0.13.0 : qui peut joindre les services protégés de ce nœud (SSH, écran) ;
        // applique le cloisonnement mesh_id, l'asymétrie Admin/Endpoint et le consentement explicite (fail-closed).
        let (own, ssh, screen) = (self.own.clone(), self.ssh.clone(), self.screen.clone());
        let ingress_policy = self.ingress_policy.as_ref();
        let health_acl = self.health_acl.as_ref();
        let now_s = mesh_core::now_secs();
        for p in self.peers.values_mut() {
            let mut ok = 0u8;
            // Un pair étranger n'est jamais « du même propriétaire » : seule une entrée explicite `nom@mesh` l'autorise.
            let allowed = |allow: &[String], kind: mesh_core::RemoteControlKind| match &p.foreign {
                Some(f) => crate::fedlink::foreign_service_allowed(&p.cert, &f.mesh_name, allow),
                None => crate::services::peer_allowed_with_role_and_consent(
                    &own,
                    &p.cert,
                    allow,
                    kind,
                    &self.consent,
                    now_s,
                ),
            };
            if ssh
                .as_ref()
                .is_some_and(|s| allowed(&s.allow, mesh_core::RemoteControlKind::Ssh))
            {
                ok |= 1 << crate::services::SVC_SSH;
            }
            if screen
                .as_ref()
                .is_some_and(|s| allowed(&s.allow, mesh_core::RemoteControlKind::Screen))
            {
                ok |= 1 << crate::services::SVC_SCREEN;
            }
            p.svc_ok = ok;
            p.ingress = crate::ingress::PeerIngressFilter::compile_with_health_acl(
                ingress_policy,
                health_acl,
                &own,
                &p.cert,
            )
            .map(Arc::new);
        }
        let mut ports = [0u16; crate::services::SVC_COUNT];
        ports[crate::services::SVC_SSH] = ssh.as_ref().map_or(0, |s| s.port);
        ports[crate::services::SVC_SCREEN] = screen.as_ref().map_or(0, |s| s.port);
        self.guard =
            (ports != [0; crate::services::SVC_COUNT]).then(|| crate::services::ServiceGuard {
                ports,
                ip4: own.mesh_ip,
                ip6: self.ip6_of(own.mesh_ip),
            });
        let v6: Vec<(Ipv6Addr, NodeId)> = self
            .peers
            .values()
            .filter_map(|p| self.peer_ip6(p).map(|a| (a, p.node_id)))
            .collect();
        let v6_exits: Vec<NodeId> = if self.ip6.is_some() {
            active
                .iter()
                .copied()
                .filter(|id| {
                    self.peers
                        .get(id)
                        .and_then(|p| p.exit.as_ref())
                        .is_some_and(|o| o.v6)
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut v6_locals: Vec<ipnet::Ipv6Net> = self.ip6.into_iter().collect();
        for l in &self.fed_links {
            v6_locals.push(l.peer.ula_prefix);
        }
        self.table = RouteTable::from_entries(entries)
            .with_v6(v6)
            .with_v6_exit(v6_exits.clone(), v6_locals.clone());
        let mut dp = Vec::new();
        let mut idx = Vec::new();
        for p in self.peers.values() {
            let site_id = self.site_id_for_node(&p.cert.name, p.node_id);
            dp.push(DataPeer {
                id: p.node_id,
                shared: p.shared.clone(),
                allowed: p.allowed.clone(),
                ip6: self.peer_ip6(p),
                v6_exit: v6_exits.contains(&p.node_id),
                svc_ok: p.svc_ok,
                ingress: p.ingress.clone(),
                fed: p.foreign.as_ref().map(|f| f.policy.clone()),
                site_id,
            });
            idx.push(p.index);
        }
        let mut table =
            DataTable::new(dp, idx, self.table.iter()).with_v6_exit(&v6_exits, v6_locals);
        table.services = self.guard;
        table.egress = self.egress_hook();
        table.egress_policy = self.egress_policy.clone();
        table.local_site_id = self.local_site_id();
        self.publish.set(table);
        // Routes système : sous-réseaux des pairs du mesh, plus (Contrats v33) la plage de chaque mesh voisin dont au moins un
        // nœud est accepté, et les seuls sous-réseaux exportés des pairs étrangers.
        let mut routes = compute_sink_routes(
            self.peers
                .values()
                .filter(|p| p.foreign.is_none())
                .flat_map(|p| p.cert.routes.iter()),
            &self.mesh.address_space,
            &self.own.routes,
        );
        for p in self.peers.values().filter(|p| p.foreign.is_some()) {
            routes.extend(p.allowed.iter().filter(|n| {
                n.prefix_len() > 0 && n.prefix_len() < 32 && !self.mesh.address_space.contains(*n)
            }));
        }
        for l in &self.fed_links {
            if self.peers.values().any(|p| {
                p.foreign
                    .as_ref()
                    .is_some_and(|f| f.mesh_id == l.peer.mesh_id)
            }) {
                routes.push(l.peer.ipv4_range);
            }
        }
        routes.sort();
        routes.dedup();
        if self.sink_routes.as_ref() != Some(&routes) {
            self.sink.set_routes(&routes);
            self.sink_routes = Some(routes);
        }
        let mut routes6: Vec<ipnet::Ipv6Net> = if self.ip6.is_some() {
            self.fed_links
                .iter()
                .filter(|l| {
                    self.peers.values().any(|p| {
                        p.foreign
                            .as_ref()
                            .is_some_and(|f| f.mesh_id == l.peer.mesh_id)
                    })
                })
                .map(|l| mesh_core::ipv6::mesh_subnet(&l.peer.ula_prefix))
                .collect()
        } else {
            Vec::new()
        };
        routes6.sort();
        routes6.dedup();
        if self.sink_routes6.as_ref() != Some(&routes6) {
            if !(self.sink_routes6.is_none() && routes6.is_empty()) {
                self.sink.set_routes6(&routes6);
            }
            self.sink_routes6 = Some(routes6);
        }
    }

    fn next_ts(&mut self) -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static PROCESS_LAST_TS: AtomicU64 = AtomicU64::new(0);
        let prev_proc = PROCESS_LAST_TS.load(Ordering::Relaxed);
        let ts = mesh_core::now_millis()
            .max(self.last_ts + 1)
            .max(prev_proc + 1);
        self.last_ts = ts;
        PROCESS_LAST_TS.fetch_max(ts, Ordering::Relaxed);
        ts
    }

    pub fn build_hello(&mut self, reply: bool, observed: Option<SocketAddr>) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut local: Vec<SocketAddr> = Vec::new();
        // Contrats v9 : à l'intérieur du réseau interne (derrière le NAT du homelab, aucun port ouvert), l'IP publique
        // vue par les pairs n'est PAS joignable : on ne la publie pas (l'entrée externe est l'URL du relais).
        let reflexive: &[SocketAddr] = if self.inside { &[] } else { &self.observed };
        for a in reflexive.iter().take(2).chain(self.local_eps.iter()) {
            if !local.contains(a) {
                local.push(*a);
            }
        }
        local.truncate(MAX_ENDPOINTS);
        let hints: Vec<PeerHint> = self
            .peers
            .values()
            .filter(|p| p.foreign.is_none() && p.endpoint_active(now))
            .take(MAX_HINTS)
            .map(|p| {
                let mut eps: Vec<SocketAddr> = p
                    .endpoint()
                    .into_iter()
                    .filter(|e| !self.relay_addrs.contains_key(e))
                    .collect();
                for c in &p.candidates {
                    if !eps.contains(c) {
                        eps.push(*c);
                    }
                }
                eps.truncate(2);
                PeerHint {
                    node_id: p.node_id,
                    endpoints: eps,
                }
            })
            .collect();
        let links: Vec<LinkInfo> = self
            .local_links(now)
            .into_iter()
            .take(MAX_LINKS)
            .map(|(id, path, rtt)| {
                LinkInfo(
                    id,
                    match path {
                        "lan" => LINK_LAN,
                        "internet" => LINK_INTERNET,
                        "relay" => mesh_proto::LINK_RELAY,
                        _ => LINK_UNKNOWN,
                    },
                    rtt,
                )
            })
            .collect();
        let msg = Hello {
            cert: self.own_cert.clone(),
            reply,
            observed_addr: observed,
            local_endpoints: local,
            hints,
            crl_version: self.crl.version,
            ctx_version: Some(self.ctx_version),
            links,
            relay_clients: self.my_relay_clients.iter().take(64).copied().collect(),
            relay_url: self
                .announce_relay_url
                .clone()
                .or_else(|| self.relay_url.clone()),
            exit: self.exit_offer.clone().filter(|_| self.own.can_exit()),
            nat: Some(self.nat_kind(now).as_u8()).filter(|n| *n != mesh_proto::NAT_UNKNOWN),
            dns_share: crate::dnsshare::validate(&self.own, &self.dns.share).0,
            capabilities: self.capabilities.clone(),
            ssh_port: self.ssh.as_ref().map(|s| s.port),
            ssh_host_key: self.ssh.as_ref().and_then(|s| s.host_key.clone()),
            screen_proto: self.screen.as_ref().map(|s| s.proto.clone()),
            screen_port: self.screen.as_ref().map(|s| s.port),
            pq_mlkem768: true,
            boot_id: self.boot_id,
            agent_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        };
        let ts = self.next_ts();
        match mesh_proto::encode_hello(&self.identity, self.node_id, ts, msg) {
            Ok(p) => Some(p),
            Err(e) => {
                debug!(error = %e, "encode hello");
                None
            }
        }
    }

    // --------------------------------------------------------------- timers

    pub fn on_hello_tick<I: PacketIo>(&mut self, io: &mut I) {
        let now = Instant::now();
        // L'autorité (ou une réplique) reconstruit le contexte à chaque changement d'état : on relit le fichier.
        if self.admission.is_some()
            && let Some(c) = self.persist.as_ref().and_then(|p| p.load_context())
        {
            self.adopt_context(c, None, false, io);
        }
        let _ = self.flush_handover_hellos(now, io);
        let mut targets: Vec<SocketAddr> = Vec::new();
        let push = |a: SocketAddr, t: &mut Vec<SocketAddr>| {
            if !t.contains(&a) {
                t.push(a);
            }
        };
        let own_nat = self.nat_kind(now);
        let mut spray: Vec<SocketAddr> = Vec::new();
        // Cibles des meshes voisins (Contrats v33) : Hello réduit, jamais celui du mesh local.
        let mut ftargets: Vec<(SocketAddr, mesh_core::MeshId)> = Vec::new();
        for p in self.peers.values_mut() {
            if let Some(f) = &p.foreign {
                let mid = f.mesh_id;
                let mut push_f = |a: SocketAddr| {
                    if !ftargets.iter().any(|(x, _)| *x == a) {
                        ftargets.push((a, mid));
                    }
                };
                if let Some(ep) = p.endpoint() {
                    push_f(ep);
                }
                // Sur le relais du voisin : le direct est retenté périodiquement (recul exponentiel), comme dans le mesh local.
                let on_relay = p.shared.relay_ep().is_some() && p.endpoint() == p.shared.relay_ep();
                if (!p.endpoint_active(now) || on_relay) && p.probe.window(now) {
                    for c in &p.candidates {
                        push_f(*c);
                    }
                }
                continue;
            }
            if let Some(ep) = p.endpoint() {
                push(ep, &mut targets);
            }
            let on_relay = p.shared.relay_ep().is_some() && p.endpoint() == p.shared.relay_ep();
            if !p.endpoint_active(now) || on_relay {
                // Recul exponentiel borné (2 s -> 60 s) : le direct est retenté périodiquement, sans boucle coûteuse.
                if p.probe.window(now) {
                    for c in &p.candidates {
                        push(*c, &mut targets);
                    }
                    // Prédiction de port bornée : nous derrière un NAT indépendant, le pair derrière un NAT dépendant.
                    if on_relay {
                        let cands: Vec<SocketAddr> = p.candidates.clone();
                        spray.extend(crate::nat::spray_targets(own_nat, p.nat, &cands));
                    }
                } else if on_relay {
                    for c in &p.candidates {
                        if c.is_ipv6() && crate::nat::is_global_ip(c.ip()) {
                            push(*c, &mut targets);
                        }
                    }
                }
            } else {
                p.probe.reset();
            }
        }
        for a in self.punch.active(now) {
            push(a, &mut targets);
        }
        for a in &self.seed_addrs {
            push(*a, &mut targets);
        }
        for a in spray {
            push(a, &mut targets);
        }
        targets.retain(|a| !self.local_eps.contains(a));
        self.fed_punch
            .retain(|(_, _, t)| now.saturating_duration_since(*t).as_secs() < 60);
        for (a, m) in self
            .fed_seed_addrs
            .iter()
            .map(|(a, m)| (*a, *m))
            .chain(self.fed_punch.iter().map(|(a, m, _)| (*a, *m)))
        {
            if !ftargets.iter().any(|(x, _)| *x == a) {
                ftargets.push((a, m));
            }
        }
        ftargets.retain(|(a, _)| !self.local_eps.contains(a) && !targets.contains(a));
        for (a, m) in ftargets.iter().take(64) {
            if let Some(l) = self.fed_link(m).cloned()
                && let Some(pkt) = self.build_hello_foreign(&l, false, None)
            {
                io.udp(*a, &pkt);
            }
        }
        self.fed_relay_bootstrap(io);
        // Amorçage par le relais WSS : aucun pair connu ou aucun pair ne répond en direct.
        let boot = self.relay_up
            && !self.any_connected()
            && now.saturating_duration_since(self.relay_boot) >= Duration::from_secs(2);
        if targets.is_empty() && !boot {
            return;
        }
        if let Some(pkt) = self.build_hello(false, None) {
            for t in targets {
                io.udp(t, &pkt);
            }
            if boot {
                self.relay_boot = now;
                let sent = io.relay_wss(RELAY_ANY, &pkt);
                self.boot_hellos += 1;
                if self.boot_hellos == 1 || self.boot_hellos.is_multiple_of(15) {
                    info!(
                        n = self.boot_hellos,
                        sent, "amorçage par le relais : Hello envoyé, aucun pair connecté"
                    );
                }
            }
        }
    }

    pub fn on_timer<I: PacketIo>(&mut self, out: &mut [u8], io: &mut I) {
        let now = Instant::now();
        self.wg_rl.reset_count();
        if self.admission.is_some()
            && now.saturating_duration_since(self.last_ctx_poll) >= Duration::from_millis(500)
        {
            self.last_ctx_poll = now;
            if let Some(c) = self.persist.as_ref().and_then(|p| p.load_context()) {
                self.set_context(c, io);
            }
        }
        self.relay_fallback(now);
        let _ = self.flush_handover_hellos(now, io);
        let mut up_changed = self.consent.purge_expired(mesh_core::now_secs());
        for p in self.peers.values_mut() {
            let timer = p.shared.tunn().update_timers(out);
            match timer {
                TunnResult::WriteToNetwork(d) => {
                    if let Some(ep) = p.endpoint() {
                        p.note_tx(ep, d, now);
                        io.udp(ep, d);
                    }
                }
                TunnResult::Err(e) => debug!(peer = %p.node_id.short(), ?e, "timer"),
                _ => {}
            }
            // Renégociation proactive d'une session qui vieillit (tunnel au repos compris).
            // Le verrou du Tunn est pris en deux temps (un verrou std n'est pas réentrant).
            let age = p.shared.tunn().time_since_last_handshake();
            if p.up
                && let Some(ep) = p.endpoint()
                && let Some(age) = age
                && rekey_due(age, self.node_id.0 < p.node_id.0, self.rekey_after)
            {
                let init = p.shared.tunn().format_handshake_initiation(out, false);
                if let TunnResult::WriteToNetwork(d) = init {
                    debug!(peer = %p.node_id.short(), age_s = age.as_secs(), "renégociation du handshake");
                    p.note_tx(ep, d, now);
                    io.udp(ep, d);
                }
            }
            let c = p.is_connected(now);
            if c != p.up {
                p.up = c;
                up_changed = true;
                if c {
                    info!(peer = %p.node_id.short(), name = %p.cert.name, "pair connecté");
                } else {
                    info!(peer = %p.node_id.short(), name = %p.cert.name, "pair déconnecté");
                }
            }
        }
        if up_changed {
            self.refresh_routes();
        }
        // Relance (perte UDP) et rotation horaire (PQ Forward Secrecy) de la PSK ML-KEM-768.
        const PQ_ROTATE_AFTER: Duration = Duration::from_secs(3600);
        let pq_due: Vec<(NodeId, SocketAddr)> = self
            .peers
            .values()
            .filter(|p| {
                p.pq_supported
                    && self.node_id.0 < p.node_id.0
                    && (!p.pq_active
                        || p.pq_established_at
                            .is_some_and(|t| now.saturating_duration_since(t) >= PQ_ROTATE_AFTER))
            })
            .filter_map(|p| p.endpoint().map(|ep| (p.node_id, ep)))
            .collect();
        for (pid, ep) in pq_due {
            self.maybe_send_pq_init(pid, ep, now, io);
        }
        if self
            .fed_recheck_at
            .is_some_and(|t| mesh_core::now_secs() >= t)
        {
            self.fed_refresh();
        }
        self.maybe_renew(io);
        self.update_exit(now);
        self.refresh_dns_domains();
        // Pairs sans aucun signe de vie depuis une heure (nœud remplacé, appareil disparu) : oubliés.
        let linked_ids: std::collections::HashSet<NodeId> = self
            .peers
            .values()
            .filter(|p| {
                p.links_at
                    .is_some_and(|t| now.saturating_duration_since(t) < crate::peer::LINKS_TTL)
            })
            .flat_map(|p| p.links.iter().map(|l| l.0))
            .collect();
        let forgotten: Vec<NodeId> = self
            .peers
            .values()
            .filter(|p| {
                now.saturating_duration_since(p.last_alive()) >= crate::peer::PEER_FORGET_AFTER
                    && !linked_ids.contains(&p.node_id)
            })
            .map(|p| p.node_id)
            .collect();
        if !forgotten.is_empty() {
            for id in forgotten {
                if self.remove_peer(&id) {
                    info!(peer = %id.short(), "aucun signe de vie depuis une heure, pair oublié");
                }
            }
            self.refresh_routes();
        }
        // Certificats expirés
        let nows = mesh_core::now_secs();
        let expired: Vec<NodeId> = self
            .peers
            .values()
            .filter(|p| p.cert.is_expired(nows))
            .map(|p| p.node_id)
            .collect();
        if !expired.is_empty() {
            for id in expired {
                if let Some(p) = self.peers.remove(&id) {
                    info!(peer = %id.short(), "certificat expiré, pair retiré");
                    self.by_index.remove(&p.index);
                    self.by_wg.remove(&p.cert.wg_key.0);
                }
            }
            self.refresh_routes();
        }
    }

    // --------------------------------------------------------------- statut

    /// Liens locaux : pairs avec un handshake récent (< `LINK_FRESH`), chemin selon l'endpoint, RTT.
    fn local_links(&self, now: Instant) -> Vec<(NodeId, &'static str, Option<u32>)> {
        let mut v: Vec<_> = self
            .peers
            .values()
            .filter(|p| p.foreign.is_none())
            .filter_map(|p| {
                let (hs, _, _, _, rtt) = p.shared.tunn().stats();
                let age = handshake_age(hs, p.shared.last_handshake(), now)?;
                (age < crate::peer::LINK_FRESH)
                    .then(|| (p.node_id, self.path_of(p.endpoint()), rtt))
            })
            .collect();
        v.sort_by_key(|l| l.0);
        v
    }

    pub fn status(&self) -> Status {
        self.status_at(Instant::now())
    }

    /// Statut à l'instant `now` (testable : on avance l'horloge pour vieillir les pairs).
    pub fn status_at(&self, now: Instant) -> Status {
        // Nœuds cités comme liens frais par un autre pair : vivants même sans échange direct avec nous.
        let linked: std::collections::HashSet<NodeId> = self
            .peers
            .values()
            .filter(|p| {
                p.links_at
                    .is_some_and(|t| now.saturating_duration_since(t) < crate::peer::LINKS_TTL)
            })
            .flat_map(|p| p.links.iter().map(|l| l.0))
            .collect();
        let mut peers: Vec<PeerStatus> = self
            .peers
            .values()
            .map(|p| {
                let idle = now.saturating_duration_since(p.last_alive());
                let offline =
                    idle >= crate::peer::PEER_OFFLINE_AFTER && !linked.contains(&p.node_id);
                let (hs, tx, rx, _loss, rtt) = p.shared.tunn().stats();
                let state = if p.endpoint().is_none() {
                    "no-endpoint"
                } else if p.is_connected(now) {
                    "connected"
                } else {
                    "handshaking"
                };
                PeerStatus {
                    node_id: p.node_id.to_string(),
                    name: p.display_name(),
                    mesh_ip: Some(p.cert.mesh_ip),
                    mesh_ip6: self.peer_ip6(p),
                    endpoint: p.endpoint().filter(|e| !self.relay_addrs.contains_key(e)),
                    path: self.path_of(p.endpoint()).to_string(),
                    state: state.to_string(),
                    last_handshake_secs: handshake_age(hs, p.shared.last_handshake(), now)
                        .map(|d| d.as_secs()),
                    tx_bytes: tx as u64,
                    rx_bytes: rx as u64,
                    tx_packets: p.shared.packets().1,
                    rx_packets: p.shared.packets().0,
                    rtt_ms: rtt,
                    routes: p.cert.routes.clone(),
                    offline,
                    last_seen_secs: Some(idle.as_secs()),
                    roles: p.cert.roles.clone(),
                    nat: p.nat,
                    capabilities: p.capabilities.clone(),
                    ssh_port: p.ssh_port,
                    ssh_host_key: p.ssh_host_key.clone(),
                    screen_proto: p.screen_proto.clone(),
                    screen_port: p.screen_port,
                    // Un pair étranger n'est jamais « du même propriétaire » (partage de fichiers, services) : le champ est masqué.
                    owner: p.cert.owner.clone().filter(|_| p.foreign.is_none()),
                    owner_sub: p.cert.owner_sub.clone().filter(|_| p.foreign.is_none()),
                    mesh: p.foreign.as_ref().map(|f| f.mesh_name.clone()),
                    mesh_uuid: p.foreign.as_ref().map(|f| f.mesh_id.uuid()),
                    pq_active: p.pq_active,
                    version: p.version.clone(),
                }
            })
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name).then(a.node_id.cmp(&b.node_id)));
        let announced: Vec<(NodeId, &[LinkInfo])> = self
            .peers
            .values()
            .filter(|p| {
                p.foreign.is_none()
                    && p.links_at
                        .is_some_and(|t| now.saturating_duration_since(t) < crate::peer::LINKS_TTL)
            })
            .map(|p| (p.node_id, p.links.as_slice()))
            .collect();
        let topology = build_topology(self.node_id, &self.local_links(now), &announced);
        Status {
            version: env!("CARGO_PKG_VERSION").to_string(),
            mesh_name: self.mesh.name.clone(),
            mesh_uuid: self.mesh.mesh_id.uuid(),
            node_id: self.node_id.to_string(),
            node_name: self.own.name.clone(),
            mesh_ip: Some(self.own.mesh_ip),
            mesh_ip6: self.ip6_of(self.own.mesh_ip),
            listen_port: self.listen_port,
            nat_type: self.nat_kind(now),
            public_endpoints: self.public_endpoints(now),
            observed_endpoints: self.observed.clone(),
            local_endpoints: self.local_eps.clone(),
            peers,
            updated_at: mesh_core::now_secs(),
            crl_version: self.crl.version,
            ctx_version: self.ctx_version,
            cert_serial: self.own.serial,
            cert_expires_at: self.own.expires_at,
            topology,
            authority_ip: if self.identity.public() == self.mesh.authority_key {
                Some(self.own.mesh_ip)
            } else {
                // Réplique d'autorité joignable d'abord (l'ordre de la table est quelconque : un pair au lien mort
                // faisait échouer les invitations Android), puis la plus petite IP, pour un choix stable.
                self.peers
                    .values()
                    .filter(|p| self.is_authority_cert(&p.cert))
                    .min_by_key(|p| (!p.is_connected(now), p.cert.mesh_ip))
                    .map(|p| p.cert.mesh_ip)
            },
            can_invite: self.own.can_invite(),
            internal_network: self.inside,
            exit_offering: self.exit_offer.is_some() && self.own.can_exit(),
            exit_offering_v6: self.exit_offer.as_ref().is_some_and(|o| o.v6)
                && self.own.can_exit()
                && self.ip6.is_some(),
            capabilities: self.capabilities.clone(),
            node_role: self.own.node_role(),
            consents: self.consent.snapshot(mesh_core::now_secs()),
            ssh_port: self.ssh.as_ref().map(|s| s.port),
            ssh_host_key: self.ssh.as_ref().and_then(|s| s.host_key.clone()),
            screen_proto: self.screen.as_ref().map(|s| s.proto.clone()),
            screen_port: self.screen.as_ref().map(|s| s.port),
            owner: self.own.owner.clone(),
            owner_sub: self.own.owner_sub.clone(),
            exit_nodes: self.exit_nodes(now),
            exit_selected: self
                .exit_active
                .first()
                .copied()
                .or(self.exit_sel.node)
                .map(|n| n.to_string()),
            exit_mode: self.exit_sel.mode.as_str().to_string(),
            exit_set: self.exit_sel.names.clone(),
            exit_all: self.exit_sel.all,
            exit_elected: if self.exit_sel.mode == exit::ExitMode::Balance {
                None
            } else {
                self.exit_active.first().map(|n| n.to_string())
            },
            exit_route_on: self.exit_route_on,
            exit_route_v6: self.exit_route_on
                && self.ip6.is_some()
                && self.exit_active.iter().any(|id| {
                    self.peers
                        .get(id)
                        .and_then(|p| p.exit.as_ref())
                        .is_some_and(|o| o.v6)
                }),
            exit_kill_switch: self.exit_sel.kill_switch,
            exit_allow_lan: self.exit_sel.allow_lan,
            dns_enabled: self.dns.active_ip().is_some(),
            dns_suffix: if self.dns.active_ip().is_some() {
                self.dns.suffix.clone()
            } else {
                String::new()
            },
            dns_ip: self.dns.active_ip(),
            dns_ip6: self.dns_targets().v6,
            dns_share_own: crate::dnsshare::validate(&self.own, &self.dns.share).0,
            dns_share_cfg: self.dns.share.clone(),
            dns_use_shared: self.dns.use_shared,
            dns_shared: self.dns_shared_status(now),
            federations: self.federation_views(),
            egress: self
                .ctx_signed
                .as_ref()
                .and_then(|s| s.decode_unverified().ok())
                .and_then(|c| c.policy)
                .and_then(|p| p.egress)
                .map(|ep| {
                    let stats = self
                        .egress_filter
                        .as_ref()
                        .map(|e| e.stats())
                        .unwrap_or_default();
                    mesh_core::EgressStatusSnapshot {
                        mode: ep.mode,
                        kill_switch_locked: ep.kill_switch_locked,
                        active_gateway: self
                            .exit_active
                            .first()
                            .map(|n| n.to_string())
                            .or_else(|| ep.egress_gateways.first().cloned()),
                        filter_enabled: ep.filter.enabled,
                        site_gateways_count: ep.site_gateways.len(),
                        dns_proxy_running: false,
                        kill_switch_applied: false,
                        blocked_packets: stats.denied,
                        upload_alerts: stats.alerts,
                        stats,
                    }
                }),
        }
    }

    /// Construit le hook temps réel Egress si ce nœud porte le rôle `egress-gateway` et dispose d'un moteur.
    /// Le test `engine.is_enabled()` (atomique sans verrou) est effectué dans `EgressHook::denies`,
    /// permettant un rechargement à chaud immédiat sur le chemin rapide Linux comme sur le chemin portable.
    fn egress_hook(&self) -> Option<crate::table::EgressHook> {
        if !mesh_core::roles_allow_egress_gateway(&self.own.roles) {
            return None;
        }
        let engine = self.egress_filter.clone()?;
        let mut local_ulas: Vec<Ipv6Net> = self.ip6.into_iter().collect();
        for l in &self.fed_links {
            local_ulas.push(l.peer.ula_prefix);
        }
        let mut gateway_dns_ips = vec![IpAddr::V4(self.own.mesh_ip)];
        if let Some(ip) = self.dns.active_ip()
            && !gateway_dns_ips.contains(&IpAddr::V4(ip))
        {
            gateway_dns_ips.push(IpAddr::V4(ip));
        }
        if let Some(ip6) = self.ip6_of(self.own.mesh_ip) {
            gateway_dns_ips.push(IpAddr::V6(ip6));
        }
        Some(crate::table::EgressHook {
            engine,
            mesh_cidr: self.mesh.address_space,
            local_ulas,
            gateway_dns_ips,
        })
    }

    /// DNS partagés reçus, pour le statut : un par (domaine, nœud), `used` pour celui que ce moteur interroge.
    fn dns_shared_status(&self, now: Instant) -> Vec<crate::SharedDnsStatus> {
        let offers = self.dns_share_offers(now);
        let used = if self.dns.use_shared {
            crate::dnsshare::used(&offers)
        } else {
            Vec::new()
        };
        let mut v: Vec<crate::SharedDnsStatus> = offers
            .iter()
            .map(|o| crate::SharedDnsStatus {
                domain: o.domain.clone(),
                node_id: o.node_id.to_string(),
                node: o.name.clone(),
                servers: o.servers.clone(),
                used: used.iter().any(|(d, n)| *d == o.domain && *n == o.node_id),
            })
            .collect();
        v.sort_by(|a, b| a.domain.cmp(&b.domain).then(a.node.cmp(&b.node)));
        v
    }

    // -------------------------------------------------- nœud de sortie (v11)

    /// Choix de la sortie à chaud : routes du moteur reconstruites, routes système recalculées au prochain tour.
    pub fn set_exit(&mut self, sel: ExitSelection) {
        if self.exit_sel == sel {
            return;
        }
        info!(exit = ?sel.node.map(|n| n.short()), names = ?sel.names, all = sel.all, mode = sel.mode.as_str(), kill_switch = sel.kill_switch, allow_lan = sel.allow_lan, "sortie choisie");
        let same = |a: &ExitSelection| (a.node, a.names.clone(), a.all, a.mode, a.kill_switch);
        if same(&self.exit_sel) != same(&sel) {
            self.exit_route_on = false; // nouvelle sortie : la route ne repart que quand elle est joignable
            self.exit_elector.reset();
        }
        self.exit_sel = sel;
        self.exit_down_since = Some(Instant::now());
        self.recompute_exit(Instant::now());
        self.refresh_routes();
        self.update_exit(Instant::now());
    }

    /// Demande un renouvellement immédiat du certificat (un rôle vient d'être accordé).
    pub fn renew_now(&mut self) {
        self.renew_now = true;
        self.renew_next = Instant::now();
        self.renew_backoff = RENEW_BACKOFF_MIN;
    }

    /// Sorties candidates du choix courant, dans l'ordre du choix (par NOM : l'identité d'un pod change à chaque
    /// redémarrage ; plusieurs identités du même nom : la plus récente). Repli : l'ancien choix par `node_id`.
    fn exit_candidates(&self) -> Vec<exit::Cand> {
        let sel = &self.exit_sel;
        let names: Vec<(NodeId, String)> = self
            .peers
            .values()
            .filter(|p| p.exit.is_some())
            .map(|p| (p.node_id, p.display_name()))
            .collect();
        let mut by_name: HashMap<&str, &Peer> = HashMap::new();
        let name_of = |p: &Peer| {
            names
                .iter()
                .find(|(id, _)| *id == p.node_id)
                .map(|(_, n)| n.as_str())
                .unwrap_or("")
        };
        for p in self.peers.values().filter(|p| p.exit.is_some()) {
            let e = by_name.entry(name_of(p)).or_insert(p);
            if p.cert.serial > e.cert.serial {
                *e = p;
            }
        }
        let mut picked: Vec<&Peer> = Vec::new();
        if sel.all {
            // « toutes les sorties » ne comprend jamais celles d'un mesh voisin : elles se choisissent par `nom@mesh`.
            let mut v: Vec<&Peer> = by_name
                .values()
                .copied()
                .filter(|p| p.foreign.is_none())
                .collect();
            v.sort_by(|a, b| a.cert.name.cmp(&b.cert.name));
            picked = v;
        } else if !sel.names.is_empty() {
            for n in &sel.names {
                if let Some(p) = by_name.get(n.as_str())
                    && !picked.iter().any(|q| q.node_id == p.node_id)
                {
                    picked.push(p);
                }
            }
        } else if let Some(p) = sel
            .node
            .and_then(|id| self.peers.get(&id))
            .filter(|p| p.exit.is_some())
        {
            picked.push(p);
        }
        picked
            .into_iter()
            .map(|p| exit::Cand {
                id: p.node_id,
                online: p.up,
                rtt_ms: p.shared.tunn().stats().4,
            })
            .collect()
    }

    /// Recalcule les pairs qui portent la route par défaut ; vrai si l'ensemble a changé.
    fn recompute_exit(&mut self, now: Instant) -> bool {
        let cands = self.exit_candidates();
        let active: Vec<NodeId> = match self.exit_sel.mode {
            exit::ExitMode::Fixed => cands.first().map(|c| c.id).into_iter().collect(),
            exit::ExitMode::Auto => self.exit_elector.update(&cands, now).into_iter().collect(),
            exit::ExitMode::Balance => {
                let mut up: Vec<NodeId> = cands.iter().filter(|c| c.online).map(|c| c.id).collect();
                if up.is_empty() {
                    up = cands.iter().map(|c| c.id).collect(); // rien en ligne : tout reste routé vers les sorties (kill switch)
                }
                up.sort();
                up
            }
        };
        if active == self.exit_active {
            return false;
        }
        if self.exit_sel.mode != exit::ExitMode::Fixed || !self.exit_active.is_empty() {
            info!(sorties = ?active.iter().map(|n| n.short()).collect::<Vec<_>>(), "sortie(s) active(s) changée(s)");
        }
        self.exit_active = active;
        true
    }

    /// Une sortie portant la route par défaut est connue et son tunnel est établi.
    fn exit_ok(&self) -> bool {
        self.exit_active
            .iter()
            .any(|id| self.peers.get(id).is_some_and(|p| p.exit.is_some() && p.up))
    }

    /// Recalcule la route par défaut du système (kill switch, repli direct) et l'applique si elle change.
    fn update_exit(&mut self, now: Instant) {
        if self.recompute_exit(now) {
            self.refresh_routes();
        }
        let ok = self.exit_ok();
        if ok {
            self.exit_down_since = None;
        } else if self.exit_down_since.is_none() {
            self.exit_down_since = Some(now);
        }
        let down_for = self
            .exit_down_since
            .map(|t| now.saturating_duration_since(t));
        let on = exit::route_wanted(
            self.exit_sel.wanted(),
            self.exit_sel.kill_switch,
            ok,
            self.exit_route_on,
            down_for,
        );
        self.exit_route_on = on;
        let v6 = on
            && self.ip6.is_some()
            && self.exit_active.iter().any(|id| {
                self.peers
                    .get(id)
                    .and_then(|p| p.exit.as_ref())
                    .is_some_and(|o| o.v6)
            });
        let dns = on
            .then(|| {
                self.exit_active
                    .first()
                    .and_then(|id| self.peers.get(id))
                    .and_then(|p| p.exit.as_ref())
                    .and_then(|o| o.dns)
            })
            .flatten();
        let want = ExitRouting {
            default_route: on,
            v6,
            dns,
            allow_lan: self.exit_sel.allow_lan,
        };
        let cur = self.exit_applied.clone().unwrap_or_default();
        if want != cur {
            self.sink.set_exit(&want);
            self.exit_applied = if want.default_route { Some(want) } else { None };
        }
    }

    /// Accords du mesh avec les compteurs des pairs étrangers acceptés sous chacun (Contrats v34).
    fn federation_views(&self) -> Vec<mesh_core::federation::FederationView> {
        use mesh_core::federation::FederationPeerTraffic;
        let mut views = mesh_crypto::federation::views(
            &self.ctx_federation,
            &self.mesh.mesh_id,
            mesh_core::now_secs(),
        );
        for v in &mut views {
            for p in self.peers.values() {
                let Some(f) = p.foreign.as_ref() else {
                    continue;
                };
                if f.mesh_id.to_string() != v.peer_mesh_id {
                    continue;
                }
                let (_, tx, rx, _, _) = p.shared.tunn().stats();
                let (rxp, txp) = p.shared.packets();
                let path = self.path_of(p.endpoint()).to_string();
                let exit_used = self.exit_active.contains(&p.node_id);
                let t = &mut v.traffic;
                t.peers_seen += 1;
                if path == "relay" {
                    t.peers_relay += 1;
                } else {
                    t.peers_direct += 1;
                }
                t.rx_bytes += rx as u64;
                t.tx_bytes += tx as u64;
                t.rx_packets += rxp;
                t.tx_packets += txp;
                t.exits_used += exit_used as u32;
                t.peers.push(FederationPeerTraffic {
                    name: p.display_name(),
                    path,
                    rx_bytes: rx as u64,
                    tx_bytes: tx as u64,
                    rx_packets: rxp,
                    tx_packets: txp,
                    exit_used,
                });
            }
            v.traffic.peers.sort_by(|a, b| a.name.cmp(&b.name));
        }
        views
    }

    fn exit_nodes(&self, now: Instant) -> Vec<ExitNodeStatus> {
        let cand: Vec<NodeId> = self.exit_candidates().iter().map(|c| c.id).collect();
        let mut v: Vec<ExitNodeStatus> = self
            .peers
            .values()
            .filter_map(|p| {
                let o = p.exit.as_ref()?;
                let idle = now.saturating_duration_since(p.last_alive());
                let (hs, _, _, _, rtt) = p.shared.tunn().stats();
                Some(ExitNodeStatus {
                    node_id: p.node_id.to_string(),
                    name: p.display_name(),
                    mesh: p.foreign.as_ref().map(|f| f.mesh_name.clone()),
                    mesh_ip: Some(p.cert.mesh_ip),
                    online: idle < crate::peer::PEER_OFFLINE_AFTER && p.is_connected(now),
                    path: self.path_of(p.endpoint()).to_string(),
                    rtt_ms: rtt,
                    last_handshake_secs: handshake_age(hs, p.shared.last_handshake(), now)
                        .map(|d| d.as_secs()),
                    dns: o.dns,
                    v6: o.v6,
                    selected: cand.contains(&p.node_id),
                    elected: self.exit_active.contains(&p.node_id),
                })
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name).then(a.node_id.cmp(&b.node_id)));
        v
    }

    /// Nettoyage à l'arrêt : retire les routes.
    pub fn shutdown(&mut self) {
        if self.exit_applied.take().is_some() {
            self.sink.set_exit(&ExitRouting::default());
        }
        if self.sink_routes.as_ref().is_some_and(|r| !r.is_empty()) {
            self.sink.set_routes(&[]);
        }
        if self.sink_routes6.as_ref().is_some_and(|r| !r.is_empty()) {
            self.sink.set_routes6(&[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoRoutes;
    use mesh_core::{Key32, MeshId};
    use mesh_crypto::WgKeys;

    #[derive(Default)]
    struct TestIo {
        udp: Vec<(SocketAddr, Vec<u8>)>,
        tun: Vec<Vec<u8>>,
    }
    impl PacketIo for TestIo {
        fn udp(&mut self, dst: SocketAddr, data: &[u8]) {
            self.udp.push((dst, data.to_vec()));
        }
        fn tun(&mut self, data: &[u8]) {
            self.tun.push(data.to_vec());
        }
    }

    struct Node {
        st: State,
        io: TestIo,
        addr: SocketAddr,
    }

    const SEED: [u8; 32] = [42; 32];

    /// Autorité de test : renouvelle en re-signant avec la clé d'autorité.
    struct TestAdm {
        mesh: MeshParams,
        revoked: Vec<NodeId>,
    }
    impl crate::Admission for TestAdm {
        fn admit_online(
            &self,
            _: &mesh_core::JoinRequestBody,
            _: &mesh_proto::OnlineJoin,
        ) -> Result<mesh_core::AdmissionBundle, String> {
            Err("non".into())
        }
        fn renew(&self, c: &MemberCert) -> Result<SignedCert, String> {
            if self.revoked.contains(&c.node_id) {
                return Err("révoqué".into());
            }
            let now = mesh_core::now_secs();
            let n = MemberCert {
                serial: c.serial + 1,
                issued_at: now,
                expires_at: Some(now + 3600),
                ..c.clone()
            };
            let _ = &self.mesh;
            Ok(mesh_crypto::sign_cert(&DeviceIdentity::from_seed(SEED), &n).unwrap())
        }
    }

    /// Nœud 1 = autorité (clé SEED), nœud 2 = membre ; `validity` = (issued_at, expires_at) du nœud 2.
    fn mk_full(validity: Option<(u64, u64)>) -> (Node, Node, DeviceIdentity, MeshParams) {
        mk_full_in(1, SEED, 1000, validity)
    }

    /// Comme `mk_full`, pour un mesh distinct (`mesh_byte` : identifiant du mesh, `seed` : clé de son autorité, `port` : port UDP).
    fn mk_full_in(
        mesh_byte: u8,
        seed: [u8; 32],
        port: u16,
        validity: Option<(u64, u64)>,
    ) -> (Node, Node, DeviceIdentity, MeshParams) {
        let authority = DeviceIdentity::from_seed(seed);
        let mesh = MeshParams {
            version: 1,
            mesh_id: MeshId([mesh_byte; 16]),
            name: "t".into(),
            epoch: 1,
            address_space: "10.73.0.0/16".parse().unwrap(),
            authority_key: authority.public(),
            created_at: 0,
        };
        let mk = |n: u8, ip: Ipv4Addr, port: u16| {
            let id = if n == 1 {
                DeviceIdentity::from_seed(seed)
            } else {
                DeviceIdentity::generate().unwrap()
            };
            let wg = WgKeys::generate().unwrap();
            let node_id = NodeId([n; 16]);
            let (issued_at, expires_at) = match (n, validity) {
                (2, Some((i, e))) => (i, Some(e)),
                _ => (0, None),
            };
            let cert = MemberCert {
                version: 1,
                mesh_id: mesh.mesh_id,
                node_id,
                name: format!("n{n}"),
                identity_key: id.public(),
                wg_key: wg.public(),
                mesh_ip: ip,
                routes: vec![],
                roles: if n == 2 {
                    vec!["exit".to_string(), "dns".to_string()]
                } else {
                    vec![]
                },
                serial: 1,
                issued_at,
                expires_at,
                owner: None,
                owner_sub: None,
            };
            let signed = mesh_crypto::sign_cert(&authority, &cert).unwrap();
            let addr: SocketAddr = format!("192.0.2.{n}:{port}").parse().unwrap();
            let cfg = EngineConfig {
                mesh: mesh.clone(),
                node_id,
                identity: Arc::new(id),
                wg,
                cert: signed,
                seeds: vec![],
                persistent_keepalive: 25,
                status_file: None,
                admission: (n == 1).then(|| {
                    Arc::new(TestAdm {
                        mesh: mesh.clone(),
                        revoked: vec![],
                    }) as Arc<dyn crate::Admission>
                }),
                revocations: None,
                persist: None,
                commands: None,
                relay_url: None,
                announce_relay_url: None,
                authority_cert: None,
                internal_cidrs: vec![],
                relay_out: None,
                exit_offer: None,
                exit: Default::default(),
                exit_route_assumed: false,
                dns: Default::default(),
                ipv6: true,
                capabilities: Vec::new(),
                ssh: None,
                screen: None,
                egress_filter: None,
                authority_signer: None,
            };
            let st = State::new(cfg, Arc::new(NoRoutes), port, vec![addr]).unwrap();
            Node {
                st,
                io: TestIo::default(),
                addr,
            }
        };
        let _ = Key32([0; 32]);
        (
            mk(1, Ipv4Addr::new(10, 73, 0, 1), port),
            mk(2, Ipv4Addr::new(10, 73, 0, 2), port),
            authority,
            mesh,
        )
    }

    fn mk_nodes() -> (Node, Node) {
        let (a, b, _, _) = mk_full(None);
        (a, b)
    }

    fn pump(a: &mut Node, b: &mut Node) {
        let mut out = vec![0u8; 65536];
        for _ in 0..50 {
            let to_b: Vec<_> = std::mem::take(&mut a.io.udp);
            let to_a: Vec<_> = std::mem::take(&mut b.io.udp);
            if to_b.is_empty() && to_a.is_empty() {
                return;
            }
            for (dst, d) in to_b {
                if dst == b.addr {
                    b.st.on_udp(a.addr, &d, &mut out, &mut b.io);
                }
            }
            for (dst, d) in to_a {
                if dst == a.addr {
                    a.st.on_udp(b.addr, &d, &mut out, &mut a.io);
                }
            }
        }
    }

    fn ipv4(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn two_engines_handshake_and_data() {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        assert_eq!(a.st.peer_count(), 1);
        assert_eq!(b.st.peer_count(), 1);

        let mut out = vec![0u8; 65536];
        let good = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        a.st.on_tun(&good, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(b.io.tun.len(), 1);
        assert_eq!(b.io.tun[0], good);

        // source usurpée : rejetée par B
        let spoof = ipv4(Ipv4Addr::new(10, 99, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        a.st.on_tun(&spoof, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(b.io.tun.len(), 1);

        // destination sans route : ignorée
        let none = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(8, 8, 8, 8));
        a.st.on_tun(&none, &mut out, &mut a.io);
        assert!(a.io.udp.is_empty());

        let s = a.st.status();
        assert_eq!(s.peers.len(), 1);
        assert_eq!(s.peers[0].state, "connected");
        // Handshake terminé et trafic échangé : l'âge du dernier handshake doit être renseigné
        // des deux côtés (initiateur et répondeur).
        assert!(
            s.peers[0].last_handshake_secs.is_some(),
            "A : last_handshake_secs absent"
        );
        assert!(
            b.st.status().peers[0].last_handshake_secs.is_some(),
            "B : last_handshake_secs absent"
        );
    }

    /// Deux meshes sur le même appareil (Contrats v31) : deux moteurs, même plan d'adresses (10.73.0.0/16, mêmes IP, mêmes
    /// identifiants de nœud), autorités différentes. Rien ne passe d'un mesh à l'autre, dans aucun sens.
    #[test]
    fn deux_meshes_sur_un_appareil_ne_se_melangent_pas() {
        let (mut a1, mut b1, _, m1) = mk_full_in(1, [42; 32], 1000, None);
        let (mut a2, mut b2, _, m2) = mk_full_in(2, [43; 32], 2000, None);
        assert_ne!(m1.mesh_id, m2.mesh_id);
        let mut out = vec![0u8; 65536];

        // chaque mesh établit son propre pair
        let h = a1.st.build_hello(false, None).unwrap();
        a1.io.udp.push((b1.addr, h));
        pump(&mut a1, &mut b1);
        let h = a2.st.build_hello(false, None).unwrap();
        a2.io.udp.push((b2.addr, h));
        pump(&mut a2, &mut b2);
        assert_eq!(
            (
                a1.st.peer_count(),
                b1.st.peer_count(),
                a2.st.peer_count(),
                b2.st.peer_count()
            ),
            (1, 1, 1, 1)
        );

        // trafic du mesh 1 : arrive chez b1 et jamais vers un pair (port) du mesh 2 ; et réciproquement
        let p = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        a1.st.on_tun(&p, &mut out, &mut a1.io);
        assert!(
            !a1.io.udp.is_empty() && a1.io.udp.iter().all(|(d, _)| d.port() == 1000),
            "émis vers le mesh 1 seulement"
        );
        pump(&mut a1, &mut b1);
        assert_eq!(b1.io.tun, vec![p.clone()]);
        a2.st.on_tun(&p, &mut out, &mut a2.io);
        assert!(
            !a2.io.udp.is_empty() && a2.io.udp.iter().all(|(d, _)| d.port() == 2000),
            "émis vers le mesh 2 seulement"
        );
        pump(&mut a2, &mut b2);
        assert_eq!(b2.io.tun, vec![p.clone()]);

        // un datagramme du mesh 1 injecté dans les moteurs du mesh 2 (et inversement) n'a aucun effet
        let b2_tun = b2.io.tun.len();
        a1.st.on_tun(&p, &mut out, &mut a1.io);
        for (_, d) in std::mem::take(&mut a1.io.udp) {
            b2.st.on_udp(a1.addr, &d, &mut out, &mut b2.io);
            a2.st.on_udp(a1.addr, &d, &mut out, &mut a2.io);
        }
        let h1 = a1.st.build_hello(false, None).unwrap();
        b2.st.on_udp(a1.addr, &h1, &mut out, &mut b2.io);
        a2.st.on_udp(b1.addr, &h1, &mut out, &mut a2.io);
        assert_eq!(
            (b2.io.tun.len(), b2.st.peer_count(), a2.st.peer_count()),
            (b2_tun, 1, 1)
        );
        let h2 = a2.st.build_hello(false, None).unwrap();
        let b1_tun = b1.io.tun.len();
        b1.st.on_udp(a2.addr, &h2, &mut out, &mut b1.io);
        a1.st.on_udp(b2.addr, &h2, &mut out, &mut a1.io);
        assert_eq!(
            (b1.io.tun.len(), b1.st.peer_count(), a1.st.peer_count()),
            (b1_tun, 1, 1)
        );
        // chaque moteur n'a jamais émis qu'à son propre mesh
        assert!(
            b2.io
                .udp
                .iter()
                .chain(a2.io.udp.iter())
                .all(|(d, _)| d.port() == 2000)
        );
        assert!(
            b1.io
                .udp
                .iter()
                .chain(a1.io.udp.iter())
                .all(|(d, _)| d.port() == 1000)
        );
    }

    fn ipv6(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p
    }

    /// Deux nœuds au handshake établi.
    fn connected_pair() -> (Node, Node) {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        (a, b)
    }

    #[test]
    fn ipv6_paquet_route_vers_le_bon_pair() {
        let (mut a, mut b) = connected_pair();
        let (ia, ib) = (
            a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 1)).unwrap(),
            a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 2)).unwrap(),
        );
        assert_eq!(
            ia,
            mesh_core::ipv6::mesh_ip6(&a.st.mesh.mesh_id, Ipv4Addr::new(10, 73, 0, 1))
        );
        let mut out = vec![0u8; 65536];
        let pkt = ipv6(ia, ib);
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(
            b.io.tun,
            vec![pkt],
            "le paquet IPv6 arrive intact chez le bon pair"
        );
        // et dans l'autre sens
        let back = ipv6(ib, ia);
        b.st.on_tun(&back, &mut out, &mut b.io);
        pump(&mut a, &mut b);
        assert_eq!(a.io.tun, vec![back]);
        // adresse du mesh sans pair, hors mesh, ou IPv6 tronqué : rien ne part
        a.io.udp.clear();
        let inconnu = a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 99)).unwrap();
        a.st.on_tun(&ipv6(ia, inconnu), &mut out, &mut a.io);
        a.st.on_tun(
            &ipv6(ia, "2001:db8::1".parse().unwrap()),
            &mut out,
            &mut a.io,
        );
        a.st.on_tun(&ipv6(ia, ib)[..30], &mut out, &mut a.io);
        assert!(a.io.udp.is_empty());
        // le statut porte l'IPv6 de soi et des pairs
        let s = a.st.status();
        assert_eq!(s.mesh_ip6, Some(ia));
        assert_eq!(s.peers[0].mesh_ip6, Some(ib));
    }

    #[test]
    fn ipv6_source_usurpee_refusee() {
        let (mut a, mut b) = connected_pair();
        let (ia, ib) = (
            a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 1)).unwrap(),
            a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 2)).unwrap(),
        );
        let mut out = vec![0u8; 65536];
        // A emet avec la source d'un autre nœud du mesh, d'une adresse hors mesh, et de l'IPv6 de B lui-même
        for src in [
            a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 7)).unwrap(),
            "2001:db8::1".parse().unwrap(),
            ib,
        ] {
            a.st.on_tun(&ipv6(src, ib), &mut out, &mut a.io);
            pump(&mut a, &mut b);
        }
        assert!(
            b.io.tun.is_empty(),
            "aucune source usurpée n'atteint la TUN de B"
        );
        // une source valide passe toujours
        a.st.on_tun(&ipv6(ia, ib), &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(b.io.tun.len(), 1);
    }

    #[test]
    fn ipv6_coupe_reste_en_ipv4_seul() {
        let (mut a, mut b) = connected_pair();
        let (ia, ib) = (
            a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 1)).unwrap(),
            a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 2)).unwrap(),
        );
        let mut out = vec![0u8; 65536];
        // B coupe l'IPv6 : il refuse les paquets IPv6 reçus (source valide) mais garde l'IPv4
        b.st.ip6 = None;
        a.st.on_tun(&ipv6(ia, ib), &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert!(b.io.tun.is_empty());
        let v4 = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        a.st.on_tun(&v4, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(b.io.tun, vec![v4]);
        // A coupe aussi : plus rien d'IPv6 à émettre, statut sans adresse
        a.st.ip6 = None;
        a.io.udp.clear();
        a.st.on_tun(&ipv6(ia, ib), &mut out, &mut a.io);
        assert!(a.io.udp.is_empty());
        assert_eq!(a.st.status().mesh_ip6, None);
        assert_eq!(a.st.status().dns_ip6, None);
    }

    #[test]
    fn dns_aaaa_en_ipv6_sur_la_tun() {
        let (mut a, _b, _auth, mesh) = mk_full(None);
        let dns_ip = mesh_core::dns::dns_ip(&mesh.address_space).unwrap();
        a.st.dns = crate::DnsConfig {
            enabled: true,
            ip: Some(dns_ip),
            suffix: "t.mesh".into(),
            ..Default::default()
        };
        let dns6 = mesh_core::ipv6::dns_ip6(a.st.ip6.as_ref().unwrap());
        assert_eq!(a.st.status().dns_ip6, Some(dns6));
        let me = a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 1)).unwrap();
        // requête AAAA du nœud lui-même, reçue en IPv6 sur l'adresse magique `<préfixe>::53`
        let mut q = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["N1", "t", "mesh"] {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 28, 0, 1]);
        let mut pkt = crate::dns::build_reply_packet6(me, dns6, 53, &q);
        pkt[40..42].copy_from_slice(&40002u16.to_be_bytes());
        let mut out = vec![0u8; 2048];
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        assert!(a.io.udp.is_empty(), "rien ne part vers un pair");
        assert_eq!(a.io.tun.len(), 1);
        let r = &a.io.tun[0];
        assert_eq!(r[0] >> 4, 6, "réponse en IPv6");
        assert_eq!(&r[8..24], &dns6.octets());
        assert_eq!(&r[24..40], &me.octets());
        assert_eq!(&r[42..44], &40002u16.to_be_bytes());
        assert_eq!(&r[r.len() - 16..], &me.octets(), "AAAA : l'IPv6 du nœud");
        // la même requête A reçue en IPv6 donne l'IPv4
        let mut qa = q.clone();
        let n = qa.len();
        qa[n - 4..n - 2].copy_from_slice(&1u16.to_be_bytes());
        let mut pkt = crate::dns::build_reply_packet6(me, dns6, 53, &qa);
        pkt[40..42].copy_from_slice(&40003u16.to_be_bytes());
        a.io.tun.clear();
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        assert_eq!(&a.io.tun[0][a.io.tun[0].len() - 4..], &[10, 73, 0, 1]);
        // DNS ou IPv6 coupé : plus d'interception
        a.io.tun.clear();
        a.st.ip6 = None;
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        assert!(a.io.tun.is_empty() && a.io.udp.is_empty());
    }

    struct RecPersist(std::sync::Mutex<Vec<String>>);
    impl crate::Persist for RecPersist {
        fn save_revocations(&self, _: &mesh_core::SignedRevocationList) -> Result<(), String> {
            Ok(())
        }
        fn save_cert(&self, _: &SignedCert) -> Result<(), String> {
            Ok(())
        }
        fn save_relay_url(&self, u: &str) -> Result<(), String> {
            self.0.lock().unwrap().push(u.to_string());
            Ok(())
        }
    }

    /// Contrats v9 : seule l'URL annoncée par l'autorité est retenue, une fois, et persistée.
    #[test]
    fn url_de_relais_apprise_de_l_autorite_seulement() {
        let (_a, mut b, _auth, _mesh) = mk_full(None);
        let rec = Arc::new(RecPersist(Default::default()));
        b.st.persist = Some(rec.clone());
        let url = "wss://mesh.example.org/relay";
        // un pair quelconque : ignoré
        b.st.learn_relay_url(false, Some(url));
        assert!(b.st.take_learned_relay_url().is_none());
        // URL invalides de l'autorité : ignorées
        for bad in [
            "http://x/relay",
            "wss://",
            "wss://a b/relay",
            &format!("wss://{}", "a".repeat(300)),
        ] {
            b.st.learn_relay_url(true, Some(bad));
        }
        assert!(b.st.take_learned_relay_url().is_none());
        // l'autorité : retenue, persistée, signalée une seule fois
        b.st.learn_relay_url(true, Some(url));
        assert_eq!(b.st.take_learned_relay_url().as_deref(), Some(url));
        assert!(b.st.take_learned_relay_url().is_none());
        assert_eq!(*rec.0.lock().unwrap(), vec![url.to_string()]);
        // même URL annoncée de nouveau : rien à faire
        b.st.learn_relay_url(true, Some(url));
        assert!(b.st.take_learned_relay_url().is_none());
        assert_eq!(rec.0.lock().unwrap().len(), 1);
        // l'autorité change de nom public : la nouvelle URL remplace l'ancienne (contrats v24)
        b.st.learn_relay_url(true, Some("wss://autre.example/relay"));
        assert_eq!(
            b.st.take_learned_relay_url().as_deref(),
            Some("wss://autre.example/relay")
        );
        assert_eq!(rec.0.lock().unwrap().len(), 2);
    }

    /// Contrats v24 : une `relay_url` enregistrée (ancien nom, ex. alias retiré) est remplacée par celle de l'autorité.
    #[test]
    fn url_de_relais_enregistree_remplacee_par_l_autorite() {
        let (_a, mut b, _auth, _mesh) = mk_full(None);
        b.st.relay_url = Some("wss://ancien.example/relay".into());
        b.st.learn_relay_url(true, Some("wss://mesh.example.org/relay"));
        assert_eq!(
            b.st.take_learned_relay_url().as_deref(),
            Some("wss://mesh.example.org/relay")
        );
        assert_eq!(
            b.st.relay_url.as_deref(),
            Some("wss://mesh.example.org/relay")
        );
        // un pair ordinaire ne peut pas la changer
        b.st.learn_relay_url(false, Some("wss://pirate.example/relay"));
        assert!(b.st.take_learned_relay_url().is_none());
    }

    /// L'autorité annonce `announce_relay_url` dans ses Hello (champ absent sinon).
    #[test]
    fn hello_annonce_l_url_de_relais() {
        let (mut a, _b, _auth, mesh) = mk_full(None);
        a.st.announce_relay_url = Some("wss://mesh.example.org/relay".into());
        let pkt = a.st.build_hello(false, None).unwrap();
        let v = mesh_proto::open(&pkt, &mesh, mesh_core::now_millis()).unwrap();
        assert_eq!(
            v.hello.relay_url.as_deref(),
            Some("wss://mesh.example.org/relay")
        );
    }

    /// Contrats v9 : à l'intérieur du réseau interne, l'endpoint public (reflexif) n'est pas publié ; dehors, il l'est.
    #[test]
    fn endpoint_public_publie_seulement_hors_reseau_interne() {
        let (mut a, b, _auth, mesh) = mk_full(None);
        let public: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        a.st.observed = vec![public];
        let eps = |a: &mut Node| {
            let pkt = a.st.build_hello(false, None).unwrap();
            mesh_proto::open(&pkt, &mesh, mesh_core::now_millis())
                .unwrap()
                .hello
                .local_endpoints
        };
        // sans réseau interne configuré : dehors
        assert!(!a.st.inside);
        assert!(eps(&mut a).contains(&public));
        // 192.0.2.0/24 interne (l'adresse locale de A y est) : à l'intérieur
        a.st.internal_cidrs = vec!["192.0.2.0/24".parse().unwrap()];
        a.st.set_local_endpoints(vec![a.addr]);
        assert!(a.st.inside);
        assert!(a.st.status().internal_network);
        let e = eps(&mut a);
        assert!(
            !e.contains(&public),
            "l'IP publique du homelab ne doit pas être annoncée"
        );
        assert!(e.contains(&a.addr));
        // adresse locale hors des réseaux internes (ex. 4G) : dehors, endpoint public publié
        a.st.set_local_endpoints(vec!["100.64.3.4:51820".parse().unwrap()]);
        assert!(!a.st.inside);
        assert!(
            a.st.observed.is_empty(),
            "changement de réseau : l'adresse publique observée est oubliée"
        );
        a.st.observed = vec![public];
        assert!(eps(&mut a).contains(&public));
        let _ = b;
    }

    #[test]
    fn detection_interieur() {
        let nets: Vec<Ipv4Net> = vec![
            "192.168.0.0/16".parse().unwrap(),
            "10.42.0.0/16".parse().unwrap(),
        ];
        let ep = |s: &str| -> Vec<SocketAddr> { vec![s.parse().unwrap()] };
        assert!(is_inside(&ep("192.168.1.20:51820"), &nets));
        assert!(is_inside(&ep("10.42.3.7:51820"), &nets));
        assert!(!is_inside(&ep("10.43.0.1:51820"), &nets));
        assert!(!is_inside(&ep("100.72.1.2:51820"), &nets), "CGNAT 4G");
        assert!(!is_inside(&ep("192.168.1.20:51820"), &[]));
        assert!(!is_inside(&ep("[2001:db8::1]:51820"), &nets));
    }

    // ---- Banc « client sans UDP » : C (client WSS) <-> P (pod, relais WSS) <-> A (autorité, UDP avec P) ----

    #[derive(Default)]
    struct RIo {
        udp: Vec<(SocketAddr, Vec<u8>)>,
        wss_up: bool,
        wss: Vec<(NodeId, Vec<u8>)>,
        hub: std::collections::HashSet<NodeId>,
        hub_out: Vec<(NodeId, NodeId, Vec<u8>)>,
        inject: Vec<(NodeId, Vec<u8>)>,
    }
    impl PacketIo for RIo {
        fn udp(&mut self, dst: SocketAddr, data: &[u8]) {
            self.udp.push((dst, data.to_vec()));
        }
        fn tun(&mut self, _: &[u8]) {}
        fn relay_inject(&mut self, src: NodeId, payload: &[u8]) {
            self.inject.push((src, payload.to_vec()));
        }
        fn relay_hub_deliver(&mut self, dest: NodeId, src: NodeId, payload: &[u8]) -> bool {
            if self.hub.contains(&dest) {
                self.hub_out.push((dest, src, payload.to_vec()));
                true
            } else {
                false
            }
        }
        fn relay_wss(&mut self, dest: NodeId, payload: &[u8]) -> bool {
            if self.wss_up {
                self.wss.push((dest, payload.to_vec()));
                true
            } else {
                false
            }
        }
    }

    struct RNode {
        st: State,
        io: RIo,
        addr: SocketAddr,
        id: NodeId,
        shims: HashMap<NodeId, SocketAddr>,
    }

    impl RNode {
        /// Comme le moteur : un socket virtuel par nœud distant, enregistré dans le `State`.
        fn shim(&mut self, peer: NodeId) -> SocketAddr {
            let n = self.shims.len() as u16 + 1;
            let a = *self
                .shims
                .entry(peer)
                .or_insert_with(|| SocketAddr::from(([127, 0, 0, 1], 40000 + n)));
            self.st.register_relay_shim(peer, a);
            a
        }
    }

    fn mk_rnode(
        authority: &DeviceIdentity,
        mesh: &MeshParams,
        n: u8,
        authority_cert: Option<SignedCert>,
    ) -> (RNode, SignedCert) {
        let id = if n == 1 {
            DeviceIdentity::from_seed(SEED)
        } else {
            DeviceIdentity::generate().unwrap()
        };
        let wg = WgKeys::generate().unwrap();
        let node_id = NodeId([n; 16]);
        let cert = MemberCert {
            version: 1,
            mesh_id: mesh.mesh_id,
            node_id,
            name: format!("n{n}"),
            identity_key: id.public(),
            wg_key: wg.public(),
            mesh_ip: Ipv4Addr::new(10, 73, 0, n),
            routes: vec![],
            roles: vec![],
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        };
        let signed = mesh_crypto::sign_cert(authority, &cert).unwrap();
        let addr: SocketAddr = format!("192.0.2.{n}:1000").parse().unwrap();
        let cfg = EngineConfig {
            mesh: mesh.clone(),
            node_id,
            identity: Arc::new(id),
            wg,
            cert: signed.clone(),
            seeds: vec![],
            persistent_keepalive: 25,
            status_file: None,
            admission: None,
            revocations: None,
            persist: None,
            commands: None,
            relay_url: None,
            announce_relay_url: None,
            authority_cert,
            internal_cidrs: vec![],
            relay_out: None,
            exit_offer: None,
            exit: Default::default(),
            exit_route_assumed: false,
            dns: Default::default(),
            ipv6: true,
            capabilities: Vec::new(),
            ssh: None,
            screen: None,
            egress_filter: None,
            authority_signer: None,
        };
        let st = State::new(cfg, Arc::new(NoRoutes), 1000, vec![addr]).unwrap();
        (
            RNode {
                st,
                io: RIo::default(),
                addr,
                id: node_id,
                shims: HashMap::new(),
            },
            signed,
        )
    }

    /// Un tour de simulation : acheminement des paquets entre C (WSS), P (relais + UDP vers A) et A.
    fn world_round(c: &mut RNode, p: &mut RNode, a: &mut RNode) {
        let mut out = vec![0u8; 65536];
        // C : l'UDP vers une adresse virtuelle part par le relais WSS ; le reste (seeds injoignables) est perdu
        for (dst, d) in std::mem::take(&mut c.io.udp) {
            if let Some(id) = c.st.relay_addrs.get(&dst).copied() {
                c.st.route_out(id, &d, &mut c.io);
            }
        }
        // WSS C -> P : le relais de P remet à ses clients, sinon au moteur de P
        for (dest, d) in std::mem::take(&mut c.io.wss) {
            if p.io.hub.contains(&dest) {
                p.io.hub_out.push((dest, c.id, d));
            } else {
                p.st.forward_from_client(c.id, dest, &d, &mut p.io);
            }
        }
        // P : paquets injectés (reçus du client), UDP vers A, trames vers C
        for (src, d) in std::mem::take(&mut p.io.inject) {
            let sa = p.shim(src);
            p.st.on_udp(sa, &d, &mut out, &mut p.io);
        }
        for (dst, d) in std::mem::take(&mut p.io.udp) {
            if dst == a.addr {
                a.st.on_udp(p.addr, &d, &mut out, &mut a.io);
            } else if let Some(id) = p.st.relay_addrs.get(&dst).copied() {
                p.st.route_out(id, &d, &mut p.io);
            }
        }
        for (_dest, src, d) in std::mem::take(&mut p.io.hub_out) {
            let sa = c.shim(src);
            c.st.on_udp(sa, &d, &mut out, &mut c.io);
        }
        // A : paquets injectés (trames relayées), UDP vers P
        for (src, d) in std::mem::take(&mut a.io.inject) {
            let sa = a.shim(src);
            a.st.on_udp(sa, &d, &mut out, &mut a.io);
        }
        for (dst, d) in std::mem::take(&mut a.io.udp) {
            if dst == p.addr {
                p.st.on_udp(a.addr, &d, &mut out, &mut p.io);
            } else if let Some(id) = a.st.relay_addrs.get(&dst).copied() {
                a.st.route_out(id, &d, &mut a.io);
            }
        }
    }

    /// Nœud fraîchement enrôlé, seeds injoignables (4G) : il ne connaît que le certificat de l'autorité (bundle) ;
    /// connecté au relais WSS d'un pod MEMBRE, il doit faire son handshake avec l'AUTORITÉ par le relais (un saut par le mesh).
    #[test]
    fn noeud_frais_sans_udp_joint_l_autorite_par_le_relais_d_un_pod() {
        let authority = DeviceIdentity::from_seed(SEED);
        let mesh = MeshParams {
            version: 1,
            mesh_id: MeshId([1; 16]),
            name: "t".into(),
            epoch: 1,
            address_space: "10.73.0.0/16".parse().unwrap(),
            authority_key: authority.public(),
            created_at: 0,
        };
        let (mut a, a_cert) = mk_rnode(&authority, &mesh, 1, None);
        let (mut p, _) = mk_rnode(&authority, &mesh, 2, None);
        let (mut c, _) = mk_rnode(&authority, &mesh, 3, Some(a_cert));
        // A et P se connaissent déjà (UDP direct)
        let hello = a.st.build_hello(false, None).unwrap();
        let mut out = vec![0u8; 65536];
        p.st.on_udp(a.addr, &hello, &mut out, &mut p.io);
        for _ in 0..5 {
            for (dst, d) in std::mem::take(&mut p.io.udp) {
                if dst == a.addr {
                    a.st.on_udp(p.addr, &d, &mut out, &mut a.io);
                }
            }
            for (dst, d) in std::mem::take(&mut a.io.udp) {
                if dst == p.addr {
                    p.st.on_udp(a.addr, &d, &mut out, &mut p.io);
                }
            }
        }
        assert_eq!(a.st.peer_count(), 1);
        // C : relais WSS établi vers P ; l'autorité est déjà un pair (bundle) mais sans endpoint
        assert_eq!(
            c.st.peer_count(),
            1,
            "l'autorité est un pair dès le démarrage"
        );
        c.st.set_relay_up(true);
        c.io.wss_up = true;
        p.st.set_relay_up(true);
        p.io.hub.insert(c.id);
        p.st.set_my_relay_clients(vec![c.id]);
        a.st.set_relay_up(true);
        let a_id = a.id;
        let rep = c.shim(a_id);
        for _ in 0..12 {
            c.st.on_timer(&mut out, &mut c.io);
            c.st.on_hello_tick(&mut c.io);
            p.st.on_hello_tick(&mut p.io);
            a.st.on_hello_tick(&mut a.io);
            for _ in 0..6 {
                world_round(&mut c, &mut p, &mut a);
            }
        }
        let s = c.st.status();
        let pa = s
            .peers
            .iter()
            .find(|x| x.node_id == a_id.to_string())
            .expect("autorité dans le statut");
        assert_eq!(pa.path, "relay", "chemin relais");
        assert_eq!(
            pa.state, "connected",
            "handshake avec l'autorité par le relais : {pa:?}"
        );
        assert_eq!(c.st.peers[&a_id].endpoint(), Some(rep));
        // l'autorité voit le nouveau nœud
        assert!(a.st.peers.contains_key(&c.id), "l'autorité connaît C");
    }

    /// Trois répliques d'autorité (A = rust-mesh-0, P1, P2), un client C accroché au relais WSS de P2 seulement
    /// (Contrats v26). A doit faire son handshake avec C et échanger des paquets, dans les deux sens ; `a_wss` simule
    /// une réplique dont le propre client WSS aboutit (via le répartiteur) sur le relais d'une AUTRE réplique (P1).
    fn trois_repliques(a_wss: bool) {
        let authority = DeviceIdentity::from_seed(SEED);
        let mesh = MeshParams {
            version: 1,
            mesh_id: MeshId([1; 16]),
            name: "t".into(),
            epoch: 1,
            address_space: "10.73.0.0/16".parse().unwrap(),
            authority_key: authority.public(),
            created_at: 0,
        };
        let (a, a_cert) = mk_rnode(&authority, &mesh, 1, None);
        let (p1, _) = mk_rnode(&authority, &mesh, 2, None);
        let (p2, _) = mk_rnode(&authority, &mesh, 3, None);
        let (mut c, _) = mk_rnode(&authority, &mesh, 4, Some(a_cert));
        let mut pods = [a, p1, p2];
        let mut out = vec![0u8; 65536];
        // Les répliques se connaissent (UDP direct, même LAN).
        for i in 0..3 {
            let h = pods[i].st.build_hello(false, None).unwrap();
            for j in 0..3 {
                if i != j {
                    let src = pods[i].addr;
                    let n = &mut pods[j];
                    n.st.on_udp(src, &h, &mut out, &mut n.io);
                }
            }
        }
        for pod in pods.iter_mut() {
            pod.st.set_relay_up(true);
        }
        pods[2].io.hub.insert(c.id);
        pods[2].st.set_my_relay_clients(vec![c.id]);
        if a_wss {
            pods[0].io.wss_up = true;
        }
        c.st.set_relay_up(true);
        c.io.wss_up = true;
        let a_id = pods[0].id;
        c.shim(a_id);
        for _ in 0..16 {
            for pod in pods.iter_mut() {
                pod.st.on_timer(&mut out, &mut pod.io);
                pod.st.on_hello_tick(&mut pod.io);
            }
            c.st.on_timer(&mut out, &mut c.io);
            c.st.on_hello_tick(&mut c.io);
            for _ in 0..6 {
                // pods : UDP entre répliques, adresses virtuelles, paquets injectés, WSS client, remise au client
                for i in 0..3 {
                    let mut udp = Vec::new();
                    for (dst, d) in std::mem::take(&mut pods[i].io.udp) {
                        if let Some(j) = pods.iter().position(|x| x.addr == dst) {
                            udp.push((j, d));
                        } else if let Some(id) = pods[i].st.relay_addrs.get(&dst).copied() {
                            let pod = &mut pods[i];
                            pod.st.route_out(id, &d, &mut pod.io);
                        }
                    }
                    let src = pods[i].addr;
                    for (j, d) in udp {
                        {
                            let n = &mut pods[j];
                            n.st.on_udp(src, &d, &mut out, &mut n.io);
                        }
                    }
                    for (s, d) in std::mem::take(&mut pods[i].io.inject) {
                        let n = &mut pods[i];
                        let sa = n.shim(s);
                        n.st.on_udp(sa, &d, &mut out, &mut n.io);
                    }
                    // WSS de la réplique : aboutit sur P1 (réplique sans le client C)
                    let wss = std::mem::take(&mut pods[i].io.wss);
                    let me = pods[i].id;
                    for (dest, d) in wss {
                        let n = &mut pods[1];
                        n.st.forward_from_client(me, dest, &d, &mut n.io);
                    }
                    for (_dest, src, d) in std::mem::take(&mut pods[i].io.hub_out) {
                        let sa = c.shim(src);
                        c.st.on_udp(sa, &d, &mut out, &mut c.io);
                    }
                }
                // client : adresses virtuelles -> WSS -> relais de P2
                for (dst, d) in std::mem::take(&mut c.io.udp) {
                    if let Some(id) = c.st.relay_addrs.get(&dst).copied() {
                        c.st.route_out(id, &d, &mut c.io);
                    }
                }
                for (dest, d) in std::mem::take(&mut c.io.wss) {
                    let cid = c.id;
                    if pods[2].io.hub.contains(&dest) {
                        continue;
                    }
                    let n = &mut pods[2];
                    n.st.forward_from_client(cid, dest, &d, &mut n.io);
                }
            }
        }
        let cid = c.id;
        let s = pods[0].st.status();
        let pc = s
            .peers
            .iter()
            .find(|x| x.node_id == cid.to_string())
            .expect("C dans le statut de A");
        assert_eq!(
            pc.state, "connected",
            "A doit établir le handshake avec C accroché à P2 : {pc:?}"
        );
        let sc = c.st.status();
        let ca = sc
            .peers
            .iter()
            .find(|x| x.node_id == a_id.to_string())
            .expect("A dans le statut de C");
        assert_eq!(ca.state, "connected", "{ca:?}");
    }

    #[test]
    fn replique_joint_un_client_accroche_a_une_autre_replique() {
        trois_repliques(false);
    }

    #[test]
    fn replique_dont_le_wss_aboutit_sur_une_autre_replique_joint_le_client() {
        trois_repliques(true);
    }

    /// Sans certificat d'autorité (enrôlé par une autorité 0.3.0) : amorçage par RELAY_ANY puis hints.
    #[test]
    fn noeud_sans_certificat_d_autorite_decouvre_les_pairs_par_le_relais() {
        let authority = DeviceIdentity::from_seed(SEED);
        let mesh = MeshParams {
            version: 1,
            mesh_id: MeshId([1; 16]),
            name: "t".into(),
            epoch: 1,
            address_space: "10.73.0.0/16".parse().unwrap(),
            authority_key: authority.public(),
            created_at: 0,
        };
        let (mut a, _a_cert) = mk_rnode(&authority, &mesh, 1, None);
        let (mut p, _) = mk_rnode(&authority, &mesh, 2, None);
        let (mut c, _) = mk_rnode(&authority, &mesh, 3, None);
        // A et P se connaissent déjà (UDP direct)
        let hello = a.st.build_hello(false, None).unwrap();
        let mut out = vec![0u8; 65536];
        p.st.on_udp(a.addr, &hello, &mut out, &mut p.io);
        for _ in 0..5 {
            for (dst, d) in std::mem::take(&mut p.io.udp) {
                if dst == a.addr {
                    a.st.on_udp(p.addr, &d, &mut out, &mut a.io);
                }
            }
            for (dst, d) in std::mem::take(&mut a.io.udp) {
                if dst == p.addr {
                    p.st.on_udp(a.addr, &d, &mut out, &mut p.io);
                }
            }
        }
        assert_eq!(a.st.peer_count(), 1);
        // C : relais WSS établi vers P ; l'autorité est déjà un pair (bundle) mais sans endpoint
        assert_eq!(c.st.peer_count(), 0);
        c.st.set_relay_up(true);
        c.io.wss_up = true;
        p.st.set_relay_up(true);
        p.io.hub.insert(c.id);
        p.st.set_my_relay_clients(vec![c.id]);
        a.st.set_relay_up(true);
        let a_id = a.id;

        for _ in 0..12 {
            c.st.on_timer(&mut out, &mut c.io);
            c.st.on_hello_tick(&mut c.io);
            p.st.on_hello_tick(&mut p.io);
            a.st.on_hello_tick(&mut a.io);
            for _ in 0..6 {
                world_round(&mut c, &mut p, &mut a);
            }
        }
        let s = c.st.status();
        let pa = s
            .peers
            .iter()
            .find(|x| x.node_id == a_id.to_string())
            .expect("autorité dans le statut");
        assert_eq!(pa.path, "relay", "chemin relais");
        assert_eq!(
            pa.state, "connected",
            "handshake avec l'autorité par le relais : {pa:?}"
        );
        // l'autorité voit le nouveau nœud
        assert!(a.st.peers.contains_key(&c.id), "l'autorité connaît C");
    }

    fn relay_pret(n: &mut Node, peer: NodeId) -> SocketAddr {
        let rep: SocketAddr = "127.0.0.1:45999".parse().unwrap();
        n.st.register_relay_shim(peer, rep);
        n.st.set_relay_up(true);
        rep
    }

    /// Un lien sain au repos (handshake récent, plus rien en vol) reste direct malgré un long silence.
    #[test]
    fn lien_sain_au_repos_reste_direct() {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        let bid = b.st.node_id;
        let rep = relay_pret(&mut a, bid);
        let futur = Instant::now() + Duration::from_secs(60);
        a.st.relay_fallback(futur);
        assert_eq!(a.st.peers[&bid].endpoint(), Some(b.addr));
        assert_ne!(a.st.peers[&bid].endpoint(), Some(rep));
    }

    /// Un pair injoignable (initiation directe sans réponse) bascule sur le relais après RELAY_AFTER.
    #[test]
    fn pair_injoignable_bascule_apres_relay_after() {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        let bid = b.st.node_id;
        let rep = relay_pret(&mut a, bid);
        // renégociation émise par A, jamais reçue par B
        let mut out = vec![0u8; 65536];
        a.st.rekey_after = Duration::ZERO;
        for p in a.st.peers.values_mut() {
            p.up = true;
        }
        a.st.on_timer(&mut out, &mut a.io);
        assert!(!a.io.udp.is_empty());
        a.io.udp.clear();
        let t0 = Instant::now();
        a.st.relay_fallback(t0 + RELAY_AFTER - Duration::from_secs(1));
        assert_eq!(a.st.peers[&bid].endpoint(), Some(b.addr), "trop tôt");
        a.st.relay_fallback(t0 + RELAY_AFTER + Duration::from_secs(1));
        assert_eq!(a.st.peers[&bid].endpoint(), Some(rep));
    }

    /// Le rekey proactif ne doit ni bloquer (verrou du Tunn non réentrant) ni rester muet.
    #[test]
    fn rekey_proactif_emet_un_handshake() {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        let mut out = vec![0u8; 65536];
        let pkt = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        // seuil à zéro : les deux côtés (échelonnés ou non) doivent initier
        a.st.rekey_after = Duration::ZERO;
        b.st.rekey_after = Duration::ZERO;
        for p in a.st.peers.values_mut().chain(b.st.peers.values_mut()) {
            p.up = true;
        }
        a.st.on_timer(&mut out, &mut a.io);
        assert!(
            !a.io.udp.is_empty(),
            "A n'a émis aucun handshake de renégociation"
        );
        pump(&mut a, &mut b);
        assert!(a.st.status().peers[0].last_handshake_secs.is_some());
    }

    #[test]
    fn replayed_hello_ignored() {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(true, None).unwrap();
        let mut out = vec![0u8; 65536];
        b.st.on_udp(a.addr, &hello, &mut out, &mut b.io);
        assert_eq!(b.st.peer_count(), 1);
        b.io.udp.clear();
        b.st.on_udp(a.addr, &hello, &mut out, &mut b.io);
        assert!(b.io.udp.is_empty());
    }

    fn crl(
        auth: &DeviceIdentity,
        mesh: &MeshParams,
        version: u64,
        ids: &[NodeId],
    ) -> SignedRevocationList {
        let list = RevocationList {
            mesh_id: mesh.mesh_id,
            version,
            entries: ids
                .iter()
                .map(|n| mesh_core::RevokedEntry {
                    node_id: *n,
                    reason: "test".into(),
                    revoked_at: 1,
                })
                .collect(),
            issued_at: 1,
        };
        mesh_crypto::sign_revocations(auth, &list).unwrap()
    }

    fn connect(a: &mut Node, b: &mut Node) {
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(a, b);
        assert_eq!((a.st.peer_count(), b.st.peer_count()), (1, 1));
    }

    #[test]
    fn revoked_peer_removed_and_hello_rejected() {
        let (mut a, mut b, auth, mesh) = mk_full(None);
        connect(&mut a, &mut b);
        assert_eq!(a.st.publish().snapshot().peers.len(), 1);
        let b_id = NodeId([2; 16]);

        // forgée par un tiers / version non croissante : sans effet
        let thief = DeviceIdentity::generate().unwrap();
        let mut out = vec![0u8; 65536];
        a.st.apply_crl(crl(&thief, &mesh, 1, &[b_id]), None, &mut a.io);
        assert_eq!(a.st.peer_count(), 1);
        assert_eq!(a.st.crl_version(), 0);

        // liste valide : B retiré de la table, table de données republiée, B prévenu
        let signed = crl(&auth, &mesh, 1, &[b_id]);
        a.st.apply_crl(signed.clone(), None, &mut a.io);
        assert_eq!(a.st.peer_count(), 0);
        assert!(a.st.publish().snapshot().peers.is_empty());
        assert!(
            a.st.publish()
                .snapshot()
                .lookup(Ipv4Addr::new(10, 73, 0, 2))
                .is_none()
        );
        assert!(a.io.udp.iter().any(|(d, p)| *d == b.addr
            && mesh_proto::peek_kind(p) == Some(mesh_proto::Kind::Revocations)));
        // monotonie : une liste de version égale ou inférieure est ignorée
        a.st.apply_crl(crl(&auth, &mesh, 1, &[]), None, &mut a.io);
        a.st.apply_crl(crl(&auth, &mesh, 0, &[]), None, &mut a.io);
        assert_eq!(a.st.crl_version(), 1);

        // le Hello de B (version 0) est rejeté, mais B reçoit la liste et apprend sa révocation
        a.io.udp.clear();
        let hello = b.st.build_hello(false, None).unwrap();
        a.st.on_udp(b.addr, &hello, &mut out, &mut a.io);
        assert_eq!(a.st.peer_count(), 0);
        assert_eq!(
            a.io.udp.len(),
            1,
            "seule la liste est renvoyée, pas de Hello de réponse"
        );
        let (dst, pkt) = a.io.udp.remove(0);
        assert_eq!(dst, b.addr);
        assert!(b.st.self_revoked().is_none());
        b.st.on_udp(a.addr, &pkt, &mut out, &mut b.io);
        assert_eq!(b.st.self_revoked(), Some("test"));
        assert_eq!(b.st.crl_version(), 1);
    }

    fn context(
        auth: &DeviceIdentity,
        mesh: &MeshParams,
        version: u64,
        crl: Option<SignedRevocationList>,
        crl_version: u64,
        n_members: u8,
    ) -> mesh_core::SignedContext {
        let members = (0..n_members)
            .map(|i| mesh_core::ContextMember {
                node_id: NodeId([0x40 + i; 16]),
                name: format!("m{i}"),
                mesh_ip: Ipv4Addr::new(10, 73, 1, i + 1),
                identity_key: mesh_core::Key32([i; 32]),
                roles: vec!["member".into()],
                serial: 1,
            })
            .collect();
        let ctx = mesh_core::MeshContext {
            mesh: mesh.clone(),
            version,
            issued_at: 1,
            members,
            crl_version,
            crl,
            voters: vec![],
            entry_points: Default::default(),
            dns: Default::default(),
            federation: Default::default(),
            policy: None,
        };
        mesh_crypto::sign_context(auth, &ctx).unwrap()
    }

    /// Contrats v32 : les accords de fédération du contexte signé sont gardés en mémoire et exposés dans le statut ;
    /// un contexte sans ce champ (ancien) donne une liste vide.
    #[test]
    fn contexte_diffuse_les_accords_de_federation_dans_le_statut() {
        use mesh_core::federation::{
            Exports, FederationAgreement, FederationState, MeshRef, SignedAgreement,
        };
        let (mut a, _b, auth, mesh) = mk_full(None);
        let peer_id = DeviceIdentity::generate().unwrap();
        let me = MeshRef {
            mesh_id: mesh.mesh_id,
            name: mesh.name.clone(),
            authority_key: mesh.authority_key,
            ipv4_range: mesh.address_space,
            ula_prefix: mesh_core::ipv6::mesh_prefix(&mesh.mesh_id),
            seeds: vec![],
            relay_url: String::new(),
        };
        let peer = MeshRef {
            mesh_id: mesh_core::MeshId([0x55; 16]),
            name: "voisin".into(),
            authority_key: peer_id.public(),
            ipv4_range: "172.31.0.0/16".parse().unwrap(),
            ula_prefix: "fd12:3456:789a::/48".parse().unwrap(),
            seeds: vec![],
            relay_url: String::new(),
        };
        let now = mesh_core::now_secs();
        let ag = FederationAgreement {
            serial: 1,
            a: me,
            b: peer,
            exports_a: Exports {
                exits: true,
                ..Default::default()
            },
            exports_b: Exports::default(),
            not_before: now - 10,
            not_after: now + 3600,
            signed_by_a: None,
            signed_by_b: None,
        };
        let signed = SignedAgreement::from_parts(
            ag.clone(),
            Some(mesh_crypto::federation::sign_agreement(&auth, &ag).unwrap()),
            Some(mesh_crypto::federation::sign_agreement(&peer_id, &ag).unwrap()),
        )
        .unwrap();
        assert!(a.st.status().federations.is_empty());
        let mut ctx =
            mesh_crypto::verify_context(&mesh, &context(&auth, &mesh, 4, None, 0, 1)).unwrap();
        ctx.federation = FederationState {
            agreements: vec![signed],
            revocations: vec![],
            ..Default::default()
        };
        let signed_ctx = mesh_crypto::sign_context(&auth, &ctx).unwrap();
        a.st.adopt_context(signed_ctx, None, false, &mut a.io);
        let f = a.st.status().federations;
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].peer_name.as_str(), f[0].state.as_str()),
            ("voisin", "active")
        );
        assert!(f[0].exports_out.exits && f[0].exports_in.is_empty());
    }

    #[test]
    fn contexte_propage_de_pair_a_pair_rejette_le_forge_et_applique_les_revocations() {
        let (mut a, mut b, auth, mesh) = mk_full(None);
        connect(&mut a, &mut b);
        let victim = NodeId([0x77; 16]);
        // A (version 3, 80 membres : plusieurs fragments, avec une révocation embarquée) apprend un contexte de l'autorité.
        let big = context(
            &auth,
            &mesh,
            3,
            Some(crl(&auth, &mesh, 5, &[victim])),
            5,
            80,
        );
        a.st.adopt_context(big, None, false, &mut a.io);
        assert_eq!(a.st.status().ctx_version, 3);
        assert_eq!(b.st.status().ctx_version, 0);
        a.io.udp.clear();
        // Le Hello de B annonce la version 0 : A lui envoie le contexte en fragments ; B l'adopte et applique la liste.
        let mut out = vec![0u8; 65536];
        let hello = b.st.build_hello(false, None).unwrap();
        a.st.on_udp(b.addr, &hello, &mut out, &mut a.io);
        let chunks =
            a.io.udp
                .iter()
                .filter(|(_, p)| mesh_proto::peek_kind(p) == Some(mesh_proto::Kind::ContextChunk))
                .count();
        assert!(
            chunks > 3,
            "contexte attendu en plusieurs fragments, {chunks} reçu(s)"
        );
        pump(&mut a, &mut b);
        assert_eq!(b.st.status().ctx_version, 3, "B n'a pas appris le contexte");
        assert_eq!(
            b.st.crl_version(),
            5,
            "la révocation du contexte n'a pas été appliquée sans le quorum"
        );
        // Ni le contexte plus ancien, ni le contexte forgé par un tiers ne sont adoptés.
        b.st.adopt_context(context(&auth, &mesh, 2, None, 0, 1), None, false, &mut b.io);
        assert_eq!(b.st.status().ctx_version, 3);
        let thief = DeviceIdentity::generate().unwrap();
        b.st.adopt_context(
            context(&thief, &mesh, 9, None, 0, 1),
            None,
            false,
            &mut b.io,
        );
        assert_eq!(b.st.status().ctx_version, 3, "contexte forgé accepté");
        // Un Hello 0.4.x (sans ctx_version) ne reçoit jamais de fragment.
        a.io.udp.clear();
        let old = {
            let mut h = mesh_proto::open(&hello, &a.st.mesh, mesh_core::now_millis())
                .unwrap()
                .hello;
            h.ctx_version = None;
            let ts = b.st.next_ts();
            mesh_proto::encode_hello(&b.st.identity, b.st.node_id, ts, h).unwrap()
        };
        a.st.ctx_sent.clear();
        a.st.on_udp(b.addr, &old, &mut out, &mut a.io);
        assert!(
            !a.io
                .udp
                .iter()
                .any(|(_, p)| mesh_proto::peek_kind(p) == Some(mesh_proto::Kind::ContextChunk))
        );
    }

    #[test]
    fn topology_merges_local_and_announced_links() {
        let n = |i: u8| NodeId([i; 16]);
        let own = n(5);
        let ann = [
            LinkInfo(n(9), LINK_LAN, Some(3)),
            LinkInfo(n(5), LINK_INTERNET, Some(40)),
            LinkInfo(n(2), LINK_INTERNET, None),
        ];
        let local = [(n(2), "lan", Some(1))];
        let edges = build_topology(
            own,
            &local,
            &[
                (n(2), &ann[..]),
                (n(9), &[LinkInfo(n(2), LINK_LAN, None)][..]),
            ],
        );
        // 2-5 (local, LAN : l'annonce de 2 vers 5 est dédupliquée) et 2-9 (annoncé par 2 ET par 9 : une seule arête)
        assert_eq!(edges.len(), 2, "{edges:?}");
        let e25 = edges
            .iter()
            .find(|e| e.a == n(2).to_string() && e.b == n(5).to_string())
            .unwrap();
        assert_eq!(
            (e25.source.as_str(), e25.path.as_str(), e25.rtt_ms),
            ("local", "lan", Some(1))
        );
        assert!(edges.iter().all(|e| e.a < e.b));
    }

    #[test]
    fn announced_links_are_stored_and_expire() {
        let (mut a, mut b, _auth, _mesh) = mk_full(None);
        connect(&mut a, &mut b);
        let mut out = vec![0u8; 65536];
        let b_id = b.st.node_id;
        // B annonce un lien vers un tiers
        let third = NodeId([0xEE; 16]);
        let hello = {
            let st = &mut b.st;
            let mut h = mesh_proto::open(
                &st.build_hello(false, None).unwrap(),
                &st.mesh,
                mesh_core::now_millis(),
            )
            .unwrap()
            .hello;
            h.links = vec![LinkInfo(third, LINK_INTERNET, Some(77))];
            let ts = st.next_ts();
            mesh_proto::encode_hello(&st.identity, st.node_id, ts, h).unwrap()
        };
        a.st.on_udp(b.addr, &hello, &mut out, &mut a.io);
        let s = a.st.status();
        let e = s
            .topology
            .iter()
            .find(|e| e.a == b_id.min(third).to_string() && e.b == b_id.max(third).to_string());
        assert_eq!(
            e.map(|e| (e.rtt_ms, e.source.as_str())),
            Some((Some(77), "annonce"))
        );
        // expiration après LINKS_TTL
        let old = Instant::now().checked_sub(crate::peer::LINKS_TTL + Duration::from_secs(1));
        if let Some(old) = old {
            a.st.peers.get_mut(&b_id).unwrap().links_at = Some(old);
            assert!(a.st.status().topology.iter().all(|e| e.source != "annonce"));
        }
    }

    #[test]
    fn pair_sans_signe_de_vie_est_hors_ligne() {
        let (mut a, mut b, _auth, _mesh) = mk_full(None);
        connect(&mut a, &mut b);
        let b_id = b.st.node_id;
        let now = Instant::now();
        let s = a.st.status_at(now);
        assert!(!s.peers[0].offline, "pair frais : joignable");
        assert!(s.peers[0].last_seen_secs.is_some());
        // 11 minutes plus tard, sans nouveau Hello ni paquet : hors ligne.
        let later = now + crate::peer::PEER_OFFLINE_AFTER + Duration::from_secs(60);
        let s = a.st.status_at(later);
        let p = s
            .peers
            .iter()
            .find(|p| p.node_id == b_id.to_string())
            .unwrap();
        assert!(p.offline && p.last_seen_secs.unwrap() >= 600);
        // Seuls les pairs joignables comptent dans « Pairs ».
        assert_eq!(
            s.peers.iter().filter(|p| !p.offline).count(),
            0,
            "le compte des joignables est vide"
        );
    }

    #[test]
    fn crl_pulled_via_hello_version() {
        // A connaît la liste, B (membre sain C) non : le Hello de B déclenche l'envoi.
        let (mut a, mut b, auth, mesh) = mk_full(None);
        a.st.apply_crl(crl(&auth, &mesh, 4, &[NodeId([9; 16])]), None, &mut a.io);
        a.io.udp.clear();
        connect(&mut a, &mut b);
        assert_eq!(b.st.crl_version(), 4, "B a reçu la liste par le Hello");
        assert_eq!(b.st.peer_count(), 1);
    }

    #[test]
    fn startup_with_own_revocation_is_revoked() {
        let (a, _b, auth, mesh) = mk_full(None);
        drop(a);
        let id = DeviceIdentity::generate().unwrap();
        let wg = WgKeys::generate().unwrap();
        let nid = NodeId([7; 16]);
        let cert = MemberCert {
            version: 1,
            mesh_id: mesh.mesh_id,
            node_id: nid,
            name: "x".into(),
            identity_key: id.public(),
            wg_key: wg.public(),
            mesh_ip: Ipv4Addr::new(10, 73, 0, 9),
            routes: vec![],
            roles: vec![],
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        };
        let cfg = EngineConfig {
            mesh: mesh.clone(),
            node_id: nid,
            identity: Arc::new(id),
            wg,
            cert: mesh_crypto::sign_cert(&auth, &cert).unwrap(),
            seeds: vec![],
            persistent_keepalive: 0,
            status_file: None,
            admission: None,
            revocations: Some(crl(&auth, &mesh, 1, &[nid])),
            persist: None,
            commands: None,
            relay_url: None,
            announce_relay_url: None,
            authority_cert: None,
            internal_cidrs: vec![],
            relay_out: None,
            authority_signer: None,
            exit_offer: None,
            exit: Default::default(),
            exit_route_assumed: false,
            dns: Default::default(),
            ipv6: true,
            capabilities: Vec::new(),
            ssh: None,
            screen: None,
            egress_filter: None,
        };
        let st = State::new(cfg, Arc::new(NoRoutes), 1, vec![]).unwrap();
        assert_eq!(st.self_revoked(), Some("test"));
    }

    #[test]
    fn renewal_swaps_cert_and_peers_follow() {
        let now = mesh_core::now_secs();
        // cert de B : durée 100 s, il lui en reste 10 -> renouvellement dû
        let (mut a, mut b, _auth, _mesh) = mk_full(Some((now - 90, now + 10)));
        connect(&mut a, &mut b);
        assert_eq!(b.st.own_serial(), 1);
        let mut out = vec![0u8; 65536];
        b.io.udp.clear();
        b.st.on_timer(&mut out, &mut b.io);
        assert!(
            b.io.udp.iter().any(|(d, p)| *d == a.addr
                && mesh_proto::peek_kind(p) == Some(mesh_proto::Kind::RenewRequest)),
            "demande de renouvellement envoyée à l'autorité"
        );
        // une seule demande par essai (chaque réplique qui répond émettrait un certificat)
        assert_eq!(
            b.io.udp
                .iter()
                .filter(|(_, p)| mesh_proto::peek_kind(p) == Some(mesh_proto::Kind::RenewRequest))
                .count(),
            1
        );
        pump(&mut a, &mut b);
        assert_eq!(b.st.own_serial(), 2, "nouveau certificat en service");
        assert_eq!(b.st.status().cert_serial, 2);
        assert!(b.st.status().cert_expires_at.unwrap() > now + 3000);
        // les pairs suivent via le Hello (serial supérieur)
        let h = b.st.build_hello(false, None).unwrap();
        a.st.on_udp(b.addr, &h, &mut out, &mut a.io);
        assert_eq!(a.st.peers.get(&NodeId([2; 16])).unwrap().cert.serial, 2);
        // plus de demande tant que la nouvelle échéance est lointaine
        b.io.udp.clear();
        b.st.renew_next = Instant::now();
        b.st.on_timer(&mut out, &mut b.io);
        assert!(
            !b.io
                .udp
                .iter()
                .any(|(_, p)| mesh_proto::peek_kind(p) == Some(mesh_proto::Kind::RenewRequest))
        );
    }

    #[test]
    fn renewal_refused_for_revoked_and_forged_response_ignored() {
        let now = mesh_core::now_secs();
        let (mut a, mut b, auth, mesh) = mk_full(Some((now - 90, now + 10)));
        connect(&mut a, &mut b);
        let b_id = NodeId([2; 16]);
        // l'autorité révoque B sans que B le sache : la demande est refusée
        a.st.apply_crl(crl(&auth, &mesh, 1, &[b_id]), None, &mut a.io);
        a.io.udp.clear();
        let mut out = vec![0u8; 65536];
        b.io.udp.clear();
        b.st.on_timer(&mut out, &mut b.io);
        pump(&mut b, &mut a);
        assert_eq!(
            b.st.own_serial(),
            1,
            "pas de nouveau certificat pour un révoqué"
        );
        // réponse forgée (signée par un tiers) : ignorée
        let thief = DeviceIdentity::generate().unwrap();
        let fake = MemberCert {
            serial: 9,
            expires_at: Some(now + 99_999),
            ..b.st.own.clone()
        };
        let r = mesh_proto::RenewResult {
            cert: Some(mesh_crypto::sign_cert(&thief, &fake).unwrap()),
            error: None,
        };
        let pkt =
            mesh_proto::encode_renew_response(&thief, NodeId([1; 16]), mesh_core::now_millis(), &r)
                .unwrap();
        b.st.on_udp(a.addr, &pkt, &mut out, &mut b.io);
        assert_eq!(b.st.own_serial(), 1);
    }

    /// Fail fast (Contrats v8) : une initiation WG au mac1 faux est rejetée sans DH ni réponse.
    #[test]
    fn initiation_au_mac1_faux_rejetee_avant_tout_dh() {
        let (mut a, _b) = mk_nodes();
        let mut out = vec![0u8; 65536];
        let mut pkt = vec![0x5au8; 148];
        pkt[..4].copy_from_slice(&1u32.to_le_bytes());
        let src: SocketAddr = "198.51.100.9:4000".parse().unwrap();
        let t = Instant::now();
        for _ in 0..1000 {
            a.st.on_udp(src, &pkt, &mut out, &mut a.io);
        }
        let per = t.elapsed() / 1000;
        assert_eq!(
            a.st.dropped_inits, 1000,
            "toutes rejetées par le contrôle mac1"
        );
        assert!(
            a.io.udp.is_empty(),
            "aucune réponse (ni cookie) à un mac1 faux"
        );
        assert_eq!(a.st.peer_count(), 0);
        assert!(
            per < Duration::from_millis(1),
            "rejet en temps borné : {per:?}"
        );
    }

    // ---- Contrats v12 ----

    #[derive(Default)]
    struct RecSink(std::sync::Mutex<Vec<ExitRouting>>);
    impl RouteSink for RecSink {
        fn set_routes(&self, _: &[Ipv4Net]) {}
        fn set_exit(&self, r: &ExitRouting) {
            self.0.lock().unwrap().push(r.clone());
        }
    }

    fn offer(dns: Option<&str>) -> mesh_proto::ExitOffer {
        mesh_proto::ExitOffer {
            v4: true,
            v6: false,
            dns: dns.map(|d| d.parse().unwrap()),
        }
    }

    /// A (client, sans rôle) et B (rôle `exit`, offre une sortie) liés et connectés.
    fn mk_exit_pair() -> (Node, Node, Arc<RecSink>) {
        let (mut a, mut b) = mk_nodes();
        let rec = Arc::new(RecSink::default());
        a.st.sink = rec.clone();
        b.st.exit_offer = Some(offer(Some("1.1.1.1")));
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        let h = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, h));
        pump(&mut a, &mut b);
        let mut out = vec![0u8; 65536];
        let ping = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        a.st.on_tun(&ping, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        a.st.on_timer(&mut out, &mut a.io);
        (a, b, rec)
    }

    fn tcp4(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Vec<u8> {
        let mut p = ipv4(src, dst);
        p[9] = 6;
        p[22..24].copy_from_slice(&port.to_be_bytes());
        p
    }

    fn tcp6(src: Ipv6Addr, dst: Ipv6Addr, port: u16) -> Vec<u8> {
        let mut p = ipv6(src, dst);
        p[6] = 6;
        p[42..44].copy_from_slice(&port.to_be_bytes());
        p
    }

    /// Contrats v29 : le nœud qui annonce `ssh` abandonne les paquets TCP vers son port SSH venant d'un pair non autorisé
    /// (IPv4 et IPv6), sans toucher aux autres ports ; la liste `allow` ouvre l'accès ; sans capacité, aucun filtrage.
    #[test]
    fn ssh_filtre_les_pairs_non_autorises() {
        let (mut a, mut b) = connected_pair();
        let (ipa, ipb) = (Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        let (a6, b6) = (a.st.ip6_of(ipa).unwrap(), a.st.ip6_of(ipb).unwrap());
        let mut out = vec![0u8; 65536];
        let mut envoie = |a: &mut Node, b: &mut Node, pkt: &[u8]| -> bool {
            let avant = b.io.tun.len();
            a.st.on_tun(pkt, &mut out, &mut a.io);
            pump(a, b);
            b.io.tun.len() > avant
        };
        // sans capacité : tout passe
        assert!(envoie(&mut a, &mut b, &tcp4(ipa, ipb, 22)));
        // B annonce ssh (port 22), A n'est ni du même propriétaire ni dans la liste
        b.st.ssh = Some(crate::services::SshConfig {
            port: 22,
            host_key: None,
            allow: vec![],
        });
        b.st.refresh_routes();
        assert!(
            !envoie(&mut a, &mut b, &tcp4(ipa, ipb, 22)),
            "IPv4 vers le port SSH : abandonné"
        );
        assert!(
            !envoie(&mut a, &mut b, &tcp6(a6, b6, 22)),
            "IPv6 vers le port SSH : abandonné"
        );
        assert!(
            envoie(&mut a, &mut b, &tcp4(ipa, ipb, 8090)),
            "autre port TCP : non affecté"
        );
        assert!(
            envoie(&mut a, &mut b, &tcp6(a6, b6, 8090)),
            "autre port IPv6 : non affecté"
        );
        assert!(envoie(&mut a, &mut b, &ipv4(ipa, ipb)), "UDP : non affecté");
        // autorisé par nom (`ssh_allow`)
        let nom = a.st.own.name.clone();
        b.st.ssh = Some(crate::services::SshConfig {
            port: 22,
            host_key: None,
            allow: vec![nom.to_uppercase()],
        });
        b.st.refresh_routes();
        assert!(
            envoie(&mut a, &mut b, &tcp4(ipa, ipb, 22)),
            "pair nommé : accepté (IPv4)"
        );
        assert!(
            envoie(&mut a, &mut b, &tcp6(a6, b6, 22)),
            "pair nommé : accepté (IPv6)"
        );
        // autre port SSH annoncé : le 22 n'est plus filtré, le nouveau port l'est
        b.st.ssh = Some(crate::services::SshConfig {
            port: 2222,
            host_key: None,
            allow: vec![],
        });
        b.st.refresh_routes();
        assert!(envoie(&mut a, &mut b, &tcp4(ipa, ipb, 22)));
        assert!(!envoie(&mut a, &mut b, &tcp4(ipa, ipb, 2222)));
        // le filtre est aussi publié pour les threads de données
        assert_eq!(
            b.st.publish
                .snapshot()
                .services
                .map(|g| g.ports[crate::services::SVC_SSH]),
            Some(2222)
        );
        b.st.ssh = None;
        b.st.refresh_routes();
        assert!(b.st.publish.snapshot().services.is_none());
        assert!(envoie(&mut a, &mut b, &tcp4(ipa, ipb, 2222)));
    }

    /// Contrats v29 : port SSH et clé d'hôte publique voyagent dans le Hello jusqu'au statut du pair ; une clé invalide est ignorée.
    #[test]
    fn ssh_annonce_dans_le_statut() {
        let (mut a, mut b) = mk_nodes();
        let cle = format!("ssh-ed25519 {}", {
            use base64::Engine as _;
            let mut blob = vec![0, 0, 0, 11];
            blob.extend_from_slice(b"ssh-ed25519");
            blob.extend_from_slice(&[0, 0, 0, 32]);
            blob.extend([5u8; 32]);
            base64::engine::general_purpose::STANDARD.encode(blob)
        });
        b.st.ssh = Some(crate::services::SshConfig {
            port: 2200,
            host_key: Some(format!("{cle} root@b")),
            allow: vec![],
        });
        b.st.capabilities = vec!["ssh".to_string()];
        let (sb, h) = (b.st.status(), b.st.build_hello(false, None).unwrap());
        assert_eq!(
            (sb.ssh_port, sb.ssh_host_key.clone()),
            (Some(2200), Some(format!("{cle} root@b"))),
            "le statut local reprend la config brute"
        );
        let v = mesh_proto::open(&h, &b.st.mesh, mesh_core::now_millis()).unwrap();
        assert_eq!(v.hello.ssh_port, Some(2200));
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        let p = &a.st.status().peers[0];
        assert_eq!(
            (p.ssh_port, p.ssh_host_key.as_deref()),
            (Some(2200), Some(cle.as_str())),
            "clé assainie : sans commentaire"
        );
        assert_eq!(p.capabilities, vec!["ssh".to_string()]);
        // Hello d'un nœud sans SSH : l'annonce disparaît
        b.st.ssh = None;
        b.st.capabilities.clear();
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        let p = &a.st.status().peers[0];
        assert_eq!((p.ssh_port, p.ssh_host_key.clone()), (None, None));
    }

    /// Contrats v30 : ssh et écran filtrés ensemble (ports distincts), autorisation indépendante par service, IPv4 et IPv6.
    #[test]
    fn ssh_et_ecran_filtres_ensemble() {
        let (mut a, mut b) = connected_pair();
        let (ipa, ipb) = (Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        let (a6, b6) = (a.st.ip6_of(ipa).unwrap(), a.st.ip6_of(ipb).unwrap());
        let mut out = vec![0u8; 65536];
        let mut envoie = |a: &mut Node, b: &mut Node, pkt: &[u8]| -> bool {
            let avant = b.io.tun.len();
            a.st.on_tun(pkt, &mut out, &mut a.io);
            pump(a, b);
            b.io.tun.len() > avant
        };
        let nom = a.st.own.name.clone();
        let ssh = |allow: Vec<String>| {
            Some(crate::services::SshConfig {
                port: 22,
                host_key: None,
                allow,
            })
        };
        let ecran = |allow: Vec<String>| {
            Some(crate::services::ScreenConfig {
                proto: "vnc".into(),
                port: 5900,
                allow,
            })
        };
        // B offre les deux, A n'est autorisé pour aucun
        b.st.ssh = ssh(vec![]);
        b.st.screen = ecran(vec![]);
        b.st.refresh_routes();
        for (port, v6) in [(22, false), (5900, false), (22, true), (5900, true)] {
            let pkt = if v6 {
                tcp6(a6, b6, port)
            } else {
                tcp4(ipa, ipb, port)
            };
            assert!(
                !envoie(&mut a, &mut b, &pkt),
                "port {port} (v6 : {v6}) : abandonné"
            );
        }
        assert!(
            envoie(&mut a, &mut b, &tcp4(ipa, ipb, 5901)),
            "autre port : non affecté"
        );
        // A autorisé pour l'écran seulement
        b.st.screen = ecran(vec![nom.to_uppercase()]);
        b.st.refresh_routes();
        assert!(
            envoie(&mut a, &mut b, &tcp4(ipa, ipb, 5900))
                && envoie(&mut a, &mut b, &tcp6(a6, b6, 5900)),
            "écran autorisé par nom"
        );
        assert!(
            !envoie(&mut a, &mut b, &tcp4(ipa, ipb, 22)),
            "ssh toujours refusé"
        );
        // l'inverse
        b.st.ssh = ssh(vec!["*".into()]);
        b.st.screen = ecran(vec![]);
        b.st.refresh_routes();
        assert!(
            envoie(&mut a, &mut b, &tcp4(ipa, ipb, 22))
                && !envoie(&mut a, &mut b, &tcp4(ipa, ipb, 5900))
        );
        // écran seul : le port SSH n'est plus filtré
        b.st.ssh = None;
        b.st.refresh_routes();
        assert!(
            envoie(&mut a, &mut b, &tcp4(ipa, ipb, 22))
                && !envoie(&mut a, &mut b, &tcp4(ipa, ipb, 5900))
        );
        assert_eq!(
            b.st.publish.snapshot().services.map(|g| g.ports),
            Some([0, 5900])
        );
        b.st.screen = None;
        b.st.refresh_routes();
        assert!(b.st.publish.snapshot().services.is_none());
        assert!(envoie(&mut a, &mut b, &tcp4(ipa, ipb, 5900)));
    }

    /// Contrats v30 : protocole et port d'écran voyagent dans le Hello jusqu'au statut du pair ; une annonce inconnue est ignorée ;
    /// l'annonce SSH n'est pas affectée.
    #[test]
    fn ecran_annonce_dans_le_statut() {
        let (mut a, mut b) = mk_nodes();
        b.st.ssh = Some(crate::services::SshConfig {
            port: 2200,
            host_key: None,
            allow: vec![],
        });
        b.st.screen = Some(crate::services::ScreenConfig {
            proto: "RDP".into(),
            port: 0,
            allow: vec![],
        });
        b.st.capabilities = vec!["ssh".to_string(), "screen".to_string()];
        let h = b.st.build_hello(false, None).unwrap();
        let v = mesh_proto::open(&h, &b.st.mesh, mesh_core::now_millis()).unwrap();
        assert_eq!(
            (
                v.hello.screen_proto.as_deref(),
                v.hello.screen_port,
                v.hello.ssh_port
            ),
            (Some("RDP"), Some(0), Some(2200)),
            "config brute dans le Hello"
        );
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        let p = &a.st.status().peers[0];
        assert_eq!(
            (p.screen_proto.as_deref(), p.screen_port, p.ssh_port),
            (Some("rdp"), Some(3389), Some(2200)),
            "assaini : minuscules, port par défaut"
        );
        // protocole inconnu : ignoré
        b.st.screen = Some(crate::services::ScreenConfig {
            proto: "x11".into(),
            port: 6000,
            allow: vec![],
        });
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        let p = &a.st.status().peers[0];
        assert_eq!((p.screen_proto.clone(), p.screen_port), (None, None));
        // plus d'écran
        b.st.screen = None;
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        assert_eq!(a.st.status().peers[0].screen_proto, None);
    }

    /// Contrats v28 : les capacités annoncées dans le Hello sont retenues (assainies) et exposées dans le statut du pair,
    /// avec son propriétaire ; le statut local porte les capacités de ce nœud.
    #[test]
    fn capacites_annoncees_dans_le_statut() {
        let (mut a, mut b) = mk_nodes();
        assert!(a.st.status().capabilities.is_empty());
        b.st.capabilities =
            mesh_proto::sanitize_capabilities(&["files".to_string(), "Mauvais Nom".to_string()]);
        assert_eq!(b.st.status().capabilities, vec!["files".to_string()]);
        let h = b.st.build_hello(false, None).unwrap();
        let v = mesh_proto::open(&h, &b.st.mesh, mesh_core::now_millis()).unwrap();
        assert_eq!(v.hello.capabilities, vec!["files".to_string()]);
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        let st = a.st.status();
        assert_eq!(st.peers.len(), 1);
        assert_eq!(st.peers[0].capabilities, vec!["files".to_string()]);
        // un Hello ancien (sans capacité) efface l'annonce
        b.st.capabilities.clear();
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        assert!(a.st.status().peers[0].capabilities.is_empty());
    }

    #[test]
    fn exit_annonce_ignoree_sans_role() {
        let (mut a, mut b) = mk_nodes();
        // A (sans rôle `exit`) veut offrir : rien n'est annoncé
        a.st.exit_offer = Some(offer(None));
        assert!(!a.st.status().exit_offering);
        let h = a.st.build_hello(false, None).unwrap();
        let v = mesh_proto::open(&h, &a.st.mesh, mesh_core::now_millis()).unwrap();
        assert!(v.hello.exit.is_none(), "pas de rôle : pas d'annonce");
        // A triche : annonce quand même (certificat inchangé, donc sans rôle) -> B l'ignore
        a.st.own.roles.push("exit".into());
        let h = a.st.build_hello(false, None).unwrap();
        let v = mesh_proto::open(&h, &a.st.mesh, mesh_core::now_millis()).unwrap();
        assert!(v.hello.exit.is_some());
        a.io.udp.push((b.addr, h));
        pump(&mut a, &mut b);
        assert_eq!(b.st.peer_count(), 1);
        assert!(
            b.st.status().exit_nodes.is_empty(),
            "annonce d'un nœud sans rôle ignorée"
        );
        // B (rôle `exit`) offre : A le liste
        b.st.exit_offer = Some(offer(Some("9.9.9.9")));
        assert!(b.st.status().exit_offering);
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        let l = a.st.status().exit_nodes;
        assert_eq!(l.len(), 1);
        assert_eq!(
            (l[0].name.as_str(), l[0].dns, l[0].selected),
            ("n2", Some("9.9.9.9".parse().unwrap()), false)
        );
    }

    #[test]
    fn exit_route_par_defaut_vers_la_sortie_choisie() {
        let (mut a, mut b, _rec) = mk_exit_pair();
        let mut out = vec![0u8; 65536];
        let inet = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(8, 8, 8, 8));
        // pas de sortie choisie : pas de route
        a.st.on_tun(&inet, &mut out, &mut a.io);
        assert!(a.io.udp.is_empty());
        // le trafic de retour (source Internet) est rejeté tant que B n'est pas la sortie choisie
        let reply = ipv4(Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(10, 73, 0, 1));
        b.st.on_tun(&reply, &mut out, &mut b.io);
        pump(&mut b, &mut a);
        assert!(a.io.tun.is_empty());

        a.st.set_exit(ExitSelection::by_node(Some(NodeId([2; 16])), false, true));
        assert_eq!(
            a.st.status().exit_selected.as_deref(),
            Some(NodeId([2; 16]).to_string().as_str())
        );
        a.st.on_tun(&inet, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(b.io.tun.last(), Some(&inet), "0.0.0.0/0 va au pair choisi");
        // le trafic mesh reste sur son pair, et le retour Internet est maintenant accepté
        let mesh = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        let n = b.io.tun.len();
        a.st.on_tun(&mesh, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(b.io.tun.len(), n + 1);
        b.st.on_tun(&reply, &mut out, &mut b.io);
        pump(&mut b, &mut a);
        assert_eq!(a.io.tun.last(), Some(&reply));

        // retrait : plus de route
        a.st.set_exit(ExitSelection::default());
        let n = b.io.tun.len();
        a.st.on_tun(&inet, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(b.io.tun.len(), n);
    }

    #[test]
    fn exit_ipv6_route_et_retour_internet() {
        let (mut a, mut b, rec) = mk_exit_pair();
        let mut out = vec![0u8; 65536];
        let ia = a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 1)).unwrap();
        let pub6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        // B offre la sortie IPv6 (v6: true)
        b.st.exit_offer = Some(mesh_proto::ExitOffer {
            v4: true,
            v6: true,
            dns: Some("1.1.1.1".parse().unwrap()),
        });
        assert!(b.st.status().exit_offering && b.st.status().exit_offering_v6);
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);

        a.st.set_exit(ExitSelection::by_node(Some(NodeId([2; 16])), false, true));
        let last = || rec.0.lock().unwrap().last().cloned().unwrap();
        assert!(
            last().default_route && last().v6,
            "ExitRouting.v6 doit être vrai"
        );
        let st = a.st.status();
        assert!(st.exit_route_on && st.exit_route_v6);
        assert!(st.exit_nodes[0].v6);

        // Paquet IPv6 de A vers Internet : part vers B et sort sur la TUN de B
        let inet6 = ipv6(ia, pub6);
        a.st.on_tun(&inet6, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(
            b.io.tun.last(),
            Some(&inet6),
            "::/0 vers la sortie IPv6 choisie"
        );

        // Réponse IPv6 d'Internet vers l'ULA de A : revient de B et est acceptée sur la TUN de A
        let reply6 = ipv6(pub6, ia);
        b.st.on_tun(&reply6, &mut out, &mut b.io);
        pump(&mut b, &mut a);
        assert_eq!(a.io.tun.last(), Some(&reply6));

        // Paquet de B dont la source usurpe l'ULA d'un autre nœud du mesh : rejeté par A
        let n_before = a.io.tun.len();
        let spoof_ula = a.st.ip6_of(Ipv4Addr::new(10, 73, 0, 99)).unwrap();
        b.st.on_tun(&ipv6(spoof_ula, ia), &mut out, &mut b.io);
        pump(&mut b, &mut a);
        assert_eq!(
            a.io.tun.len(),
            n_before,
            "source ULA d'un autre nœud rejetée"
        );

        // B n'offre plus que v6: false : ExitRouting.v6 repasse à false et le trafic IPv6 Internet est abandonné
        b.st.exit_offer = Some(mesh_proto::ExitOffer {
            v4: true,
            v6: false,
            dns: Some("1.1.1.1".parse().unwrap()),
        });
        assert!(!b.st.status().exit_offering_v6);
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        assert!(
            last().default_route && !last().v6,
            "ExitRouting.v6 repassé à false"
        );
        assert!(!a.st.status().exit_route_v6 && !a.st.status().exit_nodes[0].v6);
        let n_b = b.io.tun.len();
        a.st.on_tun(&inet6, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(
            b.io.tun.len(),
            n_b,
            "paquet IPv6 vers Internet abandonné quand v6=false"
        );
    }

    #[test]
    fn exit_kill_switch_et_repli_direct() {
        let (mut a, _b, rec) = mk_exit_pair();
        let id = NodeId([2; 16]);
        let mut out = vec![0u8; 65536];
        // sans kill switch : la route système s'active quand la sortie est joignable
        a.st.set_exit(ExitSelection::by_node(Some(id), false, true));
        a.st.on_timer(&mut out, &mut a.io);
        let last = || rec.0.lock().unwrap().last().cloned().unwrap();
        assert!(last().default_route && a.st.status().exit_route_on);
        assert_eq!(
            last().dns,
            Some("1.1.1.1".parse().unwrap()),
            "DNS annoncé par la sortie"
        );
        // sortie perdue : route gardée pendant le délai de grâce, puis repli direct
        a.st.peers.get_mut(&id).unwrap().up = false;
        a.st.update_exit(Instant::now() + Duration::from_secs(2));
        assert!(a.st.exit_route_on);
        a.st.update_exit(Instant::now() + exit::EXIT_GRACE + Duration::from_secs(5));
        assert!(!a.st.exit_route_on && !last().default_route, "repli direct");
        // avec kill switch : la route reste, l'Internet est bloqué (aucune sortie : le moteur n'a pas de pair joignable)
        a.st.set_exit(ExitSelection::by_node(Some(id), true, true));
        a.st.peers.get_mut(&id).unwrap().up = false;
        a.st.update_exit(Instant::now() + exit::EXIT_GRACE * 4);
        assert!(
            a.st.exit_route_on && last().default_route,
            "kill switch : pas de repli"
        );
        // choisie mais jamais annoncée (pair inconnu) : kill switch bloque, sinon direct
        a.st.set_exit(ExitSelection::by_node(Some(NodeId([77; 16])), true, true));
        a.st.update_exit(Instant::now());
        assert!(a.st.exit_route_on);
        a.st.set_exit(ExitSelection::by_node(Some(NodeId([77; 16])), false, true));
        a.st.update_exit(Instant::now());
        assert!(!a.st.exit_route_on);
        // arrêt : routes système défaites
        a.st.set_exit(ExitSelection::by_node(Some(id), true, true));
        a.st.shutdown();
        assert!(!last().default_route);
    }

    /// Contrats v26 : la sortie est retrouvée par NOM (l'ancien `node_id` n'existe plus après un redémarrage de pod).
    #[test]
    fn sortie_retrouvee_par_nom_apres_changement_d_identite() {
        let (mut a, b, _rec) = mk_exit_pair();
        let id = b.st.node_id;
        let mut out = vec![0u8; 65536];
        let inet = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(8, 8, 8, 8));
        // choix par nom, avec un ancien identifiant périmé : la sortie « n2 » est retrouvée
        a.st.set_exit(ExitSelection {
            names: vec!["n2".into()],
            node: Some(NodeId([99; 16])),
            ..Default::default()
        });
        a.st.on_timer(&mut out, &mut a.io);
        let s = a.st.status();
        assert_eq!(s.exit_selected.as_deref(), Some(id.to_string().as_str()));
        assert_eq!(
            (s.exit_mode.as_str(), s.exit_set.clone()),
            ("fixe", vec!["n2".to_string()])
        );
        assert!(s.exit_route_on && s.exit_nodes[0].selected && s.exit_nodes[0].elected);
        a.st.on_tun(&inet, &mut out, &mut a.io);
        assert!(
            !a.io.udp.is_empty(),
            "0.0.0.0/0 vers la sortie retrouvée par nom"
        );
        // ancien choix par identifiant seul : continue de marcher
        a.st.set_exit(ExitSelection::by_node(Some(id), false, true));
        assert_eq!(
            a.st.status().exit_selected.as_deref(),
            Some(id.to_string().as_str())
        );
        // nom inconnu : rien d'actif (et pas de repli sur une autre sortie)
        a.st.set_exit(ExitSelection {
            names: vec!["autre".into()],
            ..Default::default()
        });
        assert_eq!(a.st.status().exit_elected, None);
        // « toutes » + auto : la seule sortie connue est élue
        a.st.set_exit(ExitSelection {
            all: true,
            mode: exit::ExitMode::Auto,
            ..Default::default()
        });
        let s = a.st.status();
        assert_eq!(
            (s.exit_mode.as_str(), s.exit_elected.as_deref()),
            ("auto", Some(id.to_string().as_str()))
        );
        // répartition : la sortie en ligne porte la route, pas d'« élue »
        a.st.set_exit(ExitSelection {
            all: true,
            mode: exit::ExitMode::Balance,
            ..Default::default()
        });
        let s = a.st.status();
        assert_eq!(
            (s.exit_mode.as_str(), s.exit_elected),
            ("repartition", None)
        );
        assert!(s.exit_nodes[0].elected, "la sortie en ligne porte la route");
    }

    /// Kill switch : aucune sortie joignable (aucune connue, ou toutes hors ligne) -> l'Internet reste bloqué.
    #[test]
    fn kill_switch_sans_aucune_sortie_joignable() {
        let (mut a, _b, rec) = mk_exit_pair();
        let id = NodeId([2; 16]);
        let last = || rec.0.lock().unwrap().last().cloned().unwrap();
        let mut out = vec![0u8; 65536];
        a.st.set_exit(ExitSelection {
            all: true,
            mode: exit::ExitMode::Auto,
            kill_switch: true,
            ..Default::default()
        });
        a.st.on_timer(&mut out, &mut a.io);
        assert!(last().default_route);
        a.st.peers.get_mut(&id).unwrap().up = false;
        a.st.update_exit(Instant::now() + exit::EXIT_GRACE * 4);
        assert!(
            a.st.exit_route_on && last().default_route,
            "kill switch : la route reste, rien ne sort"
        );
        // sans kill switch : repli direct après le délai de grâce
        a.st.set_exit(ExitSelection {
            all: true,
            mode: exit::ExitMode::Auto,
            kill_switch: false,
            ..Default::default()
        });
        a.st.peers.get_mut(&id).unwrap().up = false;
        a.st.update_exit(Instant::now() + exit::EXIT_GRACE * 4);
        assert!(!a.st.exit_route_on);
        // aucune sortie connue du tout, kill switch : bloqué
        a.st.set_exit(ExitSelection {
            names: vec!["rien".into()],
            kill_switch: true,
            ..Default::default()
        });
        a.st.update_exit(Instant::now());
        assert!(a.st.exit_route_on);
    }

    #[test]
    fn dns_du_mesh_intercepte_sur_la_tun() {
        let (mut a, _b, _auth, mesh) = mk_full(None);
        let dns_ip = mesh_core::dns::dns_ip(&mesh.address_space).unwrap();
        a.st.dns = crate::DnsConfig {
            enabled: true,
            ip: Some(dns_ip),
            suffix: "t.mesh".into(),
            ..Default::default()
        };
        // requête A pour le nom du nœud lui-même
        let mut q = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["N1", "t", "mesh"] {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut pkt = crate::dns::build_reply_packet(Ipv4Addr::new(10, 73, 0, 1), dns_ip, 53, &q);
        pkt[20..22].copy_from_slice(&40001u16.to_be_bytes());
        let mut out = vec![0u8; 2048];
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        assert!(a.io.udp.is_empty(), "rien ne part vers un pair");
        assert_eq!(a.io.tun.len(), 1);
        let r = &a.io.tun[0];
        assert_eq!(&r[12..16], &dns_ip.octets());
        assert_eq!(&r[16..20], &[10, 73, 0, 1]);
        assert_eq!(&r[22..24], &40001u16.to_be_bytes());
        assert_eq!(&r[r.len() - 4..], &[10, 73, 0, 1], "adresse mesh du nœud");
        let sum = |d: &[u8]| {
            let mut s = 0u32;
            for c in d.chunks(2) {
                s += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
            }
            while s > 0xFFFF {
                s = (s & 0xFFFF) + (s >> 16);
            }
            s as u16
        };
        assert_eq!(sum(&r[..20]), 0xFFFF, "somme IP");
        let mut pseudo = r[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&r[24..26]);
        pseudo.extend_from_slice(&r[20..]);
        assert_eq!(sum(&pseudo), 0xFFFF, "somme UDP");
        // DNS désactivé : le paquet suit la route normale (aucune route vers l'adresse magique : rien n'est écrit)
        a.io.tun.clear();
        a.st.dns.enabled = false;
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        assert!(a.io.tun.is_empty());
        assert_eq!(a.st.status().dns_ip, None);
    }

    // ------------------------------------------------ DNS partagés annoncés par les nœuds (Contrats v25)

    fn dns_query_packet(src: Ipv4Addr, dns_ip: Ipv4Addr, sport: u16, name: &str) -> Vec<u8> {
        let mut q = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut pkt = crate::dns::build_reply_packet(src, dns_ip, 53, &q);
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt
    }

    fn enable_use_shared(n: &mut Node, mesh: &MeshParams) -> Ipv4Addr {
        let dns_ip = mesh_core::dns::dns_ip(&mesh.address_space).unwrap();
        n.st.dns = crate::DnsConfig {
            enabled: true,
            ip: Some(dns_ip),
            suffix: "t.mesh".into(),
            use_shared: true,
            ..Default::default()
        };
        dns_ip
    }

    /// L'annonce d'un nœud sans rôle `dns` est ignorée ; celle d'un nœud avec le rôle est retenue, validée (serveur joignable),
    /// exposée dans le statut et signalée à la plateforme.
    #[test]
    fn dns_partage_annonce_validee_et_statut() {
        let (mut a, mut b, _auth, mesh) = mk_full(None);
        enable_use_shared(&mut a, &mesh);
        // A (autorité, sans rôle `dns`) annonce : B l'ignore
        a.st.dns.share = vec![mesh_core::dns::parse_dns_route("priv.test=10.73.0.1").unwrap()];
        assert!(
            a.st.status().dns_share_own.is_empty(),
            "sans rôle, rien d'annoncé"
        );
        let h = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, h));
        pump(&mut a, &mut b);
        assert!(b.st.status().dns_shared.is_empty());
        // B (rôle `dns`) annonce un serveur joignable (son IP mesh) et un autre non : seul le premier reste
        b.st.dns.share =
            vec![mesh_core::dns::parse_dns_route("Priv.Test=10.73.0.2,8.8.8.8").unwrap()];
        assert_eq!(b.st.status().dns_share_own.len(), 1);
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        let s = a.st.status();
        assert_eq!(s.dns_shared.len(), 1, "{:?}", s.dns_shared);
        let d = &s.dns_shared[0];
        assert_eq!(
            (d.domain.as_str(), d.node.as_str(), d.used),
            ("priv.test", "n2", true)
        );
        assert_eq!(d.servers, ["10.73.0.2".parse::<IpAddr>().unwrap()]);
        assert!(s.dns_use_shared);
        assert_eq!(a.st.sink_dns_domains, Some(vec!["priv.test".to_string()]));
        // utilisation coupée : le statut ne marque plus rien comme utilisé
        a.st.dns.use_shared = false;
        assert!(!a.st.status().dns_shared[0].used);
    }

    /// La requête d'un nom sous le domaine partagé est relayée au serveur annoncé et la réponse revient au client dans la TUN ;
    /// un nom du mesh, un autre domaine ou l'utilisation coupée ne sont pas relayés.
    #[test]
    fn dns_partage_relaye_la_requete_et_rend_la_reponse() {
        let (mut a, mut b, _auth, mesh) = mk_full(None);
        let dns_ip = enable_use_shared(&mut a, &mesh);
        b.st.dns.share = vec![mesh_core::dns::parse_dns_route("priv.test=10.73.0.2").unwrap()];
        let h = b.st.build_hello(false, None).unwrap();
        b.io.udp.push((a.addr, h));
        pump(&mut b, &mut a);
        // serveur DNS local de test : renvoie la requête avec QR=1 et un seul octet de plus
        let srv = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        srv.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let port = srv.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = srv.recv_from(&mut buf).unwrap();
            let mut r = buf[..n].to_vec();
            r[2] |= 0x80;
            r.push(0x55);
            srv.send_to(&r, from).unwrap();
        });
        // le serveur annoncé est redirigé vers le serveur de test (test seulement)
        let id = *a.st.peers.keys().next().unwrap();
        a.st.peers.get_mut(&id).unwrap().dns_share = vec![mesh_core::dns::DnsRoute {
            domain: "priv.test".into(),
            servers: vec!["127.0.0.1".parse().unwrap()],
        }];
        a.st.dns_share_port = port;
        let mut out = vec![0u8; 2048];
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            a.st.set_dns_back(tx);
            let pkt = dns_query_packet(
                Ipv4Addr::new(10, 73, 0, 1),
                dns_ip,
                40002,
                "console.priv.test",
            );
            a.st.on_tun(&pkt, &mut out, &mut a.io);
            let r = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("réponse dans les 5 s")
                .expect("canal ouvert");
            assert_eq!(
                &r[12..16],
                &dns_ip.octets(),
                "la réponse vient de l'adresse magique"
            );
            assert_eq!(&r[16..20], &[10, 73, 0, 1]);
            assert_eq!(&r[22..24], &40002u16.to_be_bytes(), "port du client");
            assert_eq!(&r[28..30], &[0xAB, 0xCD], "identifiant recopié");
            assert!(
                r[30] & 0x80 != 0 && *r.last().unwrap() == 0x55,
                "réponse du serveur annoncé"
            );
            assert!(
                a.io.tun.is_empty() && a.io.udp.is_empty(),
                "rien d'écrit directement"
            );
            // hors domaine partagé, sans relais : REFUSED immédiat dans la TUN, rien de relayé
            let pkt = dns_query_packet(Ipv4Addr::new(10, 73, 0, 1), dns_ip, 40003, "exemple.org");
            a.st.on_tun(&pkt, &mut out, &mut a.io);
            assert_eq!(a.io.tun.len(), 1);
            assert_eq!(a.io.tun[0][31] & 0x0F, 5, "REFUSED");
            // utilisation coupée : le domaine partagé n'est plus relayé non plus
            a.io.tun.clear();
            a.st.dns.use_shared = false;
            let pkt = dns_query_packet(
                Ipv4Addr::new(10, 73, 0, 1),
                dns_ip,
                40004,
                "console.priv.test",
            );
            a.st.on_tun(&pkt, &mut out, &mut a.io);
            assert_eq!(a.io.tun[0][31] & 0x0F, 5, "REFUSED");
            assert!(rx.try_recv().is_err());
        });
        t.join().unwrap();
    }

    // ------------------------------------------------ chemins directs (Contrats v22)

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Le NAT est classé d'après les adresses vues par les pairs, exposé dans le statut et annoncé dans le Hello.
    #[test]
    fn nat_classe_par_les_pairs_et_annonce() {
        let (mut a, _b, _auth, mesh) = mk_full(None);
        a.st.set_local_endpoints(vec![sa("192.168.1.5:1000")]);
        let now = Instant::now();
        assert_eq!(a.st.status().nat_type, crate::nat::NatKind::Inconnu);
        a.st.nat_obs
            .note(NodeId([7; 16]), sa("51.15.0.1:40000"), now);
        assert_eq!(
            a.st.nat_kind(now),
            crate::nat::NatKind::Inconnu,
            "un seul pair"
        );
        a.st.nat_obs
            .note(NodeId([8; 16]), sa("51.15.0.1:40000"), now);
        let st = a.st.status();
        assert_eq!(st.nat_type, crate::nat::NatKind::Independant);
        assert_eq!(st.public_endpoints, vec![sa("51.15.0.1:40000")]);
        let hello = |a: &mut Node| {
            let pkt = a.st.build_hello(false, None).unwrap();
            mesh_proto::open(&pkt, &mesh, mesh_core::now_millis())
                .unwrap()
                .hello
        };
        assert_eq!(hello(&mut a).nat, Some(mesh_proto::NAT_INDEPENDENT));
        a.st.nat_obs
            .note(NodeId([9; 16]), sa("51.15.0.1:40007"), now);
        assert_eq!(a.st.status().nat_type, crate::nat::NatKind::Dependant);
        assert_eq!(hello(&mut a).nat, Some(mesh_proto::NAT_DEPENDENT));
        // changement de réseau : observations et classification réinitialisées
        a.st.set_local_endpoints(vec![sa("100.72.1.2:1000")]);
        assert_eq!(a.st.status().nat_type, crate::nat::NatKind::Inconnu);
        assert!(a.st.status().public_endpoints.is_empty());
        // adresse publique portée localement : pas de NAT
        a.st.set_local_endpoints(vec![sa("8.8.4.4:1000")]);
        assert_eq!(a.st.status().nat_type, crate::nat::NatKind::Aucun);
    }

    /// Les endpoints IPv6 globaux sont des candidats annoncés (même « à l'intérieur ») ; ni ULA, ni lien local,
    /// ni adresses du mesh ne sont publiés (filtrés à la source par `is_global_ip`).
    #[test]
    fn ipv6_global_annonce_comme_candidat() {
        let (mut a, _b, _auth, mesh) = mk_full(None);
        let v6 = sa("[2606:4700:e0a:1:2::7]:1000");
        a.st.internal_cidrs = vec!["192.168.0.0/16".parse().unwrap()];
        a.st.set_local_endpoints(vec![sa("192.168.1.5:1000"), v6]);
        assert!(a.st.inside);
        let pkt = a.st.build_hello(false, None).unwrap();
        let h = mesh_proto::open(&pkt, &mesh, mesh_core::now_millis())
            .unwrap()
            .hello;
        assert!(h.local_endpoints.contains(&v6));
        assert!(a.st.status().public_endpoints.contains(&v6));
        for non_global in ["[fe80::1]:1", "[fd12:3456:789a::5]:1", "[fc00::1]:1"] {
            assert!(!crate::nat::is_global_ip(sa(non_global).ip()));
        }
        // un Hello reçu avec des candidats IPv6 et IPv4 les ajoute tous au pair
        let (mut a, mut b) = mk_nodes();
        let mut hb = b.st.build_hello(false, None).unwrap();
        let _ = &mut hb;
        b.st.set_local_endpoints(vec![sa("192.0.2.2:1000"), sa("[2606:4700:e0a::9]:1000")]);
        let hello = b.st.build_hello(false, None).unwrap();
        let mut out = vec![0u8; 65536];
        a.st.on_udp(b.addr, &hello, &mut out, &mut a.io);
        let bid = b.st.node_id;
        assert!(
            a.st.peers[&bid]
                .candidates
                .contains(&sa("[2606:4700:e0a::9]:1000"))
        );
        assert!(a.st.peers[&bid].candidates.contains(&sa("192.0.2.2:1000")));
    }

    /// Un Hello authentifié reçu par une IPv6 globale alors que le pair est joint en IPv4 : on passe en IPv6 ;
    /// l'inverse n'arrive pas (IPv4 reçu alors que l'IPv6 vit).
    #[test]
    fn chemin_direct_ipv6_prefere_a_ipv4() {
        let (mut a, mut b) = mk_nodes();
        let (v4, v6) = (sa("51.15.0.2:40000"), sa("[2606:4700:e0a::2]:1000"));
        let bid = b.st.node_id;
        let mut out = vec![0u8; 65536];
        let hello = b.st.build_hello(false, None).unwrap();
        a.st.on_udp(v4, &hello, &mut out, &mut a.io);
        assert_eq!(a.st.peers[&bid].endpoint(), Some(v4));
        let hello = b.st.build_hello(true, None).unwrap();
        a.st.on_udp(v6, &hello, &mut out, &mut a.io);
        assert_eq!(
            a.st.peers[&bid].endpoint(),
            Some(v6),
            "IPv6 direct > IPv4 direct"
        );
        let hello = b.st.build_hello(true, None).unwrap();
        a.st.on_udp(v4, &hello, &mut out, &mut a.io);
        assert_eq!(
            a.st.peers[&bid].endpoint(),
            Some(v6),
            "l'IPv4 ne supplante pas l'IPv6 vivant"
        );
    }

    /// Reprise du direct après une période sur le relais : un Hello direct du pair relance le handshake direct
    /// et l'endpoint quitte le relais.
    #[test]
    fn reprise_du_direct_apres_une_periode_relais() {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        let bid = b.st.node_id;
        let rep = relay_pret(&mut a, bid);
        a.st.peers[&bid].shared.set_endpoint(Some(rep));
        assert!(a.st.any_relayed());
        // pendant le relais, les candidats restent sondés (fenêtre de sondage ouverte au premier tick)
        a.io.udp.clear();
        a.st.on_hello_tick(&mut a.io);
        assert!(
            a.io.udp.iter().any(|(d, _)| *d == b.addr),
            "le direct est retenté"
        );
        a.io.udp.clear();
        // le chemin direct revient : un Hello direct de B est reçu, handshake direct, endpoint direct
        let hello = b.st.build_hello(false, None).unwrap();
        let mut out = vec![0u8; 65536];
        a.st.on_udp(b.addr, &hello, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(a.st.peers[&bid].endpoint(), Some(b.addr));
        assert!(!a.st.any_relayed());
    }

    /// Changement de réseau (4G -> Wi-Fi maison) : endpoints observés effacés, pairs directs repassés par le relais,
    /// sondages relancés ; un simple changement de port ne déclenche rien.
    #[test]
    fn changement_de_reseau_reinitialise_les_endpoints() {
        let (mut a, mut b) = mk_nodes();
        a.st.set_local_endpoints(vec![sa("100.72.1.2:1000")]);
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        let bid = b.st.node_id;
        let rep = relay_pret(&mut a, bid);
        a.st.observed = vec![sa("51.15.0.1:40000")];
        a.st.set_local_endpoints(vec![sa("100.72.1.2:2000")]);
        assert_eq!(
            a.st.observed.len(),
            1,
            "même adresse, autre port : rien ne change"
        );
        assert_eq!(a.st.peers[&bid].endpoint(), Some(b.addr));
        a.st.set_local_endpoints(vec![sa("192.168.1.9:1000")]);
        assert!(a.st.observed.is_empty());
        assert_eq!(
            a.st.peers[&bid].endpoint(),
            Some(rep),
            "en attendant un chemin direct, le relais"
        );
        assert_eq!(a.st.peers[&bid].probe.gap(), crate::nat::PROBE_GAP_MIN);
        // le pair reste candidat : le direct (LAN) sera retenté
        assert!(a.st.peers[&bid].candidates.contains(&b.addr));
    }

    /// Prédiction de port : nous derrière un NAT indépendant, le pair derrière un NAT dépendant et sur le relais :
    /// une rafale bornée autour de son port public ; jamais si nous sommes dépendants.
    #[test]
    fn prediction_de_port_bornee_dans_le_moteur() {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        let bid = b.st.node_id;
        let rep = relay_pret(&mut a, bid);
        let now = Instant::now();
        a.st.nat_obs
            .note(NodeId([7; 16]), sa("51.15.0.1:40000"), now);
        a.st.nat_obs
            .note(NodeId([8; 16]), sa("51.15.0.1:40000"), now);
        a.st.peers.get_mut(&bid).unwrap().nat = crate::nat::NatKind::Dependant;
        a.st.peers
            .get_mut(&bid)
            .unwrap()
            .add_candidate(sa("52.0.0.9:50000"));
        a.st.peers[&bid].shared.set_endpoint(Some(rep));
        a.io.udp.clear();
        a.st.on_hello_tick(&mut a.io);
        let ports: std::collections::BTreeSet<u16> =
            a.io.udp
                .iter()
                .filter(|(d, _)| d.ip() == sa("52.0.0.9:1").ip())
                .map(|(d, _)| d.port())
                .collect();
        assert!(ports.contains(&50000), "le port observé reste essayé");
        assert!(
            ports.len() > 8 && ports.len() <= 1 + crate::nat::MAX_SPRAY_PORTS,
            "rafale bornée : {}",
            ports.len()
        );
        // nous dépendants : on reste sur le relais, une seule cible
        a.st.nat_obs
            .note(NodeId([9; 16]), sa("51.15.0.1:40007"), now);
        assert_eq!(a.st.nat_kind(now), crate::nat::NatKind::Dependant);
        a.st.peers.get_mut(&bid).unwrap().probe.reset();
        a.io.udp.clear();
        a.st.on_hello_tick(&mut a.io);
        let n =
            a.io.udp
                .iter()
                .filter(|(d, _)| d.ip() == sa("52.0.0.9:1").ip())
                .count();
        assert_eq!(n, 1, "pas de prédiction entre deux NAT dépendants");
    }

    // ---- banc d'essai : deux nœuds derrière des NAT simulés

    /// NAT simulé : cône à restriction de port (`symetrique = false`) ou symétrique (un port par destination).
    struct SimNat {
        pub_ip: Ipv4Addr,
        symetrique: bool,
        base: u16,
        ports: HashMap<Option<SocketAddr>, u16>,
        autorises: std::collections::HashSet<(u16, SocketAddr)>,
    }
    impl SimNat {
        fn new(pub_ip: [u8; 4], base: u16, _priv_addr: SocketAddr, symetrique: bool) -> Self {
            Self {
                pub_ip: Ipv4Addr::from(pub_ip),
                symetrique,
                base,
                ports: HashMap::new(),
                autorises: Default::default(),
            }
        }
        /// Source publique d'un paquet sortant vers `dst` (ouvre le retour depuis `dst`).
        fn sortant(&mut self, dst: SocketAddr) -> SocketAddr {
            let key = self.symetrique.then_some(dst);
            let n = self.ports.len() as u16;
            let port = *self.ports.entry(key).or_insert(self.base + n * 3);
            self.autorises.insert((port, dst));
            SocketAddr::new(self.pub_ip.into(), port)
        }
        /// Un paquet de `remote` vers le port public `port` entre-t-il ?
        fn entrant(&self, port: u16, remote: SocketAddr) -> bool {
            self.autorises.contains(&(port, remote))
        }
    }

    /// Fait tourner A et B derrière leurs NAT ; chaque paquet sortant passe par le NAT de l'émetteur puis celui du
    /// destinataire. `seed_a`/`seed_b` : adresse publique de l'autre connue de l'extérieur (comme par un Hello relayé).
    fn tourne_avec_nat(
        a: &mut Node,
        b: &mut Node,
        na: &mut SimNat,
        nb: &mut SimNat,
        rounds: usize,
    ) {
        let mut out = vec![0u8; 65536];
        for _ in 0..rounds {
            a.st.on_hello_tick(&mut a.io);
            b.st.on_hello_tick(&mut b.io);
            a.st.on_timer(&mut out, &mut a.io);
            b.st.on_timer(&mut out, &mut b.io);
            for _ in 0..6 {
                let from_a = std::mem::take(&mut a.io.udp);
                let from_b = std::mem::take(&mut b.io.udp);
                if from_a.is_empty() && from_b.is_empty() {
                    break;
                }
                for (dst, d) in from_a {
                    let src = na.sortant(dst);
                    if dst.ip() == IpAddr::V4(nb.pub_ip) && nb.entrant(dst.port(), src) {
                        b.st.on_udp(src, &d, &mut out, &mut b.io);
                    }
                }
                for (dst, d) in from_b {
                    let src = nb.sortant(dst);
                    if dst.ip() == IpAddr::V4(na.pub_ip) && na.entrant(dst.port(), src) {
                        a.st.on_udp(src, &d, &mut out, &mut a.io);
                    }
                }
            }
        }
    }

    /// Deux nœuds derrière des NAT indépendants (cônes) : le perçage coordonné (adresses publiques échangées par un
    /// canal hors bande, ici les seeds) aboutit en direct, sans relais ; les NAT sont classés `indépendant`.
    #[test]
    fn deux_nat_independants_passent_en_direct() {
        let (mut a, mut b) = mk_nodes();
        let (pa, pb) = (sa("192.168.1.2:1000"), sa("192.168.2.2:1000"));
        a.st.set_local_endpoints(vec![pa]);
        b.st.set_local_endpoints(vec![pb]);
        let mut na = SimNat::new([51, 15, 0, 1], 30000, pa, false);
        let mut nb = SimNat::new([52, 0, 0, 1], 31000, pb, false);
        // l'extérieur (relais) fait connaître à chacun l'adresse publique de l'autre : ports des premiers mappings
        let (pub_a, pub_b) = (sa("51.15.0.1:30000"), sa("52.0.0.1:31000"));
        a.st.set_seed_addrs(vec![pub_b]);
        b.st.set_seed_addrs(vec![pub_a]);
        // les mappings « vers l'autre » doivent exister dès le premier paquet : on les prépare comme le ferait le STUN
        na.ports.insert(None, 30000);
        nb.ports.insert(None, 31000);
        tourne_avec_nat(&mut a, &mut b, &mut na, &mut nb, 12);
        let (aid, bid) = (a.st.node_id, b.st.node_id);
        assert_eq!(
            a.st.peers[&bid].endpoint(),
            Some(pub_b),
            "A voit B par son adresse publique"
        );
        assert_eq!(b.st.peers[&aid].endpoint(), Some(pub_a));
        let (sa_, sb_) = (a.st.status(), b.st.status());
        assert_eq!(sa_.peers[0].state, "connected");
        assert_eq!(sb_.peers[0].state, "connected");
        assert_eq!(sa_.peers[0].path, "internet");
        assert!(
            sa_.observed_endpoints.contains(&pub_a),
            "A a appris son adresse publique de B"
        );
    }

    /// NAT symétrique d'un côté et adresses publiques mal prédites : pas de direct, pas de panique, pas de boucle
    /// qui explose (le relais reste le repli).
    #[test]
    fn nat_symetrique_sans_prediction_reste_sans_direct() {
        let (mut a, mut b) = mk_nodes();
        let (pa, pb) = (sa("192.168.1.2:1000"), sa("192.168.2.2:1000"));
        a.st.set_local_endpoints(vec![pa]);
        b.st.set_local_endpoints(vec![pb]);
        let mut na = SimNat::new([51, 15, 0, 1], 30000, pa, true);
        let mut nb = SimNat::new([52, 0, 0, 1], 31000, pb, true);
        // ports « devinés » (celui d'un autre pair) : un NAT symétrique en choisit un autre pour chaque destination
        a.st.set_seed_addrs(vec![sa("52.0.0.1:31001")]);
        b.st.set_seed_addrs(vec![sa("51.15.0.1:30001")]);
        tourne_avec_nat(&mut a, &mut b, &mut na, &mut nb, 12);
        assert!(
            a.st.peers.is_empty() && b.st.peers.is_empty(),
            "aucun Hello n'a traversé deux NAT symétriques"
        );
    }

    /// Post-quantique hybride ML-KEM-768 (FIPS 203) : deux nœuds PQ négocient la même PSK 256 bits,
    /// basculent leur tunnel WireGuard sur cette PSK et échangent du trafic IP chiffré.
    #[test]
    fn pq_mlkem768_negociation_et_trafic_chiffre() {
        let (mut a, mut b) = mk_nodes();
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);

        let (aid, bid) = (a.st.node_id, b.st.node_id);
        assert!(
            a.st.peers[&bid].pq_active,
            "A doit avoir activé la PSK ML-KEM-768"
        );
        assert!(
            b.st.peers[&aid].pq_active,
            "B doit avoir activé la PSK ML-KEM-768"
        );
        assert_eq!(
            a.st.peers[&bid].pq_psk.as_deref(),
            b.st.peers[&aid].pq_psk.as_deref(),
            "les deux pairs doivent dériver la même PSK 256 bits"
        );
        assert!(a.st.status().peers[0].pq_active);
        assert!(b.st.status().peers[0].pq_active);

        let mut out = vec![0u8; 65536];
        let pkt = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        pump(&mut a, &mut b);
        assert_eq!(b.io.tun.len(), 1);
        assert_eq!(b.io.tun[0], pkt);
    }

    /// Rétrocompatibilité PQ : si un pair ancien n'annonce pas `pq_mlkem768`, la session reste
    /// en WireGuard classique (X25519 seul, `pq_active == false`) et le trafic passe sans erreur.
    #[test]
    fn pq_mlkem768_retrocompatibilite_pair_classique() {
        let (mut a, mut b) = mk_nodes();
        // Simule un Hello émis par un nœud <= 0.10.6 (sans `pq_mlkem768`).
        let legacy = Hello {
            cert: a.st.own_cert.clone(),
            reply: false,
            observed_addr: None,
            local_endpoints: Vec::new(),
            hints: Vec::new(),
            crl_version: 0,
            ctx_version: Some(0),
            links: Vec::new(),
            relay_clients: Vec::new(),
            relay_url: None,
            exit: None,
            nat: None,
            dns_share: Vec::new(),
            capabilities: Vec::new(),
            ssh_port: None,
            ssh_host_key: None,
            screen_proto: None,
            screen_port: None,
            pq_mlkem768: false,
            boot_id: 0,
            agent_version: None,
        };
        let ts = a.st.next_ts();
        let pkt_a = mesh_proto::encode_hello(&a.st.identity, a.st.node_id, ts, legacy).unwrap();
        // B reçoit le Hello sans PQ de A ; on empêche A d'initier PQ en forçant aussi le retour sans PQ.
        let mut out = vec![0u8; 65536];
        b.st.on_udp(a.addr, &pkt_a, &mut out, &mut b.io);
        let aid = a.st.node_id;
        assert!(!b.st.peers[&aid].pq_supported);
        assert!(!b.st.peers[&aid].pq_active);
        assert!(b.st.peers[&aid].pq_psk.is_none());
    }

    /// Résilience PQ au redémarrage à chaud (`v0.16.3`) : quand un pair (répondeur OU initiateur) redémarre son moteur
    /// (`State::new` avec un nouveau `boot_id`), sa PSK ML-KEM-768 en RAM est effacée. Le pair survivant détecte
    /// immédiatement le changement de `boot_id` dans `Hello`, réinitialise son tunnel WireGuard et renégocie une nouvelle
    /// PSK ML-KEM-768 en 1 RTT (y compris si le survivant envoie un `Hello` périodique en premier).
    #[test]
    fn pq_mlkem768_resync_apres_redemarrage_initiateur_et_repondeur() {
        let restart_node = |old: &Node| -> Node {
            let cfg = EngineConfig {
                mesh: old.st.mesh.clone(),
                node_id: old.st.node_id,
                identity: old.st.identity.clone(),
                wg: WgKeys::from_bytes(old.st.wg_secret.to_bytes()),
                cert: old.st.own_cert.clone(),
                seeds: vec![],
                persistent_keepalive: 25,
                status_file: None,
                admission: None,
                revocations: None,
                persist: None,
                commands: None,
                relay_url: None,
                announce_relay_url: None,
                authority_cert: None,
                internal_cidrs: vec![],
                relay_out: None,
                exit_offer: None,
                exit: Default::default(),
                exit_route_assumed: false,
                dns: Default::default(),
                ipv6: true,
                capabilities: Vec::new(),
                ssh: None,
                screen: None,
                egress_filter: None,
                authority_signer: None,
            };
            let st = State::new(cfg, Arc::new(NoRoutes), old.addr.port(), vec![old.addr]).unwrap();
            Node {
                st,
                io: TestIo::default(),
                addr: old.addr,
            }
        };

        let (mut n1, mut n2) = mk_nodes();
        let hello = n1.st.build_hello(false, None).unwrap();
        n1.io.udp.push((n2.addr, hello));
        pump(&mut n1, &mut n2);

        let (id1, id2) = (n1.st.node_id, n2.st.node_id);
        assert!(n1.st.peers[&id2].pq_active && n2.st.peers[&id1].pq_active);
        let psk_initial = n1.st.peers[&id2].pq_psk.as_deref().copied().unwrap();

        // Ordonne (init, resp) selon `node_id` (`init.node_id < resp.node_id`).
        let n1_is_init = id1.0 < id2.0;

        // 1) Redémarrage à chaud du RÉPONDEUR (ex: `rust-mesh-1` après réception de la clé d'autorité Raft).
        if n1_is_init {
            n2 = restart_node(&n2);
            let h = n2.st.build_hello(false, None).unwrap();
            n2.io.udp.push((n1.addr, h));
        } else {
            n1 = restart_node(&n1);
            let h = n1.st.build_hello(false, None).unwrap();
            n1.io.udp.push((n2.addr, h));
        }
        pump(&mut n1, &mut n2);

        assert!(
            n1.st.peers[&id2].pq_active,
            "PSK ML-KEM-768 doit être réactivée sur n1 après redémarrage du répondeur"
        );
        assert!(
            n2.st.peers[&id1].pq_active,
            "PSK ML-KEM-768 doit être réactivée sur n2 après redémarrage du répondeur"
        );
        assert_eq!(
            n1.st.peers[&id2].pq_psk.as_deref(),
            n2.st.peers[&id1].pq_psk.as_deref()
        );
        let psk_after_resp_restart = n1.st.peers[&id2].pq_psk.as_deref().copied().unwrap();
        assert_ne!(
            psk_after_resp_restart, psk_initial,
            "une nouvelle PSK éphémère doit avoir été dérivée"
        );

        let mut out = vec![0u8; 65536];
        n1.io.tun.clear();
        n2.io.tun.clear();
        let pkt_1_to_2 = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
        n1.st.on_tun(&pkt_1_to_2, &mut out, &mut n1.io);
        pump(&mut n1, &mut n2);
        assert_eq!(n2.io.tun, vec![pkt_1_to_2]);

        // 2) Redémarrage à chaud de l'INITIATEUR, suivi d'un `Hello` périodique émis EN PREMIER par le répondeur survivant.
        if n1_is_init {
            n1 = restart_node(&n1);
            let h = n2.st.build_hello(false, None).unwrap();
            n2.io.udp.push((n1.addr, h));
        } else {
            n2 = restart_node(&n2);
            let h = n1.st.build_hello(false, None).unwrap();
            n1.io.udp.push((n2.addr, h));
        }
        pump(&mut n1, &mut n2);

        assert!(
            n1.st.peers[&id2].pq_active,
            "PSK ML-KEM-768 doit être réactivée sur n1 après redémarrage de l'initiateur"
        );
        assert!(
            n2.st.peers[&id1].pq_active,
            "PSK ML-KEM-768 doit être réactivée sur n2 après redémarrage de l'initiateur"
        );
        assert_eq!(
            n1.st.peers[&id2].pq_psk.as_deref(),
            n2.st.peers[&id1].pq_psk.as_deref()
        );

        n1.io.tun.clear();
        n2.io.tun.clear();
        let pkt_2_to_1 = ipv4(Ipv4Addr::new(10, 73, 0, 2), Ipv4Addr::new(10, 73, 0, 1));
        n2.st.on_tun(&pkt_2_to_1, &mut out, &mut n2.io);
        pump(&mut n1, &mut n2);
        assert_eq!(n1.io.tun, vec![pkt_2_to_1]);
    }

    #[test]
    fn propagation_health_acl_et_filtrage_intersite_dans_state() {
        let (mut a, b) = mk_nodes();
        let eg = mesh_core::EgressPolicy {
            site_gateways: vec![
                mesh_core::SiteGatewayConfig {
                    site_id: "site-a".into(),
                    site_name: "Site A".into(),
                    gateway_node: a.st.own.name.clone(),
                    advertised_routes: vec!["192.168.10.0/24".parse().unwrap()],
                    advertised_routes_v6: Vec::new(),
                    allowed_peer_sites: vec![],
                    allow_egress_via_parent: true,
                    subnet_acls: Vec::new(),
                },
                mesh_core::SiteGatewayConfig {
                    site_id: "site-b".into(),
                    site_name: "Site B".into(),
                    gateway_node: b.st.own.name.clone(),
                    advertised_routes: vec!["192.168.20.0/24".parse().unwrap()],
                    advertised_routes_v6: Vec::new(),
                    allowed_peer_sites: vec![],
                    allow_egress_via_parent: true,
                    subnet_acls: Vec::new(),
                },
            ],
            ..Default::default()
        };
        let pol = mesh_core::NetworkPolicy {
            health_acl: Some(mesh_core::HealthAclPolicy::for_preset(
                mesh_core::HealthProfile::Soignant,
            )),
            egress: Some(eg),
            ..Default::default()
        };

        a.st.apply_network_policy(Some(&pol));
        assert!(a.st.consent.health_acl().is_some());
        assert_eq!(a.st.local_site_id().as_deref(), Some("site-a"));

        // Paquet IPv4 TCP depuis Site A vers Site B (non autorisé dans allowed_peer_sites) → bloqué en on_tun
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 10, 5]);
        pkt[16..20].copy_from_slice(&[192, 168, 20, 5]);
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        let mut out = vec![0u8; 4096];
        let before = a.io.udp.len();
        a.st.on_tun(&pkt, &mut out, &mut a.io);
        assert_eq!(a.io.udp.len(), before);
    }

    /// Handover 4G IPv6 -> Wi-Fi IPv4 : `set_local_endpoints` émet immédiatement un Hello via le shim relais et
    /// vers les candidats directs, et le pair distant bascule immédiatement sur le relais au lieu d'attendre 12 s.
    #[test]
    fn handover_changement_endpoints_emet_hello_et_bascule_pair_distant() {
        let (mut a, mut b) = mk_nodes();
        let a_v6 = sa("[2606:4700:e0a::10]:1000");
        let b_v6 = sa("[2606:4700:e0a::20]:1000");
        a.st.set_local_endpoints(vec![a_v6]);
        b.st.set_local_endpoints(vec![b_v6]);
        let hello = a.st.build_hello(false, None).unwrap();
        let mut out = vec![0u8; 65536];
        b.st.on_udp(a_v6, &hello, &mut out, &mut b.io);
        if let Some((_, h_reply)) = b.io.udp.pop() {
            a.st.on_udp(b_v6, &h_reply, &mut out, &mut a.io);
        }
        let aid = a.st.node_id;
        let bid = b.st.node_id;
        let rep_a = relay_pret(&mut a, bid);
        let rep_b = relay_pret(&mut b, aid);
        assert_eq!(b.st.peers[&aid].endpoint(), Some(a_v6));

        a.io.udp.clear();
        b.io.udp.clear();
        let wifi_v4 = sa("192.168.1.50:1000");
        a.st.set_local_endpoints(vec![wifi_v4]);
        let now = Instant::now();
        assert!(a.st.flush_handover_hellos(now, &mut a.io));

        let relay_pkt =
            a.io.udp
                .iter()
                .find(|(dst, _)| *dst == rep_a)
                .map(|(_, d)| d.clone())
                .expect("Hello immédiat via le shim relais");
        assert!(
            a.io.udp.iter().any(|(dst, _)| *dst == b_v6),
            "Hello immédiat vers le candidat direct du pair actif"
        );
        assert_eq!(a.st.peers[&bid].probe.gap(), crate::nat::PROBE_GAP_MIN);

        // Le pair distant reçoit le Hello par le relais : a_v6 a disparu -> bascule immédiate (< 1 s) sur rep_b
        b.st.on_udp(rep_b, &relay_pkt, &mut out, &mut b.io);
        assert_eq!(b.st.peers[&aid].endpoint(), Some(rep_b));
        assert!(
            b.io.udp.iter().any(|(dst, _)| *dst == wifi_v4),
            "le pair distant sonde immédiatement la nouvelle IP Wi-Fi"
        );
    }

    /// Reconnexion du relais WSS (`on_relay_connected`) après une bascule réseau hors relais :
    /// bascule le pair sur le relais, réarme `ProbeSchedule` et émet immédiatement un Hello via le shim et les candidats.
    #[test]
    fn handover_reconnexion_relais_emet_hello_immediat() {
        let (mut a, mut b) = mk_nodes();
        a.st.set_local_endpoints(vec![sa("[2606:4700:e0a::10]:1000")]);
        let hello = a.st.build_hello(false, None).unwrap();
        a.io.udp.push((b.addr, hello));
        pump(&mut a, &mut b);
        let bid = b.st.node_id;
        let rep = sa("127.0.0.1:45998");
        a.st.register_relay_shim(bid, rep);
        a.st.set_relay_up(false);

        // Changement réseau alors que le relais WSS est encore déconnecté
        a.st.set_local_endpoints(vec![sa("192.168.1.50:1000")]);
        a.io.udp.clear();

        // Le relais WSS repasse à up=true
        let now = Instant::now();
        a.st.on_relay_connected(now);
        assert_eq!(a.st.peers[&bid].endpoint(), Some(rep));
        assert_eq!(a.st.peers[&bid].probe.gap(), crate::nat::PROBE_GAP_MIN);

        let mut out = vec![0u8; 65536];
        a.st.on_timer(&mut out, &mut a.io);
        assert!(
            a.io.udp.iter().any(|(dst, _)| *dst == rep),
            "Hello émis via le shim relais"
        );
        assert!(
            a.io.udp.iter().any(|(dst, _)| *dst == b.addr),
            "Hello émis vers le candidat direct"
        );
    }

    /// `v0.16.4` (Correctifs 1 + 3A + 3B) — Handover asymétrique `M1 (LAN IPv4 direct + WSS gen=1) -> Mobile passe en 4G IPv6 + WSS reconnecte gen=2 -> Pair LAN IPv4-only bascule sur le relais en < 1 RTT` :
    /// - Vérifie aussi que `Status.version` et `PeerStatus.version` exposent dynamiquement `CARGO_PKG_VERSION`.
    /// - Vérifie que le pair LAN IPv4-only (`M2`) bascule immédiatement son endpoint sur le relais dès réception d'un `Hello`
    ///   par le relais (que `hello.reply` vaille `false` OU `true`) même quand l'ancien chemin direct LAN vient d'être actif (`< 5 s`),
    ///   et que les paquets IPv4 circulent dans les deux sens sans aucun trou de 12 s.
    #[test]
    fn handover_asymetrique_lan_ipv4_vers_4g_ipv6_bascule_pair_lan_et_trafic_sans_trou() {
        for use_reply in [false, true] {
            let (mut m1, mut m2) = mk_nodes();
            let m1_lan = sa("192.168.10.101:51820");
            let m2_lan = sa("192.168.10.102:51820");
            m1.addr = m1_lan;
            m2.addr = m2_lan;
            m1.st.set_local_endpoints(vec![m1_lan]);
            m2.st.set_local_endpoints(vec![m2_lan]);
            let _ = m1.st.flush_handover_hellos(Instant::now(), &mut m1.io);
            let _ = m2.st.flush_handover_hellos(Instant::now(), &mut m2.io);
            m1.io.udp.clear();
            m2.io.udp.clear();

            // 1) État initial M1 <-> M2 en Direct LAN IPv4 + WSS connecté (gen=1) :
            let m1_id = m1.st.node_id;
            let m2_id = m2.st.node_id;
            let rep_m1 = relay_pret(&mut m1, m2_id);
            let rep_m2 = relay_pret(&mut m2, m1_id);
            let h = m1.st.build_hello(false, None).unwrap();
            m1.io.udp.push((m2_lan, h));
            pump(&mut m1, &mut m2);

            assert_eq!(m1.st.peers[&m2_id].endpoint(), Some(m2_lan));
            assert_eq!(m2.st.peers[&m1_id].endpoint(), Some(m1_lan));
            let st_m2 = m2.st.status();
            assert_eq!(st_m2.version, env!("CARGO_PKG_VERSION"));
            assert_eq!(
                st_m2.peers[0].version.as_deref(),
                Some(env!("CARGO_PKG_VERSION"))
            );

            // Trafic IPv4 bidirectionnel actif en LAN direct (arme `last_direct_rx` < 5 s et `last_seen` < 15 s sur M2 !) :
            let mut out = vec![0u8; 65536];
            let ping_lan = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
            m1.st.on_tun(&ping_lan, &mut out, &mut m1.io);
            pump(&mut m1, &mut m2);
            assert_eq!(m2.io.tun.pop().as_deref(), Some(ping_lan.as_slice()));
            let pong_lan = ipv4(Ipv4Addr::new(10, 73, 0, 2), Ipv4Addr::new(10, 73, 0, 1));
            m2.st.on_tun(&pong_lan, &mut out, &mut m2.io);
            pump(&mut m1, &mut m2);
            assert_eq!(m1.io.tun.pop().as_deref(), Some(pong_lan.as_slice()));
            assert!(m2.st.peers[&m1_id].shared.direct_alive(Instant::now()));

            // 2) Mobile M1 coupe le Wi-Fi (`svc wifi disable`) et bascule en 4G IPv6 seul :
            //    le premier `flush_handover_hellos` part dans l'ancien socket TCP WSS Wi-Fi mort (perdu !).
            let m1_4g_v6 = sa("[2606:4700:42::1]:51820");
            m1.st.set_local_endpoints(vec![m1_4g_v6]);
            assert!(m1.st.flush_handover_hellos(Instant::now(), &mut m1.io));
            m1.io.udp.clear(); // paquets du socket Wi-Fi mort perdus !
            assert!(
                !m1.st.flush_handover_hellos(Instant::now(), &mut m1.io),
                "handover_hello_pending consommé"
            );

            // 3) Le client WSS de M1 se reconnecte en 4G (gen=2) entre deux ticks -> `on_relay_connected` + `flush_handover_hellos` :
            let now = Instant::now();
            m1.st.on_relay_connected(now);
            assert!(
                m1.st.flush_handover_hellos(now, &mut m1.io),
                "nouveau Hello émis dès reconnexion WSS gen=2"
            );
            let hello_via_wss = if use_reply {
                // Couvre aussi le cas où M2 reçoit un `Hello(reply = true)` relayé !
                m1.io.udp.clear();
                m1.st.build_hello(true, None).unwrap()
            } else {
                m1.io
                    .udp
                    .iter()
                    .find(|(dst, _)| *dst == rep_m1)
                    .map(|(_, d)| d.clone())
                    .expect("Hello émis sur le shim relais de M1")
            };
            m1.io.udp.clear();

            // 4) Pair M2 (resté en LAN IPv4-only, sans connectivité IPv6 vers `m1_4g_v6`) reçoit le Hello par le relais :
            //    bascule IMMÉDIATE (< 1 RTT) de `m1_lan` vers `rep_m2` !
            m2.st.on_udp(rep_m2, &hello_via_wss, &mut out, &mut m2.io);
            assert_eq!(
                m2.st.peers[&m1_id].endpoint(),
                Some(rep_m2),
                "M2 doit basculer immédiatement sur le relais (reply={use_reply})"
            );
            assert!(!m2.st.peers[&m1_id].shared.direct_alive(Instant::now()));

            // Relaie les trames de contrôle/keepalive émises sur les shims `rep_m1` <-> `rep_m2` (ignore l'IPv6 injoignable depuis M2 LAN IPv4-only) :
            let pump_relay_only = |a: &mut Node, b: &mut Node| {
                let mut buf = vec![0u8; 65536];
                for _ in 0..20 {
                    let from_a: Vec<_> = std::mem::take(&mut a.io.udp);
                    let from_b: Vec<_> = std::mem::take(&mut b.io.udp);
                    let mut progress = false;
                    for (dst, pkt) in from_a {
                        if dst == rep_m1 {
                            progress = true;
                            b.st.on_udp(rep_m2, &pkt, &mut buf, &mut b.io);
                        }
                    }
                    for (dst, pkt) in from_b {
                        if dst == rep_m2 {
                            progress = true;
                            a.st.on_udp(rep_m1, &pkt, &mut buf, &mut a.io);
                        }
                    }
                    if !progress {
                        break;
                    }
                }
            };
            pump_relay_only(&mut m1, &mut m2);

            // 5) Échange immédiat de paquets IPv4 dans les DEUX sens via le relais (< 1 RTT, zéro trou de 12 s) :
            let pkt_m2_to_m1 = ipv4(Ipv4Addr::new(10, 73, 0, 2), Ipv4Addr::new(10, 73, 0, 1));
            m2.st.on_tun(&pkt_m2_to_m1, &mut out, &mut m2.io);
            pump_relay_only(&mut m1, &mut m2);
            assert_eq!(
                m1.io.tun.pop().as_deref(),
                Some(pkt_m2_to_m1.as_slice()),
                "paquet IPv4 M2 (LAN) -> M1 (4G) livré immédiatement via le relais (reply={use_reply})"
            );

            let pkt_m1_to_m2 = ipv4(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(10, 73, 0, 2));
            m1.st.on_tun(&pkt_m1_to_m2, &mut out, &mut m1.io);
            pump_relay_only(&mut m1, &mut m2);
            assert_eq!(
                m2.io.tun.pop().as_deref(),
                Some(pkt_m1_to_m2.as_slice()),
                "paquet IPv4 M1 (4G) -> M2 (LAN) livré immédiatement via le relais (reply={use_reply})"
            );
        }
    }

    /// Handover multi-répliques (`v0.16.5`) :
    /// 1) `set_my_relay_clients` arme `handover_hello_pending` dès qu'un client rejoint/quitte le hub WSS d'un pod ;
    /// 2) La réception d'un `Hello` annonçant la nouvelle liste `relay_clients` purge immédiatement l'ancien porteur dans `carriers` ;
    /// 3) Même avant la réception de ce `Hello`, un `RelayFrame` arrivant sur l'ancienne réplique porteuse est transféré en 1 saut
    ///    au destinataire (via sa nouvelle réplique ou son endpoint UDP/IPv6 direct) sans trou noir `CARRIER_TTL`.
    #[test]
    fn relais_multi_repliques_bascule_client_entre_pods_sans_trou_noir() {
        let (mut pod2, mut client) = mk_nodes();
        let pod2_id = pod2.st.node_id;
        let client_id = client.st.node_id;
        let mobile_id = NodeId([9; 16]);

        // Établit le lien direct entre `pod2` et `client`
        let h = pod2.st.build_hello(false, None).unwrap();
        pod2.io.udp.push((client.addr, h));
        pump(&mut pod2, &mut client);

        // 1) `pod2` accueille `mobile_id` sur son hub WSS -> arme `handover_hello_pending` immédiatement
        pod2.st.handover_hello_pending = false;
        pod2.st.set_my_relay_clients(vec![mobile_id]);
        assert!(
            pod2.st.handover_hello_pending,
            "changement de relay_clients doit programmer un Hello immédiat"
        );

        // `client` apprend que `pod2` porte `mobile_id`
        let h_with_client = pod2.st.build_hello(false, None).unwrap();
        let mut out = vec![0u8; 65536];
        client
            .st
            .on_udp(pod2.addr, &h_with_client, &mut out, &mut client.io);
        assert_eq!(client.st.carrier_for(&mobile_id), Some(pod2_id));

        // 2) Avant même le prochain Hello, un `RelayFrame(src = client_id, dest = mobile_id)` arrivant sur `pod2`
        //    alors que `mobile_id` n'est plus sur son hub WSS ne boucle jamais ; et dès que `pod2` émet son Hello vide,
        //    `carriers[mobile_id]` est purgé immédiatement chez `client` (au lieu d'attendre 120 s CARRIER_TTL) !
        let rf = mesh_proto::RelayFrame {
            src: client_id,
            dest: mobile_id,
            payload: mesh_core::ByteBuf(vec![1, 2, 3, 4]),
        };
        let ts = client.st.next_ts();
        let rf_pkt =
            mesh_proto::encode_relay_frame(&client.st.identity, client_id, ts, &rf).unwrap();
        pod2.st.on_udp(client.addr, &rf_pkt, &mut out, &mut pod2.io);

        pod2.st.handover_hello_pending = false;
        pod2.st.set_my_relay_clients(vec![]);
        assert!(
            pod2.st.handover_hello_pending,
            "déconnexion d'un client WSS doit programmer un Hello immédiat"
        );
        let h_empty = pod2.st.build_hello(false, None).unwrap();
        client
            .st
            .on_udp(pod2.addr, &h_empty, &mut out, &mut client.io);
        assert_eq!(
            client.st.carrier_for(&mobile_id),
            None,
            "le porteur obsolète doit être purgé dès le Hello vide"
        );
    }

    fn mk_role_node(
        authority: &DeviceIdentity,
        mesh: &MeshParams,
        n: u8,
        name: &str,
        roles: &[&str],
    ) -> Node {
        let id = if n == 1 {
            DeviceIdentity::from_seed(SEED)
        } else {
            DeviceIdentity::generate().unwrap()
        };
        let wg = WgKeys::generate().unwrap();
        let node_id = NodeId([n; 16]);
        let cert = MemberCert {
            version: 1,
            mesh_id: mesh.mesh_id,
            node_id,
            name: name.into(),
            identity_key: id.public(),
            wg_key: wg.public(),
            mesh_ip: Ipv4Addr::new(10, 73, 0, n),
            routes: vec![],
            roles: roles.iter().map(|s| (*s).to_string()).collect(),
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        };
        let signed = mesh_crypto::sign_cert(authority, &cert).unwrap();
        let addr: SocketAddr = format!("192.0.2.{n}:51820").parse().unwrap();
        let cfg = EngineConfig {
            mesh: mesh.clone(),
            node_id,
            identity: Arc::new(id),
            wg,
            cert: signed,
            seeds: vec![],
            persistent_keepalive: 25,
            status_file: None,
            admission: None,
            revocations: None,
            persist: None,
            commands: None,
            relay_url: None,
            announce_relay_url: None,
            authority_cert: None,
            internal_cidrs: vec![],
            relay_out: None,
            exit_offer: None,
            exit: Default::default(),
            exit_route_assumed: false,
            dns: Default::default(),
            ipv6: true,
            capabilities: Vec::new(),
            ssh: None,
            screen: None,
            egress_filter: None,
            authority_signer: None,
        };
        let st = State::new(cfg, Arc::new(NoRoutes), 51820, vec![addr]).unwrap();
        Node {
            st,
            io: TestIo::default(),
            addr,
        }
    }

    #[test]
    fn consentement_p2p_udp_direct_sans_relais_et_revocation_propagee_admin() {
        let (_, _, authority, mesh) = mk_full(None);
        let mut admin = mk_role_node(&authority, &mesh, 1, "admin-soc", &[mesh_core::ROLE_ADMIN]);
        let mut ep = mk_role_node(
            &authority,
            &mesh,
            2,
            "poste-soignant",
            &[mesh_core::ROLE_ENDPOINT],
        );
        let ep_id = ep.st.node_id;

        // Liaison P2P UDP directe pure (aucun relais WSS configuré dans TestIo)
        let h = admin.st.build_hello(false, None).unwrap();
        admin.io.udp.push((ep.addr, h));
        pump(&mut admin, &mut ep);

        // 1. Demande de prise de contrôle envoyée directement en UDP P2P
        let req_id = admin
            .st
            .request_remote_control(
                "poste-soignant",
                mesh_core::RemoteControlKind::Screen,
                600,
                &mut admin.io,
            )
            .expect("demande émise");
        pump(&mut admin, &mut ep);
        let snap_pending = ep.st.consent.snapshot(mesh_core::now_secs());
        assert_eq!(snap_pending.pending.len(), 1);
        assert_eq!(snap_pending.pending[0].request_id, req_id);
        assert!(admin.st.verify_remote_support_consent(ep_id).is_err());

        // 2. Acceptation côté Endpoint -> transmise en UDP direct à l'Admin
        ep.st
            .accept_consent(&req_id, Some(300), &mut ep.io)
            .expect("consentement accepté");
        pump(&mut admin, &mut ep);
        assert!(
            admin.st.verify_remote_support_consent(ep_id).is_ok(),
            "remote_grants doit être actif côté Admin après acceptation P2P directe"
        );

        // 3. Révocation côté Endpoint -> propage SignedRemoteControlDecision(accepted=false) à l'Admin
        assert_eq!(ep.st.revoke_consent(Some(&req_id), &mut ep.io), 1);
        pump(&mut admin, &mut ep);
        assert!(
            admin.st.verify_remote_support_consent(ep_id).is_err(),
            "la révocation côté Endpoint doit purger immédiatement remote_grants côté Admin"
        );
    }

    #[test]
    fn quarantaine_push_context_immediat_et_forensic_admin_bidirectionnel() {
        let (_, _, authority, mesh) = mk_full(None);
        let mut admin = mk_role_node(&authority, &mesh, 1, "admin", &[mesh_core::ROLE_ADMIN]);
        let mut ep_a = mk_role_node(&authority, &mesh, 2, "ep-a", &[mesh_core::ROLE_ENDPOINT]);
        let mut ep_b = mk_role_node(&authority, &mesh, 3, "ep-b", &[mesh_core::ROLE_ENDPOINT]);

        // Maillage complet Admin <-> ep_a <-> ep_b
        let h_adm = admin.st.build_hello(false, None).unwrap();
        admin.io.udp.push((ep_a.addr, h_adm));
        pump(&mut admin, &mut ep_a);
        let h_adm_b = admin.st.build_hello(false, None).unwrap();
        admin.io.udp.push((ep_b.addr, h_adm_b));
        pump(&mut admin, &mut ep_b);
        let h_a = ep_a.st.build_hello(false, None).unwrap();
        ep_a.io.udp.push((ep_b.addr, h_a));
        pump(&mut ep_a, &mut ep_b);

        // Construction d'un MeshContext signé plaçant ep_b en quarantaine avec forensic Admin actif
        let mut ingress = mesh_core::IngressPolicy::default();
        ingress.quarantine_node(mesh_core::QuarantineEntry {
            node_id: ep_b.st.node_id,
            reason: "ransomware détecté".into(),
            quarantined_by: Some(admin.st.node_id),
            quarantined_at: mesh_core::now_secs(),
            allow_admin_forensic: true,
        });
        let net_pol = mesh_core::NetworkPolicy {
            version: 2,
            ingress: Some(ingress),
            ..Default::default()
        };
        let ctx = mesh_core::MeshContext {
            mesh: mesh.clone(),
            version: 2,
            issued_at: mesh_core::now_secs(),
            members: vec![],
            crl_version: 0,
            crl: None,
            voters: vec![],
            entry_points: Default::default(),
            federation: Default::default(),
            dns: Default::default(),
            policy: Some(net_pol),
        };
        let signed_ctx = mesh_crypto::sign_context(&authority, &ctx).unwrap();

        // Push immédiat sans attendre on_hello_tick : propagation en 1 RTT vers ep_a et ep_b
        admin.st.set_context(signed_ctx, &mut admin.io);
        let mut out = vec![0u8; 65536];
        for (dst, pkt) in std::mem::take(&mut admin.io.udp) {
            if dst == ep_a.addr {
                ep_a.st.on_udp(admin.addr, &pkt, &mut out, &mut ep_a.io);
            } else if dst == ep_b.addr {
                ep_b.st.on_udp(admin.addr, &pkt, &mut out, &mut ep_b.io);
            }
        }
        ep_a.io.udp.clear();
        ep_b.io.udp.clear();
        assert_eq!(
            ep_a.st.ctx_version, 2,
            "ep_a a reçu le contexte de quarantaine immédiatement"
        );
        assert_eq!(
            ep_b.st.ctx_version, 2,
            "ep_b a reçu le contexte de quarantaine immédiatement"
        );

        let tcp_pkt =
            |src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, flags: u8| -> Vec<u8> {
                let mut p = vec![0u8; 40];
                p[0] = 0x45;
                p[2..4].copy_from_slice(&40u16.to_be_bytes());
                p[8] = 64;
                p[9] = 6;
                p[12..16].copy_from_slice(&src.octets());
                p[16..20].copy_from_slice(&dst.octets());
                p[20..22].copy_from_slice(&sport.to_be_bytes());
                p[22..24].copy_from_slice(&dport.to_be_bytes());
                p[32] = 0x50;
                p[33] = flags;
                p
            };

        // 1. Mouvement latéral ep_b -> ep_a coupé immédiatement
        ep_a.io.tun.clear();
        let lateral = tcp_pkt(
            Ipv4Addr::new(10, 73, 0, 3),
            Ipv4Addr::new(10, 73, 0, 2),
            45000,
            445,
            0x02,
        );
        ep_b.st.on_tun(&lateral, &mut out, &mut ep_b.io);
        pump(&mut ep_b, &mut ep_a);
        assert!(
            ep_a.io.tun.is_empty(),
            "trafic latéral depuis ep_b en quarantaine droppé"
        );

        // 2. Initiation entrante ep_b -> Admin bloquée
        admin.io.tun.clear();
        let attack_admin = tcp_pkt(
            Ipv4Addr::new(10, 73, 0, 3),
            Ipv4Addr::new(10, 73, 0, 1),
            45001,
            22,
            0x02,
        );
        ep_b.st.on_tun(&attack_admin, &mut out, &mut ep_b.io);
        pump(&mut ep_b, &mut admin);
        assert!(
            admin.io.tun.is_empty(),
            "ep_b en quarantaine ne peut initier aucune connexion vers Admin"
        );

        // 3. Forensic Admin -> ep_b:8090 (SYN aller + SYN-ACK retour) AUTORISÉ !
        ep_b.io.tun.clear();
        admin.io.tun.clear();
        let syn_forensic = tcp_pkt(
            Ipv4Addr::new(10, 73, 0, 1),
            Ipv4Addr::new(10, 73, 0, 3),
            52000,
            8090,
            0x02,
        );
        admin.st.on_tun(&syn_forensic, &mut out, &mut admin.io);
        pump(&mut admin, &mut ep_b);
        assert_eq!(ep_b.io.tun.pop().as_deref(), Some(syn_forensic.as_slice()));

        let syn_ack_forensic = tcp_pkt(
            Ipv4Addr::new(10, 73, 0, 3),
            Ipv4Addr::new(10, 73, 0, 1),
            8090,
            52000,
            0x12,
        );
        ep_b.st.on_tun(&syn_ack_forensic, &mut out, &mut ep_b.io);
        pump(&mut ep_b, &mut admin);
        assert_eq!(
            admin.io.tun.pop().as_deref(),
            Some(syn_ack_forensic.as_slice()),
            "SYN-ACK forensic de ep_b vers Admin doit traverser le filtre"
        );
    }

    #[test]
    fn transport_p2p_chat_envelope_ack_et_call_ring_inter_noeuds() {
        use mesh_proto::chat::{
            ChatChannelId, P2pCallSignal, P2pChatEnvelope, P2pChatWire, P2pMessagingHub,
        };
        use std::sync::Mutex;

        let (_, _, authority, mesh) = mk_full(None);
        let mut node_a = mk_role_node(&authority, &mesh, 2, "alice", &[mesh_core::ROLE_ENDPOINT]);
        let mut node_b = mk_role_node(&authority, &mesh, 3, "bob", &[mesh_core::ROLE_ENDPOINT]);
        let a_id = node_a.st.node_id;
        let b_id = node_b.st.node_id;

        let h = node_a.st.build_hello(false, None).unwrap();
        node_a.io.udp.push((node_b.addr, h));
        pump(&mut node_a, &mut node_b);

        let hub_a = Arc::new(Mutex::new(P2pMessagingHub::new(64, true)));
        let hub_b = Arc::new(Mutex::new(P2pMessagingHub::new(64, true)));
        let pending_ack_from_b: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));

        {
            let hub_a_c = hub_a.clone();
            node_a.st.set_chat_sink(Arc::new(move |from, key, bytes| {
                let Ok(wire) = mesh_core::from_cbor::<P2pChatWire>(&bytes) else {
                    return;
                };
                let mut h = hub_a_c.lock().unwrap();
                h.register_peer(from, key);
                if let P2pChatWire::Ack(ack) = wire
                    && ack.ack_by == from
                {
                    h.record_ack(ack);
                }
            }));
        }
        {
            let hub_b_c = hub_b.clone();
            let ack_q = pending_ack_from_b.clone();
            node_b.st.set_chat_sink(Arc::new(move |from, key, bytes| {
                let Ok(wire) = mesh_core::from_cbor::<P2pChatWire>(&bytes) else {
                    return;
                };
                let mut h = hub_b_c.lock().unwrap();
                h.register_peer(from, key);
                match wire {
                    P2pChatWire::Envelope(env) if env.sender_node == from => {
                        if let Ok(Some(ack)) = h.receive_message(
                            b_id,
                            env,
                            mesh_core::now_secs(),
                            mesh_core::now_millis(),
                        ) && let Ok(raw) = mesh_core::to_cbor(&P2pChatWire::Ack(ack))
                        {
                            ack_q.lock().unwrap().push(raw);
                        }
                    }
                    P2pChatWire::CallSignal(sig) => {
                        let _ = h.handle_call_signal(&sig, mesh_core::now_secs());
                    }
                    _ => {}
                }
            }));
        }

        // 1. node_a signe et envoie P2pChatEnvelope à node_b à travers le dataplane
        let ch = ChatChannelId::direct(a_id, b_id);
        let now_ms = mesh_core::now_millis();
        let body = "Rapport médical chiffré P2P";
        let msg_id = P2pChatEnvelope::compute_msg_id(&ch, a_id, now_ms, body).unwrap();
        let mut env = P2pChatEnvelope {
            msg_id: msg_id.clone(),
            channel: ch.clone(),
            sender_node: a_id,
            sender_identity: None,
            body: body.into(),
            reply_to: None,
            sent_at_unix_ms: now_ms,
            signature_hex: String::new(),
        };
        env.sign(&node_a.st.identity).unwrap();
        let wire_env = mesh_core::to_cbor(&P2pChatWire::Envelope(env)).unwrap();
        node_a
            .st
            .send_chat_wire(Some(b_id), &wire_env, &mut node_a.io);

        // 2. node_a envoie également un signal d'appel CallRing à node_b
        let ring = P2pCallSignal::CallRing {
            call_id: "call-e2e-1".into(),
            caller: a_id,
            callee: b_id,
            audio: true,
            video: true,
            screen_share: false,
            oidc_caller: None,
        };
        let wire_ring = mesh_core::to_cbor(&P2pChatWire::CallSignal(ring)).unwrap();
        node_a
            .st
            .send_chat_wire(Some(b_id), &wire_ring, &mut node_a.io);

        pump(&mut node_a, &mut node_b);
        for ack_bytes in pending_ack_from_b.lock().unwrap().drain(..) {
            node_b
                .st
                .send_chat_wire(Some(a_id), &ack_bytes, &mut node_b.io);
        }
        pump(&mut node_a, &mut node_b);

        // Vérifications côté node_b (réception + signature Ed25519 validée) et côté node_a (ChatAck reçu)
        {
            let hb = hub_b.lock().unwrap();
            let msgs = hb.messages(&ch);
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].body, body);
            assert_eq!(msgs[0].sender_node, a_id);
            let call = hb.call_state("call-e2e-1").expect("appel reçu sur node_b");
            assert_eq!(call.caller, a_id);
            assert_eq!(call.callee, b_id);
        }
        {
            let ha = hub_a.lock().unwrap();
            assert_eq!(ha.acks_for(&msg_id).len(), 1);
            assert_eq!(ha.acks_for(&msg_id)[0].ack_by, b_id);
        }
    }
}

#[cfg(test)]
mod fed_tests;
