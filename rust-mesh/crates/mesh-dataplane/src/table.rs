//! Table de pairs publiée par le thread de contrôle et lue par les threads de données.
//! Le contrôle reconstruit un instantané immuable à chaque changement (pair ajouté/retiré,
//! allowed IPs, index) ; les threads de données le relisent une fois par lot (compteur de version).

// Lu seulement par le chemin rapide Linux (`pump::linux`) : code mort ailleurs (Android, macOS, Windows).
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use ipnet::{Ipv4Net, Ipv6Net};
use mesh_core::NodeId;

use crate::peer::Shared;

/// Hook temps réel du moteur de filtrage Egress (`v0.15.0`) dans le chemin de données TUN/NAT.
#[derive(Clone)]
pub struct EgressHook {
    pub engine: Arc<mesh_egress::EgressFilterEngine>,
    pub mesh_cidr: Ipv4Net,
    pub local_ulas: Vec<Ipv6Net>,
    pub gateway_dns_ips: Vec<IpAddr>,
}

impl EgressHook {
    /// Vrai si le paquet sortant provenant de `endpoint_id` doit être immédiatement droppé.
    /// Les paquets intra-mesh (destination dans `mesh_cidr` ou `local_ulas`) ne sont pas filtrés ici.
    pub fn denies(&self, endpoint_id: &str, pkt: &[u8]) -> bool {
        if !self.engine.is_enabled() {
            return false;
        }
        if !is_egress_destination(pkt, self.mesh_cidr, &self.local_ulas) {
            return false;
        }
        let decision = self.engine.evaluate_ip_packet(
            endpoint_id,
            pkt,
            &self.gateway_dns_ips,
            mesh_core::now_secs(),
        );
        !decision.is_allowed()
    }
}

/// Vrai si la destination du paquet IPv4/IPv6 sort du mesh (trafic Internet / Egress).
pub fn is_egress_destination(pkt: &[u8], mesh_cidr: Ipv4Net, local_ulas: &[Ipv6Net]) -> bool {
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 20 => {
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            !mesh_cidr.contains(&dst)
        }
        Some(6) if pkt.len() >= 40 => {
            let bytes: [u8; 16] = match pkt[24..40].try_into() {
                Ok(b) => b,
                Err(_) => return false,
            };
            let dst = Ipv6Addr::from(bytes);
            !local_ulas.iter().any(|u| u.contains(&dst))
        }
        _ => false,
    }
}

pub struct DataPeer {
    pub id: NodeId,
    pub shared: Arc<Shared>,
    pub allowed: Vec<Ipv4Net>,
    /// IPv6 du pair dans le mesh (Contrats v21) : seule source IPv6 acceptée de ce pair ; `None` si l'IPv6 est coupé.
    pub ip6: Option<Ipv6Addr>,
    /// Ce pair porte actuellement la route par défaut IPv6 `::/0` (Contrats v36) : autorisé à renvoyer des sources IPv6 publiques.
    pub v6_exit: bool,
    /// Services de ce nœud que ce pair peut joindre (bits `1 << SVC_*`, Contrats v29/v30).
    pub svc_ok: u8,
    /// Filtre de micro-segmentation Ingress et quarantaine anti-ransomware compilé pour ce pair.
    pub ingress: Option<Arc<crate::ingress::PeerIngressFilter>>,
    /// Filtre d'un pair d'un autre mesh (Contrats v33) ; `None` pour un pair du mesh.
    pub fed: Option<Arc<crate::fedlink::Policy>>,
    /// Identifiant de site multi-sites (`SiteGatewayConfig.site_id`) si ce pair est une passerelle de site.
    pub site_id: Option<String>,
}

#[derive(Default)]
pub struct DataTable {
    pub peers: Vec<DataPeer>,
    /// (préfixe, index dans `peers`), plus long préfixe d'abord.
    routes: Vec<(Ipv4Net, usize)>,
    by_index: HashMap<u32, usize>,
    /// IPv6 du mesh -> index dans `peers`.
    v6: HashMap<Ipv6Addr, usize>,
    /// Index dans `peers` des sorties actives portant `::/0` (Contrats v36).
    v6_default: Vec<usize>,
    /// Préfixes ULA locaux et fédérés (ne partent jamais vers la sortie Internet).
    v6_local: Vec<ipnet::Ipv6Net>,
    /// Filtre des services protégés de ce nœud (SSH v29, écran v30) : `None` si aucune capacité n'est annoncée.
    pub services: Option<crate::services::ServiceGuard>,
    /// Hook de filtrage Egress sans MITM TLS (`v0.15.0`) : actif sur les nœuds `egress-gateway`.
    pub egress: Option<EgressHook>,
    /// Politique Egress active pour la vérification des ACL inter-sites (`site_gateways`).
    pub egress_policy: Option<Arc<mesh_core::EgressPolicy>>,
    /// Identifiant de site local si ce nœud porte une `SiteGatewayConfig`.
    pub local_site_id: Option<String>,
}

impl DataTable {
    /// Vrai si `pkt`, venant du pair `pi`, doit être abandonné : pair étranger visant autre chose que ce que l'accord exporte
    /// (Contrats v33), ou service protégé de ce nœud sans autorisation (Contrats v29/v30).
    pub fn service_denied(&self, pi: usize, pkt: &[u8]) -> bool {
        let p = &self.peers[pi];
        p.ingress
            .as_ref()
            .is_some_and(|f| f.denies_with_flows(pkt, p.shared.outbound_flows()))
            || p.fed.as_ref().is_some_and(|f| f.denies(pkt))
            || self.services.is_some_and(|g| g.denies(p.svc_ok, pkt))
            || self.intersite_denied(pi, pkt)
    }

    /// Vrai si le flux sortant vers le pair `pi` est intégralement bloqué (quarantaine sans mode forensic Admin).
    pub fn tx_quarantine_denied(&self, pi: usize) -> bool {
        self.peers[pi]
            .ingress
            .as_ref()
            .is_some_and(|f| f.blocks_outbound())
    }

    /// Vrai si `pkt` reçu depuis le pair `pi` viole les ACL inter-sites (`site_gateways`).
    pub fn intersite_denied(&self, pi: usize, pkt: &[u8]) -> bool {
        let Some(ref ep) = self.egress_policy else {
            return false;
        };
        if ep.site_gateways.is_empty() {
            return false;
        }
        !crate::routing::allow_intersite_ipv4_or_ipv6_packet(
            ep,
            self.peers[pi].site_id.as_deref(),
            pkt,
        )
    }

    /// Vrai si `pkt` émis depuis ce nœud vers la TUN/tunnel viole les ACL inter-sites (`site_gateways`).
    pub fn tx_intersite_denied(&self, pkt: &[u8]) -> bool {
        let Some(ref ep) = self.egress_policy else {
            return false;
        };
        if ep.site_gateways.is_empty() {
            return false;
        }
        !crate::routing::allow_intersite_ipv4_or_ipv6_packet(ep, self.local_site_id.as_deref(), pkt)
    }

    /// Vrai si `pkt` (sortie Internet) venant du pair `pi` est bloqué par la Ceinture Egress (`v0.15.0`).
    pub fn egress_denied(&self, pi: usize, pkt: &[u8]) -> bool {
        self.egress
            .as_ref()
            .is_some_and(|h| h.denies(&self.peers[pi].id.to_string(), pkt))
    }

    /// Source IPv6 `sip` autorisée en réception depuis le pair `pi` : son adresse `/128` dans le mesh, ou une adresse
    /// publique hors ULA locaux si ce pair est une sortie IPv6 active (Contrats v36).
    pub fn ip6_allowed(&self, pi: usize, sip: Ipv6Addr) -> bool {
        self.peers[pi].ip6 == Some(sip)
            || (self.peers[pi].v6_exit
                && crate::fedlink::is_public_v6(sip)
                && !self.v6_local.iter().any(|n| n.contains(&sip)))
    }
}

impl DataTable {
    pub fn new(
        peers: Vec<DataPeer>,
        indices: Vec<u32>,
        routes: impl Iterator<Item = (Ipv4Net, NodeId)>,
    ) -> Self {
        let by_id: HashMap<NodeId, usize> =
            peers.iter().enumerate().map(|(i, p)| (p.id, i)).collect();
        let routes = routes
            .filter_map(|(n, id)| by_id.get(&id).map(|i| (n, *i)))
            .collect();
        let by_index = indices
            .into_iter()
            .enumerate()
            .map(|(i, x)| (x, i))
            .collect();
        let v6 = peers
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.ip6.map(|a| (a, i)))
            .collect();
        Self {
            peers,
            routes,
            by_index,
            v6,
            v6_default: Vec::new(),
            v6_local: Vec::new(),
            services: None,
            egress: None,
            egress_policy: None,
            local_site_id: None,
        }
    }

    pub fn with_v6_exit(mut self, exits: &[NodeId], local_ulas: Vec<ipnet::Ipv6Net>) -> Self {
        self.v6_default = exits
            .iter()
            .filter_map(|id| self.peers.iter().position(|p| &p.id == id))
            .collect();
        self.v6_local = local_ulas;
        self
    }

    #[cfg(test)]
    pub fn lookup(&self, dst: Ipv4Addr) -> Option<usize> {
        self.routes
            .iter()
            .find(|(n, _)| n.contains(&dst))
            .map(|(_, i)| *i)
    }

    /// Voir `RouteTable::lookup_flow` : répartition par flux entre plusieurs pairs portant la route par défaut.
    pub fn lookup_flow(&self, dst: Ipv4Addr, flow: impl FnOnce() -> u64) -> Option<usize> {
        let (n, i) = self.routes.iter().find(|(n, _)| n.contains(&dst))?;
        if n.prefix_len() == 0
            && self
                .routes
                .iter()
                .filter(|(m, _)| m.prefix_len() == 0)
                .nth(1)
                .is_some()
        {
            let pick = crate::exit::pick_flow(
                flow(),
                self.routes
                    .iter()
                    .filter(|(m, _)| m.prefix_len() == 0)
                    .map(|(_, j)| self.peers[*j].id),
            )?;
            return self
                .routes
                .iter()
                .find(|(m, j)| m.prefix_len() == 0 && self.peers[*j].id == pick)
                .map(|(_, j)| *j);
        }
        Some(*i)
    }

    #[allow(dead_code)]
    pub fn lookup6(&self, dst: Ipv6Addr) -> Option<usize> {
        self.lookup6_flow(dst, || 0)
    }

    /// Voir `RouteTable::lookup6_flow` : pair `/128` d'abord, puis sortie(s) IPv6 par défaut pour une destination publique.
    pub fn lookup6_flow(&self, dst: Ipv6Addr, flow: impl FnOnce() -> u64) -> Option<usize> {
        if let Some(&i) = self.v6.get(&dst) {
            return Some(i);
        }
        if self.v6_local.iter().any(|n| n.contains(&dst)) || !crate::fedlink::is_public_v6(dst) {
            return None;
        }
        if self.v6_default.is_empty() {
            return None;
        }
        if self.v6_default.len() == 1 {
            return Some(self.v6_default[0]);
        }
        let pick =
            crate::exit::pick_flow(flow(), self.v6_default.iter().map(|j| self.peers[*j].id))?;
        self.v6_default
            .iter()
            .copied()
            .find(|j| self.peers[*j].id == pick)
    }

    pub fn by_index(&self, idx: u32) -> Option<usize> {
        self.by_index.get(&idx).copied()
    }
}

#[derive(Default)]
pub struct Publish {
    version: AtomicU64,
    table: RwLock<Arc<DataTable>>,
}

impl Publish {
    pub fn set(&self, t: DataTable) {
        *self.table.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(t);
        self.version.fetch_add(1, Ordering::Release);
    }
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }
    pub fn snapshot(&self) -> Arc<DataTable> {
        self.table.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Lecteur avec cache : ne prend le verrou que si la version a changé.
pub struct Reader {
    publish: Arc<Publish>,
    seen: u64,
    cur: Arc<DataTable>,
}

impl Reader {
    pub fn new(publish: Arc<Publish>) -> Self {
        let seen = publish.version();
        let cur = publish.snapshot();
        Self { publish, seen, cur }
    }
    pub fn get(&mut self) -> Arc<DataTable> {
        let v = self.publish.version();
        if v != self.seen {
            self.cur = self.publish.snapshot();
            self.seen = v;
        }
        self.cur.clone()
    }
}

#[cfg(test)]
mod egress_hook_tests {
    use super::*;
    use mesh_core::EgressFilterPolicy;
    use mesh_egress::sni::build_test_client_hello;

    fn make_ipv4_tcp(dst: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 20 + 20 + payload.len()];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 73, 0, 10]);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&49152u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[20 + 12] = 0x50;
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn hook_dataplane_filtre_sni_et_preserve_intra_mesh() {
        let engine = Arc::new(mesh_egress::EgressFilterEngine::new(
            EgressFilterPolicy::health_preset(),
        ));
        let hook = EgressHook {
            engine: engine.clone(),
            mesh_cidr: "10.73.0.0/16".parse().unwrap(),
            local_ulas: vec!["fd12:3456:789a::/48".parse().unwrap()],
            gateway_dns_ips: vec!["10.73.0.1".parse().unwrap()],
        };

        // 1. Paquet Internet HTTPS SNI WeTransfer -> bloqué
        let bad = make_ipv4_tcp(
            [198, 51, 100, 20],
            443,
            &build_test_client_hello("wetransfer.com"),
        );
        assert!(hook.denies("ep-1", &bad));

        // 2. Paquet Internet HTTPS SNI MSSanté -> autorisé
        let ok = make_ipv4_tcp(
            [198, 51, 100, 30],
            443,
            &build_test_client_hello("mail.mssante.fr"),
        );
        assert!(!hook.denies("ep-1", &ok));

        // 3. Trafic intra-mesh (ex. SSH vers un autre nœud du mesh 10.73.0.2:22) -> jamais bloqué par Egress
        let intra = make_ipv4_tcp([10, 73, 0, 2], 22, b"SSH-2.0");
        assert!(!hook.denies("ep-1", &intra));

        // 4. SSH sortant vers Internet (198.51.100.10:22) -> bloqué
        let ssh_out = make_ipv4_tcp([198, 51, 100, 10], 22, b"SSH-2.0");
        assert!(hook.denies("ep-1", &ssh_out));

        let stats = engine.stats();
        assert_eq!(stats.denied, 2);
        assert_eq!(stats.sni_blocked, 1);
        assert_eq!(stats.port_blocked, 1);
        assert_eq!(stats.allowed, 1);
    }
}
