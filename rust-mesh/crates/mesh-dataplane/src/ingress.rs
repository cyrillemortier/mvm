//! Micro-segmentation Ingress distribuée & Quarantaine instantanée anti-ransomware.
//!
//! Chaque nœud récepteur compile localement un [`PeerIngressFilter`] par pair à partir de
//! la [`IngressPolicy`] répliquée et signée Post-Quantique via Raft. Le filtre s'exécute
//! sur le dataplane **avant** l'injection dans l'interface TUN (aussi bien sur le chemin
//! portable `state.rs` que sur le chemin rapide Linux `pump/linux.rs`) :
//!
//! - Si un poste **A** est compromis (même `root`/`SYSTEM`), il ne peut pas désactiver le
//!   filtre Ingress des postes **B, C** ni des serveurs.
//! - Un nœud placé en **quarantaine** (`quarantined`) voit 100 % de son trafic droppé par
//!   tous les autres pairs en `< 1 s` (avec option `allow_admin_forensic` pour l'analyse).
//! - L'option `isolate_endpoints` bloque automatiquement tout mouvement latéral
//!   `Endpoint → Endpoint` (SMB 445, RDP 3389, WinRM 5985, SSH 22) pour stopper la
//!   propagation d'un cryptolocker.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mesh_core::health_acl::{HealthAclPolicy, HealthProfile};
use mesh_core::{IngressDefaultAction, IngressPolicy, IngressProto, MemberCert, NodeRole};

/// Capacité maximale de la table de suivi d'état sortant par pair (anti-épuisement mémoire).
pub const MAX_OUTBOUND_FLOWS: usize = 4096;
/// Durée de vie d'une entrée d'état retour TCP (2 minutes, rafraîchie à chaque paquet).
pub const TCP_FLOW_TTL: Duration = Duration::from_secs(120);
/// Durée de vie d'une entrée d'état retour UDP ou ICMP Echo (30 secondes).
pub const UDP_ICMP_FLOW_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum FlowKey {
    Transport {
        proto: u8,
        local_port: u16,
        remote_port: u16,
    },
    IcmpEcho {
        is_v6: bool,
        echo_id: u16,
    },
}

/// Table bornée de suivi d'état des flux sortants émis vers un pair (`Zero-Trust stateful`).
///
/// Autorise uniquement les paquets retour légitimes (`SYN-ACK`/`ACK`/`RST` TCP hors `SYN` pur,
/// réponses UDP récentes, `Echo Reply` ICMPv4/v6 correspondant à un `Echo Request` émis) sans
/// jamais permettre au pair distant d'initier une connexion entrante non autorisée.
#[derive(Debug, Default)]
pub struct OutboundFlowTable {
    flows: Mutex<HashMap<FlowKey, Instant>>,
}

impl OutboundFlowTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enregistre un paquet IP sortant émis localement vers ce pair.
    pub fn record_outbound(&self, pkt: &[u8]) {
        self.record_outbound_at(pkt, Instant::now());
    }

    /// Enregistre un paquet IP sortant à l'horodatage explicite `now` (testable de façon déterministe).
    pub fn record_outbound_at(&self, pkt: &[u8], now: Instant) {
        let Some((key, ttl, is_tcp_rst)) = parse_outbound_flow(pkt) else {
            return;
        };
        let expires_at = now + ttl;
        let mut map = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        if is_tcp_rst && !map.contains_key(&key) {
            return;
        }
        if map.len() >= MAX_OUTBOUND_FLOWS && !map.contains_key(&key) {
            map.retain(|_, exp| *exp > now);
            if map.len() >= MAX_OUTBOUND_FLOWS
                && let Some(oldest_key) = map.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| *k)
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(key, expires_at);
    }

    /// Renvoie `true` si `pkt` (reçu du pair) correspond à un trafic retour légitime d'un flux sortant actif.
    pub fn matches_inbound_return(&self, pkt: &[u8]) -> bool {
        self.matches_inbound_return_at(pkt, Instant::now())
    }

    /// Renvoie `true` si `pkt` correspond à un trafic retour actif à l'instant `now`.
    pub fn matches_inbound_return_at(&self, pkt: &[u8], now: Instant) -> bool {
        let Some((key, ttl)) = parse_inbound_return_flow(pkt) else {
            return false;
        };
        let mut map = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        match map.get_mut(&key) {
            Some(exp) if *exp > now => {
                *exp = now + ttl;
                true
            }
            Some(_) => {
                map.remove(&key);
                false
            }
            None => false,
        }
    }
}

/// Règle L4 pré-compilée pour un couple `(émetteur, récepteur)` déjà résolu.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledRule {
    proto: IngressProto,
    ports: Vec<u16>,
    allow: bool,
}

/// Filtre Ingress compilé pour un pair donné (zéro allocation sur le chemin chaud).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIngressFilter {
    /// `true` si toute initiation entrante venant de ce pair doit être immédiatement droppée (quarantaine active).
    pub drop_all: bool,
    /// `true` si `own` est `Admin` et que le pair en quarantaine autorise le forensic (`allow_admin_forensic`) :
    /// toute initiation entrante reste bloquée (`drop_all`), mais les réponses aux flux initiés par l'`Admin` passent.
    pub allow_forensic_return: bool,
    /// Action par défaut si aucune règle explicite ne correspond.
    pub default_deny: bool,
    /// Règles applicables à ce couple `(peer → own)`, évaluées dans l'ordre.
    rules: Vec<CompiledRule>,
    /// Politique ACL Santé optionnelle évaluée en complément d'`IngressPolicy`.
    health_acl: Option<HealthAclPolicy>,
    /// Tags/rôles de l'émetteur (`peer`).
    peer_tags: Vec<String>,
    /// Tags/rôles du récepteur (`own`).
    own_tags: Vec<String>,
}

/// Vérifie si un membre correspond à au moins un sélecteur (`*`, `role:admin`, `role:endpoint`, `tag:<nom>`, nom exact).
pub fn selector_matches(cert: &MemberCert, selectors: &[String]) -> bool {
    selectors.iter().any(|raw| {
        let s = raw.trim();
        if s == "*" {
            return true;
        }
        if s.eq_ignore_ascii_case("role:admin") {
            return cert.node_role() == NodeRole::Admin;
        }
        if s.eq_ignore_ascii_case("role:endpoint") {
            return cert.node_role() == NodeRole::Endpoint;
        }
        if s.len() > 4 && s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("tag:")) {
            return cert.roles.iter().any(|r| r.eq_ignore_ascii_case(s));
        }
        s.eq_ignore_ascii_case(&cert.name)
    })
}

impl PeerIngressFilter {
    /// Compile le filtre Ingress côté récepteur (`own`) pour les paquets reçus de `peer`.
    /// Renvoie `None` si aucune politique Ingress active ne restreint ce pair (coût zéro).
    pub fn compile(policy: &IngressPolicy, own: &MemberCert, peer: &MemberCert) -> Option<Self> {
        // 1. Quarantaine instantanée (« Bouton Rouge ») :
        //    - Si l'émetteur `peer` est en quarantaine : tous les autres nœuds bloquent ses initiations entrantes ;
        //      un `Admin` conserve toutefois la réception des paquets retour de ses propres flux forensic si `allow_admin_forensic`.
        //    - Si `own` est en quarantaine : bloque tout le monde sauf un `Admin` si `allow_admin_forensic`.
        if let Some(peer_q) = policy.quarantine_entry(&peer.node_id) {
            return Some(Self {
                drop_all: true,
                allow_forensic_return: own.node_role().is_admin() && peer_q.allow_admin_forensic,
                default_deny: true,
                rules: Vec::new(),
                health_acl: None,
                peer_tags: Vec::new(),
                own_tags: Vec::new(),
            });
        }
        if let Some(own_q) = policy.quarantine_entry(&own.node_id)
            && !(own_q.allow_admin_forensic && peer.node_role() == NodeRole::Admin)
        {
            return Some(Self {
                drop_all: true,
                allow_forensic_return: false,
                default_deny: true,
                rules: Vec::new(),
                health_acl: None,
                peer_tags: Vec::new(),
                own_tags: Vec::new(),
            });
        }

        // 2. Isolement latéral anti-cryptolocker (`Endpoint → Endpoint` refusé par défaut)
        //    et action par défaut (`Allow` vs `Deny`).
        let endpoint_lateral = policy.isolate_endpoints
            && peer.node_role() == NodeRole::Endpoint
            && own.node_role() == NodeRole::Endpoint;
        let default_deny =
            matches!(policy.default_action, IngressDefaultAction::Deny) || endpoint_lateral;

        // 3. Pré-filtrage des règles qui s'appliquent effectivement à `(peer → own)`.
        let rules: Vec<CompiledRule> = policy
            .rules
            .iter()
            .filter(|r| selector_matches(peer, &r.src) && selector_matches(own, &r.dst))
            .map(|r| CompiledRule {
                proto: r.proto,
                ports: r.ports.clone(),
                allow: r.allow,
            })
            .collect();

        if !default_deny && rules.is_empty() {
            return None;
        }

        Some(Self {
            drop_all: false,
            allow_forensic_return: false,
            default_deny,
            rules,
            health_acl: None,
            peer_tags: Vec::new(),
            own_tags: Vec::new(),
        })
    }

    /// Compile le filtre Ingress en combinant `IngressPolicy` et une éventuelle [`HealthAclPolicy`].
    ///
    /// Renvoie `None` si ni `IngressPolicy` ni `HealthAclPolicy` ne contraint ce couple `(peer → own)`.
    pub fn compile_with_health_acl(
        policy: Option<&IngressPolicy>,
        health_acl: Option<&HealthAclPolicy>,
        own: &MemberCert,
        peer: &MemberCert,
    ) -> Option<Self> {
        let base = policy.and_then(|p| Self::compile(p, own, peer));
        let health_applies = health_acl.is_some()
            && !HealthProfile::from_tags(&peer.roles).is_empty()
            && !HealthProfile::from_tags(&own.roles).is_empty();

        match (base, health_applies) {
            (Some(filter), true) => Some(filter.with_health_acl(
                health_acl.cloned(),
                peer.roles.clone(),
                own.roles.clone(),
            )),
            (Some(filter), false) => Some(filter),
            (None, true) => Some(Self {
                drop_all: false,
                allow_forensic_return: false,
                default_deny: false,
                rules: Vec::new(),
                health_acl: health_acl.cloned(),
                peer_tags: peer.roles.clone(),
                own_tags: own.roles.clone(),
            }),
            (None, false) => None,
        }
    }

    /// Attache (ou remplace) une politique [`HealthAclPolicy`] et les tags `(peer_tags, own_tags)`.
    pub fn with_health_acl(
        mut self,
        health_acl: Option<HealthAclPolicy>,
        peer_tags: Vec<String>,
        own_tags: Vec<String>,
    ) -> Self {
        self.set_health_acl(health_acl, peer_tags, own_tags);
        self
    }

    /// Met à jour la politique [`HealthAclPolicy`] et les tags `(peer_tags, own_tags)` en place.
    pub fn set_health_acl(
        &mut self,
        health_acl: Option<HealthAclPolicy>,
        peer_tags: Vec<String>,
        own_tags: Vec<String>,
    ) {
        self.health_acl = health_acl;
        self.peer_tags = peer_tags;
        self.own_tags = own_tags;
    }

    /// Vrai si même les flux sortants (et leurs retours) vers ce pair sont intégralement proscrits.
    pub fn blocks_outbound(&self) -> bool {
        self.drop_all && !self.allow_forensic_return
    }

    /// Évalue `pkt` en tenant compte du suivi d'état retour [`OutboundFlowTable`] des flux initiés localement.
    pub fn denies_with_flows(&self, pkt: &[u8], flows: &OutboundFlowTable) -> bool {
        self.denies_with_flows_at(pkt, flows, Instant::now())
    }

    /// Variante horodatée déterministe de [`Self::denies_with_flows`].
    pub fn denies_with_flows_at(
        &self,
        pkt: &[u8],
        flows: &OutboundFlowTable,
        now: Instant,
    ) -> bool {
        if self.drop_all {
            if self.allow_forensic_return && flows.matches_inbound_return_at(pkt, now) {
                return false;
            }
            return true;
        }
        if flows.matches_inbound_return_at(pkt, now) {
            return false;
        }
        self.denies(pkt)
    }

    /// Renvoie `true` si le paquet IP déchiffré `pkt` venant de ce pair doit être **abandonné** (DROP)
    /// en tant que nouveau flux entrant. Mode **fail-closed** sur paquets tronqués ou malformés.
    pub fn denies(&self, pkt: &[u8]) -> bool {
        if self.drop_all {
            return true;
        }
        let health_active = self.health_acl.is_some()
            && !HealthProfile::from_tags(&self.peer_tags).is_empty()
            && !HealthProfile::from_tags(&self.own_tags).is_empty();
        let Some((proto, dst_port)) = parse_l4(pkt) else {
            // Paquet illisible ou fragment tronqué : fail-closed si default_deny, règle de blocage ou HealthAcl active.
            return self.default_deny || self.rules.iter().any(|r| !r.allow) || health_active;
        };
        if let Some(ref health) = self.health_acl
            && let Some(allowed) = health.check_packet(
                &self.peer_tags,
                &self.own_tags,
                proto,
                dst_port.unwrap_or(0),
            )
            && !allowed
        {
            return true;
        }
        for rule in &self.rules {
            if rule_matches(rule, proto, dst_port) {
                return !rule.allow;
            }
        }
        self.default_deny
    }
}

fn rule_matches(rule: &CompiledRule, proto: IngressProto, dst_port: Option<u16>) -> bool {
    if rule.proto != IngressProto::Any && rule.proto != proto {
        return false;
    }
    if rule.ports.is_empty() {
        return true;
    }
    dst_port.is_some_and(|p| rule.ports.contains(&p))
}

/// Extrait `(protocole L4, port de destination éventuel)` d'un paquet IPv4 ou IPv6 déchiffré.
fn parse_l4(pkt: &[u8]) -> Option<(IngressProto, Option<u16>)> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => parse_v4(pkt),
        Some(6) => parse_v6(pkt),
        _ => None,
    }
}

fn parse_v4(p: &[u8]) -> Option<(IngressProto, Option<u16>)> {
    if p.len() < 20 {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    if ihl < 20 || p.len() < ihl {
        return None;
    }
    let frag = u16::from_be_bytes([p[6], p[7]]);
    if frag & 0x1fff != 0 {
        return None;
    }
    match p[9] {
        6 => {
            if p.len() < ihl + 4 {
                return None;
            }
            Some((
                IngressProto::Tcp,
                Some(u16::from_be_bytes([p[ihl + 2], p[ihl + 3]])),
            ))
        }
        17 => {
            if p.len() < ihl + 4 {
                return None;
            }
            Some((
                IngressProto::Udp,
                Some(u16::from_be_bytes([p[ihl + 2], p[ihl + 3]])),
            ))
        }
        1 => Some((IngressProto::Icmp, None)),
        _ => Some((IngressProto::Any, None)),
    }
}

fn parse_v6(p: &[u8]) -> Option<(IngressProto, Option<u16>)> {
    if p.len() < 40 {
        return None;
    }
    let (mut nh, mut off) = (p[6], 40usize);
    for _ in 0..8 {
        match nh {
            6 => {
                if p.len() < off + 4 {
                    return None;
                }
                return Some((
                    IngressProto::Tcp,
                    Some(u16::from_be_bytes([p[off + 2], p[off + 3]])),
                ));
            }
            17 => {
                if p.len() < off + 4 {
                    return None;
                }
                return Some((
                    IngressProto::Udp,
                    Some(u16::from_be_bytes([p[off + 2], p[off + 3]])),
                ));
            }
            58 => return Some((IngressProto::Icmp, None)),
            // En-têtes d'extension IPv6 classiques (Hop-by-Hop, Routing, Destination Options)
            0 | 43 | 60 => {
                if p.len() < off + 2 {
                    return None;
                }
                nh = p[off];
                let ext_len = (usize::from(p[off + 1]) + 1) * 8;
                off = off.checked_add(ext_len)?;
                if p.len() < off {
                    return None;
                }
            }
            // Fragment header (8 octets)
            44 => {
                if p.len() < off + 8 {
                    return None;
                }
                let frag_off = u16::from_be_bytes([p[off + 2], p[off + 3]]) >> 3;
                if frag_off != 0 {
                    return None;
                }
                nh = p[off];
                off += 8;
            }
            _ => return Some((IngressProto::Any, None)),
        }
    }
    None
}

/// Localise l'en-tête L4 d'un paquet IPv4 ou IPv6 non fragmenté : `(is_v6, ipproto, l4_slice)`.
fn locate_l4_slice(pkt: &[u8]) -> Option<(bool, u8, &[u8])> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if frag & 0x1fff != 0 {
                return None;
            }
            Some((false, pkt[9], &pkt[ihl..]))
        }
        Some(6) => {
            if pkt.len() < 40 {
                return None;
            }
            let (mut nh, mut off) = (pkt[6], 40usize);
            for _ in 0..8 {
                match nh {
                    0 | 43 | 60 => {
                        if pkt.len() < off + 2 {
                            return None;
                        }
                        nh = pkt[off];
                        let ext_len = (usize::from(pkt[off + 1]) + 1) * 8;
                        off = off.checked_add(ext_len)?;
                        if pkt.len() < off {
                            return None;
                        }
                    }
                    44 => {
                        if pkt.len() < off + 8 {
                            return None;
                        }
                        let frag_off = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) >> 3;
                        if frag_off != 0 {
                            return None;
                        }
                        nh = pkt[off];
                        off += 8;
                    }
                    proto => return Some((true, proto, &pkt[off..])),
                }
            }
            None
        }
        _ => None,
    }
}

/// Extrait la clé d'état d'un paquet sortant `(FlowKey, ttl, is_tcp_rst)`.
fn parse_outbound_flow(pkt: &[u8]) -> Option<(FlowKey, Duration, bool)> {
    let (is_v6, proto, l4) = locate_l4_slice(pkt)?;
    match proto {
        6 => {
            if l4.len() < 14 {
                return None;
            }
            let local_port = u16::from_be_bytes([l4[0], l4[1]]);
            let remote_port = u16::from_be_bytes([l4[2], l4[3]]);
            let is_rst = (l4[13] & 0x04) != 0;
            Some((
                FlowKey::Transport {
                    proto: 6,
                    local_port,
                    remote_port,
                },
                TCP_FLOW_TTL,
                is_rst,
            ))
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let local_port = u16::from_be_bytes([l4[0], l4[1]]);
            let remote_port = u16::from_be_bytes([l4[2], l4[3]]);
            Some((
                FlowKey::Transport {
                    proto: 17,
                    local_port,
                    remote_port,
                },
                UDP_ICMP_FLOW_TTL,
                false,
            ))
        }
        1 if !is_v6 => {
            // ICMPv4 Echo Request : type 8, code 0, identifier en octets 4..6
            if l4.len() >= 8 && l4[0] == 8 && l4[1] == 0 {
                let echo_id = u16::from_be_bytes([l4[4], l4[5]]);
                Some((
                    FlowKey::IcmpEcho {
                        is_v6: false,
                        echo_id,
                    },
                    UDP_ICMP_FLOW_TTL,
                    false,
                ))
            } else {
                None
            }
        }
        58 if is_v6 => {
            // ICMPv6 Echo Request : type 128, code 0, identifier en octets 4..6
            if l4.len() >= 8 && l4[0] == 128 && l4[1] == 0 {
                let echo_id = u16::from_be_bytes([l4[4], l4[5]]);
                Some((
                    FlowKey::IcmpEcho {
                        is_v6: true,
                        echo_id,
                    },
                    UDP_ICMP_FLOW_TTL,
                    false,
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Extrait la clé d'état attendue pour un paquet retour entrant `(FlowKey, ttl)`.
fn parse_inbound_return_flow(pkt: &[u8]) -> Option<(FlowKey, Duration)> {
    let (is_v6, proto, l4) = locate_l4_slice(pkt)?;
    match proto {
        6 => {
            if l4.len() < 14 {
                return None;
            }
            let flags = l4[13];
            let syn = (flags & 0x02) != 0;
            let ack = (flags & 0x10) != 0;
            let rst = (flags & 0x04) != 0;
            // Jamais une initiation TCP entrante pure (SYN sans ACK), et exige ACK ou RST.
            if (syn && !ack) || !(ack || rst) {
                return None;
            }
            let remote_port = u16::from_be_bytes([l4[0], l4[1]]);
            let local_port = u16::from_be_bytes([l4[2], l4[3]]);
            Some((
                FlowKey::Transport {
                    proto: 6,
                    local_port,
                    remote_port,
                },
                TCP_FLOW_TTL,
            ))
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let remote_port = u16::from_be_bytes([l4[0], l4[1]]);
            let local_port = u16::from_be_bytes([l4[2], l4[3]]);
            Some((
                FlowKey::Transport {
                    proto: 17,
                    local_port,
                    remote_port,
                },
                UDP_ICMP_FLOW_TTL,
            ))
        }
        1 if !is_v6 => {
            // ICMPv4 Echo Reply : type 0, code 0, identifier en octets 4..6
            if l4.len() >= 8 && l4[0] == 0 && l4[1] == 0 {
                let echo_id = u16::from_be_bytes([l4[4], l4[5]]);
                Some((
                    FlowKey::IcmpEcho {
                        is_v6: false,
                        echo_id,
                    },
                    UDP_ICMP_FLOW_TTL,
                ))
            } else {
                None
            }
        }
        58 if is_v6 => {
            // ICMPv6 Echo Reply : type 129, code 0, identifier en octets 4..6
            if l4.len() >= 8 && l4[0] == 129 && l4[1] == 0 {
                let echo_id = u16::from_be_bytes([l4[4], l4[5]]);
                Some((
                    FlowKey::IcmpEcho {
                        is_v6: true,
                        echo_id,
                    },
                    UDP_ICMP_FLOW_TTL,
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::{
        IngressRule, Key32, MeshId, NodeId, QuarantineEntry, ROLE_ADMIN, ROLE_ENDPOINT,
    };
    use std::net::Ipv4Addr;

    fn cert(id_byte: u8, name: &str, roles: &[&str]) -> MemberCert {
        MemberCert {
            version: 1,
            mesh_id: MeshId([1; 16]),
            node_id: NodeId([id_byte; 16]),
            name: name.into(),
            identity_key: Key32([id_byte; 32]),
            wg_key: Key32([id_byte; 32]),
            mesh_ip: Ipv4Addr::new(10, 73, 0, id_byte),
            routes: Vec::new(),
            roles: roles.iter().map(|s| (*s).into()).collect(),
            serial: 1,
            issued_at: 0,
            expires_at: None,
            owner: None,
            owner_sub: None,
        }
    }

    fn tcp_v4(dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        p[9] = 6; // TCP
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    fn tcp_v6(dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60; // IPv6
        p[6] = 6; // Next Header = TCP
        p[42..44].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    #[test]
    fn anti_cryptolocker_isolement_lateral_endpoints() {
        let ep_a = cert(10, "poste-compta-1", &[ROLE_ENDPOINT]);
        let ep_b = cert(11, "poste-compta-2", &[ROLE_ENDPOINT]);
        let srv = cert(20, "srv-erp", &[ROLE_ADMIN, "tag:serveur"]);

        let policy = IngressPolicy {
            default_action: IngressDefaultAction::Deny,
            isolate_endpoints: true,
            strict_lan_lock: false,
            rules: vec![IngressRule {
                name: "HTTPS vers serveurs".into(),
                src: vec!["role:endpoint".into()],
                dst: vec!["tag:serveur".into()],
                proto: IngressProto::Tcp,
                ports: vec![443],
                allow: true,
            }],
            quarantined: vec![],
        };

        // Endpoint A → Endpoint B : SMB 445, RDP 3389, HTTPS 443 tous bloqués !
        let f_ab = PeerIngressFilter::compile(&policy, &ep_b, &ep_a).expect("filtre actif");
        assert!(
            f_ab.denies(&tcp_v4(445)),
            "SMB 445 entre endpoints doit être bloqué"
        );
        assert!(
            f_ab.denies(&tcp_v4(3389)),
            "RDP 3389 entre endpoints doit être bloqué"
        );
        assert!(
            f_ab.denies(&tcp_v4(443)),
            "HTTPS entre endpoints bloqué par défaut"
        );

        // Endpoint A → Serveur ERP : HTTPS 443 autorisé, mais SMB 445 bloqué !
        let f_as = PeerIngressFilter::compile(&policy, &srv, &ep_a).expect("filtre actif");
        assert!(
            !f_as.denies(&tcp_v4(443)),
            "HTTPS 443 vers serveur autorisé"
        );
        assert!(
            !f_as.denies(&tcp_v6(443)),
            "HTTPS 443 IPv6 vers serveur autorisé"
        );
        assert!(f_as.denies(&tcp_v4(445)), "SMB 445 vers serveur bloqué");
    }

    #[test]
    fn quarantaine_instantanee_et_forensic_admin() {
        let ep_infected = cert(10, "poste-infecte", &[ROLE_ENDPOINT]);
        let srv = cert(20, "srv-erp", &[ROLE_ADMIN, "tag:serveur"]);
        let admin = cert(1, "admin-soc", &[ROLE_ADMIN]);

        let mut policy = IngressPolicy {
            default_action: IngressDefaultAction::Allow,
            isolate_endpoints: false,
            strict_lan_lock: false,
            rules: vec![],
            quarantined: vec![],
        };
        policy.quarantine_node(QuarantineEntry {
            node_id: ep_infected.node_id,
            reason: "chiffrement suspect".into(),
            quarantined_by: Some(admin.node_id),
            quarantined_at: 1_700_000_000,
            allow_admin_forensic: true,
        });

        // Le serveur bloque 100 % du trafic venant du poste infecté (même en default Allow !)
        let f_srv =
            PeerIngressFilter::compile(&policy, &srv, &ep_infected).expect("quarantaine active");
        assert!(f_srv.drop_all);
        assert!(f_srv.denies(&tcp_v4(443)));
        assert!(f_srv.denies(&tcp_v4(445)));
        assert!(f_srv.denies(&tcp_v6(443)));

        // L'Admin peut encore joindre le poste infecté en mode forensic (`allow_admin_forensic = true`)
        let f_forensic = PeerIngressFilter::compile(&policy, &ep_infected, &admin);
        assert!(f_forensic.is_none(), "Admin autorisé en forensic");

        // Mais un autre Endpoint ne peut pas joindre le poste infecté
        let ep_other = cert(12, "poste-rh", &[ROLE_ENDPOINT]);
        let f_other = PeerIngressFilter::compile(&policy, &ep_infected, &ep_other).expect("bloqué");
        assert!(f_other.denies(&tcp_v4(443)));
    }

    #[test]
    fn fail_closed_sur_paquet_tronque() {
        let ep_a = cert(10, "poste-a", &[ROLE_ENDPOINT]);
        let ep_b = cert(11, "poste-b", &[ROLE_ENDPOINT]);
        let policy = IngressPolicy {
            default_action: IngressDefaultAction::Allow,
            isolate_endpoints: false,
            strict_lan_lock: false,
            rules: vec![IngressRule {
                name: "Bloquer SMB".into(),
                src: vec!["*".into()],
                dst: vec!["*".into()],
                proto: IngressProto::Tcp,
                ports: vec![445],
                allow: false,
            }],
            quarantined: vec![],
        };
        let f = PeerIngressFilter::compile(&policy, &ep_b, &ep_a).expect("filtre SMB");
        assert!(f.denies(&tcp_v4(445)));
        assert!(!f.denies(&tcp_v4(443)));
        assert!(
            f.denies(&[0x45, 0, 0, 20]),
            "paquet tronqué bloqué en fail-closed"
        );
    }

    #[test]
    fn filtrage_dataplane_health_acl_inter_profils() {
        let soignant = cert(1, "pc-soignant", &[ROLE_ENDPOINT, "tag:soignant"]);
        let secretariat = cert(2, "pc-secretariat", &[ROLE_ENDPOINT, "tag:secretariat"]);
        let imagerie = cert(3, "irm-bloc", &[ROLE_ENDPOINT, "tag:imagerie"]);
        let serveurs = cert(4, "srv-pacs", &[ROLE_ADMIN, "tag:serveurs"]);
        let generic = cert(5, "pc-visiteur", &[ROLE_ENDPOINT]);

        let health = HealthAclPolicy::for_preset(HealthProfile::Soignant);
        let permissive_ingress = IngressPolicy::default();

        // 1. Secrétariat -> Imagerie : bloqué par HealthAcl même si IngressPolicy est Allow
        let f_sec_img = PeerIngressFilter::compile_with_health_acl(
            Some(&permissive_ingress),
            Some(&health),
            &imagerie,
            &secretariat,
        )
        .expect("filtre santé actif");
        assert!(f_sec_img.denies(&tcp_v4(443)));
        assert!(f_sec_img.denies(&tcp_v4(104)));
        assert!(f_sec_img.denies(&[0x45, 0, 0, 20]), "paquet tronqué refusé");

        // 2. Soignant -> Serveurs : HTTPS 443 / DICOM 104 autorisés, SSH 22 / SMB 445 bloqués
        let f_soi_srv =
            PeerIngressFilter::compile_with_health_acl(None, Some(&health), &serveurs, &soignant)
                .expect("filtre santé actif sans IngressPolicy");
        assert!(!f_soi_srv.denies(&tcp_v4(443)));
        assert!(!f_soi_srv.denies(&tcp_v4(104)));
        assert!(f_soi_srv.denies(&tcp_v4(22)));
        assert!(f_soi_srv.denies(&tcp_v4(445)));

        // 3. Imagerie -> Serveurs : DICOM 11112 autorisé, SMB 445 bloqué
        let f_img_srv =
            PeerIngressFilter::compile_with_health_acl(None, Some(&health), &serveurs, &imagerie)
                .unwrap();
        assert!(!f_img_srv.denies(&tcp_v4(11112)));
        assert!(f_img_srv.denies(&tcp_v4(445)));

        // 4. Serveurs -> Soignant (initiation inverse non autorisée) : bloqué
        let f_srv_soi =
            PeerIngressFilter::compile_with_health_acl(None, Some(&health), &soignant, &serveurs)
                .unwrap();
        assert!(f_srv_soi.denies(&tcp_v4(443)));

        // 5. Pair sans tag Santé + IngressPolicy permissive -> None (coût zéro)
        assert!(
            PeerIngressFilter::compile_with_health_acl(
                Some(&permissive_ingress),
                Some(&health),
                &serveurs,
                &generic,
            )
            .is_none()
        );

        // 6. Composition avec with_health_acl sur un filtre Ingress existant
        let mut ingress_block_104 = IngressPolicy::default();
        ingress_block_104.rules.push(IngressRule {
            name: "Bloquer DICOM non chiffré".into(),
            src: vec!["*".into()],
            dst: vec!["*".into()],
            proto: IngressProto::Tcp,
            ports: vec![104],
            allow: false,
        });
        let f_composed = PeerIngressFilter::compile(&ingress_block_104, &serveurs, &soignant)
            .unwrap()
            .with_health_acl(Some(health), soignant.roles.clone(), serveurs.roles.clone());
        assert!(
            !f_composed.denies(&tcp_v4(443)),
            "443 autorisé par les deux politiques"
        );
        assert!(
            f_composed.denies(&tcp_v4(104)),
            "104 bloqué par IngressPolicy"
        );
        assert!(
            f_composed.denies(&tcp_v4(22)),
            "22 bloqué par HealthAclPolicy"
        );
    }

    fn tcp_v4_full(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[9] = 6;
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p
    }

    fn udp_v4_full(sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[9] = 17;
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes());
        p
    }

    fn icmp_v4_echo(icmp_type: u8, echo_id: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[9] = 1;
        p[20] = icmp_type;
        p[21] = 0;
        p[24..26].copy_from_slice(&echo_id.to_be_bytes());
        p
    }

    #[test]
    fn stateful_retour_l4_soignant_vers_imagerie_et_rejet_initiation_inverse() {
        let soignant = cert(1, "pc-soignant", &[ROLE_ENDPOINT, "tag:soignant"]);
        let imagerie = cert(3, "irm-bloc", &[ROLE_ENDPOINT, "tag:imagerie"]);

        // Règle unidirectionnelle : soignant -> imagerie TCP 11112 autorisé ; imagerie -> soignant interdit
        let policy = IngressPolicy {
            default_action: IngressDefaultAction::Deny,
            isolate_endpoints: true,
            strict_lan_lock: false,
            rules: vec![IngressRule {
                name: "DICOM soignant vers imagerie".into(),
                src: vec!["tag:soignant".into()],
                dst: vec!["tag:imagerie".into()],
                proto: IngressProto::Tcp,
                ports: vec![11112],
                allow: true,
            }],
            quarantined: vec![],
        };

        let f_on_imagerie = PeerIngressFilter::compile(&policy, &imagerie, &soignant).unwrap();
        let f_on_soignant = PeerIngressFilter::compile(&policy, &soignant, &imagerie).unwrap();
        let flows_soignant = OutboundFlowTable::new();
        let now = Instant::now();

        // 1. Avant tout flux sortant, imagerie -> soignant est bloqué (SYN comme SYN-ACK forgé)
        let syn_in = tcp_v4_full(55000, 11112, 0x02);
        let syn_ack_unsolicited = tcp_v4_full(11112, 49152, 0x12);
        assert!(f_on_soignant.denies_with_flows_at(&syn_in, &flows_soignant, now));
        assert!(f_on_soignant.denies_with_flows_at(&syn_ack_unsolicited, &flows_soignant, now));

        // 2. Soignant émet SYN sport=49152 -> dport=11112 vers Imagerie : accepté côté Imagerie
        let syn_out = tcp_v4_full(49152, 11112, 0x02);
        flows_soignant.record_outbound_at(&syn_out, now);
        assert!(
            !f_on_imagerie.denies(&syn_out),
            "SYN aller soignant -> imagerie:11112 autorisé"
        );

        // 3. SYN-ACK retour (sport=11112 -> dport=49152, flags=SYN|ACK) : AUTORISÉ sur Soignant !
        let syn_ack_ret = tcp_v4_full(11112, 49152, 0x12);
        assert!(
            !f_on_soignant.denies_with_flows_at(&syn_ack_ret, &flows_soignant, now),
            "SYN-ACK retour légitime doit traverser PeerIngressFilter"
        );

        // 4. Mais un SYN pur (sans ACK) sur ces mêmes ports reste BLOQUÉ (anti-usurpation / simultaneous-open)
        let pure_syn_spoof = tcp_v4_full(11112, 49152, 0x02);
        assert!(
            f_on_soignant.denies_with_flows_at(&pure_syn_spoof, &flows_soignant, now),
            "une initiation SYN pure depuis imagerie doit rester bloquée"
        );
        assert!(
            f_on_soignant.denies_with_flows_at(&syn_in, &flows_soignant, now),
            "imagerie -> soignant:11112 SYN entrant doit être droppé"
        );

        // 5. Réponse UDP dans les 30s autorisée, expirée après 31s
        let udp_q = udp_v4_full(53000, 53);
        let udp_r = udp_v4_full(53, 53000);
        flows_soignant.record_outbound_at(&udp_q, now);
        assert!(!f_on_soignant.denies_with_flows_at(
            &udp_r,
            &flows_soignant,
            now + Duration::from_secs(10)
        ));
        assert!(f_on_soignant.denies_with_flows_at(
            &udp_r,
            &flows_soignant,
            now + Duration::from_secs(45)
        ));
    }

    #[test]
    fn forensic_admin_bidirectionnel_vers_poste_en_quarantaine() {
        let admin = cert(1, "admin-soc", &[ROLE_ADMIN]);
        let quarantined = cert(10, "poste-quarantaine", &[ROLE_ENDPOINT]);
        let other_ep = cert(11, "poste-collegue", &[ROLE_ENDPOINT]);

        let mut policy = IngressPolicy::default();
        policy.quarantine_node(QuarantineEntry {
            node_id: quarantined.node_id,
            reason: "alerte EDR".into(),
            quarantined_by: Some(admin.node_id),
            quarantined_at: 1_700_000_000,
            allow_admin_forensic: true,
        });

        let f_on_admin = PeerIngressFilter::compile(&policy, &admin, &quarantined).unwrap();
        let f_on_quarantined_from_admin = PeerIngressFilter::compile(&policy, &quarantined, &admin);
        let f_on_other_ep = PeerIngressFilter::compile(&policy, &other_ep, &quarantined).unwrap();
        assert!(f_on_admin.drop_all && f_on_admin.allow_forensic_return);
        assert!(f_on_other_ep.drop_all && !f_on_other_ep.allow_forensic_return);
        assert!(
            f_on_quarantined_from_admin.is_none(),
            "le poste en quarantaine accepte l'Admin forensic"
        );

        let admin_flows = OutboundFlowTable::new();
        let ep_flows = OutboundFlowTable::new();
        let now = Instant::now();

        // 1. Le poste en quarantaine tente d'initier SYN :22 ou Echo Request vers l'Admin -> DROP !
        let q_syn = tcp_v4_full(44444, 22, 0x02);
        let q_ping = icmp_v4_echo(8, 0x9999);
        assert!(f_on_admin.denies_with_flows_at(&q_syn, &admin_flows, now));
        assert!(f_on_admin.denies_with_flows_at(&q_ping, &admin_flows, now));

        // 2. L'Admin initie SSH :22 / HTTP :8090 et un ping Echo Request vers le poste en quarantaine -> PASS !
        let adm_syn = tcp_v4_full(51000, 8090, 0x02);
        let adm_syn_ack_reply = tcp_v4_full(8090, 51000, 0x12);
        admin_flows.record_outbound_at(&adm_syn, now);
        assert!(
            !f_on_admin.denies_with_flows_at(&adm_syn_ack_reply, &admin_flows, now),
            "SYN-ACK forensic du poste en quarantaine vers l'Admin doit passer"
        );

        let adm_echo_req = icmp_v4_echo(8, 0x1234);
        let adm_echo_rep = icmp_v4_echo(0, 0x1234);
        let wrong_echo_rep = icmp_v4_echo(0, 0x7777);
        admin_flows.record_outbound_at(&adm_echo_req, now);
        assert!(
            !f_on_admin.denies_with_flows_at(&adm_echo_rep, &admin_flows, now),
            "Echo Reply forensic correspondant à l'Echo Request de l'Admin doit passer"
        );
        assert!(
            f_on_admin.denies_with_flows_at(&wrong_echo_rep, &admin_flows, now),
            "Echo Reply d'identifiant inconnu doit rester bloqué"
        );

        // 3. Un Endpoint non-Admin n'obtient aucun retour même s'il enregistre un paquet sortant
        ep_flows.record_outbound_at(&adm_syn, now);
        assert!(f_on_other_ep.denies_with_flows_at(&adm_syn_ack_reply, &ep_flows, now));

        // 4. Si allow_admin_forensic = false, même l'Admin bloque 100 % des paquets retour
        policy.quarantine_node(QuarantineEntry {
            node_id: quarantined.node_id,
            reason: "isolation totale".into(),
            quarantined_by: Some(admin.node_id),
            quarantined_at: 1_700_000_001,
            allow_admin_forensic: false,
        });
        let f_no_forensic = PeerIngressFilter::compile(&policy, &admin, &quarantined).unwrap();
        assert!(f_no_forensic.blocks_outbound());
        assert!(f_no_forensic.denies_with_flows_at(&adm_syn_ack_reply, &admin_flows, now));
    }
}
