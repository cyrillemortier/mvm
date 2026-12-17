//! DNS du mesh (Contrats v20) : résolveur intégré au moteur, sans socket au port 53.
//!
//! Le moteur reconnaît sur la TUN les paquets UDP/IPv4 (et UDP/IPv6, Contrats v21) à destination de l'adresse « magique » (`mesh_core::dns::dns_ip`) port 53,
//! construit la réponse et la réécrit dans la TUN (même code sur Linux, Windows, macOS et Android).
//! Ce module est de la logique pure (encodage DNS, paquets IP/UDP), sans E/S, sauf [`forward`] (relais Android).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use mesh_core::NodeId;

/// Durée de vie des réponses : courte, les nœuds apparaissent et disparaissent.
pub const TTL_SECS: u32 = 30;
/// Délai maximal d'une requête relayée vers un résolveur amont.
pub const FORWARD_TIMEOUT: Duration = Duration::from_secs(3);
/// Résolveur amont de dernier recours (relais sans DNS réseau ni DNS de sortie).
pub const FALLBACK_UPSTREAM: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_FORMERR: u8 = 1;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

/// Réglage du DNS du mesh pour le moteur (décidé par `mesh-node` : `node.toml`, contexte du mesh, application Android).
#[derive(Clone, Debug, Default)]
pub struct DnsConfig {
    /// Le moteur répond aux requêtes sur l'adresse magique.
    pub enabled: bool,
    /// Adresse du résolveur (`None` : espace d'adresses trop petit, DNS désactivé de fait).
    pub ip: Option<Ipv4Addr>,
    /// Suffixe des noms du mesh (`homelab.mesh`), en minuscules.
    pub suffix: String,
    /// Relayer les requêtes hors suffixe vers un résolveur amont (Android : le DNS du VPN reçoit tout).
    pub relay: bool,
    /// Résolveurs du réseau sous-jacent fournis par l'application (Android), par ordre de préférence.
    pub upstream: Vec<IpAddr>,
    /// DNS partagés annoncés par CE nœud (Contrats v25), tels que configurés : le moteur ne les émet que si le certificat a le rôle `dns`.
    pub share: Vec<mesh_core::dns::DnsRoute>,
    /// Utiliser les DNS partagés annoncés par les pairs (`node.toml` `dns_use_shared`, défaut vrai côté nœud).
    pub use_shared: bool,
}

impl DnsConfig {
    /// Adresse à intercepter, si le DNS est actif.
    pub fn active_ip(&self) -> Option<Ipv4Addr> {
        if self.enabled { self.ip } else { None }
    }
}

/// Un nom connu du mesh.
#[derive(Clone, Debug)]
pub struct ZoneEntry {
    pub node_id: NodeId,
    pub name: String,
    pub ip: Ipv4Addr,
    /// IPv6 du nœud dans le mesh (Contrats v21) ; `None` : IPv6 coupé, les AAAA restent vides.
    pub ip6: Option<Ipv6Addr>,
    pub serial: u64,
}

/// Table nom complet (minuscules) -> adresse.
#[derive(Clone, Debug, Default)]
pub struct Zone {
    pub suffix: String,
    names: HashMap<String, (Ipv4Addr, Option<Ipv6Addr>)>,
}

impl Zone {
    /// Construit la zone. Un même nœud présent plusieurs fois (pair + contexte) garde sa plus haute série ;
    /// deux nœuds de même nom : le plus récent (série la plus haute) l'emporte, à égalité le plus petit `node_id`.
    /// L'appelant n'y met jamais de nœud révoqué.
    pub fn build(suffix: &str, entries: impl IntoIterator<Item = ZoneEntry>) -> Self {
        let mut by_node: HashMap<NodeId, ZoneEntry> = HashMap::new();
        for e in entries {
            match by_node.get(&e.node_id) {
                Some(cur) if cur.serial >= e.serial => {}
                _ => {
                    by_node.insert(e.node_id, e);
                }
            }
        }
        let mut best: HashMap<String, ZoneEntry> = HashMap::new();
        for e in by_node.into_values() {
            let label = mesh_core::dns::normalize_label(&e.name);
            let key = format!("{label}.{suffix}");
            match best.get(&key) {
                Some(cur) if (cur.serial, std::cmp::Reverse(cur.node_id)) >= (e.serial, std::cmp::Reverse(e.node_id)) => {}
                _ => {
                    best.insert(key, e);
                }
            }
        }
        Self { suffix: suffix.to_string(), names: best.into_iter().map(|(k, v)| (k, (v.ip, v.ip6))).collect() }
    }

    pub fn lookup(&self, fqdn: &str) -> Option<Ipv4Addr> {
        self.names.get(fqdn).map(|n| n.0)
    }

    /// IPv6 du nom (`None` : nom inconnu ou IPv6 coupé).
    pub fn lookup6(&self, fqdn: &str) -> Option<Ipv6Addr> {
        self.names.get(fqdn).and_then(|n| n.1)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Le nom est-il sous le suffixe (ou le suffixe lui-même) ?
    pub fn covers(&self, fqdn: &str) -> bool {
        fqdn == self.suffix || fqdn.strip_suffix(self.suffix.as_str()).is_some_and(|p| p.ends_with('.'))
    }
}

/// Question décodée d'une requête.
#[derive(Debug, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    pub flags: u16,
    /// Nom en minuscules, sans point final.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Fin de la section question dans le message (début de ce qui est recopié en réponse : rien).
    pub end: usize,
}

/// Décode une requête (une seule question, noms sans compression). `None` : ignorer (réponse, malformée, hors norme).
pub fn parse_query(msg: &[u8]) -> Option<Question> {
    if msg.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 != 0 {
        return None; // une réponse, pas une requête
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]);
    if qd != 1 {
        return None;
    }
    let mut pos = 12;
    let mut name = String::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || len > 63 {
            return None; // compression ou longueur invalide dans la question
        }
        let label = msg.get(pos..pos + len)?;
        pos += len;
        if !name.is_empty() {
            name.push('.');
        }
        for &b in label {
            name.push(b.to_ascii_lowercase() as char);
        }
        if name.len() > 253 {
            return None;
        }
    }
    let t = msg.get(pos..pos + 4)?;
    Some(Question {
        id,
        flags,
        name,
        qtype: u16::from_be_bytes([t[0], t[1]]),
        qclass: u16::from_be_bytes([t[2], t[3]]),
        end: pos + 4,
    })
}

/// Encode une réponse : en-tête, la question recopiée, au plus un enregistrement A.
fn encode_reply(msg: &[u8], q: &Question, rcode: u8, rdata: Option<IpAddr>, authoritative: bool) -> Vec<u8> {
    let opcode = q.flags & 0x7800;
    let rd = q.flags & 0x0100;
    let aa = if authoritative { 0x0400 } else { 0 };
    let flags = 0x8000 | opcode | aa | rd | 0x0080 | u16::from(rcode);
    let mut out = Vec::with_capacity(q.end + 16);
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&u16::from(rdata.is_some()).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&[0; 4]); // NSCOUNT, ARCOUNT
    out.extend_from_slice(&msg[12..q.end]);
    if let Some(ip) = rdata {
        let (ty, raw): (u16, Vec<u8>) = match ip {
            IpAddr::V4(a) => (TYPE_A, a.octets().to_vec()),
            IpAddr::V6(a) => (TYPE_AAAA, a.octets().to_vec()),
        };
        out.extend_from_slice(&[0xC0, 0x0C]); // nom : pointeur vers la question
        out.extend_from_slice(&ty.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&TTL_SECS.to_be_bytes());
        out.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        out.extend_from_slice(&raw);
    }
    out
}

/// Résultat du traitement d'une requête.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Réponse DNS prête.
    Reply(Vec<u8>),
    /// Nom hors suffixe à relayer vers un résolveur amont (message de requête d'origine).
    Forward,
    /// Rien à répondre (requête malformée).
    Ignore,
}

/// Répond à une requête DNS. `relay` : les noms hors suffixe sont à relayer (sinon `REFUSED`).
pub fn answer(zone: &Zone, msg: &[u8], relay: bool) -> Resolution {
    let Some(q) = parse_query(msg) else { return Resolution::Ignore };
    if q.flags & 0x7800 != 0 {
        return Resolution::Reply(encode_reply(msg, &q, RCODE_NOTIMP, None, false)); // opcode autre que QUERY
    }
    if !zone.covers(&q.name) {
        return if relay { Resolution::Forward } else { Resolution::Reply(encode_reply(msg, &q, RCODE_REFUSED, None, false)) };
    }
    if q.qclass != CLASS_IN && q.qclass != 255 {
        return Resolution::Reply(encode_reply(msg, &q, RCODE_FORMERR, None, true));
    }
    let reply = match zone.lookup(&q.name) {
        None => encode_reply(msg, &q, RCODE_NXDOMAIN, None, true),
        Some(ip) if q.qtype == TYPE_A || q.qtype == TYPE_ANY => encode_reply(msg, &q, 0, Some(ip.into()), true),
        // AAAA (Contrats v21) : l'IPv6 du nœud ; sans IPv6 (coupé), et pour tout autre type : réponse vide NOERROR, le nom existe.
        Some(_) if q.qtype == TYPE_AAAA => encode_reply(msg, &q, 0, zone.lookup6(&q.name).map(IpAddr::V6), true),
        Some(_) => encode_reply(msg, &q, 0, None, true),
    };
    Resolution::Reply(reply)
}

// ---------------------------------------------------------------------------------------------------------------------
// Paquets IPv4 / UDP
// ---------------------------------------------------------------------------------------------------------------------

/// Requête UDP interceptée sur la TUN.
#[derive(Debug, PartialEq, Eq)]
pub struct UdpQuery {
    pub src: Ipv4Addr,
    pub sport: u16,
    pub payload: Vec<u8>,
}

/// Le paquet est-il un UDP/IPv4 vers `dns_ip` port 53 ? (test rapide, sans copie, pour les threads de données)
pub fn is_dns_packet(pkt: &[u8], dns_ip: Ipv4Addr) -> bool {
    parse_udp(pkt, dns_ip).is_some()
}

fn parse_udp(pkt: &[u8], dns_ip: Ipv4Addr) -> Option<(Ipv4Addr, u16, &[u8])> {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
        return None;
    }
    if Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]) != dns_ip {
        return None;
    }
    // fragment : on ne réassemble pas
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF != 0 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total < ihl + 8 || total > pkt.len() {
        return None;
    }
    let udp = &pkt[ihl..total];
    if u16::from_be_bytes([udp[2], udp[3]]) != 53 {
        return None;
    }
    let ulen = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if ulen < 8 || ulen > udp.len() {
        return None;
    }
    Some((Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]), u16::from_be_bytes([udp[0], udp[1]]), &udp[8..ulen]))
}

/// Résolveur(s) à intercepter sur la TUN : adresse magique IPv4 et, si l'IPv6 est actif, `<préfixe>::53` (Contrats v21).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsTargets {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

impl DnsTargets {
    /// Le paquet IP (v4 ou v6) est-il une requête UDP vers un des résolveurs ? (test rapide, sans copie)
    pub fn is_dns(&self, pkt: &[u8]) -> bool {
        match pkt.first().map(|b| b >> 4) {
            Some(4) => self.v4.is_some_and(|ip| is_dns_packet(pkt, ip)),
            Some(6) => self.v6.is_some_and(|ip| is_dns_packet6(pkt, ip)),
            _ => false,
        }
    }

    /// Aucun résolveur actif.
    pub fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }
}

/// Requête UDP/IPv6 interceptée sur la TUN (Contrats v21).
#[derive(Debug, PartialEq, Eq)]
pub struct UdpQuery6 {
    pub src: Ipv6Addr,
    pub sport: u16,
    pub payload: Vec<u8>,
}

/// Le paquet est-il un UDP/IPv6 vers `dns_ip` port 53 ?
pub fn is_dns_packet6(pkt: &[u8], dns_ip: Ipv6Addr) -> bool {
    parse_udp6(pkt, dns_ip).is_some()
}

/// UDP/IPv6 sans en-tête d'extension (le prochain en-tête est UDP) ; les autres paquets ne sont pas interceptés.
fn parse_udp6(pkt: &[u8], dns_ip: Ipv6Addr) -> Option<(Ipv6Addr, u16, &[u8])> {
    if pkt.len() < 48 || pkt[0] >> 4 != 6 || pkt[6] != 17 {
        return None;
    }
    let dst: [u8; 16] = pkt[24..40].try_into().ok()?;
    if Ipv6Addr::from(dst) != dns_ip {
        return None;
    }
    let plen = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    if plen < 8 || 40 + plen > pkt.len() {
        return None;
    }
    let udp = &pkt[40..40 + plen];
    if u16::from_be_bytes([udp[2], udp[3]]) != 53 {
        return None;
    }
    let ulen = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if ulen < 8 || ulen > udp.len() {
        return None;
    }
    let src: [u8; 16] = pkt[8..24].try_into().ok()?;
    Some((Ipv6Addr::from(src), u16::from_be_bytes([udp[0], udp[1]]), &udp[8..ulen]))
}

/// Extrait la requête DNS d'un paquet UDP/IPv6 vers `dns_ip:53`.
pub fn intercept6(pkt: &[u8], dns_ip: Ipv6Addr) -> Option<UdpQuery6> {
    let (src, sport, payload) = parse_udp6(pkt, dns_ip)?;
    Some(UdpQuery6 { src, sport, payload: payload.to_vec() })
}

/// Paquet IPv6/UDP de réponse `dns_ip:53 -> dst:dport`, somme UDP calculée avec la pseudo-en-tête IPv6 (obligatoire en IPv6).
pub fn build_reply_packet6(dns_ip: Ipv6Addr, dst: Ipv6Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let mut p = Vec::with_capacity(40 + ulen);
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&(ulen as u16).to_be_bytes());
    p.extend_from_slice(&[17, 64]); // prochain en-tête UDP, limite de sauts
    p.extend_from_slice(&dns_ip.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&53u16.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&(ulen as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    let mut s = csum_add(0, &dns_ip.octets());
    s = csum_add(s, &dst.octets());
    s += ulen as u32 + 17; // longueur UDP (32 bits) et prochain en-tête
    s = csum_add(s, &p[40..]);
    let mut u = csum_fold(s);
    if u == 0 {
        u = 0xFFFF;
    }
    p[46..48].copy_from_slice(&u.to_be_bytes());
    p
}

/// Extrait la requête DNS d'un paquet UDP/IPv4 vers `dns_ip:53`.
pub fn intercept(pkt: &[u8], dns_ip: Ipv4Addr) -> Option<UdpQuery> {
    let (src, sport, payload) = parse_udp(pkt, dns_ip)?;
    Some(UdpQuery { src, sport, payload: payload.to_vec() })
}

fn csum_add(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8; // octet impair : complété à droite par un zéro
    }
    sum
}

fn csum_fold(mut sum: u32) -> u16 {
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Paquet IPv4/UDP de réponse `dns_ip:53 -> dst:dport`, sommes de contrôle IP et UDP calculées.
pub fn build_reply_packet(dns_ip: Ipv4Addr, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0]); // id 0, DF
    p.extend_from_slice(&[64, 17, 0, 0]); // TTL, UDP, somme à venir
    p.extend_from_slice(&dns_ip.octets());
    p.extend_from_slice(&dst.octets());
    let ip_sum = csum_fold(csum_add(0, &p[..20]));
    p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    p.extend_from_slice(&53u16.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    let mut s = csum_add(0, &dns_ip.octets());
    s = csum_add(s, &dst.octets());
    s += 17 + (8 + payload.len()) as u32;
    s = csum_add(s, &p[20..]);
    let mut u = csum_fold(s);
    if u == 0 {
        u = 0xFFFF;
    }
    p[26..28].copy_from_slice(&u.to_be_bytes());
    p
}

/// Relaie `query` vers le premier résolveur de `upstreams` qui répond (3 s au total). `protect` : le socket contourne le
/// tunnel (`VpnService.protect` sur Android, `SO_MARK` sous Linux), pour joindre le DNS du réseau sous-jacent ; sans
/// protection, la requête suit les routes du système, donc la sortie Internet choisie.
pub async fn forward(upstreams: &[SocketAddr], query: &[u8], protect: bool) -> Option<Vec<u8>> {
    let run = async {
        for up in upstreams {
            let per_try = FORWARD_TIMEOUT / 2;
            if let Ok(Some(r)) = tokio::time::timeout(per_try, forward_one(*up, query, protect)).await {
                return Some(r);
            }
        }
        None
    };
    tokio::time::timeout(FORWARD_TIMEOUT, run).await.ok().flatten()
}

async fn forward_one(up: SocketAddr, query: &[u8], protect: bool) -> Option<Vec<u8>> {
    let bind: SocketAddr = if up.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().ok()?;
    let std_sock = std::net::UdpSocket::bind(bind).ok()?;
    std_sock.set_nonblocking(true).ok()?;
    #[cfg(unix)]
    if protect && !crate::protect_fd(std::os::fd::AsRawFd::as_raw_fd(&std_sock)) {
        tracing::warn!("DNS : protection du socket de relais refusée");
        return None;
    }
    let sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
    sock.send_to(query, up).await.ok()?;
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await.ok()?;
        // identifiant de la requête recopié, bit QR=1 (réponse), source attendue : on ignore le reste
        if from == up && n >= 12 && buf[..2] == query[..2] && (buf[2] & 0x80) != 0 {
            buf.truncate(n);
            return Some(buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 73, 255, 254);

    fn entry(n: u8, name: &str, ip: &str, serial: u64) -> ZoneEntry {
        ZoneEntry { node_id: NodeId([n; 16]), name: name.into(), ip: ip.parse().unwrap(), ip6: Some(mesh_core::ipv6::mesh_ip6(&mesh_core::MeshId([9; 16]), ip.parse().unwrap())), serial }
    }

    fn zone() -> Zone {
        Zone::build("homelab.mesh", vec![entry(1, "Latitude7330", "10.73.0.2", 5), entry(2, "tel_perso", "10.73.0.3", 6)])
    }

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m
    }

    fn reply(r: Resolution) -> Vec<u8> {
        match r {
            Resolution::Reply(v) => v,
            other => panic!("réponse attendue, obtenu {other:?}"),
        }
    }

    fn rcode(m: &[u8]) -> u8 {
        m[3] & 0x0F
    }

    fn ancount(m: &[u8]) -> u16 {
        u16::from_be_bytes([m[6], m[7]])
    }

    /// Deux meshes sur un appareil (Contrats v31) : un résolveur (une zone) par mesh, chacun garde son suffixe. Le même nom de
    /// machine répond avec l'IP de SON mesh ; un nom du suffixe de l'autre mesh n'existe pas ici (NXDOMAIN, jamais l'IP de l'autre).
    #[test]
    fn deux_meshes_deux_suffixes() {
        let maison = zone();
        let bureau = Zone::build("bureau.mesh", vec![entry(1, "Latitude7330", "10.71.0.7", 1)]);
        let ip = |z: &Zone, name: &str| {
            let r = reply(answer(z, &query(name, 1), false));
            (rcode(&r), ancount(&r), r[r.len() - 4..].to_vec())
        };
        assert_eq!(ip(&maison, "latitude7330.homelab.mesh"), (0, 1, vec![10, 73, 0, 2]));
        assert_eq!(ip(&bureau, "latitude7330.bureau.mesh"), (0, 1, vec![10, 71, 0, 7]));
        assert!(maison.covers("x.homelab.mesh") && !maison.covers("x.bureau.mesh"));
        assert!(bureau.covers("x.bureau.mesh") && !bureau.covers("x.homelab.mesh"));
        // le suffixe d'un mesh interrogé chez l'autre : ni réponse ni fuite d'adresse
        let r = reply(answer(&maison, &query("latitude7330.bureau.mesh", 1), false));
        assert_eq!(ancount(&r), 0);
        let r = reply(answer(&bureau, &query("latitude7330.homelab.mesh", 1), false));
        assert_eq!(ancount(&r), 0);
    }

    #[test]
    fn reponse_a() {
        let q = query("Latitude7330.Homelab.Mesh", 1);
        let r = reply(answer(&zone(), &q, false));
        assert_eq!(&r[..2], &[0x12, 0x34], "identifiant recopié");
        assert!(r[2] & 0x80 != 0 && r[2] & 0x04 != 0 && r[2] & 0x01 != 0, "QR, AA, RD");
        assert_eq!(rcode(&r), 0);
        assert_eq!(ancount(&r), 1);
        let n = r.len();
        assert_eq!(&r[n - 4..], &[10, 73, 0, 2]);
        assert_eq!(&r[n - 10..n - 6], &[0, 0, 0, 30], "TTL de 30 s");
        assert_eq!(&r[12..q.len()], &q[12..], "question recopiée");
    }

    #[test]
    fn nom_normalise_depuis_le_certificat() {
        let r = reply(answer(&zone(), &query("tel-perso.homelab.mesh", 1), false));
        assert_eq!(&r[r.len() - 4..], &[10, 73, 0, 3]);
    }

    #[test]
    fn reponse_aaaa() {
        let r = reply(answer(&zone(), &query("Latitude7330.Homelab.Mesh", 28), false));
        assert_eq!((rcode(&r), ancount(&r)), (0, 1));
        let want = mesh_core::ipv6::mesh_ip6(&mesh_core::MeshId([9; 16]), Ipv4Addr::new(10, 73, 0, 2));
        let n = r.len();
        assert_eq!(&r[n - 16..], &want.octets());
        assert_eq!(&r[n - 18..n - 16], &[0, 16], "RDLENGTH 16");
        assert_eq!(&r[n - 26..n - 24], &[0, 28], "TYPE AAAA");
        // la requête A du même nom reste en IPv4
        let a = reply(answer(&zone(), &query("latitude7330.homelab.mesh", 1), false));
        assert_eq!(&a[a.len() - 4..], &[10, 73, 0, 2]);
    }

    #[test]
    fn aaaa_vide_noerror() {
        // IPv6 coupé : le nom existe, la réponse AAAA est vide
        let mut e = entry(1, "Latitude7330", "10.73.0.2", 5);
        e.ip6 = None;
        let z = Zone::build("homelab.mesh", vec![e]);
        let r = reply(answer(&z, &query("latitude7330.homelab.mesh", 28), false));
        assert_eq!((rcode(&r), ancount(&r)), (0, 0));
        assert_eq!(z.lookup6("latitude7330.homelab.mesh"), None);
        // un nom inconnu reste NXDOMAIN quel que soit le type
        let r = reply(answer(&zone(), &query("inconnu.homelab.mesh", 28), false));
        assert_eq!(rcode(&r), 3);
    }

    #[test]
    fn nxdomain_sous_le_suffixe() {
        let r = reply(answer(&zone(), &query("inconnu.homelab.mesh", 1), false));
        assert_eq!((rcode(&r), ancount(&r)), (3, 0));
        let r = reply(answer(&zone(), &query("homelab.mesh", 1), false));
        assert_eq!(rcode(&r), 3);
        // « xhomelab.mesh » n'est pas sous le suffixe
        assert!(!zone().covers("xhomelab.mesh"));
    }

    #[test]
    fn hors_suffixe_refuse_ou_relaye() {
        let q = query("example.org", 1);
        assert_eq!(rcode(&reply(answer(&zone(), &q, false))), 5);
        assert_eq!(answer(&zone(), &q, true), Resolution::Forward);
    }

    #[test]
    fn requetes_malformees_ignorees() {
        let z = zone();
        let good = query("latitude7330.homelab.mesh", 1);
        for cut in 0..good.len() {
            let _ = answer(&z, &good[..cut], false); // jamais de panique
        }
        assert_eq!(answer(&z, &[], false), Resolution::Ignore);
        assert_eq!(answer(&z, &good[..11], false), Resolution::Ignore);
        assert_eq!(answer(&z, &good[..good.len() - 1], false), Resolution::Ignore, "question tronquée");
        let mut resp = good.clone();
        resp[2] |= 0x80;
        assert_eq!(answer(&z, &resp, false), Resolution::Ignore, "une réponse n'est pas une requête");
        let mut two = good.clone();
        two[5] = 2;
        assert_eq!(answer(&z, &two, false), Resolution::Ignore);
        let mut comp = good.clone();
        comp[12] = 0xC0;
        assert_eq!(answer(&z, &comp, false), Resolution::Ignore, "compression refusée dans la question");
        let mut junk = vec![0u8; 12];
        junk[5] = 1;
        junk.extend((0..200).map(|i| (i * 7 % 251) as u8));
        let _ = answer(&z, &junk, false);
        let mut op = good.clone();
        op[2] |= 0x28; // opcode 5 (UPDATE)
        assert_eq!(rcode(&reply(answer(&z, &op, false))), 4);
    }

    #[test]
    fn doublons_le_plus_recent_gagne() {
        let z = Zone::build(
            "m.mesh",
            vec![
                entry(1, "pc", "10.73.0.2", 3),
                entry(2, "PC", "10.73.0.9", 8),
                entry(3, "pc", "10.73.0.4", 5),
                // même nœud connu deux fois (pair + contexte) : la plus haute série
                entry(1, "pc", "10.73.0.2", 2),
            ],
        );
        assert_eq!(z.lookup("pc.m.mesh"), Some("10.73.0.9".parse().unwrap()));
        assert_eq!(z.len(), 1);
        // égalité de série : le plus petit node_id, de façon déterministe
        let z = Zone::build("m.mesh", vec![entry(5, "x", "10.73.0.5", 1), entry(4, "x", "10.73.0.4", 1)]);
        assert_eq!(z.lookup("x.m.mesh"), Some("10.73.0.4".parse().unwrap()));
    }

    fn ip_packet(dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
        // construit un paquet client -> dst (somme IP valide, UDP sans somme)
        let mut p = build_reply_packet(Ipv4Addr::new(10, 73, 0, 2), dst, dport, payload);
        p[20..22].copy_from_slice(&40000u16.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    /// Somme de contrôle d'un en-tête complet (somme incluse) : doit valoir 0 une fois repliée.
    fn verify(p: &[u8]) {
        assert_eq!(csum_fold(csum_add(0, &p[..20])), 0, "somme IP");
        let ulen = u32::from(u16::from_be_bytes([p[24], p[25]]));
        let mut s = csum_add(0, &p[12..20]);
        s += 17 + ulen;
        s = csum_add(s, &p[20..]);
        assert_eq!(csum_fold(s), 0, "somme UDP");
    }

    #[test]
    fn interception_et_reponse_avec_sommes_correctes() {
        let q = query("latitude7330.homelab.mesh", 1);
        let pkt = ip_packet(DNS_IP, 53, &q);
        assert!(is_dns_packet(&pkt, DNS_IP));
        let uq = intercept(&pkt, DNS_IP).expect("interceptée");
        assert_eq!((uq.src, uq.sport), (Ipv4Addr::new(10, 73, 0, 2), 40000));
        assert_eq!(uq.payload, q);
        let r = reply(answer(&zone(), &uq.payload, false));
        let out = build_reply_packet(DNS_IP, uq.src, uq.sport, &r);
        verify(&out);
        assert_eq!(&out[12..16], &DNS_IP.octets());
        assert_eq!(&out[16..20], &[10, 73, 0, 2]);
        assert_eq!(&out[20..22], &53u16.to_be_bytes());
        assert_eq!(&out[22..24], &40000u16.to_be_bytes());
        assert_eq!(&out[28..], &r[..]);
        // longueur impaire : le dernier octet est complété à zéro dans la somme
        verify(&build_reply_packet(DNS_IP, uq.src, 1, &[1, 2, 3]));
    }

    #[test]
    fn paquets_non_interceptes() {
        let q = query("a.homelab.mesh", 1);
        assert!(intercept(&ip_packet(Ipv4Addr::new(10, 73, 0, 3), 53, &q), DNS_IP).is_none(), "autre destination");
        assert!(intercept(&ip_packet(DNS_IP, 80, &q), DNS_IP).is_none(), "autre port");
        let mut tcp = ip_packet(DNS_IP, 53, &q);
        tcp[9] = 6;
        assert!(intercept(&tcp, DNS_IP).is_none(), "TCP");
        let mut frag = ip_packet(DNS_IP, 53, &q);
        frag[6] = 0x20; // MF
        assert!(intercept(&frag, DNS_IP).is_none(), "fragment");
        let pkt = ip_packet(DNS_IP, 53, &q);
        for cut in 0..pkt.len() {
            let _ = intercept(&pkt[..cut], DNS_IP);
        }
        assert!(intercept(&[0x60; 40], DNS_IP).is_none(), "IPv6");
    }

    #[test]
    fn interception_et_reponse_ipv6() {
        let p = mesh_core::ipv6::mesh_prefix(&mesh_core::MeshId([9; 16]));
        let dns6 = mesh_core::ipv6::dns_ip6(&p);
        let client = mesh_core::ipv6::node_ip6(&p, Ipv4Addr::new(10, 73, 0, 2));
        let q = query("latitude7330.homelab.mesh", 28);
        let mut pkt = build_reply_packet6(client, dns6, 53, &q);
        pkt[40..42].copy_from_slice(&40000u16.to_be_bytes());
        let t = DnsTargets { v4: Some(DNS_IP), v6: Some(dns6) };
        assert!(t.is_dns(&pkt) && is_dns_packet6(&pkt, dns6));
        assert!(!DnsTargets { v4: Some(DNS_IP), v6: None }.is_dns(&pkt), "IPv6 coupé : pas d'interception");
        let uq = intercept6(&pkt, dns6).expect("interceptée");
        assert_eq!((uq.src, uq.sport), (client, 40000));
        assert_eq!(uq.payload, q);
        let r = reply(answer(&zone(), &uq.payload, false));
        let out = build_reply_packet6(dns6, uq.src, uq.sport, &r);
        // somme UDP : pseudo-en-tête IPv6 (source, destination, longueur 32 bits, prochain en-tête)
        let ulen = u32::from(u16::from_be_bytes([out[4], out[5]]));
        let mut s = csum_add(0, &out[8..40]);
        s += ulen + 17;
        s = csum_add(s, &out[40..]);
        assert_eq!(csum_fold(s), 0, "somme UDP IPv6");
        assert_eq!(&out[8..24], &dns6.octets());
        assert_eq!(&out[24..40], &client.octets());
        assert_eq!(&out[40..42], &53u16.to_be_bytes());
        assert_eq!(&out[48..], &r[..]);
        assert_eq!(ancount(&r), 1, "AAAA répondue");
        // autres destinations, ports, protocoles, troncatures : jamais de panique, pas d'interception
        let other = build_reply_packet6(client, mesh_core::ipv6::node_ip6(&p, Ipv4Addr::new(10, 73, 0, 3)), 53, &q);
        assert!(intercept6(&other, dns6).is_none());
        let mut tcp = pkt.clone();
        tcp[6] = 6;
        assert!(intercept6(&tcp, dns6).is_none());
        for cut in 0..pkt.len() {
            let _ = intercept6(&pkt[..cut], dns6);
        }
        assert!(intercept6(&ip_packet(DNS_IP, 53, &q), dns6).is_none(), "IPv4");
    }

    #[test]
    fn config_active_seulement_si_activee() {
        let mut c = DnsConfig { enabled: true, ip: Some(DNS_IP), suffix: "x.mesh".into(), ..Default::default() };
        assert_eq!(c.active_ip(), Some(DNS_IP));
        c.enabled = false;
        assert_eq!(c.active_ip(), None);
    }
}
