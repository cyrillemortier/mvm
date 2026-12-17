//! Proxy DNS UDP léger pour l'`EgressGateway`.
//!
//! Intercepte les requêtes DNS des `Endpoint` / `SiteGateway`, applique [`EgressFilterEngine::evaluate_dns`],
//! répond immédiatement `NXDOMAIN` en cas de blocage et relaie les requêtes autorisées vers le résolveur
//! amont configuré (ex. **Unbound DNSSEC** sur `127.0.0.1:53` ou `5335`).

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::engine::EgressFilterEngine;

const RCODE_NXDOMAIN: u8 = 3;
const RCODE_SERVFAIL: u8 = 2;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

/// Extrait le nom de domaine (QNAME) et la fin de la section question d'une requête DNS (RFC 1035).
pub fn parse_dns_qname(msg: &[u8]) -> Option<(String, usize)> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 != 0 {
        return None; // réponse, pas requête
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12;
    let mut name = String::new();
    loop {
        let len = usize::from(*msg.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || len > 63 {
            return None;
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
    if msg.len() < pos + 4 {
        return None;
    }
    Some((name, pos + 4))
}

/// Construit une réponse DNS d'erreur (`NXDOMAIN` ou `SERVFAIL`) recopiant l'en-tête et la question.
pub fn build_dns_error_reply(query: &[u8], q_end: usize, rcode: u8) -> Vec<u8> {
    if query.len() < 12 || q_end > query.len() {
        return Vec::new();
    }
    let id = [query[0], query[1]];
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    let opcode = req_flags & 0x7800;
    let rd = req_flags & 0x0100;
    // QR=1, RA=1, RCODE
    let resp_flags = 0x8000 | opcode | rd | 0x0080 | u16::from(rcode);
    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&id);
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0; 6]); // ANCOUNT, NSCOUNT, ARCOUNT
    out.extend_from_slice(&query[12..q_end]);
    out
}

fn skip_dns_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0u8;
    loop {
        let len = *msg.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            msg.get(pos + 1)?;
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 || len > 63 {
            return None;
        }
        pos += 1 + usize::from(len);
        if pos > msg.len() || jumps > 128 {
            return None;
        }
        jumps = jumps.saturating_add(1);
    }
}

/// Garantit la présence d'un enregistrement EDNS0 `OPT` avec le bit `DO` (`DNSSEC OK`, `0x8000`)
/// sur la requête DNS transmise au résolveur amont.
pub fn ensure_edns0_do_bit(packet: &[u8]) -> Vec<u8> {
    if packet.len() < 12 {
        return packet.to_vec();
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);

    let mut pos = 12;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(packet, pos) else {
            return packet.to_vec();
        };
        if next + 4 > packet.len() {
            return packet.to_vec();
        }
        pos = next + 4;
    }

    for _ in 0..(usize::from(ancount) + usize::from(nscount)) {
        let Some(name_end) = skip_dns_name(packet, pos) else {
            return packet.to_vec();
        };
        if name_end + 10 > packet.len() {
            return packet.to_vec();
        }
        let rdlen = usize::from(u16::from_be_bytes([packet[name_end + 8], packet[name_end + 9]]));
        if name_end + 10 + rdlen > packet.len() {
            return packet.to_vec();
        }
        pos = name_end + 10 + rdlen;
    }

    for _ in 0..arcount {
        let Some(name_end) = skip_dns_name(packet, pos) else {
            return packet.to_vec();
        };
        if name_end + 10 > packet.len() {
            return packet.to_vec();
        }
        let rtype = u16::from_be_bytes([packet[name_end], packet[name_end + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[name_end + 8], packet[name_end + 9]]));
        if name_end + 10 + rdlen > packet.len() {
            return packet.to_vec();
        }
        if rtype == 41 {
            // OPT RR trouvé : positionne le bit DO (0x8000 dans les flags Z aux octets +6..+8)
            let mut out = packet.to_vec();
            out[name_end + 6] |= 0x80;
            return out;
        }
        pos = name_end + 10 + rdlen;
    }

    // Aucun OPT RR : ajoute un OPT EDNS0 (4096 octets, DO=1) et incrémente ARCOUNT.
    let mut out = Vec::with_capacity(packet.len() + 11);
    out.extend_from_slice(packet);
    out.extend_from_slice(&[
        0x00, // NAME = racine
        0x00, 0x29, // TYPE = OPT (41)
        0x10, 0x00, // CLASS = payload UDP 4096
        0x00, // RCODE étendu
        0x00, // Version EDNS 0
        0x80, 0x00, // Flags Z : DO = 1 (0x8000)
        0x00, 0x00, // RDLENGTH = 0
    ]);
    let new_arcount = arcount.saturating_add(1).to_be_bytes();
    out[10] = new_arcount[0];
    out[11] = new_arcount[1];
    out
}

/// Vérifie si une réponse DNS porte les bits `QR=1` (`0x8000`) et `AD=1` (`0x0020`, Authenticated Data).
pub fn response_has_ad_bit(packet: &[u8]) -> bool {
    if packet.len() < 12 {
        return false;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    (flags & 0x8020) == 0x8020
}

/// Construit une réponse DNS `SERVFAIL` (`RCODE = 2`) à partir d'une requête valide.
pub fn make_servfail_response(query: &[u8]) -> Option<Vec<u8>> {
    let (_, q_end) = parse_dns_qname(query)?;
    Some(build_dns_error_reply(query, q_end, RCODE_SERVFAIL))
}

fn is_internal_mesh_domain(qname: &str) -> bool {
    let d = qname.trim_end_matches('.').to_ascii_lowercase();
    !d.contains('.')
        || d == "mesh"
        || d.ends_with(".mesh")
        || d == "internal"
        || d.ends_with(".internal")
        || d == "local"
        || d.ends_with(".local")
        || d == "lan"
        || d.ends_with(".lan")
        || d == "home.arpa"
        || d.ends_with(".home.arpa")
}

/// Génère une configuration Unbound durcie avec validation DNSSEC, RPZ optionnel et
/// résolution récursive autonome ou relais DoT vers des résolveurs européens souverains (`dns0.eu` / Quad9).
pub fn generate_unbound_dnssec_conf(
    listen_ip: IpAddr,
    listen_port: u16,
    rpz_file: Option<&str>,
    upstream_dot_eu: bool,
) -> String {
    let mut conf = String::new();
    let _ = writeln!(conf, "server:");
    let _ = writeln!(conf, "    interface: {listen_ip}");
    let _ = writeln!(conf, "    port: {listen_port}");
    let _ = writeln!(conf, "    do-ip4: yes");
    let _ = writeln!(conf, "    do-ip6: yes");
    let _ = writeln!(conf, "    do-udp: yes");
    let _ = writeln!(conf, "    do-tcp: yes");
    let _ = writeln!(conf, "    auto-trust-anchor-file: \"/var/lib/unbound/root.key\"");
    let _ = writeln!(conf, "    harden-dnssec-stripped: yes");
    let _ = writeln!(conf, "    harden-below-nxdomain: yes");
    let _ = writeln!(conf, "    harden-glue: yes");
    let _ = writeln!(conf, "    qname-minimisation: yes");
    let _ = writeln!(conf, "    hide-identity: yes");
    let _ = writeln!(conf, "    hide-version: yes");
    let _ = writeln!(conf, "    val-clean-additional: yes");
    if rpz_file.is_some() {
        let _ = writeln!(conf, "    module-config: \"respip validator iterator\"");
    }
    if upstream_dot_eu {
        let _ = writeln!(conf, "    tls-cert-bundle: \"/etc/ssl/certs/ca-certificates.crt\"");
    }

    if let Some(path) = rpz_file {
        let _ = writeln!(conf);
        let _ = writeln!(conf, "rpz:");
        let _ = writeln!(conf, "    name: \"egress.rpz\"");
        let _ = writeln!(conf, "    zonefile: \"{path}\"");
        let _ = writeln!(conf, "    rpz-log: yes");
    }

    if upstream_dot_eu {
        let _ = writeln!(conf);
        let _ = writeln!(conf, "forward-zone:");
        let _ = writeln!(conf, "    name: \".\"");
        let _ = writeln!(conf, "    forward-tls-upstream: yes");
        let _ = writeln!(conf, "    forward-addr: 193.110.81.0@853#dns0.eu");
        let _ = writeln!(conf, "    forward-addr: 9.9.9.9@853#dns.quad9.net");
    }

    conf
}

/// Serveur proxy DNS UDP filtrant pour `EgressGateway`.
pub struct EgressDnsProxy {
    engine: Arc<EgressFilterEngine>,
    socket: Arc<UdpSocket>,
}

impl EgressDnsProxy {
    /// Lie le proxy DNS sur `bind_addr` (ex. `10.73.0.1:53` ou `127.0.0.1:0` en test).
    pub async fn bind(bind_addr: SocketAddr, engine: Arc<EgressFilterEngine>) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Self {
            engine,
            socket: Arc::new(socket),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Exécute la boucle de filtrage et relais DNS jusqu'à réception du signal `shutdown`.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> std::io::Result<()> {
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                res = self.socket.recv_from(&mut buf) => {
                    let (n, peer) = res?;
                    let pkt = buf[..n].to_vec();
                    let engine = self.engine.clone();
                    let sock = self.socket.clone();
                    tokio::spawn(async move {
                        if let Some(reply) = handle_dns_packet(&engine, peer, &pkt).await {
                            let _ = sock.send_to(&reply, peer).await;
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_dns_packet(
    engine: &EgressFilterEngine,
    peer: SocketAddr,
    query: &[u8],
) -> Option<Vec<u8>> {
    let (qname, q_end) = parse_dns_qname(query)?;
    let now = mesh_core::now_secs();
    let decision = engine.evaluate_dns(&peer.ip().to_string(), &qname, now);
    if !decision.is_allowed() {
        tracing::debug!(peer = %peer, domain = %qname, reason = %decision.reason, "egress-dns: requête bloquée");
        return Some(build_dns_error_reply(query, q_end, RCODE_NXDOMAIN));
    }

    let pol = engine.policy();
    let port = if pol.upstream_port == 0 { 53 } else { pol.upstream_port };
    let upstream_query = if pol.require_dnssec {
        ensure_edns0_do_bit(query)
    } else {
        query.to_vec()
    };
    let require_ad = pol.require_dnssec && !is_internal_mesh_domain(&qname);

    for ip in pol.upstream_dns {
        let target = SocketAddr::new(ip, port);
        if let Ok(resp) = forward_udp(target, &upstream_query).await {
            if require_ad {
                let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(RCODE_SERVFAIL);
                if resp.len() < 12 || (rcode == 0 && !response_has_ad_bit(&resp)) {
                    tracing::warn!(peer = %peer, domain = %qname, "egress-dns: réponse NOERROR sans bit AD (DNSSEC requis)");
                    return make_servfail_response(query)
                        .or_else(|| Some(build_dns_error_reply(query, q_end, RCODE_SERVFAIL)));
                }
            }
            return Some(resp);
        }
    }
    make_servfail_response(query).or_else(|| Some(build_dns_error_reply(query, q_end, RCODE_SERVFAIL)))
}

async fn forward_udp(target: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let bind_addr: SocketAddr = if target.is_ipv4() {
        "0.0.0.0:0".parse().expect("bind v4")
    } else {
        "[::]:0".parse().expect("bind v6")
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(target).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(UPSTREAM_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout upstream DNS"))??;
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::EgressFilterPolicy;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_query(id: u16, domain: &str) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        q.extend_from_slice(&[0; 6]);
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes()); // A
        q.extend_from_slice(&1u16.to_be_bytes()); // IN
        q
    }

    #[tokio::test]
    async fn proxy_dns_filtre_et_relaie_vers_upstream() {
        // Faux serveur Unbound amont sur loopback
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = upstream.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80; // QR=1 (NOERROR)
                reply[3] = 0x80; // RA=1, RCODE=0
                let _ = upstream.send_to(&reply, from).await;
            }
        });

        let mut pol = EgressFilterPolicy::health_preset();
        pol.upstream_dns = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        pol.upstream_port = up_addr.port();
        let engine = Arc::new(EgressFilterEngine::new(pol));

        let proxy = EgressDnsProxy::bind("127.0.0.1:0".parse().unwrap(), engine.clone())
            .await
            .unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(proxy.run(rx));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];

        // 1. Domaine bloqué (WeTransfer) → NXDOMAIN (RCODE=3) sans contacter l'upstream
        client.send_to(&make_query(0x1111, "wetransfer.com"), proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, RCODE_NXDOMAIN);

        // 2. Domaine santé autorisé → relayé à l'upstream (RCODE=0 NOERROR)
        client.send_to(&make_query(0x2222, "pro.esante.gouv.fr"), proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, 0);

        let _ = tx.send(true);
        let _ = handle.await;
    }

    #[test]
    fn dnssec_edns0_do_bit_ad_bit_et_servfail() {
        let q = make_query(0xabcd, "esante.gouv.fr");
        let with_do = ensure_edns0_do_bit(&q);
        assert_eq!(u16::from_be_bytes([with_do[10], with_do[11]]), 1);
        assert_eq!(with_do.len(), q.len() + 11);
        // Bit DO = 0x80 sur octet Z+0 (q.len() + 7)
        assert_eq!(with_do[q.len() + 7] & 0x80, 0x80);

        // Idempotent si OPT RR déjà présent sans DO
        let mut without_do = with_do.clone();
        without_do[q.len() + 7] &= !0x80;
        let fixed = ensure_edns0_do_bit(&without_do);
        assert_eq!(u16::from_be_bytes([fixed[10], fixed[11]]), 1);
        assert_eq!(fixed.len(), with_do.len());
        assert_eq!(fixed[q.len() + 7] & 0x80, 0x80);

        // Vérification bit AD
        let mut resp = q.clone();
        assert!(!response_has_ad_bit(&resp));
        resp[2] |= 0x80; // QR=1
        assert!(!response_has_ad_bit(&resp));
        resp[3] |= 0x20; // AD=1
        assert!(response_has_ad_bit(&resp));

        // SERVFAIL
        let sf = make_servfail_response(&q).unwrap();
        assert_eq!(sf[0..2], q[0..2]);
        assert_eq!(sf[3] & 0x0f, RCODE_SERVFAIL);
        assert!(make_servfail_response(&[0u8; 4]).is_none());
    }

    #[test]
    fn generation_conf_unbound_dnssec_et_rpz() {
        let conf_dot = generate_unbound_dnssec_conf(
            "127.0.0.1".parse().unwrap(),
            5335,
            Some("/etc/unbound/egress.rpz"),
            true,
        );
        assert!(conf_dot.contains("interface: 127.0.0.1"));
        assert!(conf_dot.contains("port: 5335"));
        assert!(conf_dot.contains("auto-trust-anchor-file:"));
        assert!(conf_dot.contains("harden-dnssec-stripped: yes"));
        assert!(conf_dot.contains("harden-below-nxdomain: yes"));
        assert!(conf_dot.contains("qname-minimisation: yes"));
        assert!(conf_dot.contains("hide-identity: yes"));
        assert!(conf_dot.contains("hide-version: yes"));
        assert!(conf_dot.contains("rpz:"));
        assert!(conf_dot.contains("zonefile: \"/etc/unbound/egress.rpz\""));
        assert!(conf_dot.contains("193.110.81.0@853#dns0.eu"));
        assert!(conf_dot.contains("9.9.9.9@853#dns.quad9.net"));

        let conf_rec = generate_unbound_dnssec_conf("::1".parse().unwrap(), 53, None, false);
        assert!(conf_rec.contains("interface: ::1"));
        assert!(!conf_rec.contains("rpz:"));
        assert!(!conf_rec.contains("forward-zone:"));
    }

    #[tokio::test]
    async fn proxy_dns_exige_ad_bit_si_require_dnssec() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = upstream.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80; // QR=1
                // Renvoie AD=1 uniquement si le nom contient "dnssec-ok"
                if String::from_utf8_lossy(&buf[..n]).contains("dnssec-ok") {
                    reply[3] = 0x80 | 0x20; // RA=1, AD=1
                } else {
                    reply[3] = 0x80; // RA=1, AD=0
                }
                let _ = upstream.send_to(&reply, from).await;
            }
        });

        let mut pol = EgressFilterPolicy::health_preset();
        pol.require_dnssec = true;
        pol.upstream_dns = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        pol.upstream_port = up_addr.port();
        let engine = Arc::new(EgressFilterEngine::new(pol));

        let proxy = EgressDnsProxy::bind("127.0.0.1:0".parse().unwrap(), engine)
            .await
            .unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(proxy.run(rx));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];

        // 1. Externe sans AD=1 -> SERVFAIL
        client.send_to(&make_query(0x3333, "plain.example.com"), proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, RCODE_SERVFAIL);

        // 2. Externe avec AD=1 -> NOERROR
        client.send_to(&make_query(0x4444, "dnssec-ok.example.com"), proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, 0);

        // 3. Domaine interne .mesh sans AD=1 -> toléré (NOERROR)
        client.send_to(&make_query(0x5555, "srv.corp.mesh"), proxy_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, 0);

        let _ = tx.send(true);
        let _ = handle.await;
    }
}
