//! Chemin « relais » du moteur (Contrats v8) : sockets virtuels par nœud distant et client WSS.
//!
//! Chaque nœud distant joint par un relais a un socket UDP local (`127.0.0.1:port`) : son adresse sert de
//! endpoint virtuel dans le `State` (et dans les threads de données Linux, sans les modifier). Un paquet écrit
//! vers ce socket est repris par `Shims` puis routé par le moteur (client WSS, relais de ce nœud, ou trame
//! `RelayFrame` portée par un pair). Un paquet reçu du relais est réinjecté vers le socket principal depuis
//! le socket virtuel de son émetteur.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use mesh_core::{MeshId, NodeId, SignedCert};
use mesh_crypto::DeviceIdentity;
use mesh_proto::relay::{NODE_ID_LEN, build_hello, build_hello_foreign};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

/// Côté serveur du relais de CE nœud (implémenté par le démon autour de `RelayHub`).
pub trait RelayOut: Send + Sync + 'static {
    /// Livre `[src][charge]` à un client accroché ; faux s'il n'y est pas.
    fn deliver(&self, dest: NodeId, src: NodeId, payload: &[u8]) -> bool;
    /// Clients actuellement accrochés (annoncés dans le Hello).
    fn attached(&self) -> Vec<NodeId>;
    /// Vue de la fédération (accords actifs, listes de révocation voisines, nœuds exportés), publiée par le moteur à chaque
    /// changement (Contrats v35 E) : le relais n'admet un pair d'un autre mesh que d'après cette vue. Défaut : ignorée.
    fn set_federation(&self, _view: Arc<crate::fedlink::FedView>) {}
}

/// Sockets virtuels : un par nœud distant.
pub struct Shims {
    main: SocketAddr,
    map: Mutex<HashMap<NodeId, (Arc<UdpSocket>, SocketAddr)>>,
    out: mpsc::Sender<(NodeId, Vec<u8>)>,
    created: Mutex<Vec<(NodeId, SocketAddr)>>,
}

impl Shims {
    /// `main` : adresse du socket WireGuard principal (loopback, même port).
    pub fn new(main_port: u16, out: mpsc::Sender<(NodeId, Vec<u8>)>) -> Arc<Self> {
        Arc::new(Self { main: SocketAddr::from(([127, 0, 0, 1], main_port)), map: Mutex::new(HashMap::new()), out, created: Mutex::new(Vec::new()) })
    }

    pub fn get_or_create(self: &Arc<Self>, id: NodeId) -> std::io::Result<(Arc<UdpSocket>, SocketAddr)> {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = m.get(&id) {
            return Ok(v.clone());
        }
        if m.len() >= 1024 {
            return Err(std::io::Error::other("trop de sockets virtuels"));
        }
        let std = std::net::UdpSocket::bind("127.0.0.1:0")?;
        std.set_nonblocking(true)?;
        let addr = std.local_addr()?;
        let sock = Arc::new(UdpSocket::from_std(std)?);
        m.insert(id, (sock.clone(), addr));
        self.created.lock().unwrap_or_else(|e| e.into_inner()).push((id, addr));
        let (s2, out, main_addr) = (sock.clone(), self.out.clone(), self.main);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, from)) = s2.recv_from(&mut buf).await {
                // Rejette tout datagramme ne provenant pas du socket principal du démon (anti-injection locale).
                if from != main_addr {
                    continue;
                }
                if n <= mesh_proto::MAX_RELAY_PAYLOAD && out.try_send((id, buf[..n].to_vec())).is_err() {
                    debug!("relais : file de sortie pleine, paquet perdu");
                }
            }
        });
        Ok((sock, addr))
    }

    /// Réinjecte `payload` comme reçu de `src` (vers le socket principal).
    pub fn inject(self: &Arc<Self>, src: NodeId, payload: &[u8]) {
        match self.get_or_create(src) {
            Ok((sock, _)) => {
                if sock.try_send_to(payload, self.main).is_err() {
                    // Socket pas encore prêt en écriture (création récente) : envoi asynchrone.
                    let (p, main) = (payload.to_vec(), self.main);
                    tokio::spawn(async move {
                        let _ = sock.send_to(&p, main).await;
                    });
                }
            }
            Err(e) => debug!(error = %e, "relais : socket virtuel"),
        }
    }

    /// Nœuds dont le socket vient d'être créé (à enregistrer dans le `State`).
    pub fn take_created(&self) -> Vec<(NodeId, SocketAddr)> {
        std::mem::take(&mut *self.created.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// Compteur monotone global des poignées de main WebSocket réussies (`1, 2, 3…` ; `0` = déconnecté).
static WSS_GENERATION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Client WSS : connexion, accueil signé, reconnexion avec attente croissante.
pub struct WssClient {
    pub tx: mpsc::Sender<(NodeId, Vec<u8>)>,
    pub up: watch::Receiver<bool>,
    /// Génération de connexion (`0` hors ligne ; entier strictement croissant `1, 2, 3…` à chaque nouveau handshake WSS réussi).
    /// Permet à `Engine::run` de détecter une reconnexion `true -> false -> true` survenue entre deux ticks (`v0.16.4`).
    pub generation: watch::Receiver<u64>,
    nudge: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for WssClient {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct WssParams {
    pub url: String,
    pub identity: Arc<DeviceIdentity>,
    pub cert: SignedCert,
    pub mesh_id: MeshId,
    /// Connexion au relais d'un AUTRE mesh (Contrats v35 E) : l'accord de fédération qui sert de preuve ; `cert` est alors le
    /// certificat de CE nœud dans son propre mesh et `mesh_id` celui du mesh du relais.
    pub proof: Option<mesh_core::federation::SignedAgreement>,
}

impl WssClient {
    /// `incoming` reçoit `(émetteur, charge)`.
    pub fn start(p: WssParams, incoming: mpsc::Sender<(NodeId, Vec<u8>)>) -> Self {
        let (tx, rx) = mpsc::channel::<(NodeId, Vec<u8>)>(1024);
        let (up_tx, up) = watch::channel(false);
        let (gen_tx, generation) = watch::channel(0u64);
        let nudge = Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn(run(p, rx, incoming, up_tx, gen_tx, nudge.clone()));
        Self { tx, up, generation, nudge, task }
    }

    /// Réveille immédiatement le client WSS (bascule réseau) : sort de l'attente exponentielle ou sonde la session active.
    pub fn nudge(&self) {
        self.nudge.notify_one();
    }
}

async fn run(
    p: WssParams,
    mut rx: mpsc::Receiver<(NodeId, Vec<u8>)>,
    incoming: mpsc::Sender<(NodeId, Vec<u8>)>,
    up: watch::Sender<bool>,
    gen_tx: watch::Sender<u64>,
    nudge: Arc<tokio::sync::Notify>,
) {
    let mut backoff = 1u64;
    loop {
        match session(&p, &mut rx, &incoming, &up, &gen_tx, &nudge).await {
            Ok(()) => backoff = 1,
            Err(e) => warn!(error = %format!("{e:#}"), url = %p.url, retry_s = backoff, "relais WSS : session échouée"),
        }
        let was_connected = *gen_tx.borrow() > 0;
        let _ = up.send(false);
        let _ = gen_tx.send(0);
        while rx.try_recv().is_ok() {} // rien ne s'accumule hors connexion
        if was_connected {
            // La session était établie puis vient de tomber (ex: bascule Wi-Fi -> 4G) : reconnexion quasi immédiate (< 50 ms).
            backoff = 1;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                _ = nudge.notified() => {}
            }
        } else {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(backoff)) => {
                    backoff = (backoff * 2).min(30);
                }
                _ = nudge.notified() => {
                    backoff = 1;
                }
            }
        }
    }
}

fn parse_url(url: &str) -> anyhow::Result<(bool, String, u16, String)> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        anyhow::bail!("URL de relais : ws:// ou wss:// attendu");
    };
    let (hostport, path) = rest.split_once('/').map_or((rest, "/relay".to_string()), |(h, p)| (h, format!("/{p}")));
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h.to_string(), p.parse()?),
        _ => (hostport.to_string(), if tls { 443 } else { 80 }),
    };
    Ok((tls, host, port, path))
}

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const PROTECTED_DNS_TIMEOUT: Duration = Duration::from_millis(1500);
const DNS_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
const DNS_V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)), 53);
static DNS_TX_ID: AtomicU16 = AtomicU16::new(1);

/// Encode une requête DNS standard (RD=1, 1 question IN) pour `host` et `qtype` (A=1, AAAA=28).
fn encode_dns_query(id: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(18 + host.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&[0; 6]); // AN/NS/AR = 0
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(out)
}

/// Avance `pos` au-delà d'un nom DNS (labels ou pointeur de compression `0xC0`) sans suivre les sauts.
fn skip_dns_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        let len = *msg.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            msg.get(pos + 1)?;
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        if pos > msg.len() || steps > 128 {
            return None;
        }
        steps += 1;
    }
}

/// Extrait les adresses A (`TYPE=1`) et AAAA (`TYPE=28`) d'une réponse DNS correspondant à `expected_id`.
fn decode_dns_ips(msg: &[u8], expected_id: u16) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if msg.len() < 12 || u16::from_be_bytes([msg[0], msg[1]]) != expected_id {
        return ips;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return ips;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]);
    let an = u16::from_be_bytes([msg[6], msg[7]]);
    let mut pos = 12usize;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(msg, pos) else { return ips };
        pos = match next.checked_add(4) {
            Some(p) if p <= msg.len() => p,
            _ => return ips,
        };
    }
    for _ in 0..an {
        let Some(next) = skip_dns_name(msg, pos) else { break };
        if next + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[next], msg[next + 1]]);
        let rclass = u16::from_be_bytes([msg[next + 2], msg[next + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([msg[next + 8], msg[next + 9]]));
        pos = next + 10;
        if pos + rdlen > msg.len() {
            break;
        }
        let rdata = &msg[pos..pos + rdlen];
        pos += rdlen;
        if rclass == DNS_CLASS_IN {
            if rtype == DNS_TYPE_A && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])));
            } else if rtype == DNS_TYPE_AAAA && rdlen == 16 {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(rdata);
                ips.push(IpAddr::V6(Ipv6Addr::from(raw)));
            }
        }
    }
    ips
}

async fn query_udp_dns(server: SocketAddr, host: &str, qtype: u16, id: u16) -> Vec<IpAddr> {
    let Some(pkt) = encode_dns_query(id, host, qtype) else { return Vec::new() };
    let bind: SocketAddr = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let Ok(std_sock) = std::net::UdpSocket::bind(bind) else { return Vec::new() };
    if std_sock.set_nonblocking(true).is_err() {
        return Vec::new();
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if !crate::protect_fd(std_sock.as_raw_fd()) {
            return Vec::new();
        }
    }
    let Ok(sock) = UdpSocket::from_std(std_sock) else { return Vec::new() };
    if sock.send_to(&pkt, server).await.is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1500];
    let recv = async {
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else { return Vec::new() };
            if from != server {
                continue;
            }
            if n >= 12 && u16::from_be_bytes([buf[0], buf[1]]) == id && (buf[2] & 0x80) != 0 {
                return decode_dns_ips(&buf[..n], id);
            }
        }
    };
    tokio::time::timeout(PROTECTED_DNS_TIMEOUT, recv).await.unwrap_or_default()
}

/// Résolution DNS directe (A + AAAA) sur sockets UDP protégés (`1.1.1.1:53` et `[2606:4700:4700::1111]:53`),
/// contournant le tunnel TUN même lorsqu'une sortie Internet (Exit Node) est active.
async fn protected_dns_resolve(host: &str, port: u16) -> Vec<SocketAddr> {
    let id_base = DNS_TX_ID.fetch_add(4, Ordering::Relaxed);
    let v4_fut = async {
        let (a, aaaa) = tokio::join!(
            query_udp_dns(DNS_V4, host, DNS_TYPE_A, id_base),
            query_udp_dns(DNS_V4, host, DNS_TYPE_AAAA, id_base.wrapping_add(1)),
        );
        let mut out = a;
        out.extend(aaaa);
        out
    };
    let v6_fut = async {
        let (a, aaaa) = tokio::join!(
            query_udp_dns(DNS_V6, host, DNS_TYPE_A, id_base.wrapping_add(2)),
            query_udp_dns(DNS_V6, host, DNS_TYPE_AAAA, id_base.wrapping_add(3)),
        );
        let mut out = a;
        out.extend(aaaa);
        out
    };
    tokio::pin!(v4_fut);
    tokio::pin!(v6_fut);
    let ips = tokio::select! {
        res = &mut v4_fut => if !res.is_empty() { res } else { v6_fut.await },
        res = &mut v6_fut => if !res.is_empty() { res } else { v4_fut.await },
    };
    let mut addrs = Vec::with_capacity(ips.len());
    for ip in ips {
        let sa = SocketAddr::new(ip, port);
        if !addrs.contains(&sa) {
            addrs.push(sa);
        }
    }
    addrs
}

async fn system_lookup_host(host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
    use anyhow::Context;
    Ok(tokio::time::timeout(PROTECTED_DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| anyhow::anyhow!("résolution DNS de {host} : délai dépassé"))?
        .with_context(|| format!("résolution DNS de {host}"))?
        .collect())
}

/// Connexion TCP : résolution, IPv4 d'abord, puis chaque adresse avec son propre délai
/// (une adresse IPv6 injoignable ne doit pas consommer tout le délai global).
async fn tcp_connect(host: &str, port: u16) -> anyhow::Result<tokio::net::TcpStream> {
    // Dernières adresses résolues : si une sortie est active et que le DNS passe par elle, le relais doit pouvoir
    // se reconnecter même quand la résolution échoue (sinon on ne retrouve jamais le chemin vers la sortie).
    static LAST_ADDRS: Mutex<Vec<(String, Vec<SocketAddr>)>> = Mutex::new(Vec::new());
    let literal = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    let resolved: anyhow::Result<Vec<SocketAddr>> = if let Ok(ip) = literal.parse::<IpAddr>() {
        Ok(vec![SocketAddr::new(ip, port)])
    } else if crate::has_socket_protect() {
        let direct = protected_dns_resolve(host, port).await;
        if !direct.is_empty() {
            Ok(direct)
        } else {
            system_lookup_host(host, port).await
        }
    } else {
        match system_lookup_host(host, port).await {
            Ok(a) if !a.is_empty() => Ok(a),
            sys_res => {
                let direct = protected_dns_resolve(host, port).await;
                if !direct.is_empty() { Ok(direct) } else { sys_res }
            }
        }
    };
    let mut addrs = match resolved {
        Ok(a) if !a.is_empty() => {
            let mut c = LAST_ADDRS.lock().unwrap_or_else(|e| e.into_inner());
            c.retain(|(h, _)| h != host);
            c.push((host.to_string(), a.clone()));
            a
        }
        other => {
            let cached = LAST_ADDRS.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(h, _)| h == host).map(|(_, a)| a.clone());
            match (cached, other) {
                (Some(a), _) => {
                    debug!(%host, "résolution DNS impossible : dernières adresses connues");
                    a
                }
                (None, Err(e)) => return Err(e),
                (None, Ok(_)) => anyhow::bail!("résolution DNS de {host} : aucune adresse"),
            }
        }
    };
    addrs.sort_by_key(|a| a.is_ipv6());
    let mut last = None;
    for a in addrs {
        match tokio::time::timeout(Duration::from_secs(5), connect_protected(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = Some(anyhow::anyhow!("connexion TCP à {a} : {e}")),
            Err(_) => last = Some(anyhow::anyhow!("connexion TCP à {a} : délai dépassé")),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("connexion TCP impossible")))
}

/// Connexion TCP dont le socket est protégé AVANT `connect` (contourne le tunnel : Linux `SO_MARK`, Android `protect`).
async fn connect_protected(a: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let sock = if a.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if !crate::protect_fd(sock.as_raw_fd()) {
            return Err(std::io::Error::other("protection du socket TCP impossible"));
        }
    }
    sock.connect(a).await
}

async fn session(
    p: &WssParams,
    rx: &mut mpsc::Receiver<(NodeId, Vec<u8>)>,
    incoming: &mpsc::Sender<(NodeId, Vec<u8>)>,
    up: &watch::Sender<bool>,
    gen_tx: &watch::Sender<u64>,
    nudge: &tokio::sync::Notify,
) -> anyhow::Result<()> {
    let (tls, host, port, path) = parse_url(&p.url)?;
    let tcp = tcp_connect(&host, port).await?;
    let _ = tcp.set_nodelay(true);
    // Port omis quand c'est celui par défaut : l'en-tête Host reste `hôte` (routage des ingress).
    let default_port = if tls { 443 } else { 80 };
    let authority = if port == default_port { host.clone() } else { format!("{host}:{port}") };
    let req = format!("{}://{authority}{path}", if tls { "wss" } else { "ws" });
    use anyhow::Context;
    if tls {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.clone())?;
        let stream = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp))
            .await
            .map_err(|_| anyhow::anyhow!("TLS vers {host} : délai dépassé"))?
            .with_context(|| format!("TLS vers {host}"))?;
        let (ws, _) = tokio::time::timeout(Duration::from_secs(10), tokio_tungstenite::client_async(req, stream))
            .await
            .map_err(|_| anyhow::anyhow!("poignée de main WebSocket : délai dépassé"))?
            .context("poignée de main WebSocket")?;
        pump(p, ws, rx, incoming, up, gen_tx, nudge).await
    } else {
        let (ws, _) = tokio::time::timeout(Duration::from_secs(10), tokio_tungstenite::client_async(req, tcp))
            .await
            .map_err(|_| anyhow::anyhow!("poignée de main WebSocket : délai dépassé"))?
            .context("poignée de main WebSocket")?;
        pump(p, ws, rx, incoming, up, gen_tx, nudge).await
    }
}

async fn pump<S>(
    p: &WssParams,
    mut ws: tokio_tungstenite::WebSocketStream<S>,
    rx: &mut mpsc::Receiver<(NodeId, Vec<u8>)>,
    incoming: &mpsc::Sender<(NodeId, Vec<u8>)>,
    up: &watch::Sender<bool>,
    gen_tx: &watch::Sender<u64>,
    nudge: &tokio::sync::Notify,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let hello = match &p.proof {
        Some(ag) => build_hello_foreign(&p.identity, &p.cert, &p.mesh_id, mesh_core::now_secs(), ag)?,
        None => build_hello(&p.identity, &p.cert, &p.mesh_id, mesh_core::now_secs())?,
    };
    ws.send(Message::Binary(hello.into())).await?;
    match tokio::time::timeout(Duration::from_secs(5), ws.next()).await? {
        Some(Ok(Message::Binary(b))) if &b[..] == b"OK" => {}
        other => anyhow::bail!("accueil refusé par le relais : {other:?}"),
    }
    let generation = WSS_GENERATION_SEQ.fetch_add(1, Ordering::Relaxed);
    info!(url = %p.url, generation, "relais WSS connecté");
    let _ = up.send(true);
    let _ = gen_tx.send(generation);
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    let mut pong_deadline: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            out = rx.recv() => {
                let Some((dest, data)) = out else { return Ok(()) };
                let mut f = Vec::with_capacity(NODE_ID_LEN + data.len());
                f.extend_from_slice(&dest.0);
                f.extend_from_slice(&data);
                ws.send(Message::Binary(f.into())).await?;
            }
            m = ws.next() => match m {
                Some(Ok(Message::Binary(b))) => {
                    pong_deadline = None;
                    if b.len() > NODE_ID_LEN {
                        let mut s = [0u8; NODE_ID_LEN];
                        s.copy_from_slice(&b[..NODE_ID_LEN]);
                        let _ = incoming.try_send((NodeId(s), b[NODE_ID_LEN..].to_vec()));
                    }
                }
                Some(Ok(Message::Close(_))) | None => anyhow::bail!("relais fermé"),
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(_)) => {
                    pong_deadline = None;
                }
            },
            _ = nudge.notified() => {
                tokio::time::timeout(Duration::from_secs(2), ws.send(Message::Ping(Vec::new().into())))
                    .await
                    .map_err(|_| anyhow::anyhow!("ping relais WSS : délai dépassé"))??;
                pong_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(500));
            }
            _ = async {
                match pong_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending().await,
                }
            } => {
                anyhow::bail!("relais WSS muet après bascule réseau : reconnexion");
            }
            _ = ping.tick() => ws.send(Message::Ping(Vec::new().into())).await?,
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_de_relais() {
        assert_eq!(parse_url("wss://mesh.mortier.live/relay").unwrap(), (true, "mesh.mortier.live".into(), 443, "/relay".into()));
        assert_eq!(
            parse_url("wss://vpn.mortier.live/d/0123456789abcdef/relay").unwrap(),
            (true, "vpn.mortier.live".into(), 443, "/d/0123456789abcdef/relay".into())
        );
        assert_eq!(parse_url("ws://10.0.0.1:8081/relay").unwrap(), (false, "10.0.0.1".into(), 8081, "/relay".into()));
        assert_eq!(parse_url("ws://h").unwrap().3, "/relay");
        assert!(parse_url("http://h/relay").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sockets_virtuels_aller_retour() {
        let main = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        main.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let shims = Shims::new(main.local_addr().unwrap().port(), tx);
        let id = NodeId([9; 16]);
        shims.inject(id, b"entrant");
        let created = shims.take_created();
        assert_eq!(created.len(), 1);
        let mut buf = [0u8; 64];
        let (n, from) = main.recv_from(&mut buf).unwrap();
        assert_eq!((&buf[..n], from), (&b"entrant"[..], created[0].1));
        main.send_to(b"sortant", created[0].1).unwrap();
        let (dest, data) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!((dest, &data[..]), (id, &b"sortant"[..]));
    }

    #[test]
    fn encodeur_decodeur_dns_a_et_aaaa() {
        let q4 = encode_dns_query(0x1234, "relay.mortier.live", DNS_TYPE_A).unwrap();
        assert_eq!(&q4[..6], &[0x12, 0x34, 0x01, 0x00, 0x00, 0x01]);
        assert!(encode_dns_query(1, "", DNS_TYPE_A).is_none());
        assert!(encode_dns_query(1, "a..b", DNS_TYPE_A).is_none());

        // Réponse contenant un CNAME compressé puis A (198.51.100.7) et AAAA (2001:db8::42)
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QD=1
        resp.extend_from_slice(&3u16.to_be_bytes()); // AN=3
        resp.extend_from_slice(&[0; 4]);
        resp.extend_from_slice(&q4[12..]); // section question
        // RR 1 : CNAME (pointeur 0xC00C -> question)
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C]);
        // RR 2 : A
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]);
        // RR 3 : AAAA
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        resp.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42).octets());

        let ips = decode_dns_ips(&resp, 0x1234);
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42)),
            ]
        );
        // Mauvais ID, RCODE != 0 ou paquet tronqué : pas de panique, liste vide
        assert!(decode_dns_ips(&resp, 0x9999).is_empty());
        let mut nx = resp.clone();
        nx[3] = 0x83; // NXDOMAIN
        assert!(decode_dns_ips(&nx, 0x1234).is_empty());
        assert!(decode_dns_ips(&resp[..10], 0x1234).is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wss_client_generation_monotone_reconnexion_rapide() {
        let authority = DeviceIdentity::generate().unwrap();
        let mesh_id = MeshId([7; 16]);
        let id = DeviceIdentity::generate().unwrap();
        let wg = mesh_crypto::WgKeys::generate().unwrap();
        let cert = mesh_crypto::sign_cert(
            &authority,
            &mesh_core::MemberCert {
                version: 1,
                mesh_id,
                node_id: NodeId([1; 16]),
                name: "m1".into(),
                identity_key: id.public(),
                wg_key: wg.public(),
                mesh_ip: Ipv4Addr::new(10, 73, 0, 2),
                routes: vec![],
                roles: vec![],
                serial: 1,
                issued_at: 0,
                expires_at: None,
                owner: None,
                owner_sub: None,
            },
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (drop_first_tx, drop_first_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            // Session 1 (Wi-Fi) : accepte puis coupe dès `drop_first_rx`
            let (s1, _) = listener.accept().await.unwrap();
            let mut ws1 = tokio_tungstenite::accept_async(s1).await.unwrap();
            let _hello1 = ws1.next().await.unwrap().unwrap();
            ws1.send(Message::Binary(b"OK".to_vec().into())).await.unwrap();
            let _ = drop_first_rx.await;
            let _ = ws1.close(None).await;
            drop(ws1);

            // Session 2 (4G) : accepte la reconnexion rapide
            let (s2, _) = listener.accept().await.unwrap();
            let mut ws2 = tokio_tungstenite::accept_async(s2).await.unwrap();
            let _hello2 = ws2.next().await.unwrap().unwrap();
            ws2.send(Message::Binary(b"OK".to_vec().into())).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let (in_tx, _in_rx) = mpsc::channel(16);
        let client = WssClient::start(
            WssParams {
                url: format!("ws://{addr}/relay"),
                identity: Arc::new(id),
                cert,
                mesh_id,
                proof: None,
            },
            in_tx,
        );
        let mut gen_rx = client.generation.clone();
        assert_eq!(*gen_rx.borrow(), 0);

        // Attente de la génération 1 :
        tokio::time::timeout(Duration::from_secs(2), async {
            while *gen_rx.borrow() == 0 {
                gen_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("connexion WSS gen=1");
        let g1 = *gen_rx.borrow();
        assert!(g1 >= 1 && *client.up.borrow());

        // Coupure de la session 1 -> reconnexion rapide en < 500 ms avec génération g2 > g1 :
        let t0 = std::time::Instant::now();
        let _ = drop_first_tx.send(());
        tokio::time::timeout(Duration::from_millis(800), async {
            loop {
                gen_rx.changed().await.unwrap();
                let g = *gen_rx.borrow();
                if g > g1 {
                    break;
                }
            }
        })
        .await
        .expect("reconnexion WSS rapide gen=2 < 800 ms");
        let g2 = *gen_rx.borrow();
        assert!(g2 > g1 && *client.up.borrow());
        assert!(t0.elapsed() < Duration::from_millis(800));
        let _ = srv.await;
    }
}
