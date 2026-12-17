//! Chemin rapide Linux : voir `pump/mod.rs`.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use boringtun::noise::{Tunn, TunnResult};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info};
use tun_rs::{AsyncDevice, GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

use super::Event;
use super::batch::{RecvBatch, SendBatch, enable_gro, gso_supported, poll_fd};
use crate::routing::ip_allowed;
use crate::table::{DataTable, Publish, Reader};

const MAXB: usize = 256;
const POLL_MS: i32 = 200;
const OFF: usize = VIRTIO_NET_HDR_LEN;

fn parse_worker_count(env: Option<&str>, avail: Option<usize>) -> usize {
    if let Some(s) = env
        && let Ok(n) = s.trim().parse::<usize>()
    {
        return n.clamp(1, 16);
    }
    avail.map(|n| n.clamp(1, 4)).unwrap_or(2)
}

/// Nombre de workers crypto du chemin rapide Linux : `RUST_MESH_WORKERS` (borné à `1..=16`),
/// sinon `available_parallelism` borné à `1..=4` (repli à 2).
pub fn worker_count() -> usize {
    let env = std::env::var("RUST_MESH_WORKERS").ok();
    let avail = std::thread::available_parallelism().ok().map(|n| n.get());
    parse_worker_count(env.as_deref(), avail)
}

/// Regroupe un lot de `(index_paquet, index_pair)` par pair `pi` en préservant l'ordre des paquets
/// pour chaque pair. Renvoie le nombre de pairs distincts dans le lot.
pub fn partition_by_peer(items: &[(usize, usize)], groups: &mut Vec<(usize, Vec<usize>)>) -> usize {
    groups.clear();
    for &(pkt_idx, pi) in items {
        if let Some((_, list)) = groups.iter_mut().find(|(p, _)| *p == pi) {
            list.push(pkt_idx);
        } else {
            groups.push((pi, vec![pkt_idx]));
        }
    }
    groups.len()
}

struct PktBuf {
    plain: Vec<u8>,
    cipher: Vec<u8>,
    cipher_len: usize,
}

struct PeerJob {
    pi: usize,
    ep: SocketAddr,
    pkts: Vec<PktBuf>,
}

fn run_peer_jobs(table: &DataTable, jobs: &mut [PeerJob]) {
    for job in jobs {
        let sh = &table.peers[job.pi].shared;
        let mut g = sh.tunn();
        for p in &mut job.pkts {
            sh.note_outbound_ip(&p.plain);
            p.cipher_len = match g.encapsulate(&p.plain, &mut p.cipher) {
                TunnResult::WriteToNetwork(d) => {
                    sh.count_tx_pkt();
                    d.len()
                }
                _ => 0,
            };
        }
    }
}

struct WorkerHandle {
    tx: Option<std::sync::mpsc::SyncSender<(Arc<DataTable>, Vec<PeerJob>)>>,
    rx: std::sync::mpsc::Receiver<Vec<PeerJob>>,
    handle: Option<JoinHandle<()>>,
}

/// Pool de workers dédiés (`mesh-tx-w1..`) pour chiffrer plusieurs pairs en parallèle
/// sans toucher au chemin mono-pair zéro-copie.
pub struct CryptoPool {
    workers: Vec<WorkerHandle>,
    slot: usize,
    free_pkts: Vec<PktBuf>,
}

impl CryptoPool {
    pub fn new(workers: usize, slot: usize) -> Self {
        let helper_count = workers.saturating_sub(1);
        let mut handles = Vec::with_capacity(helper_count);
        for w in 0..helper_count {
            let (job_tx, job_rx) =
                std::sync::mpsc::sync_channel::<(Arc<DataTable>, Vec<PeerJob>)>(1);
            let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<Vec<PeerJob>>(1);
            if let Ok(h) = std::thread::Builder::new()
                .name(format!("mesh-tx-w{}", w + 1))
                .spawn(move || {
                    while let Ok((table, mut jobs)) = job_rx.recv() {
                        run_peer_jobs(&table, &mut jobs);
                        if done_tx.send(jobs).is_err() {
                            break;
                        }
                    }
                })
            {
                handles.push(WorkerHandle {
                    tx: Some(job_tx),
                    rx: done_rx,
                    handle: Some(h),
                });
            }
        }
        Self {
            workers: handles,
            slot,
            free_pkts: Vec::with_capacity(MAXB),
        }
    }

    fn take_pkt(&mut self, src: &[u8]) -> PktBuf {
        let mut p = self.free_pkts.pop().unwrap_or_else(|| PktBuf {
            plain: Vec::with_capacity(self.slot),
            cipher: vec![0u8; self.slot],
            cipher_len: 0,
        });
        p.plain.clear();
        p.plain.extend_from_slice(src);
        if p.cipher.len() < self.slot {
            p.cipher.resize(self.slot, 0);
        }
        p.cipher_len = 0;
        p
    }

    /// Chiffre les groupes `(pi, indices_paquets)` : en parallèle sur les workers si `>= 2` pairs
    /// et `workers > 1`, sinon directement dans `sb`.
    pub fn encrypt_groups(
        &mut self,
        table: &Arc<DataTable>,
        groups: &[(usize, Vec<usize>)],
        bufs: &[Vec<u8>],
        sizes: &[usize],
        sb: &mut SendBatch,
    ) {
        if groups.len() <= 1 || self.workers.is_empty() {
            for (pi, indices) in groups {
                encrypt_peer_direct(table, *pi, indices, bufs, sizes, sb);
            }
            return;
        }
        let active = self.workers.len().min(groups.len() - 1);
        let mut batches: Vec<Vec<PeerJob>> = (0..active).map(|_| Vec::new()).collect();
        for (gi, (pi, indices)) in groups[1..].iter().enumerate() {
            let Some(ep) = table.peers[*pi].shared.endpoint() else {
                continue;
            };
            let mut pkts = Vec::with_capacity(indices.len());
            for &idx in indices {
                pkts.push(self.take_pkt(&bufs[idx][..sizes[idx]]));
            }
            batches[gi % active].push(PeerJob { pi: *pi, ep, pkts });
        }
        let mut dispatched = Vec::with_capacity(active);
        for (w, mut jobs) in batches.into_iter().enumerate() {
            if jobs.is_empty() {
                continue;
            }
            let sent = self.workers[w]
                .tx
                .as_ref()
                .and_then(|tx| tx.send((table.clone(), jobs)).err());
            if let Some(err) = sent {
                jobs = err.0.1;
                run_peer_jobs(table, &mut jobs);
                self.commit_jobs(jobs, sb);
            } else {
                dispatched.push(w);
            }
        }
        // Pendant que les workers chiffrent `groups[1..]`, ce thread chiffre `groups[0]` directement dans `sb`.
        encrypt_peer_direct(table, groups[0].0, &groups[0].1, bufs, sizes, sb);
        for w in dispatched {
            if let Ok(jobs) = self.workers[w].rx.recv() {
                self.commit_jobs(jobs, sb);
            }
        }
    }

    fn commit_jobs(&mut self, jobs: Vec<PeerJob>, sb: &mut SendBatch) {
        for job in jobs {
            for p in job.pkts {
                if p.cipher_len > 0 {
                    sb.tail()[..p.cipher_len].copy_from_slice(&p.cipher[..p.cipher_len]);
                    sb.commit(p.cipher_len, job.ep);
                }
                self.free_pkts.push(p);
            }
        }
    }
}

impl Drop for CryptoPool {
    fn drop(&mut self) {
        for w in &mut self.workers {
            drop(w.tx.take());
        }
        for w in &mut self.workers {
            if let Some(h) = w.handle.take() {
                let _ = h.join();
            }
        }
    }
}

fn encrypt_peer_direct(
    table: &DataTable,
    pi: usize,
    indices: &[usize],
    bufs: &[Vec<u8>],
    sizes: &[usize],
    sb: &mut SendBatch,
) {
    let sh = &table.peers[pi].shared;
    let Some(ep) = sh.endpoint() else { return };
    let mut g = sh.tunn();
    for &idx in indices {
        let pkt = &bufs[idx][..sizes[idx]];
        sh.note_outbound_ip(pkt);
        let len = match g.encapsulate(pkt, sb.tail()) {
            TunnResult::WriteToNetwork(d) => d.len(),
            _ => continue,
        };
        sh.count_tx_pkt();
        sb.commit(len, ep);
    }
}

pub struct Pump {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl Pump {
    pub fn start(
        tun: Arc<AsyncDevice>,
        udp: Arc<UdpSocket>,
        publish: Arc<Publish>,
        ev: mpsc::Sender<Event>,
        dns: crate::dns::DnsTargets,
    ) -> io::Result<Pump> {
        let fd = udp.as_raw_fd();
        let no_gso = std::env::var_os("RUST_MESH_NO_GSO").is_some();
        let gro = !no_gso && enable_gro(fd);
        let gso = !no_gso && gso_supported(fd);
        let mtu = tun.mtu().unwrap_or(1500) as usize;
        let slot = (mtu + 128).next_multiple_of(64).max(2048);
        let workers = worker_count();
        info!(
            gso,
            gro, mtu, workers, "chemin rapide Linux (offload TUN, 2 threads de données)"
        );
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        {
            let (tun, udp, stop, ev, publish) = (
                tun.clone(),
                udp.clone(),
                stop.clone(),
                ev.clone(),
                publish.clone(),
            );
            handles.push(
                std::thread::Builder::new()
                    .name("mesh-tx".into())
                    .spawn(move || {
                        tx_loop(&tun, &udp, publish, &ev, &stop, slot, gso, dns, workers)
                    })?,
            );
        }
        {
            let stop = stop.clone();
            handles.push(
                std::thread::Builder::new()
                    .name("mesh-rx".into())
                    .spawn(move || rx_loop(&tun, &udp, publish, &ev, &stop, slot))?,
            );
        }
        Ok(Pump { stop, handles })
    }

    /// Arrête et attend les threads (≤ POLL_MS).
    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles {
            let _ = h.join();
        }
    }
}

fn fatal(ev: &mpsc::Sender<Event>, msg: String) {
    let _ = ev.try_send(Event::Fatal(msg));
}

/// TUN → chiffrement → UDP.
#[allow(clippy::too_many_arguments)]
fn tx_loop(
    tun: &AsyncDevice,
    udp: &UdpSocket,
    publish: Arc<Publish>,
    ev: &mpsc::Sender<Event>,
    stop: &AtomicBool,
    slot: usize,
    gso: bool,
    dns: crate::dns::DnsTargets,
    workers: usize,
) {
    let sync = std::ops::Deref::deref(tun);
    let mut reader = Reader::new(publish);
    let tun_fd = tun.as_raw_fd();
    let udp_fd = udp.as_raw_fd();
    let mut orig = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
    let mut bufs = vec![vec![0u8; slot]; MAXB];
    let mut sizes = vec![0usize; MAXB];
    let mut sb = SendBatch::new(MAXB, slot, gso);
    sb.set_v6(udp.local_addr().is_ok_and(|a| a.is_ipv6()));
    let mut pool = CryptoPool::new(workers, slot);
    let mut resolved = Vec::with_capacity(MAXB);
    let mut groups: Vec<(usize, Vec<usize>)> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        if !poll_fd(tun_fd, libc::POLLIN, POLL_MS) {
            continue;
        }
        // Drainer le TUN jusqu'à EAGAIN (sinon les ACK s'accumulent et la file TUN déborde).
        let mut n = 0;
        while n + 64 <= MAXB {
            match sync.recv_multiple(&mut orig, &mut bufs[n..], &mut sizes[n..], 0) {
                Ok(c) => n += c,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if n == 0 {
                        fatal(ev, format!("lecture TUN : {e}"));
                        return;
                    }
                    break;
                }
            }
        }
        let table = reader.get();
        resolved.clear();
        let mut first_pi: Option<usize> = None;
        let mut multi_peer = false;
        for i in 0..n {
            let pkt = &bufs[i][..sizes[i]];
            // IPv4 et IPv6 (Contrats v21) par le même chemin : seule la recherche de la destination diffère.
            let pi = match pkt.first().map(|b| b >> 4) {
                Some(4) if pkt.len() >= 20 => {
                    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                    // DNS du mesh (Contrats v20) : transmis au thread de contrôle avant la table (la route par défaut d'une sortie l'avalerait).
                    if dns.v4 == Some(dst) && crate::dns::is_dns_packet(pkt, dst) {
                        let _ = ev.try_send(Event::Dns(pkt.to_vec()));
                        continue;
                    }
                    table.lookup_flow(dst, || crate::exit::flow_hash(pkt))
                }
                Some(6) if pkt.len() >= 40 => {
                    let d: [u8; 16] = pkt[24..40].try_into().expect("16 octets");
                    let dst = Ipv6Addr::from(d);
                    if dns.v6 == Some(dst) && crate::dns::is_dns_packet6(pkt, dst) {
                        let _ = ev.try_send(Event::Dns(pkt.to_vec()));
                        continue;
                    }
                    table.lookup6_flow(dst, || crate::exit::flow_hash(pkt))
                }
                _ => continue,
            };
            let Some(pi) = pi else { continue };
            if table.tx_quarantine_denied(pi) || table.tx_intersite_denied(pkt) {
                continue;
            }
            match first_pi {
                None => first_pi = Some(pi),
                Some(p) if p != pi => multi_peer = true,
                _ => {}
            }
            resolved.push((i, pi));
        }
        if let Some(pi) = first_pi {
            if !multi_peer {
                // Chemin mono-pair zéro-copie : un seul verrou Tunn pour tout le lot, écriture directe dans `sb.tail()`.
                let sh = &table.peers[pi].shared;
                if let Some(ep) = sh.endpoint() {
                    let mut g = sh.tunn();
                    for &(idx, _) in &resolved {
                        let pkt = &bufs[idx][..sizes[idx]];
                        sh.note_outbound_ip(pkt);
                        let len = match g.encapsulate(pkt, sb.tail()) {
                            TunnResult::WriteToNetwork(d) => d.len(),
                            _ => continue,
                        };
                        sh.count_tx_pkt();
                        sb.commit(len, ep);
                    }
                }
            } else {
                partition_by_peer(&resolved, &mut groups);
                pool.encrypt_groups(&table, &groups, &bufs, &sizes, &mut sb);
            }
        }
        if !sb.is_empty() {
            sb.flush(udp_fd);
        }
    }
}

/// UDP → déchiffrement → TUN. Ce qui n'est pas un paquet de données WG connu part au contrôle.
fn rx_loop(
    tun: &AsyncDevice,
    udp: &UdpSocket,
    publish: Arc<Publish>,
    ev: &mpsc::Sender<Event>,
    stop: &AtomicBool,
    slot: usize,
) {
    let mut reader = Reader::new(publish);
    let udp_fd = udp.as_raw_fd();
    // 16 messages x 64 Ko : un message GRO contient jusqu'à ~45 datagrammes.
    let mut rb = RecvBatch::new(16, 65536);
    let mut rx = Rx {
        tun,
        udp,
        udp_v6: udp.local_addr().is_ok_and(|a| a.is_ipv6()),
        ev,
        slot,
        outs: (0..IDEAL_BATCH_SIZE)
            .map(|_| vec![0u8; OFF + slot])
            .collect(),
        k: 0,
        gro: GROTable::default(),
    };
    while !stop.load(Ordering::Relaxed) {
        if !poll_fd(udp_fd, libc::POLLIN, POLL_MS) {
            continue;
        }
        loop {
            match rb.recv(udp_fd) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break, // WouldBlock ou erreur ICMP différée : on repart sur poll
            }
            let table = reader.get();
            for mi in 0..rb.count() {
                let Some(src) = rb.src(mi) else { continue };
                rx.message(&table, src, rb.datagrams(mi));
            }
            rx.flush();
        }
    }
}

struct Rx<'a> {
    tun: &'a AsyncDevice,
    udp: &'a UdpSocket,
    udp_v6: bool,
    ev: &'a mpsc::Sender<Event>,
    slot: usize,
    outs: Vec<Vec<u8>>,
    k: usize,
    gro: GROTable,
}

impl Rx<'_> {
    fn flush(&mut self) {
        if self.k > 0 {
            if let Err(e) = std::ops::Deref::deref(self.tun).send_multiple(
                &mut self.gro,
                &mut self.outs[..self.k],
                OFF,
            ) {
                debug!(error = %e, "écriture TUN");
            }
            self.k = 0;
        }
    }

    /// Traite les datagrammes d'un même message (même source). Verrou du `Tunn` pris une fois par
    /// pair consécutif et relâché avant chaque écriture TUN.
    fn message<'d>(
        &mut self,
        table: &DataTable,
        src: SocketAddr,
        dgrams: impl Iterator<Item = &'d [u8]>,
    ) {
        let mut cur: Option<(usize, std::sync::MutexGuard<'_, Tunn>)> = None;
        let mut authed: Option<usize> = None;
        for d in dgrams {
            // Contrôle (Hello/Join) et messages WG non-données (handshake, cookie) : thread de contrôle.
            if mesh_proto::is_control(d) || d.len() < 32 || d[0] != 4 {
                let _ = self.ev.try_send(Event::Udp {
                    src,
                    data: d.to_vec(),
                });
                continue;
            }
            let Some(pi) = table.by_index(u32::from_le_bytes([d[4], d[5], d[6], d[7]]) >> 8) else {
                continue; // index inconnu
            };
            if cur.as_ref().map(|c| c.0) != Some(pi) {
                drop(cur.take());
                cur = Some((pi, table.peers[pi].shared.tunn()));
            }
            let Some((_, g)) = cur.as_mut() else { continue };
            let kk = self.k;
            self.outs[kk].resize(OFF + self.slot, 0);
            match g.decapsulate(Some(src.ip()), d, &mut self.outs[kk][OFF..]) {
                TunnResult::WriteToTunnelV4(p, sip) => {
                    authed = Some(pi);
                    // Contrats v29/v30 : services protégés (SSH, écran) de ce nœud réservés aux pairs autorisés (paquet abandonné sinon).
                    // Ceinture Egress (v0.15.0) : filtrage L4/SNI temps réel sur egress-gateway avant écriture TUN/NAT.
                    if ip_allowed(&table.peers[pi].allowed, sip)
                        && !table.service_denied(pi, p)
                        && !table.egress_denied(pi, p)
                    {
                        let m = p.len();
                        table.peers[pi].shared.count_rx_pkt();
                        self.outs[kk].truncate(OFF + m);
                        self.k += 1;
                    }
                }
                TunnResult::WriteToTunnelV6(p, sip) => {
                    authed = Some(pi);
                    // Anti-usurpation IPv6 (Contrats v21/v36) : l'IPv6 déduite du certificat du pair, ou une source publique d'une sortie IPv6 active.
                    if table.ip6_allowed(pi, sip)
                        && !table.service_denied(pi, p)
                        && !table.egress_denied(pi, p)
                    {
                        let m = p.len();
                        table.peers[pi].shared.count_rx_pkt();
                        self.outs[kk].truncate(OFF + m);
                        self.k += 1;
                    }
                }
                TunnResult::Done => authed = Some(pi),
                TunnResult::WriteToNetwork(x) => {
                    authed = Some(pi);
                    let _ = self.udp.try_send_to(x, crate::to_wire(src, self.udp_v6));
                    while let TunnResult::WriteToNetwork(x) =
                        g.decapsulate(None, &[], &mut self.outs[kk][OFF..])
                    {
                        let _ = self.udp.try_send_to(x, crate::to_wire(src, self.udp_v6));
                    }
                }
                TunnResult::Err(_) => {}
            }
            if self.k >= IDEAL_BATCH_SIZE {
                drop(cur.take());
                self.flush();
            }
        }
        drop(cur);
        if let Some(pi) = authed {
            let p = &table.peers[pi];
            if p.shared.rx_authed(src, Instant::now()) {
                let _ = self.ev.try_send(Event::Roam { id: p.id, src });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nombre_de_workers_et_bornes() {
        let w = worker_count();
        assert!((1..=16).contains(&w), "worker_count hors bornes : {w}");
        assert_eq!(parse_worker_count(Some("0"), Some(4)), 1);
        assert_eq!(parse_worker_count(Some("1"), Some(8)), 1);
        assert_eq!(parse_worker_count(Some("6"), Some(2)), 6);
        assert_eq!(parse_worker_count(Some("99"), Some(2)), 16);
        assert_eq!(parse_worker_count(Some("invalide"), Some(8)), 4);
        assert_eq!(parse_worker_count(None, Some(1)), 1);
        assert_eq!(parse_worker_count(None, Some(12)), 4);
        assert_eq!(parse_worker_count(None, None), 2);
    }

    #[test]
    fn partitionnement_lot_multi_pairs_preserve_ordre_par_pair() {
        // Lot entrelacé vers 3 pairs (pi = 2, 0, 2, 1, 0, 2)
        let resolved = vec![(0, 2), (1, 0), (2, 2), (3, 1), (4, 0), (5, 2)];
        let mut groups = Vec::new();
        let n_peers = partition_by_peer(&resolved, &mut groups);
        assert_eq!(n_peers, 3);
        assert_eq!(
            groups,
            vec![(2, vec![0, 2, 5]), (0, vec![1, 4]), (1, vec![3]),]
        );
        // Réutilisation du tampon `groups` sur un lot mono-pair
        let mono = vec![(10, 4), (11, 4)];
        assert_eq!(partition_by_peer(&mono, &mut groups), 1);
        assert_eq!(groups, vec![(4, vec![10, 11])]);
    }
}
