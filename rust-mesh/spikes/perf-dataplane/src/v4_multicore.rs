//! v4 : v3 découpé en pipelines par direction (5 threads de données) :
//!   TX : [A1 lecture TUN + découpe GSO]  --lot-->  [A2 chiffrement + sendmmsg GSO]
//!   RX : [B1 recvmmsg GRO + déchiffrement] --lot--> [B2 send_multiple (GRO TUN, écriture noyau)]
//! Contrainte boringtun 0.7 : `Tunn::encapsulate/decapsulate` prennent `&mut self` et `Session` est
//! privé => le chiffrement reste sérialisé derrière un Mutex (TX et RX ne se chevauchent que
//! sur le verrou, ~1-2 µs par lot). Mais le chiffrement ne coûte que ~16 Gbit/s/cœur (cryptobench) :
//! le goulot est dans les appels noyau (lecture/écriture TUN, UDP), que le pipeline répartit.
//! Les lots circulent par des canaux bornés ; les tampons sont recyclés (aucune allocation).
use crate::batch::*;
use crate::common::*;
use std::os::fd::AsRawFd;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tun_rs::{GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

const MAXB: usize = 256;
const OFF: usize = VIRTIO_NET_HDR_LEN;
const INFLIGHT: usize = 6;

struct TxBatch { bufs: Vec<Vec<u8>>, sizes: Vec<usize>, n: usize }
struct RxBatch { outs: Vec<Vec<u8>>, k: usize }

/// Canal aller + canal retour (recyclage) entre deux étages.
fn pipe<T: Send + 'static>(mk: impl Fn() -> T) -> (SyncSender<T>, Receiver<T>, SyncSender<T>, Receiver<T>) {
    let (tx, rx) = sync_channel(INFLIGHT);
    let (ftx, frx) = sync_channel(INFLIGHT);
    for _ in 0..INFLIGHT { ftx.send(mk()).unwrap(); }
    (tx, rx, ftx, frx)
}

pub fn run(a: Args) {
    let tun = Arc::new(tun_builder(&a, true).build_sync().expect("tun offload"));
    tun.set_nonblocking(true).unwrap();
    let udp = bind_udp(a.listen);
    eprintln!("v4: UDP_GRO={}", enable_gro(udp.as_raw_fd()));
    let udp = Arc::new(udp);
    let tunn = Arc::new(Mutex::new(new_tunn(&a)));
    let ep = a.peer_endpoint;

    // ---- TX ----
    let (tx, rx, ftx, frx) = pipe(|| TxBatch { bufs: vec![vec![0u8; 2048]; MAXB], sizes: vec![0; MAXB], n: 0 });
    let t = tun.clone();
    let a1 = std::thread::spawn(move || {
        let mut orig = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
        let mut pfd = libc::pollfd { fd: t.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        loop {
            unsafe { libc::poll(&mut pfd, 1, -1) };
            let mut b = frx.recv().unwrap();
            let mut n = 0;
            while n + 64 <= MAXB {
                match t.recv_multiple(&mut orig, &mut b.bufs[n..], &mut b.sizes[n..], 0) {
                    Ok(c) => n += c,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("tun recv_multiple: {e}"),
                }
            }
            b.n = n;
            tx.send(b).unwrap();
        }
    });
    let (u, tn) = (udp.clone(), tunn.clone());
    let a2 = std::thread::spawn(move || {
        let mut sb = SendBatch::new(MAXB, ep);
        for b in rx {
            {
                let mut g = tn.lock().unwrap();
                for i in 0..b.n {
                    if let Some(m) = encap(&mut g, &b.bufs[i][..b.sizes[i]], sb.tail()) { sb.commit(m); }
                }
            }
            ftx.send(b).ok();
            if !sb.is_empty() { sb.flush(u.as_raw_fd(), true); }
        }
    });

    // ---- RX ----
    let (tx, rx, ftx, frx) = pipe(|| RxBatch { outs: (0..IDEAL_BATCH_SIZE).map(|_| vec![0u8; OFF + 2048]).collect(), k: 0 });
    let (u, tn) = (udp.clone(), tunn.clone());
    let b1 = std::thread::spawn(move || {
        let mut rbatch = RecvBatch::new(16, 65536);
        loop {
            if rbatch.recv(u.as_raw_fd()).is_err() { continue; }
            let mut it = rbatch.datagrams().peekable();
            while it.peek().is_some() {
                let mut b = frx.recv().unwrap();
                b.k = 0;
                {
                    let mut g = tn.lock().unwrap();
                    let mut net = |d: &[u8]| { let _ = u.send_to(d, ep); };
                    while b.k < IDEAL_BATCH_SIZE {
                        let Some(d) = it.next() else { break };
                        let k = b.k;
                        b.outs[k].resize(OFF + 2048, 0);
                        if let Some(m) = decap(&mut g, d, &mut b.outs[k][OFF..], &mut net) {
                            b.outs[k].truncate(OFF + m);
                            b.k += 1;
                        }
                    }
                }
                tx.send(b).unwrap();
            }
        }
    });
    let t = tun.clone();
    let b2 = std::thread::spawn(move || {
        let mut gro_table = GROTable::default();
        for mut b in rx {
            if b.k > 0 { let _ = t.send_multiple(&mut gro_table, &mut b.outs[..b.k], OFF); }
            ftx.send(b).ok();
        }
    });

    let (u, tn) = (udp.clone(), tunn.clone());
    let c = std::thread::spawn(move || {
        let mut out = vec![0u8; 2048];
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let mut net = |d: &[u8]| { let _ = u.send_to(d, ep); };
            timers(&mut tn.lock().unwrap(), &mut out, &mut net);
        }
    });
    for h in [a1, a2, b1, b2, c] { let _ = h.join(); }
}
