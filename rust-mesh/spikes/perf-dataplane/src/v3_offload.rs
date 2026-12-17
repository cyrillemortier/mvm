//! v3 : v2 + offload TUN (virtio-net hdr : TSO/GSO/GRO côté TUN) + UDP GSO (UDP_SEGMENT) en
//! émission + UDP GRO en réception.
//!   TUN→UDP : recv_multiple() découpe un super-paquet TCP (<=64 Ko) en <=128 paquets MTU ;
//!             on chiffre tout sous un seul verrou, puis sendmmsg avec runs GSO de segments égaux.
//!   UDP→TUN : recvmmsg+UDP_GRO ramène des paquets coalescés ; on déchiffre vers des tampons
//!             (offset VIRTIO_NET_HDR_LEN) puis send_multiple() recoalesce en gros segments TCP (GROTable).
use crate::batch::*;
use crate::common::*;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tun_rs::{GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

const MAXB: usize = 256;

pub fn run(a: Args) {
    let tun = Arc::new(tun_builder(&a, true).build_sync().expect("tun offload"));
    tun.set_nonblocking(true).unwrap();
    let udp = bind_udp(a.listen);
    let gro = enable_gro(udp.as_raw_fd());
    eprintln!("v3: UDP_GRO={gro}");
    let udp = Arc::new(udp);
    let tunn = Arc::new(Mutex::new(new_tunn(&a)));
    let ep = a.peer_endpoint;

    let (t, u, tn) = (tun.clone(), udp.clone(), tunn.clone());
    let ha = std::thread::spawn(move || {
        let mut orig = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
        let mut bufs = vec![vec![0u8; 2048]; MAXB];
        let mut sizes = vec![0usize; MAXB];
        let mut sb = SendBatch::new(MAXB, ep);
        let mut pfd = libc::pollfd { fd: t.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        loop {
            unsafe { libc::poll(&mut pfd, 1, -1) };
            // Drainer le TUN : chaque recv_multiple() = 1 read() (un super-paquet => <=~52 paquets
            // MTU ; ou 1 seul ACK). Le fd est non-bloquant : on enchaîne jusqu'à EAGAIN / lot plein.
            let mut n = 0;
            while n + 64 <= MAXB {
                match t.recv_multiple(&mut orig, &mut bufs[n..], &mut sizes[n..], 0) {
                    Ok(c) => n += c,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("tun recv_multiple: {e}"),
                }
            }
            {
                let mut g = tn.lock().unwrap();
                for i in 0..n {
                    if let Some(m) = encap(&mut g, &bufs[i][..sizes[i]], sb.tail()) {
                        sb.commit(m);
                    }
                }
            }
            if !sb.is_empty() {
                sb.flush(u.as_raw_fd(), true);
            }
        }
    });

    let (t, u, tn) = (tun.clone(), udp.clone(), tunn.clone());
    let hb = std::thread::spawn(move || {
        const OFF: usize = VIRTIO_NET_HDR_LEN;
        // 16 messages x 64 Ko : un message GRO contient jusqu'à ~45 datagrammes.
        let mut rb = RecvBatch::new(16, 65536);
        let mut outs: Vec<Vec<u8>> = (0..IDEAL_BATCH_SIZE).map(|_| vec![0u8; OFF + 2048]).collect();
        let mut gro_table = GROTable::default();
        loop {
            if rb.recv(u.as_raw_fd()).is_err() { continue; }
            let mut it = rb.datagrams().peekable();
            while it.peek().is_some() {
                let mut k = 0;
                {
                    // Verrou pris par lot de <=128 paquets, relâché avant l'écriture TUN.
                    let mut g = tn.lock().unwrap();
                    let mut net = |d: &[u8]| { let _ = u.send_to(d, ep); };
                    while k < IDEAL_BATCH_SIZE {
                        let Some(d) = it.next() else { break };
                        outs[k].resize(OFF + 2048, 0);
                        if let Some(m) = decap(&mut g, d, &mut outs[k][OFF..], &mut net) {
                            outs[k].truncate(OFF + m);
                            k += 1;
                        }
                    }
                }
                if k > 0 {
                    let _ = t.send_multiple(&mut gro_table, &mut outs[..k], OFF);
                }
            }
        }
    });

    let (u, tn) = (udp.clone(), tunn.clone());
    let hc = std::thread::spawn(move || {
        let mut out = vec![0u8; 2048];
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let mut net = |d: &[u8]| { let _ = u.send_to(d, ep); };
            timers(&mut tn.lock().unwrap(), &mut out, &mut net);
        }
    });
    let _ = (ha.join(), hb.join(), hc.join());
}
