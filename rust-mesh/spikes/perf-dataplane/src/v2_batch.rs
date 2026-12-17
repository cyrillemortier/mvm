//! v2 : v1 + batching UDP (recvmmsg/sendmmsg) et lecture TUN groupée.
//! TUN sans offload : 1 paquet par read(). On passe le fd TUN en non-bloquant : poll() puis on
//! lit jusqu'à EAGAIN (max BATCH), ce qui amortit poll + verrou + sendmmsg sur le lot.
//! Le Mutex<Tunn> est pris UNE fois par lot (pas par paquet).
use crate::batch::*;
use crate::common::*;
use std::io::ErrorKind::WouldBlock;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const BATCH: usize = 64;

pub fn run(a: Args) {
    let tun = Arc::new(tun_builder(&a, false).build_sync().expect("tun"));
    tun.set_nonblocking(true).unwrap();
    let udp = Arc::new(bind_udp(a.listen));
    let tunn = Arc::new(Mutex::new(new_tunn(&a)));
    let ep = a.peer_endpoint;

    let (t, u, tn) = (tun.clone(), udp.clone(), tunn.clone());
    let ha = std::thread::spawn(move || {
        let mut pk = vec![vec![0u8; 2048]; BATCH];
        let mut lens = [0usize; BATCH];
        let mut sb = SendBatch::new(BATCH, ep);
        let mut pfd = libc::pollfd { fd: t.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        loop {
            unsafe { libc::poll(&mut pfd, 1, -1) };
            let mut n = 0;
            while n < BATCH {
                match t.recv(&mut pk[n]) {
                    Ok(l) => { lens[n] = l; n += 1; }
                    Err(e) if e.kind() == WouldBlock => break,
                    Err(e) => panic!("tun recv: {e}"),
                }
            }
            {
                let mut g = tn.lock().unwrap();
                for i in 0..n {
                    if let Some(m) = encap(&mut g, &pk[i][..lens[i]], sb.tail()) {
                        sb.commit(m);
                    }
                }
            }
            if !sb.is_empty() {
                sb.flush(u.as_raw_fd(), false);
            }
        }
    });

    let (t, u, tn) = (tun.clone(), udp.clone(), tunn.clone());
    let hb = std::thread::spawn(move || {
        let mut rb = RecvBatch::new(BATCH, 2048);
        let mut outs = vec![vec![0u8; 2048]; BATCH];
        let mut lens = [0usize; BATCH];
        loop {
            if rb.recv(u.as_raw_fd()).is_err() { continue; }
            let mut k = 0;
            {
                let mut g = tn.lock().unwrap();
                let mut net = |d: &[u8]| { let _ = u.send_to(d, ep); };
                for d in rb.datagrams() {
                    if let Some(m) = decap(&mut g, d, &mut outs[k], &mut net) {
                        lens[k] = m;
                        k += 1;
                    }
                }
            }
            for i in 0..k {
                loop {
                    match t.send(&outs[i][..lens[i]]) {
                        Err(e) if e.kind() == WouldBlock => std::thread::yield_now(),
                        _ => break,
                    }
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
