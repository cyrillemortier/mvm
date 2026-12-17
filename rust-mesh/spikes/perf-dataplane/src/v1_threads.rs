//! v1 : 3 threads OS, I/O bloquantes. Tunn derrière un Mutex (verrou pris par paquet).
//!   A : TUN -> encapsule -> UDP    B : UDP -> décapsule -> TUN    C : timers (100 ms)
use crate::common::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub fn run(a: Args) {
    let tun = Arc::new(tun_builder(&a, false).build_sync().expect("tun"));
    let udp = Arc::new(bind_udp(a.listen));
    let tunn = Arc::new(Mutex::new(new_tunn(&a)));
    let ep = a.peer_endpoint;

    let (t, u, tn) = (tun.clone(), udp.clone(), tunn.clone());
    let ha = std::thread::spawn(move || {
        let (mut buf, mut out) = (vec![0u8; 65536], vec![0u8; 65536]);
        loop {
            let n = t.recv(&mut buf).expect("tun recv");
            let m = encap(&mut tn.lock().unwrap(), &buf[..n], &mut out);
            if let Some(m) = m {
                let _ = u.send_to(&out[..m], ep);
            }
        }
    });
    let (t, u, tn) = (tun.clone(), udp.clone(), tunn.clone());
    let hb = std::thread::spawn(move || {
        let (mut buf, mut out) = (vec![0u8; 65536], vec![0u8; 65536]);
        loop {
            let Ok((n, _)) = u.recv_from(&mut buf) else { continue };
            let mut net = |d: &[u8]| { let _ = u.send_to(d, ep); };
            let m = decap(&mut tn.lock().unwrap(), &buf[..n], &mut out, &mut net);
            if let Some(m) = m {
                let _ = t.send(&out[..m]);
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
