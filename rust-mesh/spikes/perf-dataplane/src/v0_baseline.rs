//! v0 : miroir du moteur produit — une seule tâche tokio, `select!` TUN / UDP / timer,
//! un paquet à la fois, `try_send_to` / `try_send`.
use crate::common::*;
use std::time::Duration;
use tokio::net::UdpSocket;

pub fn run(a: Args) {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async move {
        let tun = tun_builder(&a, false).build_async().expect("tun");
        let std_udp = bind_udp(a.listen);
        std_udp.set_nonblocking(true).unwrap();
        let udp = UdpSocket::from_std(std_udp).unwrap();
        let mut tunn = new_tunn(&a);
        let ep = a.peer_endpoint;
        let (mut tb, mut ub, mut out) = (vec![0u8; 65536], vec![0u8; 65536], vec![0u8; 65536]);
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                r = tun.recv(&mut tb) => {
                    let n = r.expect("tun recv");
                    if let Some(m) = encap(&mut tunn, &tb[..n], &mut out) {
                        let _ = udp.try_send_to(&out[..m], ep);
                    }
                }
                r = udp.recv_from(&mut ub) => {
                    let Ok((n, _src)) = r else { continue };
                    let mut net = |d: &[u8]| { let _ = udp.try_send_to(d, ep); };
                    if let Some(m) = decap(&mut tunn, &ub[..n], &mut out, &mut net) {
                        let _ = tun.try_send(&out[..m]);
                    }
                }
                _ = tick.tick() => {
                    let mut net = |d: &[u8]| { let _ = udp.try_send_to(d, ep); };
                    timers(&mut tunn, &mut out, &mut net);
                }
            }
        }
    });
}
