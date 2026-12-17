//! Éléments communs : arguments, clés statiques, Tunn, sockets, helpers boringtun.
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

pub struct Args {
    pub variant: String,
    pub tun_ip: Ipv4Addr,
    pub prefix: u8,
    pub listen: u16,
    pub peer_endpoint: SocketAddr,
    pub key_seed: u64,
    pub peer_key_seed: u64,
    pub mtu: u16,
    pub workers: usize,
}

pub fn parse_args() -> Args {
    let mut a = Args {
        variant: "v0-baseline".into(),
        tun_ip: "10.80.0.1".parse().unwrap(),
        prefix: 24,
        listen: 51900,
        peer_endpoint: "127.0.0.1:51901".parse().unwrap(),
        key_seed: 1,
        peer_key_seed: 2,
        mtu: 1280,
        workers: 4,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_default();
        match k.as_str() {
            "--variant" => a.variant = v,
            "--tun-ip" => {
                let (ip, p) = v.split_once('/').unwrap_or((&v, "24"));
                a.tun_ip = ip.parse().expect("tun-ip");
                a.prefix = p.parse().expect("prefix");
            }
            "--listen" => a.listen = v.parse().unwrap(),
            "--peer-endpoint" => a.peer_endpoint = v.parse().unwrap(),
            "--key-seed" => a.key_seed = v.parse().unwrap(),
            "--peer-key-seed" => a.peer_key_seed = v.parse().unwrap(),
            "--mtu" => a.mtu = v.parse().unwrap(),
            "--workers" => a.workers = v.parse().unwrap(),
            "--peer-tun-ip" => {} // informatif (point-à-point fixe)
            _ => panic!("argument inconnu {k}"),
        }
    }
    a
}

/// Clé statique déterministe dérivée d'une graine (spike uniquement !).
fn secret(seed: u64) -> StaticSecret {
    let mut k = [0u8; 32];
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    for b in k.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x >> 24) as u8;
    }
    StaticSecret::from(k)
}

pub fn new_tunn(a: &Args) -> Tunn {
    let me = secret(a.key_seed);
    let peer = PublicKey::from(&secret(a.peer_key_seed));
    Tunn::new(me, peer, None, None, a.key_seed as u32, None)
}

pub fn bind_udp(port: u16) -> UdpSocket {
    let s = UdpSocket::bind(("0.0.0.0", port)).expect("bind udp");
    setsockopt_int(&s, libc::SOL_SOCKET, libc::SO_RCVBUF, 8 << 20);
    setsockopt_int(&s, libc::SOL_SOCKET, libc::SO_SNDBUF, 8 << 20);
    s
}

pub fn setsockopt_int(s: &UdpSocket, level: i32, opt: i32, val: i32) -> bool {
    use std::os::fd::AsRawFd;
    unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            opt,
            &val as *const _ as *const libc::c_void,
            4,
        ) == 0
    }
}

pub fn tun_builder(a: &Args, offload: bool) -> tun_rs::DeviceBuilder {
    let mut b = tun_rs::DeviceBuilder::new()
        .ipv4(a.tun_ip, a.prefix, None)
        .mtu(a.mtu);
    if offload {
        b = b.offload(true);
    }
    b
}

/// Encapsule `pkt` ; renvoie la longueur du datagramme chiffré écrit dans `out`.
/// `out` doit faire au moins pkt.len()+32 (et >= 148).
#[inline]
pub fn encap(t: &mut Tunn, pkt: &[u8], out: &mut [u8]) -> Option<usize> {
    match t.encapsulate(pkt, out) {
        TunnResult::WriteToNetwork(d) => Some(d.len()),
        _ => None,
    }
}

/// Décapsule `dgram` dans `out`. Un éventuel paquet TUN clair est écrit au début de `out` et
/// sa longueur renvoyée. Les réponses réseau (handshake, keepalive) sont passées à `net`.
#[inline]
pub fn decap(t: &mut Tunn, dgram: &[u8], out: &mut [u8], net: &mut impl FnMut(&[u8])) -> Option<usize> {
    match t.decapsulate(None, dgram, out) {
        TunnResult::WriteToTunnelV4(p, _) => Some(p.len()),
        TunnResult::WriteToTunnelV6(p, _) => Some(p.len()),
        TunnResult::WriteToNetwork(d) => {
            net(d);
            // boringtun : rappeler avec un datagramme vide jusqu'à Done (paquets en file).
            while let TunnResult::WriteToNetwork(d) = t.decapsulate(None, &[], out) {
                net(d);
            }
            None
        }
        _ => None,
    }
}

pub fn timers(t: &mut Tunn, out: &mut [u8], net: &mut impl FnMut(&[u8])) {
    while let TunnResult::WriteToNetwork(d) = t.update_timers(out) {
        net(d);
    }
}

/// Ticks CPU (utime+stime) du processus courant, pour info (le bench lit /proc/PID/stat).
#[allow(dead_code)]
pub fn die(msg: &str) -> ! {
    eprintln!("perf-node: {msg}");
    std::process::exit(1)
}
