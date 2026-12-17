//! Plafond crypto : débit encapsulate / decapsulate boringtun seul (sans I/O), 1 cœur.
//! Sert à dimensionner v4 (parallélisation) : combien de Gbit/s par cœur pour le chiffrement.
use crate::common::*;
use boringtun::noise::TunnResult;
use std::time::Instant;

pub fn run(a: Args) {
    let mut ta = new_tunn(&a);
    let b_args = Args { key_seed: a.peer_key_seed, peer_key_seed: a.key_seed, ..a };
    let mut tb = new_tunn(&b_args);
    let n = b_args.mtu as usize; // taille de paquet IP = MTU
    let mut pkt = vec![0u8; n];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    pkt[9] = 6;
    let (mut x, mut y) = (vec![0u8; 4096], vec![0u8; 4096]);
    // Handshake en mémoire : échanger jusqu'à ce que A produise un paquet de données.
    let mut msg: Vec<u8> = Vec::new();
    for _ in 0..8 {
        if let TunnResult::WriteToNetwork(d) = ta.encapsulate(&pkt, &mut x) { msg = d.to_vec(); }
        for (src, dst) in [(&mut tb, &mut ta)] {
            if let TunnResult::WriteToNetwork(d) = src.decapsulate(None, &msg, &mut y) {
                let r = d.to_vec();
                let _ = dst.decapsulate(None, &r, &mut x);
            }
        }
    }
    const B: usize = 64;
    let mut ct: Vec<Vec<u8>> = vec![vec![0u8; 4096]; B];
    let mut lens = [0usize; B];
    let (mut t_enc, mut t_dec, mut bytes) = (0f64, 0f64, 0u64);
    for _ in 0..20000 {
        let s = Instant::now();
        for i in 0..B { lens[i] = encap(&mut ta, &pkt, &mut ct[i]).expect("encap"); }
        t_enc += s.elapsed().as_secs_f64();
        let s = Instant::now();
        for i in 0..B { decap(&mut tb, &ct[i][..lens[i]], &mut y, &mut |_| {}).expect("decap"); }
        t_dec += s.elapsed().as_secs_f64();
        bytes += (B * n) as u64;
    }
    let g = |t: f64| bytes as f64 * 8.0 / t / 1e9;
    println!("crypto 1 cœur, paquets de {n} o : encapsulate {:.2} Gbit/s, decapsulate {:.2} Gbit/s", g(t_enc), g(t_dec));
}
