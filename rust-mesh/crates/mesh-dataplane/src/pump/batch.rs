//! E/S UDP groupée Linux (libc) : recvmmsg + UDP_GRO, sendmmsg + UDP_SEGMENT (GSO).
//! Tout l'`unsafe` du chemin rapide est confiné ici (repris du spike `perf-dataplane`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::RawFd;

const SOL_UDP: i32 = 17;
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;
/// Taille max d'un message GSO (limite IPv4 : 65535 - 20 - 8) et nb max de segments (noyau : 64).
const GSO_MAX_BYTES: usize = 65000;
const GSO_MAX_SEGS: usize = 64;

type Ctrl = [u64; 4]; // 32 octets alignés, >= CMSG_SPACE(2 ou 4)

pub fn enable_gro(fd: RawFd) -> bool {
    let one: i32 = 1;
    // SAFETY: setsockopt sur un fd valide avec un entier de 4 octets.
    unsafe { libc::setsockopt(fd, SOL_UDP, UDP_GRO, &one as *const _ as *const _, 4) == 0 }
}

/// Le noyau connaît-il UDP_SEGMENT ? (setsockopt avec 0 = « pas de segmentation par défaut »).
pub fn gso_supported(fd: RawFd) -> bool {
    let zero: i32 = 0;
    // SAFETY: idem.
    unsafe { libc::setsockopt(fd, SOL_UDP, UDP_SEGMENT, &zero as *const _ as *const _, 4) == 0 }
}

/// Attend la lisibilité/écriture de `fd` (ms). true si prêt (ou erreur à traiter par l'appelant).
pub fn poll_fd(fd: RawFd, events: i16, timeout_ms: i32) -> bool {
    let mut p = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: un seul pollfd valide.
    let r = unsafe { libc::poll(&mut p, 1, timeout_ms) };
    r > 0
}

use crate::{from_wire, to_wire};

fn to_sockaddr(a: SocketAddr, v6_socket: bool) -> (libc::sockaddr_storage, libc::socklen_t) {
    let a = to_wire(a, v6_socket);
    // SAFETY: sockaddr_storage est un POD ; on écrit ensuite sockaddr_in/in6 dedans (taille/alignement OK).
    unsafe {
        let mut st: libc::sockaddr_storage = std::mem::zeroed();
        let len = match a {
            SocketAddr::V4(v) => {
                let sa = &mut *(&mut st as *mut _ as *mut libc::sockaddr_in);
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = v.port().to_be();
                sa.sin_addr.s_addr = u32::from_ne_bytes(v.ip().octets());
                std::mem::size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v) => {
                let sa = &mut *(&mut st as *mut _ as *mut libc::sockaddr_in6);
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = v.port().to_be();
                sa.sin6_addr.s6_addr = v.ip().octets();
                sa.sin6_flowinfo = v.flowinfo();
                sa.sin6_scope_id = v.scope_id();
                std::mem::size_of::<libc::sockaddr_in6>()
            }
        };
        (st, len as libc::socklen_t)
    }
}

fn from_sockaddr(st: &libc::sockaddr_storage) -> Option<SocketAddr> {
    // SAFETY: lecture du champ famille puis de la structure correspondante, écrite par le noyau.
    unsafe {
        match st.ss_family as i32 {
            libc::AF_INET => {
                let sa = &*(st as *const _ as *const libc::sockaddr_in);
                Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes())),
                    u16::from_be(sa.sin_port),
                ))
            }
            libc::AF_INET6 => {
                let sa = &*(st as *const _ as *const libc::sockaddr_in6);
                Some(from_wire(SocketAddr::V6(std::net::SocketAddrV6::new(
                    Ipv6Addr::from(sa.sin6_addr.s6_addr),
                    u16::from_be(sa.sin6_port),
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                ))))
            }
            _ => None,
        }
    }
}

/// Réception groupée. Avec UDP_GRO, un message reçu peut contenir plusieurs datagrammes
/// concaténés (même source) ; `datagrams` les redécoupe.
pub struct RecvBatch {
    n: usize,
    size: usize,
    bufs: Vec<u8>,
    names: Vec<libc::sockaddr_storage>,
    iovs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
    ctrl: Vec<Ctrl>,
    count: usize,
}

impl RecvBatch {
    pub fn new(n: usize, size: usize) -> Self {
        // SAFETY: structures C sans invariants, initialisées à zéro.
        unsafe {
            RecvBatch {
                n,
                size,
                bufs: vec![0; n * size],
                names: vec![std::mem::zeroed(); n],
                iovs: vec![std::mem::zeroed(); n],
                msgs: vec![std::mem::zeroed(); n],
                ctrl: vec![[0; 4]; n],
                count: 0,
            }
        }
    }

    /// Prend ce qui est déjà là (non bloquant). Err(WouldBlock) si rien.
    pub fn recv(&mut self, fd: RawFd) -> io::Result<usize> {
        for i in 0..self.n {
            self.iovs[i] = libc::iovec {
                iov_base: self.bufs[i * self.size..].as_mut_ptr() as *mut _,
                iov_len: self.size,
            };
            let h = &mut self.msgs[i].msg_hdr;
            h.msg_name = &mut self.names[i] as *mut _ as *mut _;
            h.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
            h.msg_iov = &mut self.iovs[i];
            h.msg_iovlen = 1;
            h.msg_control = &mut self.ctrl[i] as *mut _ as *mut _;
            #[allow(clippy::unnecessary_cast)]
            {
                h.msg_controllen = std::mem::size_of::<Ctrl>() as _;
            }
            h.msg_flags = 0;
            self.msgs[i].msg_len = 0;
        }
        // SAFETY: les pointeurs des mmsghdr visent des tampons possédés par `self`, valides pour l'appel.
        #[allow(clippy::unnecessary_cast)]
        let r = unsafe {
            libc::recvmmsg(fd, self.msgs.as_mut_ptr(), self.n as u32, libc::MSG_DONTWAIT as _, std::ptr::null_mut())
        };
        if r < 0 {
            self.count = 0;
            return Err(io::Error::last_os_error());
        }
        self.count = r as usize;
        Ok(self.count)
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn src(&self, i: usize) -> Option<SocketAddr> {
        from_sockaddr(&self.names[i])
    }

    /// Datagrammes du message `i` (redécoupe GRO).
    pub fn datagrams(&self, i: usize) -> std::slice::Chunks<'_, u8> {
        let len = (self.msgs[i].msg_len as usize).min(self.size);
        let data = &self.bufs[i * self.size..i * self.size + len];
        let seg = match gro_size(&self.msgs[i].msg_hdr) {
            0 => len.max(1),
            s => s,
        };
        data.chunks(seg)
    }
}

fn gro_size(h: &libc::msghdr) -> usize {
    // SAFETY: parcours des cmsg écrits par le noyau dans le tampon de contrôle du message.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(h);
        while !c.is_null() {
            if (*c).cmsg_level == SOL_UDP
                && (*c).cmsg_type == UDP_GRO
                && ((*c).cmsg_len as usize) >= (libc::CMSG_LEN(2) as usize)
            {
                return std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const u16) as usize;
            }
            c = libc::CMSG_NXTHDR(h, c);
        }
    }
    0
}

/// Émission groupée : datagrammes chiffrés écrits à la suite dans un tampon (`tail` + `commit`),
/// puis `flush` les envoie par sendmmsg ; runs GSO = datagrammes consécutifs de même taille
/// (le dernier peut être plus court) et de même destination.
pub struct SendBatch {
    slot: usize,
    buf: Vec<u8>,
    pos: usize,
    lens: Vec<usize>,
    dsts: Vec<SocketAddr>,
    v6: bool,
    msgs: Vec<libc::mmsghdr>,
    iovs: Vec<libc::iovec>,
    ctrl: Vec<Ctrl>,
    names: Vec<(libc::sockaddr_storage, libc::socklen_t)>,
    /// (offset, octets, taille de segment, nb de segments) par message.
    runs: Vec<(usize, usize, usize, usize)>,
    pub gso: bool,
}

impl SendBatch {
    pub fn new(max_pkts: usize, slot: usize, gso: bool) -> Self {
        // SAFETY: structures C initialisées à zéro.
        unsafe {
            SendBatch {
                slot,
                buf: vec![0; max_pkts * slot],
                pos: 0,
                lens: Vec::with_capacity(max_pkts),
                dsts: Vec::with_capacity(max_pkts),
                msgs: vec![std::mem::zeroed(); max_pkts],
                iovs: vec![std::mem::zeroed(); max_pkts],
                ctrl: vec![[0; 4]; max_pkts],
                names: vec![std::mem::zeroed(); max_pkts],
                runs: Vec::with_capacity(max_pkts),
                gso,
                v6: false,
            }
        }
    }
    /// Le socket d'envoi est en IPv6 (double pile) : les destinations IPv4 sont mappées.
    pub fn set_v6(&mut self, v6: bool) {
        self.v6 = v6;
    }
    pub fn is_empty(&self) -> bool {
        self.lens.is_empty()
    }
    /// Zone où écrire le prochain datagramme chiffré (`slot` octets).
    pub fn tail(&mut self) -> &mut [u8] {
        &mut self.buf[self.pos..self.pos + self.slot]
    }
    pub fn commit(&mut self, len: usize, dst: SocketAddr) {
        self.pos += len;
        self.lens.push(len);
        self.dsts.push(dst);
    }

    pub fn flush(&mut self, fd: RawFd) {
        let n = self.lens.len();
        self.runs.clear();
        let (mut i, mut off) = (0, 0usize);
        while i < n {
            let seg = self.lens[i];
            let dst = self.dsts[i];
            let (mut j, mut bytes) = (i, 0usize);
            if self.gso {
                while j < n
                    && j - i < GSO_MAX_SEGS
                    && bytes + self.lens[j] <= GSO_MAX_BYTES
                    && self.lens[j] <= seg
                    && self.dsts[j] == dst
                {
                    bytes += self.lens[j];
                    j += 1;
                    if self.lens[j - 1] < seg {
                        break;
                    }
                }
            } else {
                bytes = seg;
                j = i + 1;
            }
            let r = self.runs.len();
            self.names[r] = to_sockaddr(dst, self.v6);
            self.iovs[r] = libc::iovec { iov_base: self.buf[off..].as_mut_ptr() as *mut _, iov_len: bytes };
            let h = &mut self.msgs[r].msg_hdr;
            h.msg_name = &mut self.names[r].0 as *mut _ as *mut _;
            h.msg_namelen = self.names[r].1;
            h.msg_iov = &mut self.iovs[r];
            h.msg_iovlen = 1;
            h.msg_flags = 0;
            if j - i > 1 {
                self.ctrl[r] = [0; 4];
                h.msg_control = &mut self.ctrl[r] as *mut _ as *mut _;
                #[allow(clippy::unnecessary_cast)]
                {
                    h.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
                }
                // SAFETY: le tampon de contrôle fait 32 octets >= CMSG_SPACE(2).
                #[allow(clippy::unnecessary_cast)]
                unsafe {
                    let c = libc::CMSG_FIRSTHDR(h);
                    (*c).cmsg_level = SOL_UDP;
                    (*c).cmsg_type = UDP_SEGMENT;
                    (*c).cmsg_len = libc::CMSG_LEN(2) as _;
                    std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut u16, seg as u16);
                }
            } else {
                h.msg_control = std::ptr::null_mut();
                h.msg_controllen = 0;
            }
            self.msgs[r].msg_len = 0;
            self.runs.push((off, bytes, seg, j - i));
            off += bytes;
            i = j;
        }

        let total = self.runs.len();
        let (mut sent, mut stalls) = (0, 0);
        while sent < total {
            // SAFETY: msgs[sent..total] sont initialisés ci-dessus et pointent vers des tampons de `self`.
            let r = unsafe { libc::sendmmsg(fd, self.msgs[sent..].as_mut_ptr(), (total - sent) as u32, 0) };
            if r > 0 {
                sent += r as usize;
                stalls = 0;
                continue;
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::EAGAIN) => {
                    // Tampon d'émission plein : on attend un peu, puis on abandonne ce message (UDP).
                    stalls += 1;
                    if stalls > 20 || !poll_fd(fd, libc::POLLOUT, 20) && stalls > 5 {
                        sent += 1;
                        stalls = 0;
                    }
                }
                Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP | libc::EMSGSIZE) if self.runs[sent].3 > 1 => {
                    // GSO refusé (pilote/noyau) : on le coupe et on renvoie ce run segment par segment.
                    if self.gso {
                        tracing::warn!(error = %e, "UDP GSO refusé, désactivé");
                        self.gso = false;
                    }
                    self.send_plain(fd, sent);
                    sent += 1;
                }
                _ => {
                    tracing::debug!(error = %e, "sendmmsg");
                    sent += 1;
                }
            }
        }
        self.pos = 0;
        self.lens.clear();
        self.dsts.clear();
    }

    fn send_plain(&mut self, fd: RawFd, run: usize) {
        let (off, bytes, seg, _) = self.runs[run];
        let (name, nlen) = (&self.names[run].0, self.names[run].1);
        let mut p = 0;
        while p < bytes {
            let l = seg.min(bytes - p);
            let mut tries = 0;
            loop {
                // SAFETY: tampon et adresse valides pour la durée de l'appel.
                let r = unsafe {
                    libc::sendto(fd, self.buf[off + p..].as_ptr() as *const _, l, 0, name as *const _ as *const _, nlen)
                };
                if r >= 0 || tries > 5 {
                    break;
                }
                tries += 1;
                if io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN) {
                    poll_fd(fd, libc::POLLOUT, 20);
                } else {
                    break;
                }
            }
            p += l;
        }
    }
}
