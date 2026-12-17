//! Batching UDP Linux via libc : recvmmsg / sendmmsg, + UDP_SEGMENT (GSO) et UDP_GRO.
//! (quinn-udp n'est pas disponible hors-ligne ici ; ce module montre exactement ce qu'il ferait.)
//! Tout l'`unsafe` du spike est confiné ici.
use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;

const SOL_UDP: i32 = 17;
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;
/// Taille max d'un message GSO (limite IPv4 : 65535 - 20 - 8) et nb max de segments (kernel : 64).
const GSO_MAX_BYTES: usize = 65000;
const GSO_MAX_SEGS: usize = 64;
/// Emplacement par paquet chiffré dans SendBatch (>= MTU + 32 + marge).
pub const SLOT: usize = 2048;

type Ctrl = [u64; 4]; // 32 octets alignés, >= CMSG_SPACE(2 ou 4)

pub fn enable_gro(fd: RawFd) -> bool {
    let one: i32 = 1;
    unsafe { libc::setsockopt(fd, SOL_UDP, UDP_GRO, &one as *const _ as *const _, 4) == 0 }
}

/// Réception groupée. Si UDP_GRO est actif, un « datagramme » reçu peut en contenir
/// plusieurs concaténés ; `for_each_datagram` les redécoupe.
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

    /// Bloque jusqu'à >= 1 message (MSG_WAITFORONE), puis prend ce qui est déjà là.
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
            h.msg_controllen = std::mem::size_of::<Ctrl>();
            h.msg_flags = 0;
            self.msgs[i].msg_len = 0;
        }
        let r = unsafe {
            libc::recvmmsg(fd, self.msgs.as_mut_ptr(), self.n as u32, libc::MSG_WAITFORONE, std::ptr::null_mut())
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        self.count = r as usize;
        Ok(self.count)
    }

    /// Itère sur les datagrammes reçus (redécoupe les messages GRO).
    pub fn datagrams(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.count).flat_map(move |i| {
            let len = self.msgs[i].msg_len as usize;
            let data = &self.bufs[i * self.size..i * self.size + len];
            let seg = match gro_size(&self.msgs[i].msg_hdr) {
                0 => len.max(1),
                s => s,
            };
            data.chunks(seg)
        })
    }
}

fn gro_size(h: &libc::msghdr) -> usize {
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(h);
        while !c.is_null() {
            if (*c).cmsg_level == SOL_UDP && (*c).cmsg_type == UDP_GRO {
                return std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const u16) as usize;
            }
            c = libc::CMSG_NXTHDR(h, c);
        }
    }
    0
}

/// Émission groupée : les datagrammes chiffrés sont écrits à la suite dans un seul tampon
/// (`tail()` + `commit()`), puis `flush` les envoie par sendmmsg, avec ou sans GSO.
pub struct SendBatch {
    buf: Vec<u8>,
    pos: usize,
    lens: Vec<usize>,
    dst: libc::sockaddr_in,
    msgs: Vec<libc::mmsghdr>,
    iovs: Vec<libc::iovec>,
    ctrl: Vec<Ctrl>,
}

impl SendBatch {
    pub fn new(max_pkts: usize, dst: SocketAddr) -> Self {
        let SocketAddr::V4(d) = dst else { panic!("IPv4 seulement dans le spike") };
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_port = d.port().to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes(d.ip().octets());
        unsafe {
            SendBatch {
                buf: vec![0; max_pkts * SLOT],
                pos: 0,
                lens: Vec::with_capacity(max_pkts),
                dst: sa,
                msgs: vec![std::mem::zeroed(); max_pkts],
                iovs: vec![std::mem::zeroed(); max_pkts],
                ctrl: vec![[0; 4]; max_pkts],
            }
        }
    }
    pub fn is_empty(&self) -> bool {
        self.lens.is_empty()
    }
    /// Zone où écrire le prochain datagramme chiffré (SLOT octets).
    pub fn tail(&mut self) -> &mut [u8] {
        &mut self.buf[self.pos..self.pos + SLOT]
    }
    pub fn commit(&mut self, len: usize) {
        self.pos += len;
        self.lens.push(len);
    }

    pub fn flush(&mut self, fd: RawFd, gso: bool) {
        let n = self.lens.len();
        let (mut i, mut off, mut runs) = (0, 0usize, 0usize);
        while i < n {
            // Un « run » = datagrammes consécutifs de même taille (le dernier peut être plus court).
            let seg = self.lens[i];
            let (mut j, mut bytes) = (i, 0usize);
            if gso {
                while j < n && j - i < GSO_MAX_SEGS && bytes + self.lens[j] <= GSO_MAX_BYTES && self.lens[j] <= seg {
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
            self.iovs[runs] = libc::iovec { iov_base: self.buf[off..].as_mut_ptr() as *mut _, iov_len: bytes };
            let h = &mut self.msgs[runs].msg_hdr;
            h.msg_name = &mut self.dst as *mut _ as *mut _;
            h.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as u32;
            h.msg_iov = &mut self.iovs[runs];
            h.msg_iovlen = 1;
            h.msg_flags = 0;
            if j - i > 1 {
                self.ctrl[runs] = [0; 4];
                h.msg_control = &mut self.ctrl[runs] as *mut _ as *mut _;
                h.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as usize;
                unsafe {
                    let c = libc::CMSG_FIRSTHDR(h);
                    (*c).cmsg_level = SOL_UDP;
                    (*c).cmsg_type = UDP_SEGMENT;
                    (*c).cmsg_len = libc::CMSG_LEN(2) as usize;
                    std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut u16, seg as u16);
                }
            } else {
                h.msg_control = std::ptr::null_mut();
                h.msg_controllen = 0;
            }
            self.msgs[runs].msg_len = 0;
            off += bytes;
            runs += 1;
            i = j;
        }
        let mut sent = 0;
        while sent < runs {
            let r = unsafe { libc::sendmmsg(fd, self.msgs[sent..].as_mut_ptr(), (runs - sent) as u32, 0) };
            if r > 0 {
                sent += r as usize;
            } else {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    // Erreur persistante (ex. ENOBUFS) : on abandonne ce message (UDP = perte tolérée).
                    sent += 1;
                }
            }
        }
        self.pos = 0;
        self.lens.clear();
    }
}
