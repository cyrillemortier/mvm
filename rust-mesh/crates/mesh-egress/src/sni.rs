//! Parseur passif du SNI (Server Name Indication, RFC 6066) dans un TLS ClientHello.
//!
//! - **Zéro MITM TLS** : lecture strictement passive des octets en clair du ClientHello initial,
//!   aucun déchiffrement, aucune interception de certificat.
//! - **Zéro `unsafe`** : toutes les lectures sont vérifiées par bornes et résistent aux paquets
//!   tronqués, malformés ou hostiles.

use crate::matcher::normalize_host;

/// Type de contenu TLS : Handshake (`0x16`).
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
/// Type de message Handshake : ClientHello (`0x01`).
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// Type d'extension TLS : `server_name` (`0x0000`).
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
/// Type d'entrée dans `ServerNameList` : `host_name` (`0x00`).
const SNI_HOST_NAME: u8 = 0x00;
/// Taille maximale d'un enregistrement TLS standard (16 Kio + marge).
const MAX_TLS_RECORD_LEN: usize = 16_384 + 2048;

/// Curseur borné sûr pour lire un flux binaire sans jamais paniquer.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let s = self.read_bytes(2)?;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u24(&mut self) -> Option<usize> {
        let s = self.read_bytes(3)?;
        Some(((s[0] as usize) << 16) | ((s[1] as usize) << 8) | (s[2] as usize))
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.buf.len() {
            return None;
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        self.read_bytes(len).map(|_| ())
    }
}

/// Extrait le nom d'hôte SNI d'une charge TCP contenant un TLS ClientHello (TLS 1.0..1.3).
///
/// Retourne `None` si le paquet n'est pas un ClientHello TLS valide, est tronqué, malformé,
/// ne contient pas d'extension SNI ou porte un nom d'hôte syntaxiquement invalide.
pub fn parse_tls_client_hello_sni(payload: &[u8]) -> Option<String> {
    let mut c = Cursor::new(payload);

    // 1. En-tête TLS Record (5 octets)
    let content_type = c.read_u8()?;
    if content_type != TLS_CONTENT_HANDSHAKE {
        return None;
    }
    let ver_major = c.read_u8()?;
    let ver_minor = c.read_u8()?;
    // SSL 3.0 (3,0), TLS 1.0 (3,1), TLS 1.1 (3,2), TLS 1.2 (3,3), TLS 1.3 (3,4)
    if ver_major != 0x03 || ver_minor > 0x04 {
        return None;
    }
    let record_len = usize::from(c.read_u16()?);
    if record_len == 0 || record_len > MAX_TLS_RECORD_LEN {
        return None;
    }
    // Un ClientHello TLS 1.3 Post-Quantique (ex. key_share X25519MLKEM768 ~1700 o) dépasse le MSS
    // TCP d'un tunnel MTU=1280 (MSS=1228 o) alors que l'extension `server_name` figure dans les
    // ~200 premiers octets : on borne la fenêtre au segment disponible tout en exigeant que chaque
    // en-tête et l'intégralité de l'extension `server_name` soient présents (zéro lecture partielle).
    let avail_record = c.remaining().min(record_len);
    let record = c.read_bytes(avail_record)?;

    // 2. En-tête Handshake (4 octets)
    let mut hc = Cursor::new(record);
    let hs_type = hc.read_u8()?;
    if hs_type != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = hc.read_u24()?;
    if hs_len == 0 || hs_len > MAX_TLS_RECORD_LEN {
        return None;
    }
    let avail_hs = hc.remaining().min(hs_len);
    let hello = hc.read_bytes(avail_hs)?;

    // 3. Corps ClientHello
    let mut ch = Cursor::new(hello);
    // legacy_version (2) + random (32)
    ch.skip(2 + 32)?;

    // session_id
    let sid_len = usize::from(ch.read_u8()?);
    ch.skip(sid_len)?;

    // cipher_suites (longueur en octets, doit être paire et non nulle)
    let cs_len = usize::from(ch.read_u16()?);
    if cs_len == 0 || cs_len % 2 != 0 {
        return None;
    }
    ch.skip(cs_len)?;

    // compression_methods
    let comp_len = usize::from(ch.read_u8()?);
    if comp_len == 0 {
        return None;
    }
    ch.skip(comp_len)?;

    // extensions (optionnelles)
    if ch.remaining() == 0 {
        return None;
    }
    let exts_len = usize::from(ch.read_u16()?);
    if exts_len == 0 {
        return None;
    }
    let avail_exts = ch.remaining().min(exts_len);
    let exts = ch.read_bytes(avail_exts)?;

    // 4. Parcours séquentiel des extensions TLS : chaque extension traversée doit tenir
    // intégralement (4 octets d'en-tête + `ext_len` octets de corps) dans le segment reçu.
    let mut ec = Cursor::new(exts);
    while ec.remaining() > 0 {
        let ext_type = ec.read_u16()?;
        let ext_len = usize::from(ec.read_u16()?);
        let ext_data = ec.read_bytes(ext_len)?;
        if ext_type == TLS_EXT_SERVER_NAME {
            return parse_sni_extension(ext_data);
        }
    }

    None
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    let mut c = Cursor::new(data);
    let list_len = usize::from(c.read_u16()?);
    let list = c.read_bytes(list_len)?;
    let mut lc = Cursor::new(list);
    while lc.remaining() > 0 {
        let name_type = lc.read_u8()?;
        let name_len = usize::from(lc.read_u16()?);
        let name_bytes = lc.read_bytes(name_len)?;
        if name_type == SNI_HOST_NAME {
            let s = std::str::from_utf8(name_bytes).ok()?;
            // Vérification stricte : uniquement caractères DNS ASCII valides (pas d'IP ni de contrôle)
            if !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
            {
                return None;
            }
            return normalize_host(s);
        }
    }
    None
}

/// Extrait la charge utile TCP puis le SNI TLS ClientHello depuis un paquet IPv4 ou IPv6 brut.
pub fn extract_sni_from_ip_packet(pkt: &[u8]) -> Option<String> {
    let version = pkt.first()? >> 4;
    let tcp_offset = match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            if pkt[9] != 6 {
                return None; // pas TCP
            }
            ihl
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            if pkt[6] != 6 {
                return None; // pas TCP direct
            }
            40
        }
        _ => return None,
    };

    let tcp = pkt.get(tcp_offset..)?;
    if tcp.len() < 20 {
        return None;
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }
    parse_tls_client_hello_sni(&tcp[data_offset..])
}

/// Construit un paquet TLS ClientHello synthétique portant le `sni` demandé (utile pour les tests).
pub fn build_test_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    // ServerName entry: type (1) + len (2) + bytes
    let mut sni_list = Vec::with_capacity(3 + sni_bytes.len());
    sni_list.push(SNI_HOST_NAME);
    sni_list.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(sni_bytes);

    // Extension SNI: list_len (2) + sni_list
    let mut ext_sni = Vec::with_capacity(2 + sni_list.len());
    ext_sni.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    ext_sni.extend_from_slice(&sni_list);

    // Extensions block: une extension factice (0x0017 extended_master_secret) + extension SNI (0x0000)
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0017u16.to_be_bytes());
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
    exts.extend_from_slice(&(ext_sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(&ext_sni);

    // ClientHello body
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
    body.extend_from_slice(&[0xaa; 32]); // random
    body.push(0); // session_id_len = 0
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len = 2
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1); // compression_methods_len = 1
    body.push(0); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
    let hl = body.len();
    hs.push(((hl >> 16) & 0xff) as u8);
    hs.push(((hl >> 8) & 0xff) as u8);
    hs.push((hl & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS record header
    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(TLS_CONTENT_HANDSHAKE);
    record.extend_from_slice(&[0x03, 0x01]); // record version TLS 1.0
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sni_valide() {
        let hello = build_test_client_hello("Pro.Esante.Gouv.Fr.");
        assert_eq!(
            parse_tls_client_hello_sni(&hello).as_deref(),
            Some("pro.esante.gouv.fr")
        );
    }

    #[test]
    fn resiste_aux_paquets_tronques_et_malformes() {
        let hello = build_test_client_hello("wetransfer.com");
        // Toutes les troncatures possibles doivent renvoyer None sans paniquer
        for cut in 0..hello.len() {
            assert_eq!(
                parse_tls_client_hello_sni(&hello[..cut]),
                None,
                "troncature à {cut}"
            );
        }
        // Paquet HTTP en clair
        assert_eq!(
            parse_tls_client_hello_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            None
        );
        // Paquet vide / aléatoire
        assert_eq!(parse_tls_client_hello_sni(&[]), None);
        assert_eq!(
            parse_tls_client_hello_sni(&[0x16, 0x03, 0x03, 0xff, 0xff, 0x01]),
            None
        );
        // Mauvais type de handshake (ServerHello = 0x02)
        let mut bad = hello.clone();
        bad[5] = 0x02;
        assert_eq!(parse_tls_client_hello_sni(&bad), None);
        // SNI contenant un caractère de contrôle
        let evil = build_test_client_hello("evil.com\r\n");
        assert_eq!(parse_tls_client_hello_sni(&evil), None);
    }

    #[test]
    fn extraction_depuis_paquet_ipv4_tcp() {
        let tls = build_test_client_hello("upload.dropbox.com");
        let mut pkt = vec![0u8; 20 + 20 + tls.len()];
        pkt[0] = 0x45; // IPv4, IHL=20
        pkt[9] = 6; // TCP
        pkt[20 + 12] = 0x50; // TCP data offset = 20
        pkt[40..].copy_from_slice(&tls);
        assert_eq!(
            extract_sni_from_ip_packet(&pkt).as_deref(),
            Some("upload.dropbox.com")
        );
    }

    /// Construit un ClientHello TLS 1.3 Post-Quantique (~1700 o) avec `server_name` en tête
    /// suivi d'une extension `key_share` X25519MLKEM768 volumineuse (`trailing_key_share_len` o).
    fn build_pq_client_hello(sni: &str, trailing_key_share_len: usize) -> (Vec<u8>, usize) {
        let sni_bytes = sni.as_bytes();
        let mut sni_list = Vec::with_capacity(3 + sni_bytes.len());
        sni_list.push(SNI_HOST_NAME);
        sni_list.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(sni_bytes);

        let mut ext_sni = Vec::with_capacity(2 + sni_list.len());
        ext_sni.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        ext_sni.extend_from_slice(&sni_list);

        let mut exts = Vec::new();
        // Extension factice initiale (supported_versions 0x002b, 3 octets)
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.extend_from_slice(&[0x02, 0x03, 0x04]);
        // Extension server_name (0x0000)
        exts.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&(ext_sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ext_sni);
        let sni_end_in_exts = exts.len();
        // Extension key_share (0x0033) hybride X25519MLKEM768 (~1300..1550 octets)
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(trailing_key_share_len as u16).to_be_bytes());
        exts.extend(std::iter::repeat_n(0x42u8, trailing_key_share_len));

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xbb; 32]);
        body.push(32); // session_id de compatibilité TLS 1.3 (32 o)
        body.extend_from_slice(&[0xcc; 32]);
        body.extend_from_slice(&6u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
        body.push(1);
        body.push(0);
        let header_before_exts = 5 + 4 + body.len() + 2;
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let hl = body.len();
        hs.push(((hl >> 16) & 0xff) as u8);
        hs.push(((hl >> 8) & 0xff) as u8);
        hs.push((hl & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.push(TLS_CONTENT_HANDSHAKE);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        (record, header_before_exts + sni_end_in_exts)
    }

    #[test]
    fn parse_sni_client_hello_tls13_pq_segmente_mss_1228() {
        // Total 1700 octets (SNI api.esante.gouv.fr + key_share PQ de 1574 octets = 1700 o exacts)
        let (full, sni_end_offset) = build_pq_client_hello("api.esante.gouv.fr", 1574);
        assert_eq!(full.len(), 1700);
        assert!(
            sni_end_offset < 250,
            "server_name doit se situer dans les ~200 premiers octets"
        );

        // 1er segment TCP sur mesh0 (MTU 1280 -> MSS 1228 octets) : SNI extrait avec succès
        let first_segment = &full[..1228];
        assert_eq!(
            parse_tls_client_hello_sni(first_segment).as_deref(),
            Some("api.esante.gouv.fr")
        );

        // Troncature coupant avant la fin de l'extension server_name : fail-closed (None)
        for cut in [10usize, 80, sni_end_offset - 1] {
            assert_eq!(
                parse_tls_client_hello_sni(&full[..cut]),
                None,
                "une troncature à {cut} avant la fin du SNI ({sni_end_offset}) doit retourner None"
            );
        }
    }
}
