//! Anti-contournement DNS : catalogue des résolveurs DNS-over-HTTPS (DoH) publics connus.
//!
//! Permet de bloquer à la fois la résolution DNS / SNI vers les domaines DoH publics
//! (`dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, etc.) et les connexions
//! directes vers leurs adresses IPv4/IPv6 connues.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::matcher::normalize_host;

/// Domaines connus de résolveurs DNS-over-HTTPS (DoH) publics.
pub const KNOWN_DOH_DOMAINS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.nextdns.io",
    "doh.dns.apple.com",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.mullvad.net",
    "dns.mullvad.net",
    "freedns.controld.com",
    "doh.cleanbrowsing.org",
    "doh.dns.sb",
    "dns.alidns.com",
    "doh.pub",
];

/// Adresses IPv4 connues des principaux résolveurs DoH / DNS publics.
pub const KNOWN_DOH_IPV4: &[Ipv4Addr] = &[
    Ipv4Addr::new(8, 8, 8, 8),         // Google
    Ipv4Addr::new(8, 8, 4, 4),         // Google
    Ipv4Addr::new(1, 1, 1, 1),         // Cloudflare
    Ipv4Addr::new(1, 0, 0, 1),         // Cloudflare
    Ipv4Addr::new(9, 9, 9, 9),         // Quad9
    Ipv4Addr::new(149, 112, 112, 112), // Quad9
    Ipv4Addr::new(208, 67, 222, 222),  // OpenDNS
    Ipv4Addr::new(208, 67, 220, 220),  // OpenDNS
    Ipv4Addr::new(94, 140, 14, 14),    // AdGuard DNS
    Ipv4Addr::new(94, 140, 15, 15),    // AdGuard DNS
    Ipv4Addr::new(45, 90, 28, 0),      // NextDNS
    Ipv4Addr::new(45, 90, 30, 0),      // NextDNS
    Ipv4Addr::new(194, 242, 2, 2),     // Mullvad DNS
];

/// Adresses IPv6 connues des principaux résolveurs DoH / DNS publics.
pub const KNOWN_DOH_IPV6: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), // Google
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844), // Google
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), // Cloudflare
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001), // Cloudflare
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),      // Quad9
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009),      // Quad9
    Ipv6Addr::new(0x2620, 0x0119, 0x0035, 0, 0, 0, 0, 0x0035), // OpenDNS
    Ipv6Addr::new(0x2620, 0x0119, 0x0053, 0, 0, 0, 0, 0x0053), // OpenDNS
];

/// Vrai si `domain` correspond à un résolveur DoH public connu (ou un sous-domaine de celui-ci).
pub fn is_known_doh_domain(domain: &str) -> bool {
    let Some(host) = normalize_host(domain) else {
        return false;
    };
    KNOWN_DOH_DOMAINS
        .iter()
        .any(|d| host == *d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.')))
}

/// Vrai si `ip` est une adresse connue d'un résolveur DoH public.
pub fn is_known_doh_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => KNOWN_DOH_IPV4.contains(&v4),
        IpAddr::V6(v6) => KNOWN_DOH_IPV6.contains(&v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_doh_domaines_et_ips() {
        assert!(is_known_doh_domain("dns.google"));
        assert!(is_known_doh_domain("MOZILLA.CLOUDFLARE-DNS.COM."));
        assert!(is_known_doh_domain("abc123.dns.nextdns.io"));
        assert!(!is_known_doh_domain("www.google.com"));
        assert!(!is_known_doh_domain("pro.esante.gouv.fr"));

        assert!(is_known_doh_ip("1.1.1.1".parse().unwrap()));
        assert!(is_known_doh_ip("8.8.8.8".parse().unwrap()));
        assert!(is_known_doh_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_known_doh_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_known_doh_ip("10.73.0.1".parse().unwrap()));
    }
}
