//! Capacité écran (Contrats v30) : rust-mesh n'implémente aucun protocole de bureau à distance, il annonce le serveur VNC ou RDP du
//! système (protocole et port TCP). Ces fonctions assainissent ce qui vient d'un Hello ou de `node.toml`.

/// Protocoles de bureau à distance reconnus.
pub const PROTO_VNC: &str = "vnc";
pub const PROTO_RDP: &str = "rdp";
/// Ports par défaut du serveur du système.
pub const DEFAULT_VNC_PORT: u16 = 5900;
pub const DEFAULT_RDP_PORT: u16 = 3389;

/// Protocole normalisé (`vnc` ou `rdp`, insensible à la casse), `None` si inconnu.
pub fn sanitize_screen_proto(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        PROTO_VNC => Some(PROTO_VNC),
        PROTO_RDP => Some(PROTO_RDP),
        _ => None,
    }
}

/// Port par défaut d'un protocole (vnc 5900, rdp 3389 ; tout autre : vnc).
pub fn default_screen_port(proto: &str) -> u16 {
    if proto == PROTO_RDP { DEFAULT_RDP_PORT } else { DEFAULT_VNC_PORT }
}

/// Annonce reçue : protocole reconnu ET port non nul, sinon rien (une annonce incomplète est ignorée).
pub fn sanitize_screen(proto: Option<&str>, port: Option<u16>) -> Option<(&'static str, u16)> {
    let proto = sanitize_screen_proto(proto?)?;
    Some((proto, port.filter(|p| *p != 0).unwrap_or_else(|| default_screen_port(proto))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocole_et_port() {
        assert_eq!(sanitize_screen_proto(" VNC "), Some("vnc"));
        assert_eq!(sanitize_screen_proto("rdp"), Some("rdp"));
        assert_eq!(sanitize_screen_proto("x11"), None);
        assert_eq!((default_screen_port("vnc"), default_screen_port("rdp")), (5900, 3389));
        assert_eq!(sanitize_screen(Some("rdp"), None), Some(("rdp", 3389)));
        assert_eq!(sanitize_screen(Some("vnc"), Some(5901)), Some(("vnc", 5901)));
        assert_eq!(sanitize_screen(Some("vnc"), Some(0)), Some(("vnc", 5900)));
        assert_eq!(sanitize_screen(Some("telnet"), Some(23)), None);
        assert_eq!(sanitize_screen(None, Some(5900)), None);
    }
}
