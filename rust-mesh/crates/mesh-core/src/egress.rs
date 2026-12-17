//! Modèle de centralisation de la sortie Internet (Ceinture Egress) et topologie Multi-Sites (`v0.15.0`).
//!
//! Principes de conception :
//! - **Aucun MITM TLS** : le filtrage repose exclusivement sur le DNS (listes blanches/noires,
//!   anti-DoH/DoT, upstream Unbound DNSSEC), le filtrage L3/L4 et l'inspection passive du SNI
//!   TLS ClientHello (respect du secret médical et du chiffrement de bout en bout).
//! - **Topologie Multi-Sites** : une `SiteGateway` raccorde le LAN d'une agence/centre derrière
//!   sa box Internet au réseau parent Groupe via `advertised_routes` et des ACL inter-sites.
//! - **Verrouillage Kill-Switch** : en mode `ForcedExit` avec `kill_switch_locked = true` (ou
//!   via `mdm-policy.toml`), un `Endpoint` ne peut ni désactiver le kill-switch ni contourner
//!   l'`EgressGateway`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

/// Rôle explicite d'une passerelle de sortie Internet centralisée du réseau Groupe.
pub const ROLE_EGRESS_GATEWAY: &str = "egress-gateway";
/// Rôle explicite d'une passerelle de site raccordant un LAN local au réseau parent Groupe.
pub const ROLE_SITE_GATEWAY: &str = "site-gateway";

/// Vrai si ces rôles autorisent le nœud à agir comme `EgressGateway` (point de sortie centralisé).
/// Jamais implicite : `admin` / `authority` ne suffisent pas.
pub fn roles_allow_egress_gateway(roles: &[String]) -> bool {
    roles.iter().any(|r| r == ROLE_EGRESS_GATEWAY)
}

/// Vrai si ces rôles autorisent le nœud à agir comme `SiteGateway` (passerelle de site multi-sites).
/// Jamais implicite : `admin` / `authority` ne suffisent pas.
pub fn roles_allow_site_gateway(roles: &[String]) -> bool {
    roles.iter().any(|r| r == ROLE_SITE_GATEWAY)
}

/// Mode de sortie Internet imposé ou proposé aux nœuds du réseau.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EgressMode {
    /// Sortie directe par la connexion locale du poste.
    #[default]
    Direct,
    /// Sortie via l'`EgressGateway` optionnelle (activable/désactivable localement).
    OptionalExit,
    /// Sortie forcée de tout le trafic Internet IPv4 (`0.0.0.0/0`) et IPv6 (`::/0`) vers l'`EgressGateway`.
    ForcedExit,
}

impl EgressMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::OptionalExit => "optional-exit",
            Self::ForcedExit => "forced-exit",
        }
    }
}

impl fmt::Display for EgressMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EgressMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(Self::Direct),
            "optional" | "optional-exit" | "optional_exit" | "optionnel" => Ok(Self::OptionalExit),
            "forced" | "forced-exit" | "forced_exit" | "force" | "forcé" => Ok(Self::ForcedExit),
            other => Err(format!(
                "mode Egress inconnu « {other} » (attendu : direct, optional-exit ou forced-exit)"
            )),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_dns_port() -> u16 {
    53
}

fn default_upstream_dns() -> Vec<IpAddr> {
    vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
}

fn default_allowed_tcp_ports() -> Vec<u16> {
    vec![443, 80]
}

fn default_allowed_udp_ports() -> Vec<u16> {
    vec![443]
}

fn default_upload_alert_mb() -> u64 {
    500
}

/// Règle ACL fine inter-sites sur un sous-réseau cible (`SiteGatewayConfig::subnet_acls`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterSiteSubnetRule {
    /// Sous-réseau IPv4 ou IPv6 cible autorisé.
    pub dst_cidr: IpNet,
    /// Ports TCP/UDP autorisés (`vec![]` = tous les ports autorisés sur ce sous-réseau).
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    /// Autorise ICMP/ICMPv6 vers ce sous-réseau.
    #[serde(default)]
    pub allow_icmp: bool,
}

impl InterSiteSubnetRule {
    /// Vérifie si cette règle autorise le flux `(dst_ip, dst_port, is_icmp)`.
    pub fn matches(&self, dst_ip: IpAddr, dst_port: Option<u16>, is_icmp: bool) -> bool {
        if !self.dst_cidr.contains(&dst_ip) {
            return false;
        }
        if is_icmp {
            return self.allow_icmp;
        }
        if self.allowed_ports.is_empty() {
            return true;
        }
        dst_port.is_some_and(|p| self.allowed_ports.contains(&p))
    }
}

/// Configuration d'une passerelle de site (`SiteGateway`) raccordant un LAN local (centre/agence)
/// au réseau parent Groupe derrière sa box Internet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteGatewayConfig {
    /// Identifiant unique du site (ex. `"site-lyon-centre"`).
    pub site_id: String,
    /// Libellé lisible du site (ex. `"Centre Lyon"`).
    #[serde(default)]
    pub site_name: String,
    /// Nom ou `node_id` du nœud portant le rôle `site-gateway`.
    pub gateway_node: String,
    /// Sous-réseaux IPv4 locaux annoncés au réseau parent Groupe.
    #[serde(default)]
    pub advertised_routes: Vec<Ipv4Net>,
    /// Sous-réseaux IPv6 locaux annoncés au réseau parent Groupe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised_routes_v6: Vec<Ipv6Net>,
    /// ACL inter-sites : identifiants des autres sites autorisés à communiquer avec ce site
    /// (`"*"` autorise tous les sites ; vide = cloisonné au seul hub / réseau parent).
    #[serde(default)]
    pub allowed_peer_sites: Vec<String>,
    /// Si `true`, le trafic Internet issu du LAN de ce site remonte vers l'`EgressGateway` du réseau parent.
    #[serde(default = "default_true")]
    pub allow_egress_via_parent: bool,
    /// Règles ACL fines par sous-réseau/port/ICMP pour les échanges inter-sites.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subnet_acls: Vec<InterSiteSubnetRule>,
}

impl SiteGatewayConfig {
    /// Vérifie si ce site autorise explicitement les échanges avec `peer_site_id`.
    pub fn allows_peer_site(&self, peer_site_id: &str) -> bool {
        if self.site_id == peer_site_id {
            return true;
        }
        self.allowed_peer_sites
            .iter()
            .any(|s| s == "*" || s.eq_ignore_ascii_case(peer_site_id))
    }
}

/// Politique de filtrage Egress **sans MITM TLS** (filtrage DNS + anti-contournement DoH/DoT +
/// L3/L4 + inspection passive du SNI TLS ClientHello + détection d'exfiltration).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressFilterPolicy {
    /// Active le moteur de filtrage sur l'`EgressGateway`.
    #[serde(default)]
    pub enabled: bool,
    /// Serveurs DNS amont (ex. Unbound DNSSEC local `127.0.0.1` ou résolveur interne).
    #[serde(default = "default_upstream_dns")]
    pub upstream_dns: Vec<IpAddr>,
    /// Port UDP du résolveur amont (défaut : `53`, ex. `5335` pour Unbound local).
    #[serde(default = "default_dns_port")]
    pub upstream_port: u16,
    /// Alias synchronisé de `require_dnssec` conservé pour rétrocompatibilité sérialisation.
    #[serde(default)]
    pub dnssec_required: bool,
    /// Exige la validation DNSSEC stricte dans le proxy DNS (`DO=1` en requête, `AD=1` en réponse sinon `SERVFAIL`).
    #[serde(default)]
    pub require_dnssec: bool,
    /// Règles RPZ (Response Policy Zone) en ligne évaluées par le filtre DNS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rpz_rules_inline: Vec<String>,
    /// Listes noires de domaines (compatible AdGuard `||domaine^`, `/etc/hosts`, wildcards `*.domaine`
    /// ou domaines simples : malwares, phishing, clouds grand public WeTransfer/Dropbox/Drive…).
    #[serde(default)]
    pub blacklist_domains: Vec<String>,
    /// Listes blanches métiers prioritaires sur la liste noire (ex. `*.esante.gouv.fr`, `*.mssante.fr`, `*.ameli.fr`).
    #[serde(default)]
    pub whitelist_domains: Vec<String>,
    /// Bloque DNS-over-TLS (`853/tcp` et `853/udp`) hors passerelle.
    #[serde(default = "default_true")]
    pub block_dot: bool,
    /// Bloque les résolveurs DNS-over-HTTPS publics connus (domaines et IP).
    #[serde(default = "default_true")]
    pub block_doh: bool,
    /// Bloque le DNS direct (`53/udp` et `53/tcp`) vers toute IP autre que la passerelle DNS.
    #[serde(default = "default_true")]
    pub block_direct_dns: bool,
    /// Ports TCP sortants autorisés (défaut : `[443, 80]`). Vide = tous autorisés (hors protocoles risqués).
    #[serde(default = "default_allowed_tcp_ports")]
    pub allowed_tcp_ports: Vec<u16>,
    /// Ports UDP sortants autorisés (défaut : `[443]` pour QUIC/HTTP3). Vide = tous autorisés.
    #[serde(default = "default_allowed_udp_ports")]
    pub allowed_udp_ports: Vec<u16>,
    /// Bloque les connexions vers une IP brute sans SNI/domaine résolu.
    #[serde(default)]
    pub block_raw_ip_connections: bool,
    /// Bloque les protocoles sortants à risque : FTP (`20/21`), SSH (`22`), Telnet (`23`), SMB (`139/445`), RDP (`3389`).
    #[serde(default = "default_true")]
    pub block_risky_protocols: bool,
    /// Active l'inspection passive du SNI dans le TLS ClientHello (sans aucun déchiffrement).
    #[serde(default = "default_true")]
    pub sni_inspection: bool,
    /// Seuil d'alerte d'exfiltration (Mo envoyés par `Endpoint` sur fenêtre glissante d'1 heure ; `0` = désactivé).
    #[serde(default = "default_upload_alert_mb")]
    pub upload_alert_mb_per_hour: u64,
    /// Adresse d'écoute explicite du proxy DNS Egress (défaut : `<mesh_ip>:53` sur l'`EgressGateway`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_listen_addr: Option<SocketAddr>,
}

impl Default for EgressFilterPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            upstream_dns: default_upstream_dns(),
            upstream_port: default_dns_port(),
            dnssec_required: false,
            require_dnssec: false,
            rpz_rules_inline: Vec::new(),
            blacklist_domains: Vec::new(),
            whitelist_domains: Vec::new(),
            block_dot: true,
            block_doh: true,
            block_direct_dns: true,
            allowed_tcp_ports: default_allowed_tcp_ports(),
            allowed_udp_ports: default_allowed_udp_ports(),
            block_raw_ip_connections: false,
            block_risky_protocols: true,
            sni_inspection: true,
            upload_alert_mb_per_hour: default_upload_alert_mb(),
            dns_listen_addr: None,
        }
    }
}

/// Liste blanche métier **Microsoft 365** prête à l'emploi (Auth, Office, Outlook, SharePoint, Teams, Graph).
pub fn microsoft365_whitelist_domains() -> Vec<String> {
    [
        "*.microsoftonline.com",
        "*.office.com",
        "*.office365.com",
        "*.outlook.office.com",
        "*.outlook.office365.com",
        "*.sharepoint.com",
        "*.teams.microsoft.com",
        "*.graph.microsoft.com",
        "*.msftconnecttest.com",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

impl EgressFilterPolicy {
    /// Liste noire par défaut des services de stockage / transfert grand public à risque d'exfiltration.
    pub fn default_public_cloud_blacklist() -> Vec<String> {
        [
            "wetransfer.com",
            "*.wetransfer.com",
            "dropbox.com",
            "*.dropbox.com",
            "drive.google.com",
            "mega.nz",
            "*.mega.nz",
            "mediafire.com",
            "*.mediafire.com",
            "swisstransfer.com",
            "*.swisstransfer.com",
            "sendgb.com",
            "pastebin.com",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }

    /// Liste blanche métier santé par défaut (ANS / MSSanté / Assurance Maladie).
    pub fn default_health_whitelist() -> Vec<String> {
        [
            "*.esante.gouv.fr",
            "*.mssante.fr",
            "*.ameli.fr",
            "*.sante.gouv.fr",
            "*.dmp.fr",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }

    /// Préréglage prêt à l'emploi pour un réseau de santé / entreprise sensible (sans MITM TLS).
    pub fn health_preset() -> Self {
        Self {
            enabled: true,
            blacklist_domains: Self::default_public_cloud_blacklist(),
            whitelist_domains: Self::default_health_whitelist(),
            ..Self::default()
        }
    }

    /// Définit l'exigence DNSSEC stricte en gardant `require_dnssec` et `dnssec_required` synchronisés.
    pub fn set_dnssec(&mut self, enabled: bool) {
        self.require_dnssec = enabled;
        self.dnssec_required = enabled;
    }

    /// Aligne `dnssec_required` sur la source de vérité unique `require_dnssec`.
    pub fn sync_dnssec(&mut self) {
        self.dnssec_required = self.require_dnssec;
    }
}

/// Politique Egress & Multi-Sites embarquée dans `NetworkPolicy` et répliquée par Raft PQ.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// Mode de sortie Internet (`Direct`, `OptionalExit`, `ForcedExit`).
    #[serde(default)]
    pub mode: EgressMode,
    /// Noms ou `node_id` des passerelles `EgressGateway` officielles du réseau Groupe.
    #[serde(default)]
    pub egress_gateways: Vec<String>,
    /// Verrouille le Kill-Switch : un `Endpoint` ne peut plus le désactiver ni repasser en sortie directe.
    #[serde(default)]
    pub kill_switch_locked: bool,
    /// Autorise l'accès au LAN local (RFC 1918 / link-local) même en `ForcedExit`.
    #[serde(default = "default_true")]
    pub allow_lan: bool,
    /// Politique de filtrage Egress sans MITM TLS appliquée sur les `EgressGateway`.
    #[serde(default)]
    pub filter: EgressFilterPolicy,
    /// Passerelles de site (`SiteGateway`) raccordées au réseau parent Groupe.
    #[serde(default)]
    pub site_gateways: Vec<SiteGatewayConfig>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            mode: EgressMode::Direct,
            egress_gateways: Vec::new(),
            kill_switch_locked: false,
            allow_lan: true,
            filter: EgressFilterPolicy::default(),
            site_gateways: Vec::new(),
        }
    }
}

impl EgressPolicy {
    /// Vrai si le réseau impose une sortie centralisée obligatoire (`ForcedExit`).
    pub fn is_forced_exit(&self) -> bool {
        self.mode == EgressMode::ForcedExit
    }

    /// Vérifie selon les ACL inter-sites si `site_a` et `site_b` sont autorisés à communiquer.
    /// Les deux sites doivent s'autoriser mutuellement (cloisonnement par défaut).
    pub fn can_sites_communicate(&self, site_a: &str, site_b: &str) -> bool {
        if site_a == site_b {
            return true;
        }
        let Some(a) = self
            .site_gateways
            .iter()
            .find(|s| s.site_id.eq_ignore_ascii_case(site_a))
        else {
            return false;
        };
        let Some(b) = self
            .site_gateways
            .iter()
            .find(|s| s.site_id.eq_ignore_ascii_case(site_b))
        else {
            return false;
        };
        a.allows_peer_site(&b.site_id) && b.allows_peer_site(&a.site_id)
    }

    /// Retourne les routes IPv4 des autres sites accessibles depuis `site_id` selon les ACL inter-sites.
    pub fn routes_visible_to_site(&self, site_id: &str) -> Vec<Ipv4Net> {
        let mut out = Vec::new();
        for peer in &self.site_gateways {
            if peer.site_id != site_id && self.can_sites_communicate(site_id, &peer.site_id) {
                for r in &peer.advertised_routes {
                    if !out.contains(r) {
                        out.push(*r);
                    }
                }
            }
        }
        out
    }

    /// Retourne toutes les routes IPv4 annoncées par l'ensemble des `SiteGateway` (vue du réseau parent Groupe).
    pub fn all_site_routes(&self) -> Vec<Ipv4Net> {
        let mut out = Vec::new();
        for s in &self.site_gateways {
            for r in &s.advertised_routes {
                if !out.contains(r) {
                    out.push(*r);
                }
            }
        }
        out
    }

    fn extend_whitelist_dedup(&mut self, domains: impl IntoIterator<Item = String>) {
        for d in domains {
            if !self
                .filter
                .whitelist_domains
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&d))
            {
                self.filter.whitelist_domains.push(d);
            }
        }
    }

    /// Active le filtrage Egress et ajoute le preset liste blanche métier Microsoft 365 sans doublons.
    pub fn apply_microsoft365_preset(&mut self) {
        self.filter.enabled = true;
        self.extend_whitelist_dedup(microsoft365_whitelist_domains());
    }

    /// Active le filtrage Egress et combine la liste blanche Santé FR et le preset Microsoft 365 sans doublons.
    pub fn apply_sante_m365_bundle(&mut self) {
        self.filter.enabled = true;
        self.extend_whitelist_dedup(EgressFilterPolicy::default_health_whitelist());
        self.extend_whitelist_dedup(microsoft365_whitelist_domains());
    }

    /// Évalue un flux inter-sites depuis `src_site_id` vers `(dst_ip, dst_port, is_icmp)`
    /// en mode *fail-closed* selon `can_sites_communicate`, les routes annoncées et `subnet_acls`.
    pub fn evaluate_intersite_flow(
        &self,
        src_site_id: &str,
        dst_ip: IpAddr,
        dst_port: Option<u16>,
        is_icmp: bool,
    ) -> bool {
        let Some(src_site) = self
            .site_gateways
            .iter()
            .find(|s| s.site_id.eq_ignore_ascii_case(src_site_id))
        else {
            return false;
        };

        let Some(dst_site) = self.find_site_for_ip(dst_ip) else {
            return false;
        };

        if dst_site.site_id.eq_ignore_ascii_case(&src_site.site_id) {
            return true;
        }

        if !self.can_sites_communicate(&src_site.site_id, &dst_site.site_id) {
            return false;
        }

        if !dst_site.subnet_acls.is_empty()
            && !dst_site
                .subnet_acls
                .iter()
                .any(|r| r.matches(dst_ip, dst_port, is_icmp))
        {
            return false;
        }

        let src_rules_for_dst: Vec<&InterSiteSubnetRule> = src_site
            .subnet_acls
            .iter()
            .filter(|r| cidr_overlaps_site(r.dst_cidr, dst_site))
            .collect();
        src_rules_for_dst.is_empty()
            || src_rules_for_dst
                .iter()
                .any(|r| r.matches(dst_ip, dst_port, is_icmp))
    }

    fn find_site_for_ip(&self, ip: IpAddr) -> Option<&SiteGatewayConfig> {
        let mut best: Option<(u8, &SiteGatewayConfig)> = None;
        for site in &self.site_gateways {
            let best_len = match ip {
                IpAddr::V4(v4) => site
                    .advertised_routes
                    .iter()
                    .filter(|r| r.contains(&v4))
                    .map(|r| r.prefix_len())
                    .max(),
                IpAddr::V6(v6) => site
                    .advertised_routes_v6
                    .iter()
                    .filter(|r| r.contains(&v6))
                    .map(|r| r.prefix_len())
                    .max(),
            };
            if let Some(plen) = best_len
                && best.is_none_or(|(b_len, _)| plen > b_len)
            {
                best = Some((plen, site));
            }
        }
        best.map(|(_, s)| s)
    }
}

fn cidr_overlaps_site(cidr: IpNet, site: &SiteGatewayConfig) -> bool {
    match cidr {
        IpNet::V4(n) => site
            .advertised_routes
            .iter()
            .any(|r| r.contains(&n) || n.contains(r)),
        IpNet::V6(n) => site
            .advertised_routes_v6
            .iter()
            .any(|r| r.contains(&n) || n.contains(r)),
    }
}

/// Action prise par le moteur Egress sur un flux ou une requête DNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressAction {
    Allow,
    Deny,
    Alert,
}

impl fmt::Display for EgressAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => f.write_str("allow"),
            Self::Deny => f.write_str("deny"),
            Self::Alert => f.write_str("alert"),
        }
    }
}

/// Événement d'audit structuré produit par le moteur Egress (`Allow` / `Deny` / `Alert`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAuditEvent {
    pub timestamp: u64,
    pub endpoint_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_name: Option<String>,
    pub action: EgressAction,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_or_sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub protocol: String,
    pub bytes: u64,
}

/// Compteurs agrégés du moteur Egress.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressStats {
    pub allowed: u64,
    pub denied: u64,
    pub alerts: u64,
    pub dns_blocked: u64,
    pub sni_blocked: u64,
    pub doh_blocked: u64,
    pub dot_blocked: u64,
    pub direct_dns_blocked: u64,
    pub port_blocked: u64,
    pub raw_ip_blocked: u64,
}

/// Instantané de l'état Egress exposé dans le statut du démon, l'IPC et la console Web.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressStatusSnapshot {
    pub mode: EgressMode,
    pub kill_switch_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_gateway: Option<String>,
    pub filter_enabled: bool,
    pub site_gateways_count: usize,
    /// Vrai si le proxy DNS filtrant (`EgressDnsProxy`) tourne actuellement sur ce nœud.
    #[serde(default)]
    pub dns_proxy_running: bool,
    /// Vrai si les règles Kill-Switch OS sont actuellement appliquées sur ce nœud.
    #[serde(default)]
    pub kill_switch_applied: bool,
    /// Nombre cumulé de paquets/requêtes bloqués par le moteur Egress.
    #[serde(default)]
    pub blocked_packets: u64,
    /// Nombre cumulé d'alertes d'exfiltration upload déclenchées.
    #[serde(default)]
    pub upload_alerts: u64,
    pub stats: EgressStats,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{from_cbor, to_cbor};

    #[test]
    fn roles_egress_et_site_explicites() {
        assert!(!roles_allow_egress_gateway(&[
            "admin".into(),
            "authority".into(),
            "exit".into()
        ]));
        assert!(roles_allow_egress_gateway(&[
            "member".into(),
            ROLE_EGRESS_GATEWAY.into()
        ]));
        assert!(!roles_allow_site_gateway(&[
            "admin".into(),
            ROLE_EGRESS_GATEWAY.into()
        ]));
        assert!(roles_allow_site_gateway(&[ROLE_SITE_GATEWAY.into()]));
    }

    #[test]
    fn egress_mode_parse_et_display() {
        assert_eq!("direct".parse::<EgressMode>().unwrap(), EgressMode::Direct);
        assert_eq!(
            "optional".parse::<EgressMode>().unwrap(),
            EgressMode::OptionalExit
        );
        assert_eq!(
            "forced-exit".parse::<EgressMode>().unwrap(),
            EgressMode::ForcedExit
        );
        assert_eq!(EgressMode::ForcedExit.to_string(), "forced-exit");
        assert!("inconnu".parse::<EgressMode>().is_err());
    }

    #[test]
    fn acl_inter_sites_symetriques() {
        let pol = EgressPolicy {
            mode: EgressMode::ForcedExit,
            egress_gateways: vec!["gw-siege".into()],
            kill_switch_locked: true,
            allow_lan: true,
            filter: EgressFilterPolicy::health_preset(),
            site_gateways: vec![
                SiteGatewayConfig {
                    site_id: "lyon".into(),
                    site_name: "Centre Lyon".into(),
                    gateway_node: "gw-lyon".into(),
                    advertised_routes: vec!["192.168.10.0/24".parse().unwrap()],
                    advertised_routes_v6: vec![],
                    allowed_peer_sites: vec!["grenoble".into()],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
                SiteGatewayConfig {
                    site_id: "grenoble".into(),
                    site_name: "Centre Grenoble".into(),
                    gateway_node: "gw-grenoble".into(),
                    advertised_routes: vec!["192.168.20.0/24".parse().unwrap()],
                    advertised_routes_v6: vec![],
                    allowed_peer_sites: vec!["lyon".into()],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
                SiteGatewayConfig {
                    site_id: "annecy".into(),
                    site_name: "Centre Annecy".into(),
                    gateway_node: "gw-annecy".into(),
                    advertised_routes: vec!["192.168.30.0/24".parse().unwrap()],
                    advertised_routes_v6: vec![],
                    allowed_peer_sites: vec![], // cloisonné
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
            ],
        };

        assert!(pol.can_sites_communicate("lyon", "grenoble"));
        assert!(pol.can_sites_communicate("grenoble", "lyon"));
        assert!(!pol.can_sites_communicate("lyon", "annecy"));
        assert_eq!(
            pol.routes_visible_to_site("lyon"),
            vec!["192.168.20.0/24".parse::<Ipv4Net>().unwrap()]
        );
        assert!(pol.routes_visible_to_site("annecy").is_empty());
        assert_eq!(pol.all_site_routes().len(), 3);

        // Aller-retour CBOR
        let bytes = to_cbor(&pol).unwrap();
        let back: EgressPolicy = from_cbor(&bytes).unwrap();
        assert_eq!(back, pol);
    }

    #[test]
    fn preset_microsoft365_et_bundle_sante_sans_doublons() {
        let m365 = microsoft365_whitelist_domains();
        assert!(m365.contains(&"*.microsoftonline.com".to_string()));
        assert!(m365.contains(&"*.teams.microsoft.com".to_string()));
        assert!(m365.contains(&"*.msftconnecttest.com".to_string()));

        let mut pol = EgressPolicy::default();
        pol.apply_microsoft365_preset();
        assert!(pol.filter.enabled);
        let m365_len = pol.filter.whitelist_domains.len();
        assert_eq!(m365_len, m365.len());

        // Appel répété + bundle santé : aucun doublon
        pol.apply_sante_m365_bundle();
        let mut unique = std::collections::HashSet::new();
        for d in &pol.filter.whitelist_domains {
            assert!(unique.insert(d.to_ascii_lowercase()), "doublon trouvé: {d}");
        }
        assert!(
            pol.filter
                .whitelist_domains
                .contains(&"*.esante.gouv.fr".to_string())
        );
        assert!(
            pol.filter
                .whitelist_domains
                .contains(&"*.mssante.fr".to_string())
        );
        assert!(
            pol.filter
                .whitelist_domains
                .contains(&"*.ameli.fr".to_string())
        );
        assert!(
            pol.filter
                .whitelist_domains
                .contains(&"*.sharepoint.com".to_string())
        );
    }

    #[test]
    fn evaluate_intersite_flow_et_subnet_acls_fail_closed() {
        let pol = EgressPolicy {
            site_gateways: vec![
                SiteGatewayConfig {
                    site_id: "lyon".into(),
                    site_name: "Lyon".into(),
                    gateway_node: "gw-lyon".into(),
                    advertised_routes: vec!["192.168.10.0/24".parse().unwrap()],
                    advertised_routes_v6: vec!["fd10:0:1::/48".parse().unwrap()],
                    allowed_peer_sites: vec!["grenoble".into()],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
                SiteGatewayConfig {
                    site_id: "grenoble".into(),
                    site_name: "Grenoble".into(),
                    gateway_node: "gw-grenoble".into(),
                    advertised_routes: vec!["192.168.20.0/24".parse().unwrap()],
                    advertised_routes_v6: vec!["fd10:0:2::/48".parse().unwrap()],
                    allowed_peer_sites: vec!["lyon".into()],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![
                        InterSiteSubnetRule {
                            dst_cidr: "192.168.20.10/32".parse().unwrap(),
                            allowed_ports: vec![443, 5432],
                            allow_icmp: true,
                        },
                        InterSiteSubnetRule {
                            dst_cidr: "fd10:0:2:1::/64".parse().unwrap(),
                            allowed_ports: vec![], // tous les ports
                            allow_icmp: false,
                        },
                    ],
                },
                SiteGatewayConfig {
                    site_id: "annecy".into(),
                    site_name: "Annecy".into(),
                    gateway_node: "gw-annecy".into(),
                    advertised_routes: vec!["192.168.30.0/24".parse().unwrap()],
                    advertised_routes_v6: vec![],
                    allowed_peer_sites: vec![],
                    allow_egress_via_parent: true,
                    subnet_acls: vec![],
                },
            ],
            ..EgressPolicy::default()
        };

        // Intra-site toujours autorisé
        assert!(pol.evaluate_intersite_flow(
            "lyon",
            "192.168.10.42".parse().unwrap(),
            Some(22),
            false
        ));
        // Inter-site autorisé selon subnet_acls
        assert!(pol.evaluate_intersite_flow(
            "lyon",
            "192.168.20.10".parse().unwrap(),
            Some(443),
            false
        ));
        assert!(pol.evaluate_intersite_flow("lyon", "192.168.20.10".parse().unwrap(), None, true));
        // Port non autorisé ou IP hors subnet_acls -> fail-closed
        assert!(!pol.evaluate_intersite_flow(
            "lyon",
            "192.168.20.10".parse().unwrap(),
            Some(22),
            false
        ));
        assert!(!pol.evaluate_intersite_flow(
            "lyon",
            "192.168.20.99".parse().unwrap(),
            Some(443),
            false
        ));
        // IPv6 avec allowed_ports vide = tous ports mais ICMP refusé
        assert!(pol.evaluate_intersite_flow(
            "lyon",
            "fd10:0:2:1::5".parse().unwrap(),
            Some(8443),
            false
        ));
        assert!(!pol.evaluate_intersite_flow("lyon", "fd10:0:2:1::5".parse().unwrap(), None, true));
        // Site cloisonné -> fail-closed
        assert!(!pol.evaluate_intersite_flow(
            "lyon",
            "192.168.30.5".parse().unwrap(),
            Some(443),
            false
        ));
        // Sous-réseau inconnu -> fail-closed
        assert!(!pol.evaluate_intersite_flow(
            "lyon",
            "10.99.0.1".parse().unwrap(),
            Some(443),
            false
        ));

        // Rétrocompatibilité JSON sans les nouveaux champs
        let legacy_json = r#"{"site_id":"legacy","gateway_node":"gw-legacy"}"#;
        let parsed: SiteGatewayConfig = serde_json::from_str(legacy_json).unwrap();
        assert!(parsed.subnet_acls.is_empty());
    }
}
