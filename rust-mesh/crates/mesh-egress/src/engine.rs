//! Moteur principal [`EgressFilterEngine`] : filtrage DNS, anti-DoH/DoT, L3/L4, SNI passif et audit.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};

use mesh_core::{EgressAction, EgressAuditEvent, EgressFilterPolicy, EgressStats};
use tokio::sync::mpsc;

use crate::doh::{is_known_doh_domain, is_known_doh_ip};
use crate::exfiltration::ExfiltrationTracker;
use crate::matcher::{DomainListResult, DomainMatcher, normalize_host};
use crate::sni::parse_tls_client_hello_sni;

/// Nombre maximal d'événements d'audit conservés en mémoire (anneau borné).
const MAX_AUDIT_EVENTS: usize = 1000;

/// Ports de protocoles sortants jugés à risque par défaut (FTP, SSH, Telnet, SMB, RDP).
const RISKY_PORTS: &[u16] = &[20, 21, 22, 23, 139, 445, 3389];

/// Décision détaillée rendue par [`EgressFilterEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressDecision {
    pub action: EgressAction,
    pub reason: String,
    pub domain_or_sni: Option<String>,
}

impl EgressDecision {
    pub fn is_allowed(&self) -> bool {
        self.action != EgressAction::Deny
    }
}

struct CompiledPolicy {
    policy: EgressFilterPolicy,
    matcher: DomainMatcher,
}

fn build_matcher(policy: &EgressFilterPolicy) -> DomainMatcher {
    let mut matcher =
        DomainMatcher::from_lists(&policy.whitelist_domains, &policy.blacklist_domains);
    for rpz in &policy.rpz_rules_inline {
        matcher.parse_rpz_rules(rpz);
    }
    matcher
}

struct RuntimeState {
    stats: EgressStats,
    tracker: ExfiltrationTracker,
    events: VecDeque<EgressAuditEvent>,
}

/// Moteur de filtrage Egress thread-safe (sans MITM TLS).
pub struct EgressFilterEngine {
    enabled_fast: AtomicBool,
    compiled: RwLock<CompiledPolicy>,
    state: Mutex<RuntimeState>,
    audit_tx: Mutex<Option<mpsc::Sender<EgressAuditEvent>>>,
}

impl EgressFilterEngine {
    /// Initialise le moteur à partir d'une [`EgressFilterPolicy`].
    pub fn new(mut policy: EgressFilterPolicy) -> Self {
        policy.sync_dnssec();
        let enabled = policy.enabled;
        let matcher = build_matcher(&policy);
        Self {
            enabled_fast: AtomicBool::new(enabled),
            compiled: RwLock::new(CompiledPolicy { policy, matcher }),
            state: Mutex::new(RuntimeState {
                stats: EgressStats::default(),
                tracker: ExfiltrationTracker::new(),
                events: VecDeque::with_capacity(256),
            }),
            audit_tx: Mutex::new(None),
        }
    }

    /// Retourne vrai si le filtrage Egress est activé (lecture atomique sans verrou pour le dataplane).
    pub fn is_enabled(&self) -> bool {
        self.enabled_fast.load(Ordering::Relaxed)
    }

    /// Installe ou remplace le canal asynchrone de persistance des événements `Deny` et `Alert`.
    pub fn set_audit_sink(&self, tx: Option<mpsc::Sender<EgressAuditEvent>>) {
        *self.audit_tx.lock().unwrap_or_else(|e| e.into_inner()) = tx;
    }

    fn emit_audit(&self, ev: &EgressAuditEvent) {
        if ev.action == EgressAction::Allow {
            return;
        }
        if let Some(tx) = self
            .audit_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            let _ = tx.try_send(ev.clone());
        }
    }

    /// Met à jour à chaud la politique de filtrage et recompile les tables de domaines.
    pub fn update_policy(&self, mut policy: EgressFilterPolicy) {
        policy.sync_dnssec();
        let enabled = policy.enabled;
        let matcher = build_matcher(&policy);
        let mut g = self.compiled.write().unwrap_or_else(|e| e.into_inner());
        g.policy = policy;
        g.matcher = matcher;
        self.enabled_fast.store(enabled, Ordering::Relaxed);
    }

    /// Retourne une copie de la politique de filtrage active.
    pub fn policy(&self) -> EgressFilterPolicy {
        self.compiled
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .policy
            .clone()
    }

    /// Retourne un instantané des statistiques agrégées.
    pub fn stats(&self) -> EgressStats {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stats
            .clone()
    }

    /// Retourne les `limit` événements d'audit les plus récents (ordre antéchronologique).
    pub fn recent_events(&self, limit: usize) -> Vec<EgressAuditEvent> {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.events.iter().rev().take(limit).cloned().collect()
    }

    /// Évalue une requête DNS émise par `endpoint_id` pour `domain`.
    pub fn evaluate_dns(&self, endpoint_id: &str, domain: &str, now: u64) -> EgressDecision {
        let norm = normalize_host(domain).unwrap_or_else(|| domain.to_string());
        let g = self.compiled.read().unwrap_or_else(|e| e.into_inner());
        if !g.policy.enabled {
            return EgressDecision {
                action: EgressAction::Allow,
                reason: "filtrage-desactive".into(),
                domain_or_sni: Some(norm),
            };
        }

        // 1. Liste blanche métier toujours prioritaire
        match g.matcher.evaluate(&norm) {
            DomainListResult::Whitelisted => {
                drop(g);
                return self.record_decision(
                    endpoint_id,
                    EgressAction::Allow,
                    "whitelist-dns",
                    Some(norm),
                    None,
                    53,
                    "dns",
                    0,
                    now,
                    |s| s.allowed += 1,
                );
            }
            DomainListResult::Blacklisted => {
                drop(g);
                return self.record_decision(
                    endpoint_id,
                    EgressAction::Deny,
                    "blacklist-dns",
                    Some(norm),
                    None,
                    53,
                    "dns",
                    0,
                    now,
                    |s| {
                        s.denied += 1;
                        s.dns_blocked += 1;
                    },
                );
            }
            DomainListResult::Neutral => {}
        }

        // 2. Anti-contournement DoH : bloquer la résolution des domaines DoH publics connus
        if g.policy.block_doh && is_known_doh_domain(&norm) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "doh-domain-blocked",
                Some(norm),
                None,
                53,
                "dns",
                0,
                now,
                |s| {
                    s.denied += 1;
                    s.doh_blocked += 1;
                    s.dns_blocked += 1;
                },
            );
        }

        drop(g);
        self.record_decision(
            endpoint_id,
            EgressAction::Allow,
            "dns-allowed",
            Some(norm),
            None,
            53,
            "dns",
            0,
            now,
            |s| s.allowed += 1,
        )
    }

    /// Évalue un flux L3/L4 sortant + inspection passive optionnelle du SNI TLS ClientHello.
    ///
    /// - `gateway_dns_ips` : adresses autorisées pour le port 53 (ex. IP de la passerelle Egress / Unbound).
    /// - `tls_payload` : charge utile TCP initiale optionnelle (ClientHello TLS en clair, jamais déchiffré).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_l4_and_sni(
        &self,
        endpoint_id: &str,
        dst_ip: IpAddr,
        dst_port: u16,
        is_tcp: bool,
        tls_payload: Option<&[u8]>,
        gateway_dns_ips: &[IpAddr],
        now: u64,
    ) -> EgressDecision {
        let proto = if is_tcp { "tcp" } else { "udp" };
        let g = self.compiled.read().unwrap_or_else(|e| e.into_inner());
        if !g.policy.enabled {
            return EgressDecision {
                action: EgressAction::Allow,
                reason: "filtrage-desactive".into(),
                domain_or_sni: None,
            };
        }

        // 1. Anti-contournement DNS direct (53/udp,tcp hors passerelle)
        if g.policy.block_direct_dns && dst_port == 53 && !gateway_dns_ips.contains(&dst_ip) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "direct-dns-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto,
                0,
                now,
                |s| {
                    s.denied += 1;
                    s.direct_dns_blocked += 1;
                },
            );
        }

        // 2. Anti-contournement DNS-over-TLS (853/tcp,udp)
        if g.policy.block_dot && dst_port == 853 {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "dot-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto,
                0,
                now,
                |s| {
                    s.denied += 1;
                    s.dot_blocked += 1;
                },
            );
        }

        // 3. Anti-contournement DoH par IP directe (ex. HTTPS vers 1.1.1.1:443 ou 8.8.8.8:443)
        if g.policy.block_doh && dst_port == 443 && is_known_doh_ip(dst_ip) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "doh-ip-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto,
                0,
                now,
                |s| {
                    s.denied += 1;
                    s.doh_blocked += 1;
                },
            );
        }

        // 4. Protocoles sortants à risque (FTP, SSH, Telnet, SMB, RDP)
        if g.policy.block_risky_protocols && RISKY_PORTS.contains(&dst_port) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "risky-protocol-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto,
                0,
                now,
                |s| {
                    s.denied += 1;
                    s.port_blocked += 1;
                },
            );
        }

        // 5. Filtrage des ports autorisés (443/tcp, 80/tcp par défaut)
        let allowed_ports = if is_tcp {
            &g.policy.allowed_tcp_ports
        } else {
            &g.policy.allowed_udp_ports
        };
        if dst_port != 53 && !allowed_ports.is_empty() && !allowed_ports.contains(&dst_port) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "port-not-allowed",
                None,
                Some(dst_ip),
                dst_port,
                proto,
                0,
                now,
                |s| {
                    s.denied += 1;
                    s.port_blocked += 1;
                },
            );
        }

        // 6. Inspection passive du SNI TLS ClientHello ou de l'en-tête Host HTTP clair (sans aucun déchiffrement)
        let is_http_req = is_tcp && tls_payload.is_some_and(is_http_request);
        let sni = if g.policy.sni_inspection && is_tcp && !is_http_req {
            tls_payload.and_then(parse_tls_client_hello_sni)
        } else {
            None
        };

        if is_http_req && (g.policy.sni_inspection || g.policy.block_raw_ip_connections) {
            match tls_payload.and_then(parse_http_host) {
                Some(host) if host.parse::<IpAddr>().is_err() => {
                    match g.matcher.evaluate(&host) {
                        DomainListResult::Whitelisted => {
                            drop(g);
                            return self.record_decision(
                                endpoint_id,
                                EgressAction::Allow,
                                "whitelist-http",
                                Some(host),
                                Some(dst_ip),
                                dst_port,
                                "http",
                                0,
                                now,
                                |s| s.allowed += 1,
                            );
                        }
                        DomainListResult::Blacklisted => {
                            drop(g);
                            return self.record_decision(
                                endpoint_id,
                                EgressAction::Deny,
                                "blacklist-http",
                                Some(host),
                                Some(dst_ip),
                                dst_port,
                                "http",
                                0,
                                now,
                                |s| {
                                    s.denied += 1;
                                    s.sni_blocked += 1;
                                },
                            );
                        }
                        DomainListResult::Neutral => {}
                    }
                    if g.policy.block_doh && is_known_doh_domain(&host) {
                        drop(g);
                        return self.record_decision(
                            endpoint_id,
                            EgressAction::Deny,
                            "doh-http-blocked",
                            Some(host),
                            Some(dst_ip),
                            dst_port,
                            "http",
                            0,
                            now,
                            |s| {
                                s.denied += 1;
                                s.doh_blocked += 1;
                                s.sni_blocked += 1;
                            },
                        );
                    }
                    drop(g);
                    return self.record_decision(
                        endpoint_id,
                        EgressAction::Allow,
                        "l4-allowed",
                        Some(host),
                        Some(dst_ip),
                        dst_port,
                        "http",
                        0,
                        now,
                        |s| s.allowed += 1,
                    );
                }
                _ if g.policy.block_raw_ip_connections => {
                    drop(g);
                    return self.record_decision(
                        endpoint_id,
                        EgressAction::Deny,
                        "raw-ip-blocked",
                        None,
                        Some(dst_ip),
                        dst_port,
                        "http",
                        0,
                        now,
                        |s| {
                            s.denied += 1;
                            s.raw_ip_blocked += 1;
                        },
                    );
                }
                _ => {}
            }
        }

        if let Some(ref host) = sni {
            match g.matcher.evaluate(host) {
                DomainListResult::Whitelisted => {
                    let h = host.clone();
                    drop(g);
                    return self.record_decision(
                        endpoint_id,
                        EgressAction::Allow,
                        "whitelist-sni",
                        Some(h),
                        Some(dst_ip),
                        dst_port,
                        "tls-sni",
                        0,
                        now,
                        |s| s.allowed += 1,
                    );
                }
                DomainListResult::Blacklisted => {
                    let h = host.clone();
                    drop(g);
                    return self.record_decision(
                        endpoint_id,
                        EgressAction::Deny,
                        "blacklist-sni",
                        Some(h),
                        Some(dst_ip),
                        dst_port,
                        "tls-sni",
                        0,
                        now,
                        |s| {
                            s.denied += 1;
                            s.sni_blocked += 1;
                        },
                    );
                }
                DomainListResult::Neutral => {}
            }

            if g.policy.block_doh && is_known_doh_domain(host) {
                let h = host.clone();
                drop(g);
                return self.record_decision(
                    endpoint_id,
                    EgressAction::Deny,
                    "doh-sni-blocked",
                    Some(h),
                    Some(dst_ip),
                    dst_port,
                    "tls-sni",
                    0,
                    now,
                    |s| {
                        s.denied += 1;
                        s.doh_blocked += 1;
                        s.sni_blocked += 1;
                    },
                );
            }
        } else if g.policy.block_raw_ip_connections && is_tcp && dst_port == 443 {
            // Connexion HTTPS sans SNI (IP brute) bloquée si l'option est active
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "raw-ip-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto,
                0,
                now,
                |s| {
                    s.denied += 1;
                    s.raw_ip_blocked += 1;
                },
            );
        }

        drop(g);
        self.record_decision(
            endpoint_id,
            EgressAction::Allow,
            "l4-allowed",
            sni,
            Some(dst_ip),
            dst_port,
            if is_tcp { "tcp" } else { "udp" },
            0,
            now,
            |s| s.allowed += 1,
        )
    }

    /// Comptabilise un volume d'upload (`bytes`) pour `endpoint_id` et émet un événement `Alert`
    /// si le seuil `upload_alert_mb_per_hour` est franchi.
    pub fn record_upload(
        &self,
        endpoint_id: &str,
        bytes: u64,
        dst_ip: Option<IpAddr>,
        domain_or_sni: Option<&str>,
        now: u64,
    ) -> Option<EgressAuditEvent> {
        let threshold = self
            .compiled
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .policy
            .upload_alert_mb_per_hour;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let alert = st.tracker.record(endpoint_id, bytes, now, threshold)?;
        st.stats.alerts += 1;
        let ev = EgressAuditEvent {
            timestamp: now,
            endpoint_id: endpoint_id.to_string(),
            endpoint_name: None,
            action: EgressAction::Alert,
            reason: format!(
                "exfiltration-upload-threshold ({} Mo/h >= {} Mo/h)",
                alert.bytes_in_last_hour / (1024 * 1024),
                alert.threshold_mb_per_hour
            ),
            domain_or_sni: domain_or_sni.map(String::from),
            dst_ip,
            dst_port: 443,
            protocol: "exfiltration".into(),
            bytes: alert.bytes_in_last_hour,
        };
        push_event(&mut st.events, ev.clone());
        drop(st);
        self.emit_audit(&ev);
        Some(ev)
    }

    /// Inspecte un paquet IPv4/IPv6 sortant en temps réel dans le dataplane TUN/NAT (sans MITM TLS).
    ///
    /// - Applique les règles L4 (DNS direct, DoT, DoH IP, protocoles risqués, ports autorisés).
    /// - Si le paquet est un TLS ClientHello TCP, extrait le SNI passivement et évalue whitelist /
    ///   blacklist / DoH / IP brute.
    /// - Si autorisé, comptabilise le volume d'upload par `endpoint_id` (alerte exfiltration).
    /// - Les paquets `Deny` et alertes `Alert` sont enregistrés en mémoire et transmis au sink
    ///   asynchrone `egress-audit.jsonl` (sans jamais bloquer le dataplane).
    pub fn evaluate_ip_packet(
        &self,
        endpoint_id: &str,
        pkt: &[u8],
        gateway_dns_ips: &[IpAddr],
        now: u64,
    ) -> EgressDecision {
        if !self.is_enabled() {
            return EgressDecision {
                action: EgressAction::Allow,
                reason: "filtrage-desactive".into(),
                domain_or_sni: None,
            };
        }
        let Some((dst_ip, proto, l4)) = parse_ip_l4(pkt) else {
            return EgressDecision {
                action: EgressAction::Allow,
                reason: "paquet-non-ip".into(),
                domain_or_sni: None,
            };
        };

        let is_tcp = match proto {
            6 => true,
            17 => false,
            _ => {
                // ICMP ou autre protocole IP : autorisé + comptabilisé en upload
                {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.stats.allowed += 1;
                }
                let _ = self.record_upload(endpoint_id, pkt.len() as u64, Some(dst_ip), None, now);
                return EgressDecision {
                    action: EgressAction::Allow,
                    reason: "l3-allowed".into(),
                    domain_or_sni: None,
                };
            }
        };

        if l4.len() < 4 {
            return EgressDecision {
                action: EgressAction::Allow,
                reason: "l4-tronque".into(),
                domain_or_sni: None,
            };
        }
        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        let tcp_payload: Option<&[u8]> = if is_tcp && l4.len() >= 20 {
            let data_offset = usize::from(l4[12] >> 4) * 4;
            if data_offset >= 20 && l4.len() > data_offset {
                Some(&l4[data_offset..])
            } else {
                None
            }
        } else {
            None
        };
        let is_client_hello =
            tcp_payload.is_some_and(|p| p.len() >= 6 && p[0] == 0x16 && p[5] == 0x01);
        let is_http_req = !is_client_hello && tcp_payload.is_some_and(is_http_request);

        let proto_name = if is_tcp { "tcp" } else { "udp" };
        let pkt_bytes = pkt.len() as u64;
        let g = self.compiled.read().unwrap_or_else(|e| e.into_inner());
        if !g.policy.enabled {
            return EgressDecision {
                action: EgressAction::Allow,
                reason: "filtrage-desactive".into(),
                domain_or_sni: None,
            };
        }

        // 1. Anti-contournement DNS direct (53/udp,tcp hors passerelle)
        if g.policy.block_direct_dns && dst_port == 53 && !gateway_dns_ips.contains(&dst_ip) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "direct-dns-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto_name,
                pkt_bytes,
                now,
                |s| {
                    s.denied += 1;
                    s.direct_dns_blocked += 1;
                },
            );
        }

        // 2. Anti-contournement DNS-over-TLS (853/tcp,udp)
        if g.policy.block_dot && dst_port == 853 {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "dot-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto_name,
                pkt_bytes,
                now,
                |s| {
                    s.denied += 1;
                    s.dot_blocked += 1;
                },
            );
        }

        // 3. Anti-contournement DoH par IP directe
        if g.policy.block_doh && dst_port == 443 && is_known_doh_ip(dst_ip) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "doh-ip-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto_name,
                pkt_bytes,
                now,
                |s| {
                    s.denied += 1;
                    s.doh_blocked += 1;
                },
            );
        }

        // 4. Protocoles sortants à risque
        if g.policy.block_risky_protocols && RISKY_PORTS.contains(&dst_port) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "risky-protocol-blocked",
                None,
                Some(dst_ip),
                dst_port,
                proto_name,
                pkt_bytes,
                now,
                |s| {
                    s.denied += 1;
                    s.port_blocked += 1;
                },
            );
        }

        // 5. Filtrage des ports autorisés
        let allowed_ports = if is_tcp {
            &g.policy.allowed_tcp_ports
        } else {
            &g.policy.allowed_udp_ports
        };
        if dst_port != 53 && !allowed_ports.is_empty() && !allowed_ports.contains(&dst_port) {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "port-not-allowed",
                None,
                Some(dst_ip),
                dst_port,
                proto_name,
                pkt_bytes,
                now,
                |s| {
                    s.denied += 1;
                    s.port_blocked += 1;
                },
            );
        }

        // 6. Inspection passive L7 uniquement sur le 1er segment portant un TLS ClientHello ou une requête HTTP claire
        //    (ne bloque jamais les paquets TCP SYN/ACK/FIN sans payload L7 ni les segments de données suivants).
        if is_http_req && (g.policy.sni_inspection || g.policy.block_raw_ip_connections) {
            match tcp_payload.and_then(parse_http_host) {
                Some(host) if host.parse::<IpAddr>().is_err() => {
                    match g.matcher.evaluate(&host) {
                        DomainListResult::Whitelisted => {
                            drop(g);
                            {
                                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                                st.stats.allowed += 1;
                            }
                            let _ = self.record_upload(
                                endpoint_id,
                                pkt_bytes,
                                Some(dst_ip),
                                Some(&host),
                                now,
                            );
                            return EgressDecision {
                                action: EgressAction::Allow,
                                reason: "whitelist-http".into(),
                                domain_or_sni: Some(host),
                            };
                        }
                        DomainListResult::Blacklisted => {
                            drop(g);
                            return self.record_decision(
                                endpoint_id,
                                EgressAction::Deny,
                                "blacklist-http",
                                Some(host),
                                Some(dst_ip),
                                dst_port,
                                "http",
                                pkt_bytes,
                                now,
                                |s| {
                                    s.denied += 1;
                                    s.sni_blocked += 1;
                                },
                            );
                        }
                        DomainListResult::Neutral => {}
                    }
                    if g.policy.block_doh && is_known_doh_domain(&host) {
                        drop(g);
                        return self.record_decision(
                            endpoint_id,
                            EgressAction::Deny,
                            "doh-http-blocked",
                            Some(host),
                            Some(dst_ip),
                            dst_port,
                            "http",
                            pkt_bytes,
                            now,
                            |s| {
                                s.denied += 1;
                                s.doh_blocked += 1;
                                s.sni_blocked += 1;
                            },
                        );
                    }
                    drop(g);
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.stats.allowed += 1;
                    }
                    let _ =
                        self.record_upload(endpoint_id, pkt_bytes, Some(dst_ip), Some(&host), now);
                    return EgressDecision {
                        action: EgressAction::Allow,
                        reason: "l4-allowed".into(),
                        domain_or_sni: Some(host),
                    };
                }
                _ if g.policy.block_raw_ip_connections => {
                    drop(g);
                    return self.record_decision(
                        endpoint_id,
                        EgressAction::Deny,
                        "raw-ip-blocked",
                        None,
                        Some(dst_ip),
                        dst_port,
                        "http",
                        pkt_bytes,
                        now,
                        |s| {
                            s.denied += 1;
                            s.raw_ip_blocked += 1;
                        },
                    );
                }
                _ => {}
            }
        }

        let sni = if g.policy.sni_inspection && is_client_hello {
            tcp_payload.and_then(parse_tls_client_hello_sni)
        } else {
            None
        };

        if let Some(ref host) = sni {
            match g.matcher.evaluate(host) {
                DomainListResult::Whitelisted => {
                    let h = host.clone();
                    drop(g);
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.stats.allowed += 1;
                    }
                    let _ = self.record_upload(endpoint_id, pkt_bytes, Some(dst_ip), Some(&h), now);
                    return EgressDecision {
                        action: EgressAction::Allow,
                        reason: "whitelist-sni".into(),
                        domain_or_sni: Some(h),
                    };
                }
                DomainListResult::Blacklisted => {
                    let h = host.clone();
                    drop(g);
                    return self.record_decision(
                        endpoint_id,
                        EgressAction::Deny,
                        "blacklist-sni",
                        Some(h),
                        Some(dst_ip),
                        dst_port,
                        "tls-sni",
                        pkt_bytes,
                        now,
                        |s| {
                            s.denied += 1;
                            s.sni_blocked += 1;
                        },
                    );
                }
                DomainListResult::Neutral => {}
            }

            if g.policy.block_doh && is_known_doh_domain(host) {
                let h = host.clone();
                drop(g);
                return self.record_decision(
                    endpoint_id,
                    EgressAction::Deny,
                    "doh-sni-blocked",
                    Some(h),
                    Some(dst_ip),
                    dst_port,
                    "tls-sni",
                    pkt_bytes,
                    now,
                    |s| {
                        s.denied += 1;
                        s.doh_blocked += 1;
                        s.sni_blocked += 1;
                    },
                );
            }
        } else if is_client_hello && g.policy.block_raw_ip_connections && dst_port == 443 {
            drop(g);
            return self.record_decision(
                endpoint_id,
                EgressAction::Deny,
                "raw-ip-blocked",
                None,
                Some(dst_ip),
                dst_port,
                "tls-sni",
                pkt_bytes,
                now,
                |s| {
                    s.denied += 1;
                    s.raw_ip_blocked += 1;
                },
            );
        }

        drop(g);
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.stats.allowed += 1;
        }
        let _ = self.record_upload(endpoint_id, pkt_bytes, Some(dst_ip), sni.as_deref(), now);
        EgressDecision {
            action: EgressAction::Allow,
            reason: "l4-allowed".into(),
            domain_or_sni: sni,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_decision<F: FnOnce(&mut EgressStats)>(
        &self,
        endpoint_id: &str,
        action: EgressAction,
        reason: &str,
        domain_or_sni: Option<String>,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        protocol: &str,
        bytes: u64,
        now: u64,
        update_stats: F,
    ) -> EgressDecision {
        let ev = EgressAuditEvent {
            timestamp: now,
            endpoint_id: endpoint_id.to_string(),
            endpoint_name: None,
            action,
            reason: reason.to_string(),
            domain_or_sni: domain_or_sni.clone(),
            dst_ip,
            dst_port,
            protocol: protocol.to_string(),
            bytes,
        };
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            update_stats(&mut st.stats);
            push_event(&mut st.events, ev.clone());
        }
        self.emit_audit(&ev);
        EgressDecision {
            action,
            reason: reason.to_string(),
            domain_or_sni,
        }
    }
}

/// Vrai si la charge TCP débute par une méthode de requête HTTP/1.x connue.
pub fn is_http_request(payload: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|m| payload.starts_with(m))
}

/// Extrait et normalise l'en-tête `Host:` d'une requête HTTP claire (sans allocation excessive).
///
/// Retourne le nom d'hôte en minuscules (sans `:port` ni crochets IPv6), ou `None` si le payload
/// n'est pas une requête HTTP, ne porte pas d'en-tête `Host:` valide, ou si la valeur est vide.
pub fn parse_http_host(payload: &[u8]) -> Option<String> {
    if !is_http_request(payload) {
        return None;
    }
    let window = &payload[..payload.len().min(8192)];
    let mut lines = window.split(|&b| b == b'\n');
    // Sauter la Request-Line (`GET /path HTTP/1.1\r`)
    let _ = lines.next()?;
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break; // Fin du bloc d'en-têtes HTTP (`\r\n\r\n`)
        }
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let val = std::str::from_utf8(&line[5..]).ok()?.trim();
            if val.is_empty() {
                return None;
            }
            let host_part = if let Some(rest) = val.strip_prefix('[') {
                let (v6, after) = rest.split_once(']')?;
                if !after.is_empty() && !after.starts_with(':') {
                    return None;
                }
                v6
            } else if let Some((h, port_s)) = val.rsplit_once(':') {
                if !h.contains(':')
                    && !port_s.is_empty()
                    && port_s.bytes().all(|b| b.is_ascii_digit())
                {
                    h
                } else {
                    val
                }
            } else {
                val
            };
            if let Ok(ip) = host_part.parse::<IpAddr>() {
                return Some(ip.to_string());
            }
            return normalize_host(host_part);
        }
    }
    None
}

/// Extrait `(dst_ip, protocol, l4_slice)` depuis un paquet IPv4 ou IPv6 brut (zéro `unsafe`).
fn parse_ip_l4(pkt: &[u8]) -> Option<(IpAddr, u8, &[u8])> {
    let version = pkt.first()? >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some((dst, pkt[9], &pkt[ihl..]))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let dst_bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));
            Some((dst, pkt[6], &pkt[40..]))
        }
        _ => None,
    }
}

fn push_event(events: &mut VecDeque<EgressAuditEvent>, ev: EgressAuditEvent) {
    if events.len() >= MAX_AUDIT_EVENTS {
        events.pop_front();
    }
    events.push_back(ev);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sni::build_test_client_hello;

    #[test]
    fn filtrage_complet_sans_mitm() {
        let mut pol = EgressFilterPolicy::health_preset();
        pol.block_raw_ip_connections = true;
        pol.upload_alert_mb_per_hour = 50;
        let engine = EgressFilterEngine::new(pol);
        let gw_dns: Vec<IpAddr> = vec!["10.73.0.1".parse().unwrap()];
        let now = 1_700_000_000;

        // 1. DNS : whitelist santé autorisée, WeTransfer & DoH bloqués
        assert_eq!(
            engine
                .evaluate_dns("ep-1", "pro.esante.gouv.fr", now)
                .action,
            EgressAction::Allow
        );
        assert_eq!(
            engine
                .evaluate_dns("ep-1", "upload.wetransfer.com", now)
                .action,
            EgressAction::Deny
        );
        assert_eq!(
            engine.evaluate_dns("ep-1", "dns.google", now).action,
            EgressAction::Deny
        );

        // 2. Anti-contournement DoT (853), DNS direct (53 hors passerelle), DoH IP (1.1.1.1:443)
        assert_eq!(
            engine
                .evaluate_l4_and_sni(
                    "ep-1",
                    "9.9.9.9".parse().unwrap(),
                    853,
                    true,
                    None,
                    &gw_dns,
                    now
                )
                .action,
            EgressAction::Deny
        );
        assert_eq!(
            engine
                .evaluate_l4_and_sni(
                    "ep-1",
                    "8.8.8.8".parse().unwrap(),
                    53,
                    false,
                    None,
                    &gw_dns,
                    now
                )
                .action,
            EgressAction::Deny
        );
        assert_eq!(
            engine
                .evaluate_l4_and_sni(
                    "ep-1",
                    "10.73.0.1".parse().unwrap(),
                    53,
                    false,
                    None,
                    &gw_dns,
                    now
                )
                .action,
            EgressAction::Allow
        );
        assert_eq!(
            engine
                .evaluate_l4_and_sni(
                    "ep-1",
                    "1.1.1.1".parse().unwrap(),
                    443,
                    true,
                    None,
                    &gw_dns,
                    now
                )
                .action,
            EgressAction::Deny
        );

        // 3. Protocoles risqués (SSH 22, FTP 21, SMB 445) bloqués
        for port in [21u16, 22, 445] {
            assert_eq!(
                engine
                    .evaluate_l4_and_sni(
                        "ep-1",
                        "198.51.100.10".parse().unwrap(),
                        port,
                        true,
                        None,
                        &gw_dns,
                        now
                    )
                    .action,
                EgressAction::Deny
            );
        }

        // 4. SNI passif TLS ClientHello : WeTransfer bloqué, MSSanté autorisé, IP brute sans SNI bloquée
        let hello_bad = build_test_client_hello("wetransfer.com");
        assert_eq!(
            engine
                .evaluate_l4_and_sni(
                    "ep-1",
                    "198.51.100.20".parse().unwrap(),
                    443,
                    true,
                    Some(&hello_bad),
                    &gw_dns,
                    now
                )
                .action,
            EgressAction::Deny
        );
        let hello_ok = build_test_client_hello("mail.mssante.fr");
        assert_eq!(
            engine
                .evaluate_l4_and_sni(
                    "ep-1",
                    "198.51.100.30".parse().unwrap(),
                    443,
                    true,
                    Some(&hello_ok),
                    &gw_dns,
                    now
                )
                .action,
            EgressAction::Allow
        );
        assert_eq!(
            engine
                .evaluate_l4_and_sni(
                    "ep-1",
                    "198.51.100.40".parse().unwrap(),
                    443,
                    true,
                    None,
                    &gw_dns,
                    now
                )
                .action,
            EgressAction::Deny
        );

        // 5. Détection exfiltration (seuil 50 Mo/h)
        let ev = engine
            .record_upload(
                "ep-1",
                60 * 1024 * 1024,
                Some("198.51.100.50".parse().unwrap()),
                Some("backup.example"),
                now,
            )
            .expect("alerte exfiltration attendue");
        assert_eq!(ev.action, EgressAction::Alert);

        let stats = engine.stats();
        assert!(stats.dns_blocked >= 2);
        assert!(stats.sni_blocked >= 1);
        assert!(stats.doh_blocked >= 2);
        assert!(stats.dot_blocked >= 1);
        assert!(stats.direct_dns_blocked >= 1);
        assert!(stats.port_blocked >= 3);
        assert!(stats.raw_ip_blocked >= 1);
        assert_eq!(stats.alerts, 1);
        assert!(!engine.recent_events(10).is_empty());
    }

    fn make_ipv4_tcp(dst: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 20 + 20 + payload.len()];
        pkt[0] = 0x45; // IPv4, IHL=20
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 73, 0, 10]);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[20 + 12] = 0x50; // TCP data offset = 20
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn make_ipv6_tcp(dst: Ipv6Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 20 + payload.len()];
        pkt[0] = 0x60; // IPv6
        pkt[6] = 6; // TCP
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&50001u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt[40 + 12] = 0x50;
        pkt[60..].copy_from_slice(payload);
        pkt
    }

    #[tokio::test]
    async fn evaluate_ip_packet_ipv4_ipv6_sni_et_sink_audit() {
        let mut pol = EgressFilterPolicy::health_preset();
        pol.block_raw_ip_connections = true;
        pol.upload_alert_mb_per_hour = 1;
        let engine = EgressFilterEngine::new(pol);
        let (tx, mut rx) = mpsc::channel(64);
        engine.set_audit_sink(Some(tx));
        let gw_dns: Vec<IpAddr> = vec!["10.73.0.1".parse().unwrap()];
        let now = 1_700_000_000;

        // 1. IPv4 TCP ClientHello vers WeTransfer -> bloqué + événement dans le sink
        let bad_pkt = make_ipv4_tcp(
            [198, 51, 100, 20],
            443,
            &build_test_client_hello("wetransfer.com"),
        );
        let d = engine.evaluate_ip_packet("ep-42", &bad_pkt, &gw_dns, now);
        assert_eq!(d.action, EgressAction::Deny);
        assert_eq!(d.reason, "blacklist-sni");

        // 2. IPv4 TCP ClientHello vers MSSanté -> autorisé
        let ok_pkt = make_ipv4_tcp(
            [198, 51, 100, 30],
            443,
            &build_test_client_hello("mail.mssante.fr"),
        );
        let d = engine.evaluate_ip_packet("ep-42", &ok_pkt, &gw_dns, now);
        assert_eq!(d.action, EgressAction::Allow);
        assert_eq!(d.reason, "whitelist-sni");

        // 3. IPv4 TCP SYN sans payload vers 443 -> autorisé (ne bloque pas le handshake TCP)
        let syn_pkt = make_ipv4_tcp([198, 51, 100, 30], 443, &[]);
        assert_eq!(
            engine
                .evaluate_ip_packet("ep-42", &syn_pkt, &gw_dns, now)
                .action,
            EgressAction::Allow
        );

        // 4. IPv6 TCP ClientHello vers Dropbox -> bloqué
        let v6_bad = make_ipv6_tcp(
            "2001:db8::20".parse().unwrap(),
            443,
            &build_test_client_hello("upload.dropbox.com"),
        );
        assert_eq!(
            engine
                .evaluate_ip_packet("ep-42", &v6_bad, &gw_dns, now)
                .action,
            EgressAction::Deny
        );

        // 5. IPv4 TCP SSH (port 22) -> bloqué
        let ssh_pkt = make_ipv4_tcp([198, 51, 100, 10], 22, b"SSH-2.0-OpenSSH");
        assert_eq!(
            engine
                .evaluate_ip_packet("ep-42", &ssh_pkt, &gw_dns, now)
                .action,
            EgressAction::Deny
        );

        // Vérifier que le sink asynchrone a reçu les 3 blocages (et aucun Allow)
        let mut received = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            received.push(ev);
        }
        assert_eq!(received.len(), 3);
        assert!(received.iter().all(|e| e.action == EgressAction::Deny));
    }

    #[test]
    fn rpz_rules_inline_bloque_et_autorise_dans_engine() {
        let pol = EgressFilterPolicy {
            enabled: true,
            rpz_rules_inline: vec![
                "*.malware-rpz.example CNAME .".into(),
                "safe.malware-rpz.example CNAME rpz-passthru.".into(),
            ],
            ..Default::default()
        };
        let engine = EgressFilterEngine::new(pol);
        let now = 1_700_000_000;
        assert_eq!(
            engine
                .evaluate_dns("ep-1", "c2.malware-rpz.example", now)
                .action,
            EgressAction::Deny
        );
        assert_eq!(
            engine
                .evaluate_dns("ep-1", "safe.malware-rpz.example", now)
                .action,
            EgressAction::Allow
        );
    }

    #[test]
    fn http_port_80_raw_ip_blacklist_et_whitelist_sans_bloquer_syn() {
        let mut pol = EgressFilterPolicy::health_preset();
        pol.block_raw_ip_connections = true;
        pol.blacklist_domains.push("evil.example".into());
        let engine = EgressFilterEngine::new(pol);
        let gw_dns: Vec<IpAddr> = vec!["10.73.0.1".parse().unwrap()];
        let now = 1_700_000_000;

        // 1. Paquet TCP SYN initial sans payload sur :80 -> autorisé
        let syn_80 = make_ipv4_tcp([1, 1, 1, 1], 80, &[]);
        let d_syn = engine.evaluate_ip_packet("ep-http", &syn_80, &gw_dns, now);
        assert_eq!(d_syn.action, EgressAction::Allow);
        assert_eq!(d_syn.reason, "l4-allowed");

        // 2. curl http://1.1.1.1/ -> bloqué en raw-ip-blocked
        let raw_ip_http = make_ipv4_tcp(
            [1, 1, 1, 1],
            80,
            b"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: curl/8.5\r\n\r\n",
        );
        let d_raw = engine.evaluate_ip_packet("ep-http", &raw_ip_http, &gw_dns, now);
        assert_eq!(d_raw.action, EgressAction::Deny);
        assert_eq!(d_raw.reason, "raw-ip-blocked");

        // 2b. HTTP/1.0 sans en-tête Host ou IPv6 littérale -> bloqué en raw-ip-blocked
        let no_host = make_ipv4_tcp([1, 1, 1, 1], 80, b"GET / HTTP/1.0\r\n\r\n");
        assert_eq!(
            engine
                .evaluate_ip_packet("ep-http", &no_host, &gw_dns, now)
                .reason,
            "raw-ip-blocked"
        );
        let v6_raw = make_ipv6_tcp(
            "2606:4700:4700::1111".parse().unwrap(),
            80,
            b"GET / HTTP/1.1\r\nHost: [2606:4700:4700::1111]:80\r\n\r\n",
        );
        assert_eq!(
            engine
                .evaluate_ip_packet("ep-http", &v6_raw, &gw_dns, now)
                .reason,
            "raw-ip-blocked"
        );

        // 3. curl http://evil.example/ -> bloqué en blacklist
        let evil_http = make_ipv4_tcp(
            [198, 51, 100, 77],
            80,
            b"GET /payload HTTP/1.1\r\nHost: Evil.Example:80\r\n\r\n",
        );
        let d_evil = engine.evaluate_ip_packet("ep-http", &evil_http, &gw_dns, now);
        assert_eq!(d_evil.action, EgressAction::Deny);
        assert_eq!(d_evil.reason, "blacklist-http");

        // 4. curl http://esante.gouv.fr/ -> autorisé (whitelist santé)
        let ok_http = make_ipv4_tcp(
            [198, 51, 100, 88],
            80,
            b"GET / HTTP/1.1\r\nHost: api.esante.gouv.fr\r\n\r\n",
        );
        let d_ok = engine.evaluate_ip_packet("ep-http", &ok_http, &gw_dns, now);
        assert_eq!(d_ok.action, EgressAction::Allow);
        assert_eq!(d_ok.reason, "whitelist-http");
        assert_eq!(d_ok.domain_or_sni.as_deref(), Some("api.esante.gouv.fr"));
    }
}
