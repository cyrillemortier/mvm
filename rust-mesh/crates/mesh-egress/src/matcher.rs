//! Matching rapide de domaines et listes noires/blanches compatibles AdGuard, `/etc/hosts` et wildcards.

use std::collections::HashSet;

/// Résultat de l'évaluation d'un domaine contre les listes blanche et noire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainListResult {
    /// Explicitement autorisé par la liste blanche (toujours prioritaire sur la liste noire).
    Whitelisted,
    /// Bloqué par la liste noire.
    Blacklisted,
    /// Aucune correspondance dans les listes.
    Neutral,
}

/// Règle normalisée extraite d'une ligne de liste AdGuard / `/etc/hosts` / wildcard.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ParsedRule {
    AllowExact(String),
    AllowSuffix(String),
    BlockExact(String),
    BlockSuffix(String),
}

/// Normalise un nom de domaine (minuscules, sans point final, sans espaces).
pub fn normalize_host(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    if s.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return None;
    }
    Some(s)
}

/// Parse une ligne de liste compatible AdGuard (`||domaine^`, `@@||domaine^`), `/etc/hosts`
/// (`0.0.0.0 domaine`, `127.0.0.1 domaine`), wildcard (`*.domaine.fr`) ou domaine simple.
fn parse_rule_line(line: &str, default_allow: bool) -> Option<ParsedRule> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
        return None;
    }

    // Format AdGuard exception : `@@||domain.tld^`
    if let Some(rest) = trimmed.strip_prefix("@@||") {
        let dom = rest.split(['^', '$', '/']).next().unwrap_or("");
        let dom = normalize_host(dom)?;
        return Some(ParsedRule::AllowSuffix(dom));
    }

    // Format AdGuard blocage : `||domain.tld^`
    if let Some(rest) = trimmed.strip_prefix("||") {
        let dom = rest.split(['^', '$', '/']).next().unwrap_or("");
        let dom = normalize_host(dom)?;
        return Some(if default_allow {
            ParsedRule::AllowSuffix(dom)
        } else {
            ParsedRule::BlockSuffix(dom)
        });
    }

    // Retirer commentaire en fin de ligne (`0.0.0.0 evil.com # malware`)
    let no_comment = trimmed.split('#').next().unwrap_or("").trim();
    let parts: Vec<&str> = no_comment.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }

    // Format `/etc/hosts` : `0.0.0.0 domain.tld` ou `127.0.0.1 domain.tld` ou `:: domain.tld`
    let candidate = if parts.len() >= 2 && matches!(parts[0], "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        parts[1]
    } else {
        parts[0]
    };

    // Wildcard `*.domain.tld` ou `.domain.tld` → correspond au domaine et à tous ses sous-domaines
    if let Some(suffix) = candidate.strip_prefix("*.").or_else(|| candidate.strip_prefix('.')) {
        let dom = normalize_host(suffix)?;
        return Some(if default_allow {
            ParsedRule::AllowSuffix(dom)
        } else {
            ParsedRule::BlockSuffix(dom)
        });
    }

    let dom = normalize_host(candidate)?;
    // Un domaine simple dans une liste noire ou blanche couvre le domaine exact ET ses sous-domaines
    // s'il s'agit d'une liste AdGuard/hosts classique ; on conserve exact + suffixe cohérent :
    // pour un domaine exact (ex. `drive.google.com`), on bloque `drive.google.com` et ses sous-domaines
    // sans toucher à `google.com`.
    Some(if default_allow {
        ParsedRule::AllowExact(dom)
    } else {
        ParsedRule::BlockExact(dom)
    })
}

/// Moteur de matching de domaines O(nombre de labels) sans regex.
#[derive(Clone, Debug, Default)]
pub struct DomainMatcher {
    allow_exact: HashSet<String>,
    allow_suffix: HashSet<String>,
    block_exact: HashSet<String>,
    block_suffix: HashSet<String>,
}

impl DomainMatcher {
    /// Construit un matcher à partir des listes blanche et noire de `EgressFilterPolicy`.
    pub fn from_lists<S: AsRef<str>>(whitelist: &[S], blacklist: &[S]) -> Self {
        let mut m = Self::default();
        for line in whitelist {
            m.add_whitelist_line(line.as_ref());
        }
        for line in blacklist {
            m.add_blacklist_line(line.as_ref());
        }
        m
    }

    /// Ajoute une entrée de liste blanche (ou une ligne AdGuard `@@||...^`).
    pub fn add_whitelist_line(&mut self, line: &str) {
        if let Some(rule) = parse_rule_line(line, true) {
            self.insert_rule(rule);
        }
    }

    /// Ajoute une entrée de liste noire (ou un bloc entier multiligne AdGuard/hosts).
    pub fn add_blacklist_line(&mut self, line: &str) {
        for sub in line.lines() {
            if let Some(rule) = parse_rule_line(sub, false) {
                self.insert_rule(rule);
            }
        }
    }

    fn insert_rule(&mut self, rule: ParsedRule) {
        match rule {
            ParsedRule::AllowExact(d) => {
                self.allow_exact.insert(d);
            }
            ParsedRule::AllowSuffix(d) => {
                self.allow_suffix.insert(d);
            }
            ParsedRule::BlockExact(d) => {
                self.block_exact.insert(d);
            }
            ParsedRule::BlockSuffix(d) => {
                self.block_suffix.insert(d);
            }
        }
    }

    /// Évalue un nom de domaine : `Whitelisted` est toujours prioritaire sur `Blacklisted`.
    pub fn evaluate(&self, domain: &str) -> DomainListResult {
        let Some(host) = normalize_host(domain) else {
            return DomainListResult::Neutral;
        };

        if matches_set(&host, &self.allow_exact, &self.allow_suffix) {
            return DomainListResult::Whitelisted;
        }
        if matches_set(&host, &self.block_exact, &self.block_suffix) {
            return DomainListResult::Blacklisted;
        }
        DomainListResult::Neutral
    }

    pub fn is_empty(&self) -> bool {
        self.allow_exact.is_empty()
            && self.allow_suffix.is_empty()
            && self.block_exact.is_empty()
            && self.block_suffix.is_empty()
    }

    /// Parse une zone RPZ (Response Policy Zone — BIND / Unbound) et insère les règles.
    ///
    /// Gère `CNAME .` (NXDOMAIN), `CNAME *.` (NODATA), `CNAME rpz-drop.` (DROP),
    /// `CNAME rpz-passthru.` (liste blanche), les wildcards `*.domaine`, tout en ignorant
    /// les commentaires `;`, directives `$ORIGIN`/`$TTL`, et enregistrements `SOA`/`NS`.
    pub fn parse_rpz_rules(&mut self, rpz_text: &str) -> usize {
        let mut count = 0usize;
        let mut in_parens = false;

        for raw_line in rpz_text.lines() {
            let line = raw_line.split(';').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if in_parens {
                if line.contains(')') {
                    in_parens = false;
                }
                continue;
            }
            if line.contains('(') && !line.contains(')') {
                in_parens = true;
                continue;
            }
            if line.starts_with('$') {
                continue;
            }

            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.len() < 3 {
                continue;
            }
            let Some(cname_idx) = tokens.iter().position(|t| t.eq_ignore_ascii_case("CNAME")) else {
                continue;
            };
            if cname_idx == 0 || cname_idx + 1 >= tokens.len() {
                continue;
            }
            if !tokens[1..cname_idx]
                .iter()
                .all(|t| is_rpz_ttl_or_class(t))
            {
                continue;
            }

            let owner = tokens[0];
            if owner == "@" || owner == "." {
                continue;
            }
            let target = tokens[cname_idx + 1].to_ascii_lowercase();
            let is_allow = match target.as_str() {
                "." | "*." | "rpz-drop." | "rpz-drop" => false,
                "rpz-passthru." | "rpz-passthru" => true,
                _ => continue,
            };

            let rule = if let Some(suffix) = owner.strip_prefix("*.") {
                let Some(dom) = normalize_host(suffix) else {
                    continue;
                };
                if is_allow {
                    ParsedRule::AllowSuffix(dom)
                } else {
                    ParsedRule::BlockSuffix(dom)
                }
            } else {
                let Some(dom) = normalize_host(owner) else {
                    continue;
                };
                if is_allow {
                    ParsedRule::AllowExact(dom)
                } else {
                    ParsedRule::BlockExact(dom)
                }
            };

            self.insert_rule(rule);
            count += 1;
        }

        count
    }
}

fn is_rpz_ttl_or_class(tok: &str) -> bool {
    if tok.eq_ignore_ascii_case("IN")
        || tok.eq_ignore_ascii_case("CH")
        || tok.eq_ignore_ascii_case("HS")
    {
        return true;
    }
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let last = bytes[bytes.len() - 1];
    let digits = if matches!(last.to_ascii_lowercase(), b's' | b'm' | b'h' | b'd' | b'w') {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    };
    !digits.is_empty() && digits.iter().all(|b| b.is_ascii_digit())
}

fn matches_set(host: &str, exact: &HashSet<String>, suffix: &HashSet<String>) -> bool {
    if exact.contains(host) || suffix.contains(host) {
        return true;
    }
    let mut rest = host;
    while let Some((_, parent)) = rest.split_once('.') {
        if suffix.contains(parent) {
            return true;
        }
        rest = parent;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_wildcards_adguard_hosts_et_priorite_whitelist() {
        let matcher = DomainMatcher::from_lists(
            &["*.esante.gouv.fr", "api.ameli.fr", "@@||safe.wetransfer.com^"],
            &[
                "# commentaire",
                "! commentaire adguard",
                "||wetransfer.com^",
                "0.0.0.0 dropbox.com",
                "127.0.0.1 evil-phishing.example # phishing",
                "*.mega.nz",
                "drive.google.com",
            ],
        );

        // Liste blanche prioritaire
        assert_eq!(matcher.evaluate("pro.esante.gouv.fr"), DomainListResult::Whitelisted);
        assert_eq!(matcher.evaluate("esante.gouv.fr."), DomainListResult::Whitelisted);
        assert_eq!(matcher.evaluate("API.AMELI.FR"), DomainListResult::Whitelisted);
        assert_eq!(matcher.evaluate("sub.safe.wetransfer.com"), DomainListResult::Whitelisted);

        // Liste noire AdGuard / hosts / wildcard
        assert_eq!(matcher.evaluate("wetransfer.com"), DomainListResult::Blacklisted);
        assert_eq!(matcher.evaluate("upload.wetransfer.com"), DomainListResult::Blacklisted);
        assert_eq!(matcher.evaluate("dropbox.com"), DomainListResult::Blacklisted);
        assert_eq!(matcher.evaluate("evil-phishing.example"), DomainListResult::Blacklisted);
        assert_eq!(matcher.evaluate("eu.mega.nz"), DomainListResult::Blacklisted);
        assert_eq!(matcher.evaluate("drive.google.com"), DomainListResult::Blacklisted);

        // Pas de faux positif sur préfixe partiel ou domaine parent
        assert_eq!(matcher.evaluate("notwetransfer.com"), DomainListResult::Neutral);
        assert_eq!(matcher.evaluate("google.com"), DomainListResult::Neutral);
        assert_eq!(matcher.evaluate("www.service-public.fr"), DomainListResult::Neutral);
    }

    #[test]
    fn rpz_exact_wildcard_passthru_commentaires_et_soa() {
        let rpz = r#"
; Zone RPZ de test
$TTL 300
$ORIGIN rpz.homelab.local.
@ 3600 IN SOA ns1.rpz.homelab.local. hostmaster.homelab.local. (
    2026121501 ; serial
    3600       ; refresh
    900        ; retry
    604800     ; expire
    300 )      ; minimum
@       IN NS  ns1.rpz.homelab.local.
ns1     IN A   127.0.0.1

malicious.example       CNAME .           ; NXDOMAIN
*.malicious.example     CNAME .           ; wildcard sous-domaines
bad.example             300 IN CNAME *.   ; NODATA
drop.example            IN CNAME rpz-drop.
trusted.example         CNAME rpz-passthru.
safe.malicious.example  CNAME rpz-passthru. ; exception prioritaire
*.vip.bad.example       CNAME rpz-passthru.
"#;
        let mut matcher = DomainMatcher::default();
        let added = matcher.parse_rpz_rules(rpz);
        assert_eq!(added, 7);

        // Exact & wildcard bloqués
        assert_eq!(matcher.evaluate("malicious.example"), DomainListResult::Blacklisted);
        assert_eq!(matcher.evaluate("c2.malicious.example"), DomainListResult::Blacklisted);
        assert_eq!(matcher.evaluate("bad.example"), DomainListResult::Blacklisted);
        assert_eq!(matcher.evaluate("drop.example"), DomainListResult::Blacklisted);

        // Exceptions rpz-passthru prioritaires
        assert_eq!(matcher.evaluate("trusted.example"), DomainListResult::Whitelisted);
        assert_eq!(matcher.evaluate("safe.malicious.example"), DomainListResult::Whitelisted);
        assert_eq!(matcher.evaluate("app.vip.bad.example"), DomainListResult::Whitelisted);

        // Domaines non listés et métadonnées SOA/NS ignorées
        assert_eq!(matcher.evaluate("ns1.rpz.homelab.local"), DomainListResult::Neutral);
        assert_eq!(matcher.evaluate("benign.example"), DomainListResult::Neutral);
    }
}
