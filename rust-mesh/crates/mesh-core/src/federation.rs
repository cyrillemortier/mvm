//! Accord de fédération entre deux meshes (Contrats v32) : format, sans E/S ni cryptographie.
//!
//! Un accord lie deux meshes (`a` et `b`) pour une durée donnée et dit ce que chacun exporte vers l'autre. Il est signé
//! par l'autorité de CHAQUE côté (Ed25519, comme les certificats) sur son encodage CBOR canonique
//! ([`FederationAgreement::encode`] : champs dans l'ordre de la structure, `signed_by_*` absent quand il est vide).
//! La signature et les vérifications (chevauchement, expiration) sont dans `mesh_crypto::federation`.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::{Key32, MeshId, Result, Sig64, to_cbor};

/// Nombre maximal d'accords conservés par autorité (actifs, expirés et révoqués).
pub const MAX_AGREEMENTS: usize = 64;
/// Bornes d'un accord : durée maximale (400 jours) et tailles des listes d'exports.
pub const MAX_AGREEMENT_SECS: u64 = 400 * 86_400;
pub const MAX_EXPORT_ITEMS: usize = 64;

/// Identité d'un mesh dans un accord.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshRef {
    pub mesh_id: MeshId,
    pub name: String,
    /// Clé de l'autorité : c'est elle qui signe l'accord pour ce côté.
    pub authority_key: Key32,
    pub ipv4_range: Ipv4Net,
    pub ula_prefix: Ipv6Net,
    /// Points d'entrée UDP (`hôte:port`) de ce mesh pour l'autre côté (Contrats v33) : sert à la découverte des nœuds
    /// exportés. Signés avec l'accord ; absents de l'encodage quand ils sont vides (accords v32 inchangés).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seeds: Vec<String>,
    /// URL du relais WSS de ce mesh pour l'autre côté (`wss://hôte/relay`, Contrats v35 E) : signée avec l'accord, donc un pair
    /// ne peut pas être redirigé par un Hello. Absente de l'encodage quand elle est vide (accords v32 à v34 inchangés : pas de relais).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relay_url: String,
}

impl MeshRef {
    /// Même mesh (identité, plages) sans tenir compte des points d'entrée, qui peuvent changer sans changer le mesh.
    pub fn same_mesh(&self, o: &MeshRef) -> bool {
        self.mesh_id == o.mesh_id
            && self.name == o.name
            && self.authority_key == o.authority_key
            && self.ipv4_range == o.ipv4_range
            && self.ula_prefix == o.ula_prefix
    }
}

/// Nombre maximal de points d'entrée par mesh dans un accord, et longueur maximale de chacun.
pub const MAX_SEEDS: usize = 8;
pub const MAX_SEED_LEN: usize = 128;

/// URL de relais plausible : `wss://` obligatoire (seule dérogation `ws://` sur boucle locale pour les tests/dev),
/// au plus 256 caractères, sans espace ni caractère de contrôle.
pub fn valid_relay_url(u: &str) -> bool {
    if u.len() <= 6 || u.len() > 256 || !u.chars().all(|c| c.is_ascii_graphic()) {
        return false;
    }
    if let Some(rest) = u.strip_prefix("wss://") {
        let host = rest.split(['/', '?']).next().unwrap_or("");
        return !host.is_empty();
    }
    if let Some(rest) = u.strip_prefix("ws://") {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        let host = if let Some(h) = authority.strip_prefix('[') {
            h.split(']').next().unwrap_or("")
        } else {
            authority.rsplit_once(':').map_or(authority, |(h, _)| h)
        };
        return host == "localhost" || host == "127.0.0.1" || host == "::1";
    }
    false
}

/// Point d'entrée plausible : `hôte:port` sans espace ni caractère de contrôle.
pub fn valid_seed(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else { return false };
    s.len() <= MAX_SEED_LEN
        && !host.is_empty()
        && port.parse::<u16>().is_ok_and(|p| p != 0)
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

/// Ce qu'un côté met à disposition de l'autre. Vide = rien.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Exports {
    /// Rôles dont les nœuds sont joignables par l'autre côté.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Noms de nœuds joignables.
    #[serde(default)]
    pub nodes: Vec<String>,
    /// Sous-réseaux annoncés (routes derrière un nœud du mesh).
    #[serde(default)]
    pub subnets: Vec<IpNet>,
    /// Les sorties Internet du mesh sont utilisables par l'autre côté.
    #[serde(default)]
    pub exits: bool,
}

impl Exports {
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty() && self.nodes.is_empty() && self.subnets.is_empty() && !self.exits
    }

    /// Le nœud (nom et rôles de son certificat) est-il exporté par ses rôles ou par son nom ? (insensible à la casse ;
    /// aucun joker : une liste vide n'exporte rien). Les sorties (`exits`) sont traitées à part.
    pub fn covers_node(&self, name: &str, roles: &[String]) -> bool {
        self.nodes.iter().any(|n| n.trim().eq_ignore_ascii_case(name))
            || self.roles.iter().any(|r| roles.iter().any(|x| x.eq_ignore_ascii_case(r.trim())))
    }

    /// Le sous-réseau IPv4 `net` est-il contenu dans un des sous-réseaux exportés ?
    pub fn covers_subnet(&self, net: &Ipv4Net) -> bool {
        self.subnets.iter().any(|s| matches!(s, IpNet::V4(v) if v.contains(net)))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationAgreement {
    /// Numéro choisi par l'offrant ; distingue deux accords successifs entre les mêmes meshes.
    pub serial: u64,
    /// Le mesh qui a fait l'offre.
    pub a: MeshRef,
    /// Le mesh qui l'a acceptée.
    pub b: MeshRef,
    /// Ce que `a` exporte vers `b`.
    pub exports_a: Exports,
    /// Ce que `b` exporte vers `a`.
    pub exports_b: Exports,
    pub not_before: u64,
    pub not_after: u64,
    /// Identité (Keycloak, étape F6) qui a approuvé côté `a` ; absente sans Keycloak.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by_a: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by_b: Option<String>,
}

impl FederationAgreement {
    /// Octets signés : encodage CBOR canonique.
    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }
    /// L'accord lie-t-il ce mesh ?
    pub fn involves(&self, id: &MeshId) -> bool {
        &self.a.mesh_id == id || &self.b.mesh_id == id
    }
    /// L'autre côté, vu depuis `me`.
    pub fn peer_of(&self, me: &MeshId) -> Option<&MeshRef> {
        if &self.a.mesh_id == me {
            Some(&self.b)
        } else if &self.b.mesh_id == me {
            Some(&self.a)
        } else {
            None
        }
    }
}

/// Accord et signatures des deux autorités ; un côté peut manquer pendant la négociation seulement.
/// v2 (strict) : les signatures portent directement sur les octets CBOR bruts de `body` (jamais ré-encodés).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedAgreement {
    pub agreement: FederationAgreement,
    /// Octets CBOR canoniques effectivement signés par `sig_a` et `sig_b` (obligatoire en v2).
    #[serde(default)]
    pub body: crate::ByteBuf,
    #[serde(default)]
    pub sig_a: Option<Sig64>,
    #[serde(default)]
    pub sig_b: Option<Sig64>,
}

impl SignedAgreement {
    /// Construit un accord signé en figeant ses octets CBOR dans `body`.
    pub fn from_parts(agreement: FederationAgreement, sig_a: Option<Sig64>, sig_b: Option<Sig64>) -> Result<Self> {
        let body = crate::ByteBuf(agreement.encode()?);
        Ok(Self { agreement, body, sig_a, sig_b })
    }
}

/// Révocation d'un accord : `serial` identifie l'accord entre les deux meshes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgreementRevocation {
    pub mesh_id_a: MeshId,
    pub mesh_id_b: MeshId,
    pub serial: u64,
    pub revoked_at: u64,
}

impl AgreementRevocation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }
}

/// Révocation signée par l'autorité de l'un OU de l'autre côté (`signer`).
/// v2 (strict) : la signature porte directement sur `body`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedAgreementRevocation {
    pub revocation: AgreementRevocation,
    #[serde(default)]
    pub body: crate::ByteBuf,
    pub signer: Key32,
    pub sig: Sig64,
}

/// Accords et révocations d'accords d'un mesh : stockés par l'autorité, diffusés aux nœuds dans le contexte signé.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationState {
    #[serde(default)]
    pub agreements: Vec<SignedAgreement>,
    #[serde(default)]
    pub revocations: Vec<SignedAgreementRevocation>,
    /// Ordre de migration en cours (Contrats v35), diffusé avec le contexte signé de CE mesh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<MigrationOrder>,
}

/// Durée maximale entre l'émission d'un ordre de migration et son échéance.
pub const MAX_MIGRATION_SECS: u64 = 30 * 86_400;
/// Longueur maximale d'un lien d'accueil, d'une URL de rapport et d'un détail de rapport.
pub const MAX_MIGRATION_LINK: usize = 512;
pub const MAX_MIGRATION_DETAIL: usize = 200;
/// États qu'un nœud peut rapporter.
pub const MIGRATION_STATES: [&str; 4] = ["pending", "joined", "failed", "left"];

/// Ordre donné par l'autorité d'un mesh à ses membres : rejoindre `to_mesh` avec `join_link` avant `deadline` (Contrats v35).
/// Il vit dans le contexte signé : seule l'autorité du mesh peut l'émettre. Chaque nœud le revérifie (accord actif avec
/// `to_mesh`, empreinte d'autorité du lien) avant d'agir.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationOrder {
    /// Numéro de l'ordre (croissant) : un nœud n'exécute chaque numéro qu'une fois.
    pub serial: u64,
    pub to_mesh: MeshRef,
    /// Lien d'accueil du mesh cible (`https://hôte/j/<code>#ak=<empreinte>`).
    pub join_link: String,
    pub issued_at: u64,
    pub deadline: u64,
    /// Quitter le mesh d'origine une fois le mesh cible joint et connecté.
    pub leave_after_join: bool,
    /// URL de base du portail de l'autorité d'origine, où les nœuds rapportent leur état.
    #[serde(default)]
    pub report_url: String,
}

/// Empreinte d'autorité (`#ak=`) portée par un lien d'accueil `https://hôte/j/<code>#ak=<empreinte>`, en minuscules.
pub fn link_fingerprint(link: &str) -> Option<String> {
    let (_, frag) = link.trim().split_once('#')?;
    frag.split('&').find_map(|kv| kv.strip_prefix("ak=")).map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())
}

/// État rapporté par un nœud pour un ordre ; signé par la clé d'identité du nœud (certificat joint).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationReport {
    pub mesh_id: MeshId,
    pub serial: u64,
    pub node_id: crate::NodeId,
    /// `pending`, `joined`, `failed` ou `left`.
    pub state: String,
    pub detail: String,
    pub at: u64,
}

impl MigrationReport {
    pub fn encode(&self) -> Result<Vec<u8>> {
        to_cbor(self)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedMigrationReport {
    pub report: MigrationReport,
    /// Octets CBOR canoniques effectivement signés par `sig` (obligatoire en v2).
    #[serde(default)]
    pub body: crate::ByteBuf,
    /// Certificat courant du nœud dans le mesh d'origine.
    pub cert: crate::SignedCert,
    pub sig: Sig64,
}

/// Dernier état connu d'un nœud (stocké par l'autorité, affiché dans la console).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationNodeStatus {
    pub name: String,
    pub serial: u64,
    pub state: String,
    pub detail: String,
    pub at: u64,
}

impl FederationState {
    pub fn is_empty(&self) -> bool {
        self.agreements.is_empty() && self.revocations.is_empty() && self.migration.is_none()
    }
    /// Révocation (de l'un ou l'autre côté) qui vise cet accord.
    pub fn revocation_of(&self, ag: &FederationAgreement) -> Option<&SignedAgreementRevocation> {
        self.revocations.iter().find(|r| {
            r.revocation.serial == ag.serial
                && ((r.revocation.mesh_id_a == ag.a.mesh_id && r.revocation.mesh_id_b == ag.b.mesh_id)
                    || (r.revocation.mesh_id_a == ag.b.mesh_id && r.revocation.mesh_id_b == ag.a.mesh_id))
        })
    }
}

/// Offre faite par l'autorité `a` (servie à l'autre console contre un code à usage unique).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationOffer {
    pub serial: u64,
    pub a: MeshRef,
    pub exports_a: Exports,
    pub not_before: u64,
    pub not_after: u64,
    /// Identité (Keycloak, F6) de l'administrateur de `a` qui a créé l'offre ; reprise dans `signed_by_a` de l'accord.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by_a: Option<String>,
}

/// Un accord vu depuis un mesh (affichage seulement : console, statut des nœuds, `mesh federation ls`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationView {
    pub peer_name: String,
    pub peer_mesh_id: String,
    pub peer_fingerprint: String,
    pub peer_ipv4_range: String,
    pub serial: u64,
    /// Ce que CE mesh exporte vers le pair.
    pub exports_out: Exports,
    /// Ce que le pair exporte vers CE mesh.
    pub exports_in: Exports,
    pub not_before: u64,
    pub not_after: u64,
    /// `active`, `pending`, `expired`, `revoked` ou `invalid`.
    pub state: String,
    /// Nom du mesh dont l'autorité a signé la révocation.
    #[serde(default)]
    pub revoked_by: Option<String>,
    /// Identité Keycloak qui a approuvé l'accord côté de CE mesh, et côté du pair (F6, Contrats v34) ; absentes sans Keycloak.
    #[serde(default)]
    pub signed_by_local: Option<String>,
    #[serde(default)]
    pub signed_by_peer: Option<String>,
    /// Flux avec les pairs étrangers de cet accord vus par CE nœud, depuis son démarrage (Contrats v34).
    #[serde(default)]
    pub traffic: FederationTraffic,
}

/// Compteurs d'un accord sur un nœud : somme des pairs étrangers acceptés sous cet accord (pas de stockage durable ;
/// un pair retiré puis réadmis repart de zéro).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationTraffic {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    /// Pairs étrangers acceptés de cet accord.
    #[serde(default)]
    pub peers_seen: u32,
    /// Parmi eux : chemin direct (`lan` ou `internet`), relais.
    #[serde(default)]
    pub peers_direct: u32,
    #[serde(default)]
    pub peers_relay: u32,
    /// Sorties partagées du voisin (`nom@mesh`) actuellement utilisées (élues) par ce nœud.
    #[serde(default)]
    pub exits_used: u32,
    /// Détail par pair étranger.
    #[serde(default)]
    pub peers: Vec<FederationPeerTraffic>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationPeerTraffic {
    pub name: String,
    pub path: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    #[serde(default)]
    pub exit_used: bool,
}

impl FederationTraffic {
    pub fn add(&mut self, o: &FederationTraffic) {
        self.rx_bytes = self.rx_bytes.saturating_add(o.rx_bytes);
        self.tx_bytes = self.tx_bytes.saturating_add(o.tx_bytes);
        self.rx_packets = self.rx_packets.saturating_add(o.rx_packets);
        self.tx_packets = self.tx_packets.saturating_add(o.tx_packets);
        self.peers_seen = self.peers_seen.saturating_add(o.peers_seen);
        self.peers_direct = self.peers_direct.saturating_add(o.peers_direct);
        self.peers_relay = self.peers_relay.saturating_add(o.peers_relay);
        self.exits_used = self.exits_used.saturating_add(o.exits_used);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_par_role_ou_nom_sans_joker() {
        let e = Exports { roles: vec!["Web".into()], nodes: vec!["nas".into()], subnets: vec!["192.168.1.0/24".parse().unwrap()], exits: false };
        assert!(e.covers_node("x", &["web".into()]));
        assert!(e.covers_node("NAS", &[]));
        assert!(!e.covers_node("autre", &["db".into()]));
        assert!(!Exports { roles: vec!["*".into()], ..Default::default() }.covers_node("x", &["web".into()]), "aucun joker");
        assert!(!Exports::default().covers_node("x", &[]));
        assert!(e.covers_subnet(&"192.168.1.128/25".parse().unwrap()));
        assert!(!e.covers_subnet(&"192.168.0.0/16".parse().unwrap()), "un sous-réseau plus large n'est pas exporté");
    }

    #[test]
    fn points_d_entree() {
        for ok in ["a.example:51820", "192.0.2.1:1", "[2001:db8::1]:51820", "h-1.b_c:65535"] {
            assert!(valid_seed(ok), "{ok}");
        }
        for bad in ["", "a.example", "a.example:0", "a.example:99999", ":51820", "a b:1", "a\n:1", &format!("{}:1", "a".repeat(200))] {
            assert!(!valid_seed(bad), "{bad:?}");
        }
    }

    /// `relay_url` (Contrats v35 E) : absente de l'encodage quand elle est vide (accords v32 à v34 inchangés, donc leurs signatures
    /// restent valides), présente et distincte sinon (elle est signée avec l'accord).
    #[test]
    fn url_de_relais_signee_et_absente_quand_vide() {
        let m = MeshRef { mesh_id: MeshId([1; 16]), name: "a".into(), authority_key: Key32([2; 32]), ipv4_range: "10.70.0.0/16".parse().unwrap(), ula_prefix: "fd00:1::/48".parse().unwrap(), seeds: vec![], relay_url: String::new() };
        let bytes = to_cbor(&m).unwrap();
        assert!(!bytes.windows(9).any(|w| w == b"relay_url"));
        let with = MeshRef { relay_url: "wss://r.example/relay".into(), ..m.clone() };
        let b2 = to_cbor(&with).unwrap();
        assert!(b2.windows(9).any(|w| w == b"relay_url") && b2 != bytes);
        assert_eq!(crate::from_cbor::<MeshRef>(&b2).unwrap(), with);
        assert_eq!(crate::from_cbor::<MeshRef>(&bytes).unwrap(), m, "un ancien encodage se relit avec une URL vide");
        for ok in ["wss://r.example/relay", "ws://127.0.0.1:8081/relay", "ws://localhost:8081/relay"] {
            assert!(valid_relay_url(ok), "{ok}");
        }
        for bad in ["", "wss://", "ws://10.0.0.1:8081/relay", "http://r/relay", "wss://r example/relay", "wss://r\n/relay", &format!("wss://{}", "a".repeat(300))] {
            assert!(!valid_relay_url(bad), "{bad:?}");
        }
    }

    /// Sans points d'entrée, l'encodage d'un accord est celui de la v32 (les accords existants restent valides).
    #[test]
    fn encodage_inchange_sans_points_d_entree() {
        let m = MeshRef { mesh_id: MeshId([1; 16]), name: "a".into(), authority_key: Key32([2; 32]), ipv4_range: "10.70.0.0/16".parse().unwrap(), ula_prefix: "fd00:1::/48".parse().unwrap(), seeds: vec![], relay_url: String::new() };
        let bytes = to_cbor(&m).unwrap();
        assert!(!bytes.windows(5).any(|w| w == b"seeds"));
        let with = MeshRef { seeds: vec!["a:1".into()], ..m.clone() };
        assert!(to_cbor(&with).unwrap().windows(5).any(|w| w == b"seeds"));
        let back: MeshRef = crate::from_cbor(&bytes).unwrap();
        assert_eq!(back, m);
    }

    /// Un contexte écrit avant Contrats v32 (sans `federation`) se décode, avec une liste vide.
    #[test]
    fn contexte_ancien_sans_federation() {
        #[derive(Serialize)]
        struct Old {
            mesh: crate::MeshParams,
            version: u64,
            issued_at: u64,
            members: Vec<crate::ContextMember>,
            crl_version: u64,
        }
        let old = Old {
            mesh: crate::MeshParams {
                version: 1,
                mesh_id: MeshId([1; 16]),
                name: "m".into(),
                epoch: 0,
                address_space: "10.73.0.0/16".parse().unwrap(),
                authority_key: Key32([2; 32]),
                created_at: 0,
            },
            version: 3,
            issued_at: 9,
            members: vec![],
            crl_version: 0,
        };
        let ctx: crate::MeshContext = crate::from_cbor(&to_cbor(&old).unwrap()).unwrap();
        assert_eq!(ctx.version, 3);
        assert!(ctx.federation.is_empty());
    }
}
