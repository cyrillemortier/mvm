//! Admission des pods du StatefulSet par jeton de compte de service Kubernetes (Contrats v14).
//!
//! Aucun secret stocké : un pod sans état présente le jeton projeté de son compte de service (audience dédiée, durée de vie courte) ;
//! l'autorité le fait valider par l'API TokenReview ([`TokenReviewer`]) puis applique [`K8sPolicy`] : compte de service attendu,
//! audience, pod appartenant à la liste `MESH_RAFT_PEERS`. Le pod est alors admis avec le rôle `authority` (promotion en votant
//! par le quorum, comme pour `mesh grant`), et ses identités précédentes de même nom sont remplacées dans la MÊME commande
//! répliquée (révocation, IP reprise). Toute erreur de validation ne modifie rien.

use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Result, anyhow};
use mesh_core::{AdmissionBundle, JoinRequest, JoinRequestBody, MemberCert, MeshParams, RevokedEntry, RevocationList, SignedRevocationList, JOIN_REQUEST_PREFIX};

use super::{AdmitOptions, Ipam, MAX_CRL_ENTRIES, admit_body, load_revocations, write_toml, REVOCATIONS_FILE};

/// Audience par défaut du jeton projeté.
pub const DEFAULT_AUDIENCE: &str = "rust-mesh";
/// Clé `extra` du nom de pod dans la réponse TokenReview (jeton lié à un pod).
pub const EXTRA_POD_NAME: &str = "authentication.kubernetes.io/pod-name";
/// Taille maximale acceptée pour un jeton (un JWT de compte de service tient en moins de 4 Kio).
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// Résultat d'une validation TokenReview (`status` de la réponse de l'API).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenReview {
    pub authenticated: bool,
    /// `user.username` (`system:serviceaccount:<ns>:<sa>`).
    pub username: String,
    /// `status.audiences` : audiences du jeton retenues parmi celles demandées.
    pub audiences: Vec<String>,
    /// `user.extra["authentication.kubernetes.io/pod-name"]`.
    pub pod_name: Option<String>,
    /// `status.error` (jeton expiré, signature invalide, audience refusée…).
    pub error: Option<String>,
}

/// Client de l'API TokenReview (remplaçable dans les tests).
pub trait TokenReviewer: Send + Sync {
    /// `Err` : API injoignable ou réponse illisible (indisponibilité, pas un refus).
    fn review(&self, token: &str, audience: &str) -> Result<TokenReview>;
}

/// Refus (définitif pour ce jeton) ou indisponibilité (à réessayer).
#[derive(Debug)]
pub enum K8sAdmitError {
    Rejected(String),
    Unavailable(String),
}

impl std::fmt::Display for K8sAdmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(m) | Self::Unavailable(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for K8sAdmitError {}

/// Qui peut être admis : compte de service, audience et pods de la liste.
#[derive(Clone, Debug)]
pub struct K8sPolicy {
    pub audience: String,
    pub namespace: String,
    pub service_account: String,
    /// `MESH_RAFT_PEERS` : noms des pods autorisés (jamais vide : une liste vide refuse tout).
    pub peers: Vec<String>,
    /// Routes de sous-réseau attribuées d'office à un pod nommé (`MESH_INIT_NODE` + `MESH_INIT_ROUTES` : le fondateur garde
    /// l'accès au réseau local à chaque nouvelle identité, même si la précédente l'avait perdu).
    pub pod_routes: Vec<(String, Vec<ipnet::Ipv4Net>)>,
}

impl K8sPolicy {
    /// Nom d'utilisateur Kubernetes attendu.
    pub fn username(&self) -> String {
        format!("system:serviceaccount:{}:{}", self.namespace, self.service_account)
    }

    /// Valide le jeton et retourne le nom du pod authentifié.
    pub fn verify(&self, reviewer: &dyn TokenReviewer, token: &str) -> std::result::Result<String, K8sAdmitError> {
        use K8sAdmitError::{Rejected, Unavailable};
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(Rejected("jeton absent ou trop long".into()));
        }
        let rev = reviewer.review(token, &self.audience).map_err(|e| Unavailable(format!("TokenReview : {e:#}")))?;
        if !rev.authenticated {
            return Err(Rejected(format!("jeton refusé par Kubernetes{}", rev.error.map(|e| format!(" ({e})")).unwrap_or_default())));
        }
        if !rev.audiences.contains(&self.audience) {
            return Err(Rejected("audience du jeton incorrecte".into()));
        }
        if rev.username != self.username() {
            return Err(Rejected(format!("compte de service non autorisé : {}", rev.username)));
        }
        let Some(pod) = rev.pod_name.filter(|p| !p.is_empty()) else {
            return Err(Rejected("jeton non lié à un pod".into()));
        };
        if !self.peers.contains(&pod) {
            return Err(Rejected(format!("pod {pod} absent de la liste des répliques")));
        }
        Ok(pod)
    }
}

/// Admission d'un pod : jeton validé, demande signée vérifiée (preuve de possession des clés), nom de nœud = nom du pod, rôle
/// `authority`, remplacement des identités précédentes du même pod. À appeler sur n'importe quelle réplique (la commande est
/// transmise au leader par `authority::submit`). Retourne aussi la nouvelle liste de révocation si elle a changé.
pub fn admit_pod(
    authority_dir: &Path,
    policy: &K8sPolicy,
    reviewer: &dyn TokenReviewer,
    token: &str,
    request_token: &str,
) -> std::result::Result<(MemberCert, AdmissionBundle, Option<SignedRevocationList>), K8sAdmitError> {
    use K8sAdmitError::{Rejected, Unavailable};
    let pod = policy.verify(reviewer, token)?;
    let req: JoinRequest = mesh_core::decode_token(JOIN_REQUEST_PREFIX, request_token).map_err(|e| Rejected(format!("demande invalide : {e}")))?;
    let body = mesh_crypto::verify_join_request(&req).map_err(|e| Rejected(format!("demande invalide : {e}")))?;
    if body.name != pod {
        return Err(Rejected(format!("le nom du nœud « {} » ne correspond pas au pod authentifié", body.name)));
    }
    if !super::is_authority(authority_dir) {
        return Err(Unavailable("cette réplique n'a pas (encore) la clé d'autorité".into()));
    }
    let routes = policy.pod_routes.iter().find(|(n, _)| *n == pod).map(|(_, r)| r.clone()).unwrap_or_default();
    let opts = AdmitOptions { roles: vec!["member".into(), "authority".into()], routes, replace_name: Some(pod), ..Default::default() };
    let (bundle, crl) = admit_body(authority_dir, &body, &opts).map_err(|e| Unavailable(format!("{e:#}")))?;
    let cert = mesh_crypto::verify_cert(&bundle.mesh.authority_key, &bundle.mesh.mesh_id, &bundle.cert, mesh_core::now_secs())
        .map_err(|e| Unavailable(format!("{e:#}")))?;
    Ok((cert, bundle, crl))
}

/// Rôles qu'une nouvelle identité de pod reprend de la précédente (`authority` vient de l'admission elle-même).
const INHERITED_ROLES: [&str; 3] = [mesh_core::ROLE_EXIT, mesh_core::ROLE_DNS, mesh_core::ROLE_INVITE];

/// Résultat d'un remplacement par nom : liste de révocation à diffuser, IP reprise, rôles et routes hérités.
pub(crate) type Replaced = (Option<SignedRevocationList>, Option<Ipv4Addr>, Vec<String>, Vec<ipnet::Ipv4Net>);

/// Remplacement par nom de pod vérifié (appelé par `admit_core` sous le verrou d'admission, après les preuves `replaces`).
/// Toute autre identité du même nom est révoquée, y compris celle du fondateur (dont la clé d'identité EST la clé d'autorité :
/// la clé d'autorité reste valable, seule l'ancienne identité de pod est révoquée, donc retirée du quorum par le leader).
/// L'IP reprise est celle de la dernière identité de ce nom, si elle est libre.
#[allow(clippy::too_many_arguments)]
pub(crate) fn replace_by_name(
    dir: &Path,
    mesh: &MeshParams,
    body: &JoinRequestBody,
    ipam: &mut Ipam,
    name: &str,
    now: u64,
    crl: Option<SignedRevocationList>,
    freed: Option<Ipv4Addr>,
) -> Result<Replaced> {
    let me = body.node_id.to_string();
    let olds: Vec<(String, Ipv4Addr, u64)> =
        ipam.nodes.iter().filter(|(k, r)| r.name == name && **k != me).map(|(k, r)| (k.clone(), r.mesh_ip, r.serial)).collect();
    if olds.is_empty() {
        return Ok((crl, freed, Vec::new(), Vec::new()));
    }
    // Rôles accordés à la main (`exit`, `invite`, `dns`) et étiquettes (`tag:<nom>`) : hérités de la dernière identité de ce nom,
    // sinon une mise à jour du StatefulSet (nouvelle identité à chaque pod, état en mémoire) les perdait.
    let inherited: Vec<String> = olds
        .iter()
        .max_by_key(|(_, _, serial)| *serial)
        .and_then(|(k, _, _)| ipam.nodes.get(k))
        .map(|r| {
            r.roles
                .iter()
                .filter(|x| INHERITED_ROLES.contains(&x.as_str()) || mesh_core::is_tag(x))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    // Routes de sous-réseau (ex. `MESH_INIT_ROUTES` du fondateur) : héritées de même, sinon le pod relancé n'annonce plus
    // le réseau local (accès au LAN et DNS partagé perdus, incident du 26/11/2026).
    let inherited_routes: Vec<ipnet::Ipv4Net> = olds
        .iter()
        .max_by_key(|(_, _, serial)| *serial)
        .and_then(|(k, _, _)| ipam.nodes.get(k))
        .map(|r| r.routes.clone())
        .unwrap_or_default();
    let (cur, _) = load_revocations(dir, mesh);
    let mut entries = cur.entries.clone();
    let mut changed = false;
    for (k, _, _) in &olds {
        let id: mesh_core::NodeId = k.parse().map_err(|_| anyhow!("node_id illisible dans l'IPAM : {k}"))?;
        if !entries.iter().any(|e| e.node_id == id) {
            if entries.len() >= MAX_CRL_ENTRIES {
                anyhow::bail!("liste de révocation pleine ({MAX_CRL_ENTRIES} entrées) : impossible de remplacer l'ancienne identité du pod");
            }
            entries.push(RevokedEntry { node_id: id, reason: format!("pod {name} remplacé par {}", body.node_id.short()), revoked_at: now });
            changed = true;
        }
        ipam.assigned.remove(k);
    }
    // IP stable : celle de la dernière identité de ce nom (numéro de série le plus élevé).
    let preferred = olds.iter().max_by_key(|(_, _, serial)| *serial).map(|(_, ip, _)| *ip);
    let freed = freed.or(preferred);
    if !changed {
        return Ok((crl, freed, inherited, inherited_routes));
    }
    let list = RevocationList { mesh_id: mesh.mesh_id, version: cur.version + 1, entries, issued_at: now };
    let signed = super::frost::sign_revocations_with(dir, mesh, &list)?;
    write_toml(&dir.join(REVOCATIONS_FILE), &signed)?;
    tracing::info!(pod = name, new = %body.node_id.short(), ?inherited, "identités précédentes du pod révoquées");
    Ok((Some(signed), freed, inherited, inherited_routes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// Faux TokenReview : le jeton est une chaîne `<scénario>` interprétée ici.
    struct Fake(Mutex<u32>);
    impl TokenReviewer for Fake {
        fn review(&self, token: &str, audience: &str) -> Result<TokenReview> {
            *self.0.lock().unwrap() += 1;
            let ok = |user: &str, pod: Option<&str>, aud: &str| TokenReview {
                authenticated: true,
                username: user.into(),
                audiences: vec![aud.into()],
                pod_name: pod.map(str::to_string),
                error: None,
            };
            let sa = "system:serviceaccount:mesh:rust-mesh";
            Ok(match token {
                t if t.starts_with("pod:") => ok(sa, Some(&t[4..]), audience),
                "invalide" => TokenReview { authenticated: false, error: Some("signature".into()), ..Default::default() },
                "expire" => TokenReview { authenticated: false, error: Some("token has expired".into()), ..Default::default() },
                "mauvaise-audience" => ok(sa, Some("rust-mesh-1"), "autre"),
                "mauvais-sa" => ok("system:serviceaccount:mesh:default", Some("rust-mesh-1"), audience),
                "mauvais-ns" => ok("system:serviceaccount:autre:rust-mesh", Some("rust-mesh-1"), audience),
                "sans-pod" => ok(sa, None, audience),
                "api-hs" => return Err(anyhow!("connexion refusée")),
                _ => TokenReview::default(),
            })
        }
    }

    fn policy() -> K8sPolicy {
        K8sPolicy {
            audience: DEFAULT_AUDIENCE.into(),
            namespace: "mesh".into(),
            service_account: "rust-mesh".into(),
            peers: vec!["rust-mesh-0".into(), "rust-mesh-1".into(), "rust-mesh-2".into()],
            pod_routes: vec![],
        }
    }

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-k8s-test-{}", mesh_core::NodeId::random().unwrap().short()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn authority() -> PathBuf {
        let a = tmp();
        crate::init_mesh(&a, &crate::InitOptions { mesh_name: "m".into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "rust-mesh-0".into(), listen_port: 51820, routes: vec![] }).unwrap();
        a
    }

    /// Un pod sans état : nouveau répertoire, nouvelles clés, demande signée portant `name`.
    fn pod_request(name: &str) -> (PathBuf, String) {
        let d = tmp();
        let r = crate::create_join_request(&d, name, 51820).unwrap();
        (d, r)
    }

    fn snapshot(a: &Path) -> (Vec<u8>, Option<Vec<u8>>) {
        (std::fs::read(a.join(crate::IPAM_FILE)).unwrap(), std::fs::read(a.join(REVOCATIONS_FILE)).ok())
    }

    #[test]
    fn jeton_valide_admis_avec_le_role_authority_et_ip_stable() {
        let a = authority();
        let f = Fake(Mutex::new(0));
        let (d1, r1) = pod_request("rust-mesh-1");
        let (cert, bundle, crl) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-1", &r1).unwrap();
        assert!(cert.roles.iter().any(|r| r == "authority"));
        assert_eq!(cert.name, "rust-mesh-1");
        assert!(crl.is_none(), "première admission : rien à révoquer");
        // Le pod applique son admission comme n'importe quel appareil.
        let tok = mesh_core::encode_token(mesh_core::ADMISSION_PREFIX, &bundle).unwrap();
        assert_eq!(crate::join(&d1, &tok).unwrap().mesh_ip, cert.mesh_ip);
        // Une réadmission de la MÊME identité garde son adresse.
        let (cert_b, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-1", &r1).unwrap();
        assert_eq!(cert_b.mesh_ip, cert.mesh_ip);
        assert_eq!(cert_b.node_id, cert.node_id);
    }

    #[test]
    fn refus_sans_aucune_ecriture() {
        let a = authority();
        let f = Fake(Mutex::new(0));
        let (_d, req) = pod_request("rust-mesh-1");
        let (_d2, req_autre) = pod_request("intrus");
        let avant = snapshot(&a);
        let cas: [(&str, &str, &str); 11] = [
            ("jeton invalide", "invalide", &req),
            ("jeton expiré", "expire", &req),
            ("mauvaise audience", "mauvaise-audience", &req),
            ("mauvais compte de service", "mauvais-sa", &req),
            ("mauvais espace de noms", "mauvais-ns", &req),
            ("jeton sans pod", "sans-pod", &req),
            ("pod inconnu", "pod:rust-mesh-9", &req),
            ("jeton absent", "", &req),
            ("nom de nœud ≠ pod", "pod:rust-mesh-1", &req_autre),
            ("demande illisible", "pod:rust-mesh-1", "rmjoin1.pasbon"),
            ("jeton inconnu", "n-importe-quoi", &req),
        ];
        for (nom, tok, r) in cas {
            let e = admit_pod(&a, &policy(), &f, tok, r).unwrap_err();
            assert!(matches!(e, K8sAdmitError::Rejected(_)), "{nom} : {e}");
            assert_eq!(snapshot(&a), avant, "{nom} : l'état a changé");
        }
        // API TokenReview injoignable : indisponibilité (réessayable), toujours sans écriture.
        assert!(matches!(admit_pod(&a, &policy(), &f, "api-hs", &req), Err(K8sAdmitError::Unavailable(_))));
        assert_eq!(snapshot(&a), avant);
        // Liste de pods vide : tout est refusé.
        let vide = K8sPolicy { peers: vec![], ..policy() };
        assert!(matches!(admit_pod(&a, &vide, &f, "pod:rust-mesh-1", &req), Err(K8sAdmitError::Rejected(_))));
    }

    #[test]
    fn pod_relance_remplace_son_ancienne_identite() {
        let a = authority();
        let f = Fake(Mutex::new(0));
        let (_d1, r1) = pod_request("rust-mesh-1");
        let (c1, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-1", &r1).unwrap();
        let (_d2, r2) = pod_request("rust-mesh-2");
        let (c2, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-2", &r2).unwrap();
        assert_ne!(c1.mesh_ip, c2.mesh_ip);
        // rust-mesh-1 redémarre sans état : nouvelles clés, même nom.
        for tour in 0..2 {
            let (_dn, rn) = pod_request("rust-mesh-1");
            let (cn, _, crl) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-1", &rn).unwrap();
            assert_eq!(cn.mesh_ip, c1.mesh_ip, "tour {tour} : IP stable");
            assert_ne!(cn.node_id, c1.node_id);
            let crl = crl.expect("l'ancienne identité est révoquée dans la même commande");
            assert_eq!(crl.decode_unverified().unwrap().entries.len(), 1 + tour);
            let mesh = crate::mesh_params(&a).unwrap();
            let (liste, _) = load_revocations(&a, &mesh);
            assert!(liste.is_revoked(&c1.node_id) || tour > 0);
            assert!(!liste.is_revoked(&c2.node_id), "l'autre pod n'est pas touché");
            assert!(!liste.is_revoked(&cn.node_id));
        }
    }

    /// Rôle accordé à la main (`exit`) et étiquette (`tag:<nom>`) : repris par la nouvelle identité du pod relancé.
    #[test]
    fn pod_relance_garde_ses_roles_accordes() {
        let a = authority();
        let f = Fake(Mutex::new(0));
        let (_d1, r1) = pod_request("rust-mesh-1");
        let (c1, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-1", &r1).unwrap();
        crate::set_role(&a, &c1.node_id.to_string(), mesh_core::ROLE_EXIT, true).unwrap();
        crate::set_role(&a, &c1.node_id.to_string(), mesh_core::ROLE_DNS, true).unwrap();
        crate::set_tag(&a, &c1.node_id.to_string(), "ingress", false).unwrap();
        let (_d2, r2) = pod_request("rust-mesh-1");
        let (c2, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-1", &r2).unwrap();
        assert_ne!(c2.node_id, c1.node_id);
        assert!(c2.roles.iter().any(|r| r == mesh_core::ROLE_EXIT), "exit repris : {:?}", c2.roles);
        assert!(c2.roles.iter().any(|r| r == mesh_core::ROLE_DNS), "dns repris : {:?}", c2.roles);
        assert!(c2.has_tag("ingress"), "tag:ingress repris : {:?}", c2.roles);
        assert!(c2.roles.iter().any(|r| r == "authority"));
        // l'autre pod ne reçoit rien
        let (_d3, r3) = pod_request("rust-mesh-2");
        let (c3, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-2", &r3).unwrap();
        assert!(!c3.roles.iter().any(|r| r == mesh_core::ROLE_EXIT));
        assert!(!c3.has_tag("ingress"));
    }

    /// Routes du fondateur (`MESH_INIT_ROUTES`) : reprises par la nouvelle identité du pod relancé, et seulement par lui.
    #[test]
    fn pod_relance_garde_ses_routes() {
        let a = tmp();
        let lan: ipnet::Ipv4Net = "192.168.100.0/24".parse().unwrap();
        crate::init_mesh(&a, &crate::InitOptions { mesh_name: "m".into(), cidr: "10.73.0.0/16".parse().unwrap(), node_name: "rust-mesh-0".into(), listen_port: 51820, routes: vec![lan] }).unwrap();
        let f = Fake(Mutex::new(0));
        let (_d1, r1) = pod_request("rust-mesh-0");
        let (c1, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-0", &r1).unwrap();
        assert_eq!(c1.routes, vec![lan], "routes du fondateur reprises");
        let (_d2, r2) = pod_request("rust-mesh-0");
        let (c2, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-0", &r2).unwrap();
        assert_ne!(c2.node_id, c1.node_id);
        assert_eq!(c2.routes, vec![lan], "routes reprises au second redémarrage");
        let (_d3, r3) = pod_request("rust-mesh-1");
        let (c3, _, _) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-1", &r3).unwrap();
        assert!(c3.routes.is_empty());
    }

    /// Identité précédente sans route (perdue avant le correctif) : `MESH_INIT_ROUTES` les rend au pod fondateur.
    #[test]
    fn pod_fondateur_recoit_les_routes_de_la_politique() {
        let a = authority();
        let lan: ipnet::Ipv4Net = "192.168.100.0/24".parse().unwrap();
        let pol = K8sPolicy { pod_routes: vec![("rust-mesh-0".into(), vec![lan])], ..policy() };
        let f = Fake(Mutex::new(0));
        let (_d1, r1) = pod_request("rust-mesh-0");
        let (c1, _, _) = admit_pod(&a, &pol, &f, "pod:rust-mesh-0", &r1).unwrap();
        assert_eq!(c1.routes, vec![lan]);
        let (_d2, r2) = pod_request("rust-mesh-1");
        let (c2, _, _) = admit_pod(&a, &pol, &f, "pod:rust-mesh-1", &r2).unwrap();
        assert!(c2.routes.is_empty());
    }

    #[test]
    fn le_fondateur_relance_remplace_l_identite_du_fondateur() {
        let a = authority();
        let fondateur = crate::load(&a).unwrap().config.node_id;
        let ip_fondateur = crate::list_nodes(&a).unwrap().into_iter().find(|n| n.node_id == fondateur).unwrap().mesh_ip;
        let f = Fake(Mutex::new(0));
        let (_d, r) = pod_request("rust-mesh-0");
        let (c, _, crl) = admit_pod(&a, &policy(), &f, "pod:rust-mesh-0", &r).unwrap();
        assert_eq!(c.mesh_ip, ip_fondateur);
        assert!(crl.is_some());
        let mesh = crate::mesh_params(&a).unwrap();
        assert!(load_revocations(&a, &mesh).0.is_revoked(&fondateur));
        // La clé d'autorité reste utilisable : l'admission suivante réussit.
        let (_d2, r2) = pod_request("rust-mesh-1");
        assert!(admit_pod(&a, &policy(), &f, "pod:rust-mesh-1", &r2).is_ok());
    }
}
