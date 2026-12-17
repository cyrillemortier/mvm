//! Tests du mode Keycloak optionnel de la fédération (Contrats v34, F6) avec un fournisseur OIDC simulé sur 127.0.0.1
//! (découverte, device flow, ID token ES256) : aucun appel réseau externe.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::console::serve_console;
use crate::portal::{PortalConfig, PortalState, serve_public};
use crate::relay::LocalPortal;
use crate::testutil::{http, http_from};

const W: &[(&str, &str)] = &[("X-Requested-With", "mesh-console"), ("Content-Type", "application/json")];
const OFFER: &str = r#"{"exports":{"roles":["web"],"nodes":[],"subnets":[],"exits":false},"duration_days":30}"#;

// ---------------------------------------------------------------------------
// Fournisseur OIDC simulé
// ---------------------------------------------------------------------------

struct Idp {
    issuer: String,
    next_user: Mutex<String>,
    down: AtomicBool,
    kp: EcdsaKeyPair,
}

fn users(name: &str) -> (&'static str, Vec<&'static str>) {
    match name {
        "alice" => ("sub-alice", vec!["/admins"]),
        "carol" => ("sub-carol", vec!["/admins", "/famille"]),
        "bob" => ("sub-bob", vec!["/famille"]),
        _ => ("sub-dave", vec![]),
    }
}

async fn start_idp() -> Arc<Idp> {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let rng = SystemRandom::new();
    let pk = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk.as_ref(), &rng).unwrap();
    let idp = Arc::new(Idp { issuer: format!("http://{addr}/realms/test"), next_user: Mutex::new("alice".into()), down: AtomicBool::new(false), kp });
    mesh_oidc::JwksCache::global().set_keys(&idp.issuer, vec![mesh_oidc::Jwk::Ec { kid: Some("k1".into()), point: idp.kp.public_key().as_ref().to_vec() }]);
    let app = Router::new()
        .route("/realms/test/.well-known/openid-configuration", get(discovery))
        .route("/realms/test/device", post(device))
        .route("/realms/test/token", post(token))
        .route("/realms/test/jwks", get(jwks))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(l, app).await });
    idp
}

fn jr(v: Value) -> Response {
    ([(axum::http::header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

async fn discovery(State(i): State<Arc<Idp>>) -> Response {
    if i.down.load(Ordering::Relaxed) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let b = &i.issuer;
    jr(json!({ "issuer": b, "token_endpoint": format!("{b}/token"), "device_authorization_endpoint": format!("{b}/device"), "jwks_uri": format!("{b}/jwks") })).into_response()
}

async fn jwks(State(i): State<Arc<Idp>>) -> Response {
    let pt = i.kp.public_key().as_ref().to_vec();
    jr(json!({ "keys": [{ "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "k1", "x": URL_SAFE_NO_PAD.encode(&pt[1..33]), "y": URL_SAFE_NO_PAD.encode(&pt[33..65]) }] }))
}

async fn device(State(i): State<Arc<Idp>>) -> Response {
    let u = i.next_user.lock().unwrap().clone();
    jr(json!({ "device_code": format!("dc-{u}"), "user_code": "ABCD-EFGH", "verification_uri": format!("{}/device-ui", i.issuer), "expires_in": 60, "interval": 1 })).into_response()
}

async fn token(State(i): State<Arc<Idp>>, body: Bytes) -> Response {
    let body = String::from_utf8_lossy(&body).to_string();
    let user = body.split('&').find_map(|kv| kv.strip_prefix("device_code=dc-")).unwrap_or("dave").to_string();
    let (sub, groups) = users(&user);
    let now = mesh_core::now_secs();
    let claims = json!({ "iss": i.issuer, "aud": "rust-mesh", "azp": "rust-mesh", "sub": sub, "exp": now + 300, "iat": now, "preferred_username": user, "groups": groups });
    let h = URL_SAFE_NO_PAD.encode(json!({ "alg": "ES256", "kid": "k1" }).to_string());
    let p = URL_SAFE_NO_PAD.encode(claims.to_string());
    let sig = i.kp.sign(&SystemRandom::new(), format!("{h}.{p}").as_bytes()).unwrap();
    jr(json!({ "id_token": format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref())) })).into_response()
}

// ---------------------------------------------------------------------------
// Autorité simulée
// ---------------------------------------------------------------------------

struct Auth {
    dir: PathBuf,
    st: Arc<PortalState>,
    public: SocketAddr,
    console: SocketAddr,
    _stop: watch::Sender<bool>,
}

/// `oidc` : émetteur configuré (`mesh oidc set`) ; `require` : `MESH_FEDERATION_REQUIRE_LOGIN`.
async fn authority(name: &str, cidr: &str, oidc: Option<&Idp>, require: bool) -> Auth {
    let dir = std::env::temp_dir().join(format!("mesh-kc-test-{}", mesh_core::NodeId::random().unwrap().short()));
    std::fs::create_dir_all(&dir).unwrap();
    mesh_node::init_mesh(&dir, &mesh_node::InitOptions { mesh_name: name.into(), cidr: cidr.parse().unwrap(), node_name: format!("{name}-auth"), listen_port: 51820, routes: vec![] }).unwrap();
    if let Some(i) = oidc {
        mesh_node::set_oidc(&dir, &mesh_node::OidcConfig { issuer: i.issuer.clone(), client_id: "rust-mesh".into(), allowed_groups: vec![], allowed_emails: vec![] }).unwrap();
    }
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (public, console) = (pl.local_addr().unwrap(), cl.local_addr().unwrap());
    let st = PortalState::new(PortalConfig {
        addr: public.to_string(),
        state_dir: dir.clone(),
        public_url: Some(format!("http://{public}")),
        admin_group: "admins".into(),
        federation_require_login: require,
        ..Default::default()
    })
    .unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve_public(pl, st.clone(), rx.clone()));
    let s2 = st.clone();
    let portal: LocalPortal = Arc::new(move || Some(s2.clone()));
    tokio::spawn(serve_console(cl, portal, rx));
    Auth { dir, st, public, console, _stop: tx }
}

async fn call(addr: SocketAddr, m: &'static str, p: &str, b: &str) -> (u16, Value) {
    let (p, b) = (p.to_string(), b.to_string());
    let h: &'static [(&'static str, &'static str)] = if m == "GET" { &[] } else { W };
    let (c, t) = tokio::task::spawn_blocking(move || http_from(Some(Ipv4Addr::LOCALHOST), addr, m, &p, h, &b)).await.unwrap();
    (c, serde_json::from_str(&t).unwrap_or(Value::Null))
}

/// Connexion d'un utilisateur du fournisseur simulé depuis la console de `a` : renvoie le `login_id` réussi (ou l'état échoué).
async fn login(a: &Auth, idp: &Idp, user: &str) -> (String, Value) {
    *idp.next_user.lock().unwrap() = user.into();
    let (c, v) = call(a.console, "POST", "/api/console/login/start", "{}").await;
    assert_eq!(c, 200, "{v}");
    assert_eq!(v["user_code"], "ABCD-EFGH");
    let id = v["login_id"].as_str().unwrap().to_string();
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let (_, s) = call(a.console, "GET", &format!("/api/console/login/{id}"), "").await;
        if s["state"] != "pending" {
            return (id, s);
        }
    }
    panic!("connexion jamais terminée");
}

fn agreement_of(a: &Auth) -> mesh_core::federation::SignedAgreement {
    mesh_node::federation::load_federation(&a.dir).agreements[0].clone()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn offre_et_acceptation_exigent_la_connexion_d_un_administrateur() {
    let idp = start_idp().await;
    let (a, b) = (authority("maison", "10.73.0.0/16", Some(&idp), true).await, authority("atelier", "10.74.0.0/16", Some(&idp), true).await);
    // la console annonce que la connexion est exigée
    let (_, v) = call(a.console, "GET", "/api/console/federation", "").await;
    assert_eq!(v["login_required"], true);
    // sans connexion : offre refusée, message clair
    let (c, v) = call(a.console, "POST", "/api/console/federation/offers", OFFER).await;
    assert_eq!(c, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("connexion Keycloak"), "{v}");
    // un membre hors du groupe administrateur est refusé
    let (bob, s) = login(&a, &idp, "bob").await;
    assert_eq!(s["state"], "failed", "{s}");
    assert!(s["error"].as_str().unwrap().contains("groupe administrateur"), "{s}");
    let (c, v) = call(a.console, "POST", "/api/console/federation/offers", &OFFER.replace("{\"exports", &format!("{{\"login_id\":\"{bob}\",\"exports"))).await;
    assert_eq!(c, 400, "{v}");
    // un identifiant de connexion inventé ne passe pas
    let (c, _) = call(a.console, "POST", "/api/console/federation/offers", &OFFER.replace("{\"exports", "{\"login_id\":\"zzz\",\"exports")).await;
    assert_eq!(c, 400);
    // avec la connexion d'alice (groupe admins) : offre créée ; la connexion est à usage unique
    let (alice, s) = login(&a, &idp, "alice").await;
    assert_eq!(s["state"], "ok", "{s}");
    assert_eq!(s["identity"], "alice (sub-alice)");
    let body = OFFER.replace("{\"exports", &format!("{{\"login_id\":\"{alice}\",\"exports"));
    let (c, v) = call(a.console, "POST", "/api/console/federation/offers", &body).await;
    assert_eq!(c, 200, "{v}");
    let link = v["url"].as_str().unwrap().to_string();
    let (c, _) = call(a.console, "POST", "/api/console/federation/offers", &body).await;
    assert_eq!(c, 400, "connexion déjà consommée");
    // B : accepter sans connexion est refusé, avec celle d'un non-admin aussi
    let acc = |lid: Option<&str>| json!({ "link": link, "exports": { "roles": ["srv"], "nodes": [], "subnets": [], "exits": false }, "login_id": lid }).to_string();
    let (c, v) = call(b.console, "POST", "/api/console/federation/accept", &acc(None)).await;
    assert_eq!(c, 400, "{v}");
    let (bob_b, _) = login(&b, &idp, "bob").await;
    let (c, _) = call(b.console, "POST", "/api/console/federation/accept", &acc(Some(&bob_b))).await;
    assert_eq!(c, 400);
    // avec carol (admin de B) : accord signé par les deux autorités, identités inscrites
    let (carol, s) = login(&b, &idp, "carol").await;
    assert_eq!(s["state"], "ok", "{s}");
    let (c, v) = call(b.console, "POST", "/api/console/federation/accept", &acc(Some(&carol))).await;
    assert_eq!(c, 200, "{v}");
    for me in [&a, &b] {
        let sa = agreement_of(me);
        assert_eq!(sa.agreement.signed_by_a.as_deref(), Some("alice (sub-alice)"));
        assert_eq!(sa.agreement.signed_by_b.as_deref(), Some("carol (sub-carol)"));
        mesh_crypto::federation::verify_agreement(&sa, Some(mesh_core::now_secs())).unwrap();
        // falsification d'une identité : la signature ne couvre plus l'accord
        for side in [0, 1] {
            let mut forged = sa.clone();
            if side == 0 { forged.agreement.signed_by_a = Some("mallory (sub-x)".into()) } else { forged.agreement.signed_by_b = None }
            assert!(mesh_crypto::federation::verify_agreement(&forged, Some(mesh_core::now_secs())).is_err(), "falsification {side} non détectée");
        }
    }
    // affichage dans les deux consoles
    let (_, v) = call(a.console, "GET", "/api/console/federation", "").await;
    assert_eq!((v["federations"][0]["signed_by_local"].as_str(), v["federations"][0]["signed_by_peer"].as_str()), (Some("alice (sub-alice)"), Some("carol (sub-carol)")));
    let (_, v) = call(b.console, "GET", "/api/console/federation", "").await;
    assert_eq!((v["federations"][0]["signed_by_local"].as_str(), v["federations"][0]["signed_by_peer"].as_str()), (Some("carol (sub-carol)"), Some("alice (sub-alice)")));
}

/// L'autorité A n'utilise pas Keycloak : elle accepte (et affiche) l'accord dont l'autre côté porte `signed_by` (F2 le refusait).
#[tokio::test(flavor = "multi_thread")]
async fn accord_avec_signed_by_de_l_autre_cote_accepte_sans_keycloak() {
    let idp = start_idp().await;
    let (a, b) = (authority("maison", "10.73.0.0/16", None, false).await, authority("atelier", "10.74.0.0/16", Some(&idp), true).await);
    let (c, v) = call(a.console, "POST", "/api/console/federation/offers", OFFER).await;
    assert_eq!(c, 200, "{v}");
    let link = v["url"].as_str().unwrap().to_string();
    let (carol, _) = login(&b, &idp, "carol").await;
    let body = json!({ "link": link, "exports": { "roles": ["srv"], "nodes": [], "subnets": [], "exits": false }, "login_id": carol }).to_string();
    let (c, v) = call(b.console, "POST", "/api/console/federation/accept", &body).await;
    assert_eq!(c, 200, "{v}");
    let sa = agreement_of(&a);
    assert_eq!((sa.agreement.signed_by_a.as_deref(), sa.agreement.signed_by_b.as_deref()), (None, Some("carol (sub-carol)")));
    mesh_crypto::federation::verify_agreement(&sa, Some(mesh_core::now_secs())).unwrap();
    let (_, v) = call(a.console, "GET", "/api/console/federation", "").await;
    assert_eq!(v["login_required"], false);
    assert_eq!(v["federations"][0]["signed_by_peer"], "carol (sub-carol)");
    assert_eq!(v["federations"][0]["signed_by_local"], Value::Null);
}

/// Un `signed_by_a` qui n'est pas celui de l'offre, ou mal formé, est refusé par l'offrant même si la signature de B est valide.
#[tokio::test(flavor = "multi_thread")]
async fn identite_de_l_offrant_non_conforme_refusee() {
    let (a, b) = (authority("maison", "10.73.0.0/16", None, false).await, authority("atelier", "10.74.0.0/16", None, false).await);
    let (c, v) = call(a.console, "POST", "/api/console/federation/offers", OFFER).await;
    assert_eq!(c, 200, "{v}");
    let parsed = crate::federation::parse_link(v["url"].as_str().unwrap()).unwrap();
    let (offer, _) = {
        let (_, o) = tokio::task::spawn_blocking({
            let (addr, code) = (a.public, parsed.code.clone());
            move || http(addr, "GET", &format!("/api/federation/offer/{code}"), &[], "")
        })
        .await
        .unwrap();
        let tok = serde_json::from_str::<Value>(&o).unwrap()["offer"].as_str().unwrap().to_string();
        (mesh_core::decode_token::<mesh_core::federation::FederationOffer>(crate::federation::OFFER_PREFIX, &tok).unwrap(), tok)
    };
    for (sba, sbb) in [(Some("mallory (x)"), None), (None, Some("a\u{7}b"))] {
        let ag = mesh_core::federation::FederationAgreement {
            serial: offer.serial,
            a: offer.a.clone(),
            b: mesh_node::federation::local_ref(&b.dir).unwrap(),
            exports_a: offer.exports_a.clone(),
            exports_b: Default::default(),
            not_before: offer.not_before,
            not_after: offer.not_after,
            signed_by_a: sba.map(String::from),
            signed_by_b: sbb.map(String::from),
        };
        let sig_b = mesh_node::federation::sign(&b.dir, &ag).unwrap();
        let tok = mesh_core::encode_token(crate::federation::AGREEMENT_PREFIX, &mesh_core::federation::SignedAgreement::from_parts(ag, None, Some(sig_b)).unwrap()).unwrap();
        let (addr, body) = (a.public, json!({ "code": parsed.code, "agreement": tok }).to_string());
        let (c, t) = tokio::task::spawn_blocking(move || http(addr, "POST", "/api/federation/accept", &[("Content-Type", "application/json")], &body)).await.unwrap();
        assert_eq!(c, 400, "{t}");
    }
    assert!(mesh_node::federation::load_federation(&a.dir).agreements.is_empty());
}

/// Réglage absent ou Keycloak non configuré : comportement inchangé. Keycloak en panne : seule la connexion échoue.
#[tokio::test(flavor = "multi_thread")]
async fn sans_reglage_inchange_et_panne_keycloak_limitee_aux_etapes() {
    let idp = start_idp().await;
    // Keycloak configuré mais MESH_FEDERATION_REQUIRE_LOGIN absent : rien n'est exigé
    let a = authority("maison", "10.73.0.0/16", Some(&idp), false).await;
    assert!(!a.st.login_required());
    let (c, v) = call(a.console, "POST", "/api/console/federation/offers", OFFER).await;
    assert_eq!(c, 200, "{v}");
    let (c, _) = call(a.console, "POST", "/api/console/login/start", "{}").await;
    assert_eq!(c, 400, "pas de connexion à démarrer quand elle n'est pas exigée");
    // réglage à true mais Keycloak non configuré : rien n'est exigé non plus
    let n = authority("nord", "10.75.0.0/16", None, true).await;
    assert!(!n.st.login_required());
    let (c, _) = call(n.console, "POST", "/api/console/federation/offers", OFFER).await;
    assert_eq!(c, 200);
    // les deux réglages : Keycloak en panne -> message clair, et les autres routes continuent
    let b = authority("atelier", "10.74.0.0/16", Some(&idp), true).await;
    idp.down.store(true, Ordering::Relaxed);
    let (c, v) = call(b.console, "POST", "/api/console/login/start", "{}").await;
    assert_eq!(c, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("Keycloak injoignable"), "{v}");
    let (c, _) = call(b.console, "GET", "/api/console/federation", "").await;
    assert_eq!(c, 200, "la console reste utilisable");
    let (c, _) = call(b.console, "GET", "/api/console/overview", "").await;
    assert_eq!(c, 200);
    // retour de Keycloak : la connexion fonctionne à nouveau
    idp.down.store(false, Ordering::Relaxed);
    let (_, s) = login(&b, &idp, "alice").await;
    assert_eq!(s["state"], "ok");
}

/// Invitation « connexion requise » : l'enrôlement exige l'ID token, `owner_sub` est inscrit dans le certificat.
#[tokio::test(flavor = "multi_thread")]
async fn invitation_connexion_requise() {
    let idp = start_idp().await;
    let a = authority("maison", "10.73.0.0/16", Some(&idp), true).await;
    let (c, v) = call(a.console, "POST", "/api/console/codes", r#"{"ttl_secs":600,"max_uses":3,"note":"avec connexion","require_login":true}"#).await;
    assert_eq!(c, 200, "{v}");
    let link = v["url"].as_str().unwrap().to_string();
    assert_eq!(v["require_login"], true);
    let (_, plain) = call(a.console, "POST", "/api/console/codes", r#"{"ttl_secs":600,"max_uses":1,"note":"ordinaire"}"#).await;
    assert_eq!(plain["require_login"], false);
    // le client reçoit un 401 `login_required` sans consommer le code
    let code = link.rsplit('/').next().unwrap().split('#').next().unwrap().to_string();
    let enroll = |body: String| {
        let addr = a.public;
        async move {
            let (c, t) = tokio::task::spawn_blocking(move || http(addr, "POST", "/api/enroll", &[("Content-Type", "application/json")], &body)).await.unwrap();
            (c, serde_json::from_str::<Value>(&t).unwrap_or(Value::Null))
        }
    };
    let (c, v) = enroll(json!({ "code": code, "join_request": "x" }).to_string()).await;
    assert_eq!(c, 401, "{v}");
    assert_eq!((v["login_required"].as_bool(), v["oidc_issuer"].as_str()), (Some(true), Some(idp.issuer.as_str())));
    let (c, _) = enroll(json!({ "code": code, "join_request": "x", "id_token": "a.b.c" }).to_string()).await;
    assert_eq!(c, 401, "ID token invalide");
    // adhésion complète par le client : device flow, puis certificat avec owner_sub
    *idp.next_user.lock().unwrap() = "dave".into();
    let dir = std::env::temp_dir().join(format!("mesh-kc-join-{}", mesh_core::NodeId::random().unwrap().short()));
    std::fs::create_dir_all(&dir).unwrap();
    let prompted = Arc::new(AtomicBool::new(false));
    let p2 = prompted.clone();
    let hooks = mesh_node::JoinHooks { on_prompt: Arc::new(move |_| p2.store(true, Ordering::Relaxed)), cancel: Arc::new(AtomicBool::new(false)) };
    let cert = mesh_node::join_with_url_hooks(&dir, &link, "tel", 51820, &[], hooks).await.unwrap();
    assert!(prompted.load(Ordering::Relaxed));
    assert_eq!((cert.owner.as_deref(), cert.owner_sub.as_deref()), (Some("dave"), Some("sub-dave")));
    // une invitation ordinaire reste utilisable sans connexion
    let dir2 = std::env::temp_dir().join(format!("mesh-kc-join-{}", mesh_core::NodeId::random().unwrap().short()));
    std::fs::create_dir_all(&dir2).unwrap();
    let cert = mesh_node::join_with_url(&dir2, plain["url"].as_str().unwrap(), "tel2", 51821, &[]).await.unwrap();
    assert_eq!(cert.owner.as_deref(), Some("console"));
    // option refusée quand la connexion n'est pas exigée
    let n = authority("nord", "10.75.0.0/16", None, false).await;
    let (c, _) = call(n.console, "POST", "/api/console/codes", r#"{"ttl_secs":600,"max_uses":1,"require_login":true}"#).await;
    assert_eq!(c, 400);
}

/// Agrégation des flux : la console reprend les compteurs du statut de la réplique d'autorité et indique leur portée.
#[tokio::test(flavor = "multi_thread")]
async fn console_agrege_les_flux_du_statut_de_la_replique() {
    let (a, b) = (authority("maison", "10.73.0.0/16", None, false).await, authority("atelier", "10.74.0.0/16", None, false).await);
    let (_, v) = call(a.console, "POST", "/api/console/federation/offers", OFFER).await;
    let link = v["url"].as_str().unwrap().to_string();
    let (c, _) = call(b.console, "POST", "/api/console/federation/accept", &json!({ "link": link }).to_string()).await;
    assert_eq!(c, 200);
    // sans statut de nœud : zéro compteur, et la console le dit
    let (_, v) = call(a.console, "GET", "/api/console/federation", "").await;
    assert_eq!(v["traffic_node"], Value::Null);
    assert_eq!(v["federations"][0]["traffic"]["rx_bytes"], 0);
    // statut écrit par le moteur de la réplique avec des compteurs pour cet accord
    let mut views = mesh_crypto::federation::views(&mesh_node::federation::load_federation(&a.dir), &mesh_node::federation::local_ref(&a.dir).unwrap().mesh_id, mesh_core::now_secs());
    views[0].traffic = mesh_core::federation::FederationTraffic { rx_bytes: 1500, tx_bytes: 700, rx_packets: 3, tx_packets: 2, peers_seen: 1, peers_direct: 1, exits_used: 1, ..Default::default() };
    let st = mesh_dataplane::Status { node_name: "maison-auth".into(), updated_at: mesh_core::now_secs(), federations: views, ..Default::default() };
    std::fs::write(mesh_node::status_file(&a.dir), serde_json::to_vec(&st).unwrap()).unwrap();
    let (_, v) = call(a.console, "GET", "/api/console/federation", "").await;
    assert_eq!(v["traffic_node"], "maison-auth");
    let t = &v["federations"][0]["traffic"];
    assert_eq!((t["rx_bytes"].as_u64(), t["tx_bytes"].as_u64(), t["peers_seen"].as_u64(), t["exits_used"].as_u64()), (Some(1500), Some(700), Some(1), Some(1)), "{t}");
    // statut trop ancien : ignoré
    let old = mesh_dataplane::Status { updated_at: mesh_core::now_secs() - 600, ..st };
    std::fs::write(mesh_node::status_file(&a.dir), serde_json::to_vec(&old).unwrap()).unwrap();
    let (_, v) = call(a.console, "GET", "/api/console/federation", "").await;
    assert_eq!(v["traffic_node"], Value::Null);
    assert_eq!(v["federations"][0]["traffic"]["rx_bytes"], 0);
}
