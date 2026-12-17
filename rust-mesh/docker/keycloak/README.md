# Keycloak de test (enrôlement OIDC)

Keycloak **local, pour tests uniquement** : mode `start-dev` (base H2 embarquée, pas de HTTPS), publié sur
`127.0.0.1:8080` seulement. Le vrai Keycloak du homelab remplacera celui-ci (même configuration côté mesh :
`mesh oidc set --issuer … --client-id …`).

- Image : `quay.io/keycloak/keycloak:26.8.2` (tag vérifié sur quay.io).
- Console d'admin : <http://127.0.0.1:8080/admin/> — `admin` / `admin-dev-only`.
- Realm `rust-mesh` (importé au démarrage depuis `realm-rust-mesh.json`) :
  - client public `rust-mesh`, **OAuth 2.0 Device Authorization Grant activé** (`oauth2.device.authorization.grant.enabled`), pas de secret ;
  - mapper « groups » (group membership, noms courts) : le claim `groups` est dans l'ID token ;
  - `alice` / `alice-dev-pw`, groupe `mesh-users` ; `bob` / `bob-dev-pw`, aucun groupe.
- Émetteur (issuer) : `http://127.0.0.1:8080/realms/rust-mesh`.

## Utilisation

```sh
cd docker/keycloak
docker compose up -d            # ~20 s au premier démarrage (import du realm)
curl -s http://127.0.0.1:8080/realms/rust-mesh/.well-known/openid-configuration | head -c 200
docker compose down             # arrêt + suppression (les données sont éphémères)
```

Côté mesh (sur l'autorité) :

```sh
mesh oidc set --issuer http://127.0.0.1:8080/realms/rust-mesh --client-id rust-mesh --group mesh-users
mesh invite                     # exige OIDC par défaut dès que le mesh est configuré
mesh join <invitation>          # sur l'autre nœud : affiche l'URL + le code, attend la connexion
mesh nodes                      # colonne PROPRIÉTAIRE
```

L'URL `http://` n'est acceptée que sur la boucle locale (ou avec `MESH_OIDC_ALLOW_HTTP=1`) : en vrai, HTTPS obligatoire.

## Test de bout en bout

`bash scripts/e2e-oidc.sh` (sans sudo, docker requis) démarre Keycloak s'il ne tourne pas (et l'arrête à la fin ; `KEEP_KC=1` le
conserve), puis exécute autorité + joiner dans des netns `unshare -rn`. Un netns ne voit pas le `127.0.0.1` de l'hôte : le script
relaie `127.0.0.1:8080` dans chaque netns via un socket unix (`scripts/tcp-unix-relay.py` ; les sockets unix traversent les netns).
L'humain est simulé par `scripts/oidc-approve.py` (remplit le formulaire de connexion Keycloak) ; le produit suit le vrai device flow.
Vérifie : alice admise (certificat `owner=alice`, `mesh nodes`), bob refusé (politique de groupe), `mesh status` en attente
d'authentification, tunnel toujours actif Keycloak coupé.

## Rappels

- Mots de passe et secrets ci-dessus : développement uniquement. Ne jamais exposer ce container.
- Hors test, Keycloak en production : HTTPS, `start` (pas `start-dev`), base externe, hostname fixé, client `rust-mesh` public avec device grant,
  mapper `groups` sur le client.
