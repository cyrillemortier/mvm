# rust-mesh en container (Docker / GitOps)

Le container exécute `mesh daemon`. Toute la configuration passe par des variables d'environnement.

Image publiée par la CI Gitea (`.gitea/workflows/`) sur Harbor :

| Tag | Publié par |
|---|---|
| `ghcr.io/cyrillemortier/mvm:latest`, `:main-<sha7>` | chaque push sur `main` (tous les jobs CI verts) |
| `ghcr.io/cyrillemortier/mvm:X.Y.Z`, `:stable` | tag `vX.Y.Z` (avec la GitHub Release : binaires Linux/Windows + APK) |

| Variable | Rôle |
|---|---|
| `MESH_INVITE` | invitation `rminv1.…` ; utilisée uniquement tant que le nœud n'a pas de mesh |
| `MESH_NODE_NAME` | nom du nœud (défaut : nom d'hôte) |
| `MESH_LISTEN_PORT` | port UDP (défaut 51820) |
| `MESH_SEEDS` | seeds supplémentaires `hôte:port`, séparés par des virgules |
| `MESH_AUTO_UP` | `true` : démarre le mesh au lancement (défaut : après un join/init réussi, ou état précédent) |
| `MESH_INIT_MESH_NAME`, `MESH_INIT_CIDR` | crée un nouveau mesh (ce nœud devient l'autorité) |
| `MESH_INIT_ROUTES` | avec `MESH_INIT_*` : sous-réseaux routés par le nœud fondateur, séparés par des virgules (ex. `192.168.100.0/24`) |
| `MESH_DNS_SHARE` | DNS partagés annoncés aux autres nœuds (Contrats v25) : `domaine=serveur[,serveur];domaine=serveur…` (ex. `priv.example.internal=192.168.100.200`) ; l'emporte sur `dns_share` de `node.toml`. Exige le rôle `dns` et des serveurs joignables par le mesh à travers ce nœud |
| `MESH_PRUNE_REVOKED_DAYS` | Purge des identités révoquées (Contrats v26) : nombre de jours après lesquels une identité révoquée est retirée de l'IPAM (défaut `7` ; `0` = immédiat ; `off` = jamais). Appliquée par le leader Raft ; l'entrée de la liste de révocation reste sauf certificat expiré. |
| `MESH_STATE_DIR` | état persistant (défaut de l'image : `/var/lib/rust-mesh`, à monter en volume) |
| `MESH_SOCKET` | socket IPC (défaut `/run/rust-mesh/meshd.sock`) |
| `MESH_WEB` | `off` : désactive la page de statut (sinon servie sur `<IP mesh>:MESH_WEB_PORT`, réservée aux clients du mesh) |
| `MESH_WEB_PORT` | port de la page de statut (défaut 8080) |
| `MESH_PORTAL_ADDR` | autorité : adresse d'écoute du portail d'enrôlement (ex. `0.0.0.0:8081`) ; absent = désactivé |
| `MESH_PUBLIC_URL`, `MESH_PRIVATE_URL` | URLs publique / privée du portail (ex. `https://mesh.mortier.live`, `https://mesh.priv.example.internal`) : contenu des QR et liens, `/api/info` |
| `MESH_ANDROID_CERT_SHA256` | empreinte(s) SHA-256 du certificat de signature de l'app Android (`/.well-known/assetlinks.json`) |
| `MESH_PORTAL_ADMIN_GROUP` | groupe voyant/révoquant tous les liens (défaut `admins`) |
| `MESH_RELAY_ADDR` | tout nœud : relais d'enrôlement (ex. `0.0.0.0:8081`), routes publiques relayées à l'autorité par le mesh (Contrats v7) |
| `RUST_LOG` | niveau de journalisation |

## Déployer un mesh : nom public propre à chaque mesh

Aucun nom d'hôte n'est écrit dans le code : l'URL publique d'un mesh vient du déploiement (`MESH_PUBLIC_URL`, `MESH_PRIVATE_URL`), puis voyage dans le lien
d'invitation, le bundle d'admission et le Hello de l'autorité (`relay_url`). Convention retenue : **`https://<uuid du mesh>.mortier.live`** (l'UUID rend le nom
unique et non devinable). `mesh.mortier.live` n'est que le nom du déploiement homelab actuel.

1. Créer le mesh (premier démarrage de l'autorité), puis lire son UUID : `mesh status` (ligne `UUID :`), `mesh status --json` (`mesh.mesh_uuid`) ou `GET /api/info`
   (`mesh_uuid`, plus `mesh_id` en hexadécimal). Le même UUID se lit dans le manifeste du mesh créé.
2. Écrire (GitOps) l'hôte `<uuid>.mortier.live` dans `MESH_PUBLIC_URL` et dans la route publique ; redéployer.
3. Route publique : une IngressRoute portant le label `cloudflare-tunnel.mortier.live/public: "true"` (le réconciliateur Cloudflare Tunnel publie alors l'hôte) vers le Service
   des pods (relais d'entrée, port 8082) ; le portail privé reste sur un autre hôte derrière oauth2-proxy.

```yaml
# Exemple (à adapter) : remplacer <uuid> par la valeur lue à l'étape 1
- name: MESH_PUBLIC_URL
  value: https://<uuid>.mortier.live
- name: MESH_PRIVATE_URL
  value: https://<uuid>.priv.example.internal
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: rust-mesh-public
  namespace: rust-mesh
  labels:
    cloudflare-tunnel.mortier.live/public: "true"
spec:
  entryPoints: [web]
  routes:
    - match: Host(`<uuid>.mortier.live`) && (PathPrefix(`/j/`) || PathPrefix(`/api/enroll`) || PathPrefix(`/api/info`) || PathPrefix(`/.well-known/`) || PathPrefix(`/relay`))
      kind: Rule
      services:
        - name: rust-mesh-portail
          port: 8082
```

L'application Android ouvre tout `https://*.mortier.live/j/…` (App Link) ; pour un autre domaine, adapter l'hôte du filtre d'intention de `AndroidManifest.xml`.

## Déployer un mesh à 3 votants en mémoire (0.5.0, Contrats v13 ; admission par jeton depuis 0.5.1, Contrats v14)

Trois pods identiques (StatefulSet, anti-affinité), **sans volume persistant, sans Secret, sans invitation stockée** : l'état de l'autorité vit en RAM (`emptyDir` en mémoire) et se réplique par le quorum (2 pods sur 3). Le pod 0 fonde le mesh (`MESH_INIT_*`, réservé au pod nommé par `MESH_INIT_NODE`) ; les pods 1 et 2 **s'admettent seuls** avec le jeton de compte de service Kubernetes de leur pod (audience dédiée, 10 minutes), reçoivent le rôle `authority` et sont promus votants par le quorum : aucune étape humaine, aucune clé d'état (`MESH_STATE_KEY_FILE`), aucun PVC. Les appareils (téléphones, PC) s'enrôlent toujours par un code à usage unique généré à la demande, qui ne vit que sur l'appareil invité ; plus tard, le seul secret protégé viendra de Keycloak.

Manifeste complet et versionné : [`k8s/rust-mesh.yaml`](k8s/rust-mesh.yaml) (StatefulSet de 3, Service headless `rust-mesh-raft`, un Service MetalLB UDP par pod `rust-mesh-0/1/2` en `.207/.208/.209`, RBAC, volume de jeton projeté, NetworkPolicy). À appliquer après suppression de l'ancien Deployment, du StatefulSet `rust-mesh-membre`, du PVC `rust-mesh-state` et du Secret `rust-mesh-invite` (plus utilisé).

| Variable | Rôle |
|---|---|
| `MESH_RAFT_STORAGE=memory` | défaut avec `MESH_RAFT=on` : journal, vote et instantanés en RAM ; `disk` : magasin scellé (`MESH_STATE_KEY_FILE`) |
| `MESH_INIT_NODE=<nom>` | seul ce nœud fonde le mesh, et seulement si aucune réplique ne porte déjà un mesh (avec l'admission par jeton) ; avec `MESH_INVITE`, il rejoint |
| `MESH_K8S_ADMISSION=on` | active l'admission par jeton (serveur d'admission sur chaque pod, adhésion des pods sans état) ; exige `MESH_RAFT_PEERS` |
| `MESH_K8S_TOKEN_FILE` | jeton projeté du pod, relu à chaque tentative (défaut `/var/run/secrets/rust-mesh/token`) |
| `MESH_K8S_AUDIENCE` | audience du jeton et de la validation TokenReview (défaut `rust-mesh`) |
| `MESH_K8S_SERVICE_ACCOUNT` | compte de service attendu dans le jeton (défaut `rust-mesh`) ; l'espace de noms vient de `POD_NAMESPACE` |
| `MESH_K8S_SERVICE` | Service headless des répliques (défaut `rust-mesh-raft`) : points d'entrée `http://<pod>.<service>:8083` déduits de `MESH_RAFT_PEERS` |
| `MESH_K8S_ENTRIES` | URL de base explicites des répliques (remplace la déduction ci-dessus) |
| `MESH_K8S_ADMISSION_ADDR` | écoute du serveur d'admission (défaut `0.0.0.0:8083`, réservé au cluster : ni Ingress, ni Service public) |
| `MESH_K8S_FOUNDER_WAIT` | secondes pendant lesquelles le fondateur cherche un quorum existant avant de fonder (défaut 10) |
| `MESH_K8S_AUTHORITY_KEY` | optionnel : empreinte (publique) de la clé d'autorité attendue (`mesh status`), épingle le mesh rejoint contre une usurpation du DNS du cluster |
| `POD_NAME`, `POD_NAMESPACE` | `fieldRef` du pod (requis : accès à l'API Kubernetes) |

### Comment un pod est admis

1. Un pod sans état (pas de `mesh.toml`) génère ses clés, lit son jeton projeté et envoie `POST /api/k8s/join` (`{ token, join_request }`) à une autre réplique, via le Service headless. Le port 8083 est un listener dédié (ni le portail 8081 exposé à Traefik, ni le relais 8082) : requêtes relayées par un proxy refusées, NetworkPolicy limitant le port aux pods `app=rust-mesh`. Une réplique sans mesh ou sans clé d'autorité répond 503 : le pod essaie les suivantes, puis réessaie toutes les 3 s.
2. La réplique qui reçoit la demande fait valider le jeton par l'API **TokenReview** (audience demandée explicitement), exige le nom d'utilisateur `system:serviceaccount:<ns>:rust-mesh`, un jeton lié à un pod (claim `authentication.kubernetes.io/pod-name`) dont le nom figure dans `MESH_RAFT_PEERS`, et un nom de nœud égal au nom du pod. Jeton absent, invalide, expiré, autre audience, autre compte de service, pod inconnu : **refus immédiat (403), rien n'est écrit**, et le pod s'arrête en erreur (pas de nouvelle tentative).
3. Une commande répliquée unique admet le pod avec le rôle `authority`, révoque toute autre identité du même nom (le pod relancé remplace l'ancien : même nom, même IP mesh) et renvoie le bundle d'admission. Le leader retire l'ancien votant révoqué du quorum et ajoute le nouveau.
4. Le fondateur relancé cherche d'abord un quorum (sonde `GET /api/k8s/state` des autres pods pendant `MESH_K8S_FOUNDER_WAIT` s) : si un pod porte un mesh, il **rejoint par jeton** au lieu de fonder ; il ne fonde que si tous répondent « sans mesh » ou si personne ne répond (première installation).

### Ancre du mesh, quorum perdu et mise à jour progressive (0.5.3, Contrats v15)

- **Ancre** : dès qu'un mesh est fondé, le leader écrit le ConfigMap `rust-mesh-ancre` (données **publiques** : `mesh_id`, `uuid`, `name`, `authority_key`, `founded_at` ; aucun secret). Le pod 0 (`MESH_INIT_NODE`) ne fonde **que si ce ConfigMap n'existe pas**. S'il existe et qu'aucune réplique ne porte le mesh (quorum perdu), le pod reste en `quorum perdu : récupération nécessaire` (`mesh status`, `kubectl logs`, pod non prêt) et rejoint si une réplique réapparaît. Un pod admis par jeton refuse un mesh qui ne correspond pas à l'ancre.
- **Récupération volontaire** (le quorum est définitivement perdu ; **tous les appareils devront se réenrôler**) : `kubectl -n rust-mesh delete configmap rust-mesh-ancre` ; le pod 0 le détecte en 5 s et fonde un nouveau mesh. Plus tard : parts de secours FROST (`mesh recover`) pour renaître sans réenrôler.
- **Mise à jour progressive** : `podManagementPolicy: OrderedReady`, `RollingUpdate` (un pod à la fois, `maxUnavailable` non écrit : effacé par l'API sans feature gate), `minReadySeconds: 20`, `PodDisruptionBudget` `minAvailable: 2`. La sonde `mesh ready` (exit 0 seulement pour le leader ou un votant ayant rattrapé le leader) empêche de relancer le pod suivant avant que le précédent soit revenu dans le quorum. Ne jamais repasser en `Parallel` : deux pods relancés ensemble détruisent le quorum en mémoire.

### RBAC

Voir le manifeste : `ServiceAccount rust-mesh` ; `Role` `pods` `get`/`patch` dans l'espace de noms (label du leader) et `configmaps` `get`/`create`/`update` (ancre du mesh) ; `ClusterRole` `tokenreviews.authentication.k8s.io` `create` (ressource sans espace de noms) lié au compte de service ; volume `projected` `serviceAccountToken` (`audience: rust-mesh`, `expirationSeconds: 600`) monté en lecture seule sur `/var/run/secrets/rust-mesh`.

Perte d'un pod : il repart vide et se réadmet seul (nouvelle identité, l'ancienne est révoquée puis retirée du quorum). Perte de **tous** les pods : l'état est perdu (voir Contrats v13, « Limites »). Pour offrir la sortie Internet : `mesh grant rust-mesh-0 exit` (pris en compte sans redémarrage).

Le dossier d'état est en RAM : la clé d'autorité et l'IPAM n'atteignent jamais un disque ; la limite mémoire du pod (384 Mi) compte ce stockage.

## Autorité répliquée (0.4.0, Contrats v11)

| Variable | Rôle |
|---|---|
| `MESH_RAFT=on` | active Raft sur ce nœud (il doit porter le rôle `authority`) |
| `MESH_RAFT_PEERS` | noms des répliques (`rust-mesh-0,rust-mesh-1,rust-mesh-2`) ; fixe aussi le nombre de répliques |
| `MESH_RAFT_ADDR` | écoute du transport Raft (défaut `0.0.0.0:7400`), annoncé sur l'IP mesh |
| `MESH_STATE_KEY_FILE` | fichier secret (32 octets, hex ou base64) : obligatoire dès 2 répliques en `MESH_RAFT_STORAGE=disk` ; inutile en `memory` (0.5.0) |
| `MESH_K8S_LEADER_LABEL=on` | le label `rust-mesh.mortier.live/leader=true` suit le leader Raft (remplace `MESH_K8S_LEADER_LEASE`) |

Migration d'une autorité unique : démarrer le pod fondateur avec `MESH_RAFT=on` + `MESH_STATE_KEY_FILE` (et `MESH_RAFT_PEERS`) sur le MÊME volume : l'état est importé, rien à réenrôler.
Créer les autres répliques par invitation `mesh invite --role authority --ttl 7d --uses 2` ; le leader les ajoute seul. **Depuis 0.5.0** : invitation normale puis `mesh grant <nœud> authority` (voir ci-dessus).

## Portail d'enrôlement (Contrats v5)

Sur l'autorité : `MESH_PORTAL_ADDR=0.0.0.0:8081`. Le portail fait confiance aux en-têtes `X-Forwarded-Email/User/Groups` posés par oauth2-proxy :
**le port ne doit être joignable que par oauth2-proxy et Traefik** (NetworkPolicy). Route publique (Cloudflare Tunnel) : uniquement `/j/`, `/api/enroll`, `/api/info`,
`/.well-known/`, directement vers le portail, avec suppression des en-têtes `X-Forwarded-Email/User/Groups` ; le reste (`/`, `/api/qr`, `/api/codes`) seulement en privé
derrière oauth2-proxy. La page de statut (port 8080 sur l'IP mesh) n'est pas publiée : elle n'est joignable que depuis le mesh.
Client : `mesh join https://mesh.mortier.live/j/<code>#ak=<empreinte>` (ou `MESH_INVITE` avec ce lien).

## Relais d'enrôlement : une seule URL publique, plusieurs pods (Contrats v7)

`MESH_RELAY_ADDR=0.0.0.0:8081` sur **n'importe quel nœud** (les 2 membres k3s, en plus de l'autorité qui garde `MESH_PORTAL_ADDR=0.0.0.0:8081`) démarre un relais
qui n'expose que `/j/<code>`, `/api/info`, `/api/enroll` et `/.well-known/assetlinks.json` et les transmet à l'autorité par le mesh
(`http://<IP mesh de l'autorité>:8080`, découverte via le statut ; 503 tant que le mesh n'est pas établi). Il ne lit ni n'ajoute aucune identité
(seuls `Content-Type`, `Accept` et `X-Forwarded-For` sont transmis), garde la limite de débit (10 enrôlements / min / IP) et répond 404 à tout le reste
(jamais `/api/mesh/*`, `/api/codes`, `/`).

Pour que `mesh.mortier.live` reste disponible si un pod tombe : un **Service unique** dont le sélecteur couvre l'autorité et les 2 membres
(même label sur les 3 pods), port 8081 -> 8081, derrière l'IngressRoute / le Cloudflare Tunnel public. Quel que soit le pod atteint, la demande arrive à l'autorité par le tunnel mesh.
Seule l'autorité porte `MESH_PUBLIC_URL`/`MESH_PRIVATE_URL` (c'est elle qui répond à `/api/info`). Sur les membres, le port 8081 ne doit être joignable que par Traefik / le tunnel
(NetworkPolicy), comme celui du portail. Le portail privé (`/`, `/api/qr`, `/api/codes`) reste réservé à l'autorité derrière oauth2-proxy.

L'API d'invitation par le mesh (`POST /api/mesh/codes`) est servie par l'autorité sur son IP mesh, port `MESH_WEB_PORT` (8080), aux seuls membres dont le certificat porte le droit d'inviter ;
elle n'est pas publiée. Droit d'inviter : `mesh invite --role invite` (nœud admis par invitation en ligne) ou case « peut inviter » du portail (administrateurs).

## Relais WSS et pod leader (0.3.0, Contrats v8)

- `MESH_RELAY_WS=on` : sert la route publique `/relay` (WebSocket) sur le serveur `MESH_RELAY_ADDR` (obligatoire). Premier message dans les 2 s :
  certificat de membre + défi signé ; sinon fermeture immédiate (code 1008), sans session. Limite par IP (`CF-Connecting-IP`), 2 sessions par nœud.
- `MESH_K8S_LEADER_LEASE=<nom>` : élection par Lease Kubernetes (bail 15 s, renouvellement 5 s). Le leader pose le label
  `rust-mesh.mortier.live/leader=true` sur son pod, les autres le retirent (un Service peut le sélectionner pour la route publique).
  Variables : `POD_NAMESPACE`, `POD_NAME` (downward API) ; compte de service monté (`/var/run/secrets/kubernetes.io/serviceaccount`).
- RBAC minimal (dans le namespace du déploiement) :

```yaml
kind: Role
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    verbs: ["get", "create", "update"]
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "patch"]
```

## Prérequis

`cap_add: NET_ADMIN`, périphérique `/dev/net/tun`, volume pour `/var/lib/rust-mesh`
(les clés d'identité et le certificat y vivent : sans volume, le nœud perd son identité à chaque recréation),
et le port UDP 51820 publié si le nœud doit être joignable. Voir `compose.example.yml`.

## Usage GitOps

1. Sur l'autorité (service systemd ou container avec `MESH_INIT_MESH_NAME`) : `mesh invite --ttl 1h --uses 1`
   (ou `docker exec <ctr> mesh invite`).
2. Stocker l'invitation comme secret (SOPS, sealed-secrets, …) et la passer en `MESH_INVITE`.
3. Au premier démarrage, le container rejoint le mesh en ligne et persiste son certificat dans le volume ;
   aux démarrages suivants `MESH_INVITE` est ignorée (l'invitation peut donc expirer ou être épuisée sans effet).
4. Les invitations ont une durée de vie et un nombre d'usages bornés : générez-en une par nœud.

## Build

```sh
docker build -f docker/Dockerfile -t rust-mesh .     # depuis la racine de rust-mesh
docker exec rust-mesh mesh status
```

## Déploiement k3s

Manifestes : `homelab-k8s/k8s/rust-mesh/` (Application ArgoCD `rust-mesh`). Nœud fondateur du mesh `homelab`, routeur de `192.168.100.0/24`, seed sur la VIP MetalLB `192.168.100.207:51820` (UDP). Réseau du pod, `NET_ADMIN` et `/dev/net/tun` ; `ip_forward` hérité du nœud (le démon ne l'écrit pas s'il vaut déjà 1, `/proc/sys` étant en lecture seule dans un pod). État et clé d'autorité sur un volume Longhorn.

## Nœud de sortie Internet (pod ou conteneur)

**Console d'administration** (Contrats v17, 0.6.0) : `MESH_CONSOLE_ADDR=$(POD_IP):8084` sur les répliques d'autorité (jamais `0.0.0.0`), Service `rust-mesh-console` et route Traefik sur le nom interne seulement (`https://mesh.priv.example.internal/`) : carte, nœuds, rôles `invite`/`exit`/`dns`, DNS partagés, révocation, invitations par QR. Réservée au réseau local.

**DNS du mesh** (Contrats v20, 0.7.0) : `MESH_DNS=on|off` (défaut `on`) et `MESH_DNS_SUFFIX` (défaut `<nom-du-mesh>.mesh`, ex. `homelab.mesh`) sur les répliques d'autorité, mêmes valeurs sur toutes (reprises dans le contexte signé, propagées aux appareils à la prochaine reconstruction du contexte). Les appareils résolvent `<nom-du-nœud>.<suffixe>` par un résolveur intégré au moteur (dernière adresse de l'espace du mesh, `10.73.255.254` : jamais attribuée) ; un pod garde le DNS du cluster (pas de systemd-resolved : avertissement sans effet).

**DNS partagés** (Contrats v25, 0.7.1) : un appareil hors du réseau (téléphone en 4G) ouvre `https://<uuid>.priv.example.internal/` ou tout `*.priv.example.internal` parce qu'un nœud du mesh annonce son DNS interne. Dans le manifeste, `MESH_DNS_SHARE=priv.example.internal=192.168.100.200` (AdGuard) est annoncé par `rust-mesh-0`, qui porte la route `192.168.100.0/24` : (1) `mesh grant rust-mesh-0 dns` sur l'autorité, puis `mesh renew` sur le pod (le rôle `dns` est hérité au remplacement du pod, comme `exit`), (2) `mesh dns status` sur n'importe quel appareil liste le domaine reçu (`priv.example.internal -> rust-mesh-0 (192.168.100.200) : utilisé`), la console l'affiche dans « DNS partagés ». Le serveur doit être l'IP mesh du nœud ou dans une route qu'il annonce, sinon l'annonce est ignorée (journal du pod : `DNS partagé … ignoré`). Les pods 1 et 2 reçoivent la même variable mais, sans rôle `dns` ni route, n'annoncent rien. Côté appareil : utilisation activée par défaut (`dns_use_shared` dans `node.toml`, `mesh dns shared on|off`, interrupteur Android « Utiliser les DNS partagés du mesh ») ; sur Linux/Windows/macOS, `~priv.example.internal` / règle NRPT / `/etc/resolver/priv.example.internal` sont posés (et mis à jour à chaud sous Linux, Windows et macOS quand un nœud annonce ou retire un domaine) ; sur Android tout passe déjà par le moteur. Un pod ne pose rien (pas de systemd-resolved). Ne pas confondre avec le DNS annoncé par une sortie (`MESH_EXIT_DNS`, résolveur générique).

**Rôles par défaut du réseau** (Contrats v16) : `MESH_DEFAULT_ROLES=member,invite` sur les répliques d'autorité donne le droit d'inviter à tout appareil enrôlé par code (seuls `member` et `invite` sont permis).

Un nœud peut offrir une sortie Internet (Contrats v12) : rôle `exit` accordé par l'autorité (`mesh grant <nœud> exit`, puis `mesh renew` sur le nœud, ou `mesh invite --role exit` à l'enrôlement) et opt-in `MESH_EXIT_NODE=on` (optionnel : `MESH_EXIT_DNS=<ip>`, résolveur annoncé aux clients).
Prérequis du conteneur : `NET_ADMIN` et `/dev/net/tun` (comme pour le subnet router), `ip_forward` actif (hérité du nœud k8s, le démon ne l'écrit pas s'il vaut déjà 1), outils `nft` et `ip` (présents dans l'image : `nftables`, `iproute2`). Le démon crée la table nft `inet rust_mesh` (forward + masquerade du CIDR du mesh vers tout ce qui n'est pas `mesh0`) et la retire à l'arrêt.
Un pod exit ne doit pas lui-même choisir une sortie. Docker positionne la policy FORWARD à DROP : ajouter une règle `DOCKER-USER` si les paquets ne sortent pas.
