# Note de cadrage - Mesh VPN P2P distribué, souverain et auto-amorçable

> **Document d'origine (23/11/2026), non réécrit.** Avancement et reste à faire : [SUIVI-AVANCEMENT.md](../../SUIVI-AVANCEMENT.md). Index : [README.md](README.md).
>
> **Écarts décidés depuis :**
>
> | Sujet | Note (origine) | Décidé | Où |
> | --- | --- | --- | --- |
> | WireGuard | noyau Linux, userspace ailleurs | **userspace (boringtun) partout**, un seul code ; noyau = optimisation éventuelle | PROGRESS, ADR 1 |
> | Plan de contrôle | QUIC | messages UDP signés, **multiplexés sur le socket WireGuard** | CONTRACTS v1 |
> | Joignabilité sans port ouvert | bootstrap Cloudflare, punch | + **relais WSS** `/relay` par le tunnel (trames chiffrées de bout en bout), retour en direct après perçage | CONTRACTS v8-v9, ADR infra-0038 |
> | Enrôlement | Keycloak d'abord | codes 130 bits, QR, liens multi-entrées (`lan=`, `pub=`), rôle `invite` ; **Keycloak plus tard** (royaume dédié) | CONTRACTS v5-v7, ADR infra-0038 |
> | Résilience | voters, consensus | **Raft** 3 réplicas identiques (k3s), état chiffré ou en mémoire ; **FROST 2 sur 3** pour la clé d'autorité | CONTRACTS v11, ADR infra-0039 |
> | Clés des appareils | — | générées sur l'appareil, **aucun séquestre** | ADR infra-0039 |
> | Nom public | — | `<uuid>.mortier.live` par mesh, défini dans le GitOps | CONTRACTS v10, ADR infra-0039 |
> | Exit node (§18) | rôle approuvé | rôle `exit` accordé par l'autorité, choix par appareil, coupe-circuit en option | CONTRACTS v12 |
> | Services entre appareils | — | dans le mesh (capacités inscrites dans le certificat), jamais hors mesh | ADR infra-0039 |

**Statut :** proposition de cadrage / architecture initiale  
**Version :** 1.2 - crypto-agilité et profils post-quantiques (voir Annexes B et C)  
**Date :** 23 novembre 2026  
**Nom de travail :** `rust-mesh`  

---

## 1. Résumé exécutif

Le projet vise à construire un réseau privé maillé, distribué et léger, inspiré de l'expérience d'usage de Tailscale mais sans dépendance à un control plane SaaS permanent.

Le principe fondamental est de séparer strictement :

1. **l'amorçage de connectivité** : trouver au moins un membre du mesh ;
2. **l'authentification humaine** : Keycloak ;
3. **l'identité des devices** : identité cryptographique persistante ;
4. **l'admission et le membership** : état distribué et signé ;
5. **la découverte et le rendez-vous** : peers, LAN, état connu, Cloudflare Tunnel en transport de bootstrap ;
6. **le data plane** : tunnels P2P WireGuard ;
7. **le routage** : subnet routers et exit nodes ;
8. **la résilience** : élection d'une autorité de registre et réplication de l'état du mesh.

Cloudflare n'est **pas** le VPN, le relay nominal ou le data plane. Cloudflare Tunnel constitue uniquement un moyen garanti de joindre le homelab lorsque le device ne connaît ou ne peut joindre directement aucun peer du mesh. Une fois les peers introduits et le chemin P2P établi, le trafic n'emprunte plus Cloudflare.

Keycloak a également un rôle borné : authentifier l'utilisateur lors de l'enrôlement ou d'actions administratives. Les connexions ordinaires entre devices reposent ensuite sur leurs identités cryptographiques et sur l'état signé du mesh.

L'agent est envisagé en **Rust**, avec une architecture commune extrêmement portable : Linux, Windows, macOS, Android/iOS à terme, routeurs compatibles, SBC et homelab. Sur Linux, le data plane privilégie WireGuard kernel et les fonctions réseau natives du noyau ; un backend userspace peut être fourni pour les plateformes qui le nécessitent.

---

## 2. Vision

Créer un mesh privé qui respecte les propriétés suivantes :

- aucun port entrant à ouvrir sur le homelab ;
- aucun VPS obligatoire ;
- aucun control plane SaaS nécessaire au fonctionnement courant ;
- Cloudflare remplaçable et utilisé uniquement pour l'amorçage distant ;
- connexions P2P directes dès que possible ;
- tunnels établis indépendants de Cloudflare ; Cloudflare reste le rendez-vous de dernier recours (enrôlement distant, mobilité sans autre peer joignable) ;
- registre primaire (leader) obligatoirement situé dans le homelab ;
- mesh fonctionnel si Keycloak devient indisponible après admission ;
- mesh existant fonctionnel pendant une indisponibilité du leader ;
- possibilité d'introduire un nouveau device depuis un membre existant ;
- invitation transportable par QR code, lien, mail, fichier, NFC, etc. ;
- changement automatique des chemins lorsque la topologie réseau change ;
- possibilité de router des réseaux privés ;
- possibilité de sélectionner un **exit node** ;
- état distribué sans transformer chaque observation réseau en opération de consensus ;
- principe de moindre privilège dès l'enrôlement ;
- crypto-agilité par profils d'assurance versionnés ;
- établissement de clés hybride classique + post-quantique ;
- interdiction explicite des downgrades silencieux.

### Formule d'architecture

> **Cloudflare bootstraps connectivity. Keycloak bootstraps human trust. Device identity sustains trust. WireGuard carries data. The mesh sustains itself.**

---

## 3. Non-objectifs initiaux

La première version ne vise pas à :

- remplacer un SD-WAN d'entreprise complet ;
- construire un overlay BGP généraliste ;
- développer une nouvelle primitive cryptographique ;
- réimplémenter WireGuard ;
- fournir du routage FQDN/application dès le MVP ;
- exiger un consensus global sur la présence, le ping ou chaque changement d'endpoint ;
- rendre tous les téléphones membres votants du consensus ;
- garantir le P2P dans tous les cas sans possibilité future de relay : certains CGNAT/NAT symétriques peuvent rendre le hole punching impossible.

Cette dernière contrainte doit rester explicite. Un relay optionnel et auto-hébergeable pourra être ajouté ultérieurement sans en faire une dépendance nominale.

---

## 4. Principes structurants

### 4.1 Bootstrap n'est pas Data Plane

Un transport permettant de rejoindre le mesh ne doit jamais devenir implicitement le chemin permanent du trafic.

```mermaid
flowchart LR
    D[Device externe]
    CF[Cloudflare Tunnel]
    B[Bootstrap API du homelab]
    P[Peer du mesh]

    D -->|1. Bootstrap HTTPS| CF
    CF --> B
    B -->|2. Introduction / endpoints / identité| D
    P -->|3. NAT traversal| D
    D <-->|4. WireGuard P2P| P

    style CF stroke-dasharray: 5 5
```

Une fois l'étape 4 réalisée, le chemin Cloudflare peut être abandonné.

### 4.2 Identité humaine différente de l'identité device

- **Keycloak** authentifie une personne.
- Une clé d'identité device identifie cryptographiquement un nœud.
- Une clé WireGuard assure le transport réseau.

Ces identités ne doivent pas être confondues.

```mermaid
flowchart TB
    U[Utilisateur]
    KC[Keycloak]
    DI[Identité device Ed25519]
    MC[Membership certificate]
    WG[Clé WireGuard]
    M[Mesh]

    U -->|OIDC| KC
    KC -->|preuve d'identité lors de l'enrôlement| MC
    DI --> MC
    WG --> MC
    MC --> M
```

Une rotation WireGuard ne change donc pas l'identité logique du device.

### 4.3 Le leader n'est pas le data plane

Une perte du leader ne doit pas interrompre les tunnels existants.

Le leader intervient pour l'état autoritatif, notamment :

- admission ;
- révocation ;
- attribution d'une adresse ;
- validation des capacités sensibles ;
- modification des politiques ;
- délégations d'enrôlement.

Il n'est pas au milieu des communications P2P.

### 4.4 La latence ne doit pas provoquer l'élection

Le ping/RTT sert à sélectionner les meilleurs chemins et rendez-vous.

Il ne doit pas provoquer directement une élection de leader, au risque de générer du leader flapping lors d'un changement Wi-Fi/4G/5G.

L'élection dépend de la disponibilité et du quorum, avec timeouts et termes monotones.

---

## 5. Vue d'architecture globale

```mermaid
flowchart TB
    subgraph External[Extérieur du homelab]
        Phone[Téléphone]
        Laptop[Laptop]
        New[Device non enrôlé]
    end

    subgraph Bootstrap[Plan de bootstrap]
        CF[Cloudflare Tunnel]
    end

    subgraph Home[Homelab]
        BAPI[cloudflared x2 + Bootstrap API stateless]
        KC[Keycloak - realm dédié]
        R1[Node A - voter / leader potentiel]
        R2[Node B - voter]
        R3[Node C - voter]
        DNS[DNS interne]
        LAN[LAN / VLAN / services]
        EXIT[Exit node]
    end

    New -->|Bootstrap HTTPS distant| CF
    CF -->|tunnel sortant| BAPI
    BAPI -->|relaie vers le leader courant| R1
    BAPI -->|parcours OIDC limité| KC

    R1 <-->|Consensus état autoritatif| R2
    R2 <-->|Consensus état autoritatif| R3
    R3 <-->|Consensus état autoritatif| R1

    Phone <-.->|WireGuard P2P| R1
    Laptop <-.->|WireGuard P2P| R2
    Phone <-.->|WireGuard P2P si joignable| Laptop

    Phone -->|Full tunnel optionnel| EXIT
    Laptop -->|Routes privées| R2
    EXIT -->|NAT / routage| LAN
    R2 --> LAN
    LAN --> DNS
```

---

## 6. Les plans fonctionnels

### 6.1 Identity plane

Responsabilités :

- authentification utilisateur OIDC via Keycloak ;
- identité cryptographique des devices ;
- association user/device ;
- preuve cryptographique de membership ;
- rotation des clés ;
- expiration / révocation.

Proposition :

- identité device : Ed25519 ;
- transport P2P : WireGuard ;
- certificats/documents de membership signés ;
- clés privées générées localement et non exportées ;
- tokens Keycloak jamais utilisés comme identité permanente du tunnel WireGuard.

### 6.2 Membership plane

Responsabilités :

- création du mesh ;
- admission d'un device ;
- révocation ;
- rôles ;
- politiques ;
- attribution des IP mesh ;
- capacités approuvées ;
- délégations ;
- historique monotone des changements.

### 6.3 Discovery / rendezvous plane

Responsabilités :

- découverte LAN ;
- seeds connus ;
- introductions entre peers ;
- échange d'endpoints candidats ;
- réflexion d'endpoint (par un peer, ou STUN optionnel) et identification du type de NAT ;
- orchestration du hole punching ;
- bootstrap Cloudflare en dernier recours.

### 6.4 Data plane

WireGuard P2P entre les nœuds.

Le control plane ne transporte pas le trafic utilisateur.

### 6.5 Routing plane

Deux capacités principales :

- `subnet-router` ;
- `exit-node`.

---

## 7. Genesis et premier appairage

Deux étapes distinctes à ne pas confondre :

1. **Genesis du mesh** : initialisation du premier nœud registre **dans le homelab** (le registre primaire y réside par construction) ;
2. **Premier appairage d'un device personnel**, réalisé depuis l'intérieur du homelab : Keycloak est joignable directement, sans Cloudflare.

```mermaid
sequenceDiagram
    actor U as Utilisateur
    participant H as Nœud registre homelab
    participant KC as Keycloak
    participant D as Premier device

    U->>H: mesh init
    H->>H: Clé racine du mesh + identité + clé WireGuard
    H->>KC: Enregistrement du client OIDC du mesh
    H->>H: Voter unique + leader (term 1)
    U->>D: mesh join (sur le LAN)
    D->>H: Découverte LAN
    D->>KC: Authentification OIDC directe
    D->>H: JoinRequest (DeviceKey + WGKey)
    H-->>D: Membership certificate + état du mesh
    H-->>D: Seed de ré-entrée (QR / OTP / certificat)
```

Le **seed de ré-entrée** est ce qui permettra ensuite au device, ou à un autre device, de retrouver le mesh depuis l'extérieur. Il contient au minimum :

- le `MeshId` ;
- l'empreinte de la **clé racine du mesh**, pour authentifier le bootstrap de bout en bout (voir §8) ;
- l'URL du bootstrap Cloudflare ;
- un secret ou une preuve à usage limité (OTP, certificat client, capacité signée).

L'objet Genesis doit définir au minimum :

```yaml
mesh:
  id: uuid
  name: home-mesh
  epoch: 1
  address_space: 10.73.0.0/16
  root_public_key: ed25519:...
  created_at: timestamp

registry:
  node_id: uuid
  location: homelab
  identity_public_key: ...
  wireguard_public_key: ...

security:
  oidc_issuer: https://keycloak.internal/realms/home
  admission_policy: founder
  leader_eligibility: homelab-only
```

**Point d'attention quorum :** au Genesis, il n'existe qu'un seul voter. Tant que deux autres voters homelab n'ont pas été ajoutés, la perte de ce nœud gèle toute opération autoritative (admission, révocation). Ajouter les voters 2 et 3 fait partie de l'installation, pas d'une phase ultérieure.

---

## 8. Enrôlement depuis l'extérieur

Lorsque le nouveau device est hors homelab, le seed lui permet de joindre le bootstrap via Cloudflare Tunnel.

```mermaid
sequenceDiagram
    participant N as Nouveau Device
    participant CF as Cloudflare Tunnel
    participant R as Registry/Leader
    participant KC as Keycloak
    participant P as Peer homelab

    N->>CF: HTTPS bootstrap + seed
    CF->>R: Proxy vers Bootstrap API
    R-->>N: Challenge + paramètres OIDC
    N->>CF: Parcours OIDC (Authorization Code + PKCE)
    CF->>KC: Exposition limitée du realm dédié
    KC-->>N: Tokens courte durée (via CF)
    N->>N: Génère DeviceKey + WG Key
    N->>R: JoinRequest
    R->>R: Vérifie policy / approuve
    R-->>N: Membership + seeds + état du mesh
    N->>N: Découverte de son mapping UDP (réflexion)
    N->>R: Endpoints candidats
    R->>P: PeerIntroduction(N, endpoints) via le mesh
    R-->>N: Endpoints candidats de P
    par Hole punching initié par le homelab
        P-->>N: UDP
    and
        N-->>P: UDP
    end
    Note over N,P: Tunnel WireGuard P2P établi
    Note over N,CF: Session de bootstrap fermée
```

Le canal Cloudflare donne donc temporairement accès au strict nécessaire :

- bootstrap API ;
- parcours d'authentification Keycloak ;
- métadonnées nécessaires à la création du tunnel direct.

Il ne doit pas devenir un proxy général vers le LAN avant admission.

**Point d'attention : Cloudflare termine TLS.** Le contenu du canal de bootstrap est visible par Cloudflare. En conséquence :

- le protocole de bootstrap est **chiffré et authentifié de bout en bout au-dessus de HTTPS** (par exemple Noise ou HPKE) : les réponses sont signées par la clé racine du mesh, dont l'empreinte figure dans le seed, et chiffrées vers la clé éphémère du device ;
- les tokens OIDC qui transitent par Cloudflare sont de courte durée, liés au client du mesh (audience restreinte, PKCE), et immédiatement échangés contre le certificat de membre ;
- seul le realm dédié de Keycloak est exposé via le tunnel, sans console d'administration ;
- la Bootstrap API vérifie la validité du seed **avant** de relayer quoi que ce soit vers Keycloak ou le leader.

**Limite de la découverte via Cloudflare :** la Bootstrap API voit l'IP publique du device (en-tête `CF-Connecting-IP`), mais **pas** son mapping de port UDP. Elle ne suffit donc pas seule pour le hole punching (voir §15).

**Disponibilité du point d'entrée :** `cloudflared` tourne en au moins deux réplicas sur deux nœuds homelab ; la Bootstrap API est sans état et relaie vers le leader courant. Une élection de leader ne change donc jamais l'URL de bootstrap.

---

## 9. Invitations entre devices

Un membre du mesh peut créer une invitation utilisable par un nouveau device, qu'il soit lui-même :

- dans le homelab ;
- sur un autre LAN ;
- en 4G/5G ;
- déjà relié au mesh depuis Internet.

L'invitation propose plusieurs **seeds**.

Le nouveau device tente d'abord de joindre l'inviteur, puis le leader connu au moment de l'invitation, puis les autres chemins disponibles.

**Atteignabilité réelle des seeds.** Aucun nœud n'ouvre de port. Un seed n'est donc joignable directement que :

- sur le même LAN ou à proximité, ce qui correspond au cas typique du QR ;
- après un rendez-vous.

Pour une invitation à distance, par mail par exemple, le chemin réaliste est : bootstrap Cloudflare → le leader reconnaît l'invitation → l'inviteur (ou un nœud homelab) est notifié via le mesh et **initie** le hole punching vers le nouveau device. Les seeds `inviter` et `leader` servent donc surtout à **savoir qui solliciter**, pas à être contactés en direct depuis Internet.

```mermaid
flowchart TB
    I[Device invitant]
    T[JoinTicket signé]
    N[Nouveau Device]

    I --> T
    T -->|QR| N
    T -->|Mail / lien| N
    T -->|NFC / fichier| N

    N --> A[Seed 1 : inviter]
    N --> B[Seed 2 : leader connu]
    N --> C[Seed 3 : peer connu]
    N --> D[Seed 4 : bootstrap Cloudflare]

    A --> M[Mesh]
    B --> M
    C --> M
    D --> M
```

### 9.1 JoinTicket

Exemple conceptuel :

```yaml
version: 1
mesh_id: 3ce0...
invitation_id: 019c...
issuer_node_id: phone-cyrille
created_at: ...
expires_at: ...
nonce: ...

seeds:
  - type: peer
    node_id: phone-cyrille
    endpoints:
      - ...
  - type: leader
    node_id: home-01
    term: 72
    endpoints:
      - ...
  - type: cloudflare
    uri: ...

join_policy:
  requested_profile: personal-device
  requires_oidc: true
  approval: policy

mesh_root_fingerprint: ...
delegation_ref: ...   # délégation 'invite' détenue par l'émetteur
issuer_ephemeral_key: ...
signature: ...
```

Le ticket doit :

- être émis par un nœud porteur d'une délégation `invite` valide, référencée dans le ticket ;

- avoir une expiration courte ou configurable ;
- être signé ;
- être lié au MeshId ;
- contenir un nonce ;
- pouvoir être à usage unique ;
- ne jamais contenir de clé privée permanente.

### 9.2 Leader périmé dans l'invitation

Le leader enregistré dans le ticket est un **seed**, pas une autorité absolue.

```mermaid
sequenceDiagram
    participant N as Nouveau Device
    participant L72 as Ancien leader - term 72
    participant L73 as Leader courant - term 73

    N->>L72: Join / ticket
    L72-->>N: NOT_LEADER + term 73 + leader L73
    N->>L73: Join / ticket
    L73-->>N: Suite de l'admission
```

---

## 10. Politique d'admission

Une invitation et une autorisation sont deux concepts différents.

L'invitation permet de **trouver et contacter** le mesh.

La politique décide s'il est permis de le rejoindre.

Modes envisagés :

#### 10.1 Leader approval

Le leader doit approuver.

#### 10.2 Quorum approval

Pour un rôle sensible, par exemple :

- voter ;
- exit node ;
- subnet router ;
- administrateur du mesh.

#### 10.3 Delegated approval

Un membre reçoit une capacité signée lui permettant d'introduire un type limité de device.

Exemple :

```yaml
delegation:
  delegate: phone-cyrille
  permissions:
    - invite
  profiles:
    - personal-device
  max_uses: 3
  ip_pool: 10.73.200.0/29   # sous-pool pré-alloué
  expires_at: ...
```

Pour une admission sans leader joignable :

- la délégation embarque un **sous-pool d'adresses pré-alloué**, ce qui évite toute collision d'IP sans consensus ;
- `max_uses` est garanti **par délégué**, grâce à un compteur local, puis journalisé au retour du quorum ;
- le membre admis reçoit un certificat de **courte durée**, renouvelé en certificat normal une fois l'admission inscrite au journal.

#### 10.4 Quarantine admission

Le device devient membre avec un profil minimal :

```text
pending
 ├─ control plane minimal
 ├─ Keycloak
 ├─ DNS de bootstrap si nécessaire
 └─ AUCUN accès LAN général
```

Une approbation ultérieure lui attribue son profil définitif.

---

## 11. État distribué

Tout l'état ne doit pas utiliser le même niveau de cohérence.

### 11.1 État autoritatif / fortement cohérent

Candidats :

- membership ;
- révocations ;
- MeshId/epoch ;
- attribution IP ;
- rôles ;
- policies ;
- délégations ;
- validation `exit-node` ;
- validation `subnet-router` ;
- liste des voters ;
- terme de consensus.

Un journal répliqué convient à ces événements.

Exemple :

```text
1042 NODE_JOINED phone-cyrille
1043 IP_ASSIGNED phone-cyrille 10.73.0.18/32
1044 ROLE_GRANTED phone-cyrille personal-device
1045 EXIT_NODE_APPROVED home-router-01
1046 NODE_REVOKED old-tablet
```

### 11.2 État éventuellement cohérent

À diffuser par gossip / observations signées avec TTL :

- endpoints candidats ;
- last seen ;
- RTT ;
- connectivité directe ;
- type de NAT détecté ;
- préférence de chemin ;
- qualité réseau ;
- capacité instantanée ;
- hints de bande passante.

Aucun consensus n'est requis à chaque fois qu'un téléphone passe du Wi-Fi à la 5G.

---

## 12. Consensus / élection

Tous les devices exécutent le même cœur fonctionnel, mais tous ne doivent pas être voters.

En pratique :

- 3 voters pour un homelab standard ;
- éventuellement 5 pour une installation plus distribuée ;
- téléphones et laptops mobiles : followers/non-voters par défaut.

Le quorum doit rester disponible sur des machines relativement stables.

```mermaid
flowchart LR
    A[Home node A - voter]
    B[Home node B - voter]
    C[Home node C - voter]
    P[Phone - non voter]
    L[Laptop - non voter]

    A <-->|Replicated log| B
    B <-->|Replicated log| C
    C <-->|Replicated log| A

    A -.state.-> P
    B -.state.-> L
```

#### Règle importante

**RTT élevé != leader mort.**

Exemple de paramètres à valider expérimentalement :

```yaml
consensus:
  heartbeat_interval: 1s
  election_timeout_min: 4s
  election_timeout_max: 7s
```

Ces chiffres sont des points de départ, pas des valeurs normatives.

#### Éligibilité

Seuls des nœuds homelab ont le statut de voters et peuvent être éligibles au leadership (`leader_eligibility: homelab-only`). Cela garantit que le registre primaire reste dans le réseau et que la Bootstrap API, derrière `cloudflared`, peut toujours relayer vers lui via le LAN.

#### Changer de registre quand la latence se dégrade

Le besoin « changer de registre si le ping est trop grand » est couvert **sans élection** :

- **transfert volontaire de leadership**, mécanisme natif de Raft ;
- déclenché si la latence leader → quorum dépasse un seuil sur une fenêtre longue, par exemple 5 minutes ;
- avec hystérésis et délai minimal entre deux transferts ;
- uniquement vers un voter éligible et à jour du journal.

L'élection reste réservée à la perte effective du leader (absence de heartbeats).

---

## 13. Découverte et chaîne de connexion

Ordre logique suggéré pour retrouver le mesh :

1. tunnel P2P déjà existant ;
2. découverte LAN (peers connus, puis mDNS/broadcast) ;
3. peer du mesh encore connecté, utilisé comme rendez-vous ;
4. endpoints précédemment connus ;
5. inviter issu d'un JoinTicket ;
6. leader connu ;
7. autre peer répliqué ;
8. Cloudflare bootstrap.

```mermaid
flowchart TD
    S[Besoin de joindre/rejoindre le mesh]
    P{Peer actif ?}
    LAN{Peer local ?}
    K{Endpoint connu ?}
    I{Inviter joignable ?}
    L{Leader connu joignable ?}
    C[Cloudflare Bootstrap]
    M[Mesh atteint]

    S --> P
    P -->|oui| M
    P -->|non| LAN
    LAN -->|oui| M
    LAN -->|non| K
    K -->|oui| M
    K -->|non| I
    I -->|oui| M
    I -->|non| L
    L -->|oui| M
    L -->|non| C
    C --> M
```

---

## 14. Mobilité : sortie et retour dans le homelab

Le changement de réseau est un événement normal.

#### Exemple : Wi-Fi maison -> 5G

```mermaid
sequenceDiagram
    participant D as Téléphone
    participant X as Autre peer connecté
    participant CF as Bootstrap Cloudflare
    participant P as Peer homelab

    D->>P: WireGuard sur LAN
    Note over D: Wi-Fi perdu / 5G active
    D-xP: Ancien chemin LAN invalide
    D->>P: Roaming WireGuard vers l'endpoint public connu du homelab
    alt NAT du homelab permissif
        P-->>D: Handshake accepté, tunnel rétabli
    else Paquets filtrés par le NAT du homelab
        alt Un peer X du mesh est joignable
            D->>X: Demande de rendez-vous
            X->>P: Endpoints candidats de D via le mesh
        else Aucun peer joignable
            D->>CF: Bootstrap / rendez-vous
            CF->>P: Endpoints candidats de D
        end
        par Hole punching initié par le homelab
            P-->>D: UDP
        and
            D-->>P: UDP
        end
        Note over D,P: Tunnel WireGuard P2P rétabli
    end
```

#### Retour sur le LAN

La découverte LAN doit permettre un chemin direct sans passer par Cloudflare.

#### Conséquence assumée

Cloudflare reste une dépendance de **re-rendez-vous** pour la mobilité dans un cas précis : aucun autre peer n'est joignable et le NAT du homelab filtre selon l'endpoint. Les tunnels déjà établis n'en dépendent pas (voir §31).

---

## 15. NAT traversal

Le principal risque technique du projet est ici.

Briques :

- échange d'endpoints observés ;
- découverte du mapping NAT (réflexion, voir ci-dessous) ;
- détection de changements d'endpoint ;
- UDP hole punching coordonné ;
- WireGuard PersistentKeepalive lorsque pertinent ;
- sélection du meilleur candidat ;
- prise en compte des CGNAT et NAT symétriques.

Le mesh doit essayer d'obtenir :

```text
Device A <===== UDP/WireGuard direct =====> Device B
```

mais il faut accepter qu'un sous-ensemble des combinaisons de NAT puisse empêcher toute communication directe.

### Découverte du mapping UDP sans serveur externe

Le STUN classique suppose un serveur public, ce qui contredit le principe « aucun serveur externe ». Options :

| Option | Dépendance | Commentaire |
|---|---|---|
| Réflexion par un peer du mesh déjà joignable | aucune | Le peer renvoie l'IP:port source observé. Disponible en nominal, mais pas au tout premier contact. |
| Bootstrap API via Cloudflare | Cloudflare (déjà assumée) | Voit l'IP publique, **pas** le port UDP mappé : insuffisant seul. |
| STUN public | tiers supplémentaire | Simple ; limité à l'amorçage ; doit être configurable et désactivable. |
| UPnP / NAT-PMP / PCP sur la box | box | Ouvre dynamiquement un port : contraire au principe « aucun port entrant ». **Exclu par défaut.** |

**Recommandation :**

- réflexion par un peer en nominal ;
- STUN public optionnel pour le premier contact ;
- rafales et prédiction de port pour les NAT symétriques ;
- côté homelab, le nœud apprend aussi son propre mapping, que ce soit par réflexion via un peer ou au premier échange avec le device.

### Évolution possible : relay hors chemin nominal

Un relay pourrait être :

- facultatif ;
- auto-hébergeable ;
- annoncé comme une capacité du mesh ;
- utilisé uniquement après échec du direct ;
- chiffré de bout en bout de façon telle que le relay ne voie jamais le contenu.

Il ne fait pas partie du MVP imposé.

### Relay par un peer du mesh

Sans serveur externe, le relay naturel est **un nœud du mesh joignable par les deux parties**, typiquement un nœud homelab déjà connecté à chacune : `A ⇄ H ⇄ B`, routage via les IP mesh, sans que le chiffrement de bout en bout entre A et B ne soit affaibli.

Le cas résiduel sans solution est le suivant : les deux extrémités sont derrière un NAT symétrique ou un CGNAT strict, sans aucun peer commun joignable.

---

## 16. Data plane WireGuard

WireGuard assure les tunnels P2P.

Sur Linux : priorité au backend kernel.

Sur plateformes où cela est nécessaire : backend userspace avec intégration TUN/VPN native.

Chaque peer maintient :

```yaml
node_id: ...
mesh_ip: 10.73.0.18/32
identity_public_key: ...
wireguard_public_key: ...
endpoints:
  - ...
allowed_routes:
  - ...
```

Le membership signé lie l'identité logique à la clé WireGuard en cours.

---

## 17. Subnet Router

Un membre peut annoncer l'accès à un réseau derrière lui.

```mermaid
flowchart LR
    D[Device externe]
    R[Subnet router]
    LAN[192.168.1.0/24]
    K8S[192.168.20.0/24]

    D <-->|WireGuard| R
    R --> LAN
    R --> K8S
```

Exemple :

```yaml
capabilities:
  subnet_router:
    routes:
      - 192.168.1.0/24
      - 192.168.20.0/24
```

L'annonce doit être distincte de son **approbation**.

---

## 18. Exit Node

Un membre autorisé peut fournir une sortie Internet au reste du mesh.

```mermaid
flowchart LR
    D[Laptop sur Wi-Fi public]
    WG[WireGuard P2P]
    E[Exit node homelab]
    FW[Routage + NAT]
    NET[Internet]

    D -->|0.0.0.0/0 et éventuellement ::/0| WG
    WG --> E
    E --> FW
    FW --> NET
```

### 18.1 Permissions distinctes

Deux permissions :

- `may_advertise_exit_node` ;
- `may_use_exit_node`.

Un device compromis ne doit jamais pouvoir détourner le trafic du mesh simplement en annonçant `0.0.0.0/0`.

### 18.2 Modes client

#### Off

Le réseau local fournit Internet.

#### Split tunnel

Les CIDR privés passent par le mesh ; Internet reste local.

#### Full tunnel

```text
0.0.0.0/0 -> exit node
::/0      -> exit node, si IPv6 activé
```

### 18.3 Fail-open / fail-closed

**Fail-open** : si l'exit node disparaît, retour vers Internet local.

**Fail-closed** : aucun flux Internet ne peut contourner l'exit node.

Le mode fail-closed est particulièrement intéressant sur un Wi-Fi non fiable.

### 18.4 DNS

Modes :

- DNS local ;
- DNS mesh ;
- DNS via l'exit node.

En full tunnel, le profil sécurisé devrait privilégier le DNS du mesh afin d'éviter les fuites DNS et de résoudre les domaines internes.

### 18.5 Protection contre les boucles

L'endpoint physique WireGuard de l'exit node doit toujours rester accessible via l'uplink local du client.

```text
IP publique exit-node /32 -> gateway locale
0.0.0.0/0                -> interface mesh
```

Sinon le tunnel peut tenter de transporter ses propres paquets de transport.

---

## 19. Routage Linux

L'agent Rust orchestre le noyau au lieu de réimplémenter le routeur.

Briques :

- WireGuard kernel ;
- netlink ;
- tables de routage dédiées ;
- policy routing ;
- `nftables` ;
- conntrack ;
- IP forwarding ;
- NAT/masquerading pour exit node IPv4.

Isolation recommandée :

```text
interface       mesh0
routing table   dédiée mesh
fwmark          réservé mesh
nft table       inet mesh
```

Les règles doivent être :

- idempotentes ;
- auditées ;
- supprimables sans affecter Docker/Kubernetes ;
- transactionnelles autant que possible ;
- restaurables après redémarrage.

---

## 20. DNS

Le DNS doit être une fonction explicite du produit et non une conséquence implicite du tunnel.

Fonctions envisageables :

- noms de nodes : `phone-cyrille.mesh` ;
- domaines internes du homelab ;
- split DNS ;
- choix du resolver par profil ;
- DNS via exit node ;
- DNSSEC si resolver compatible.

Le routage par FQDN/app pourra être une évolution ultérieure nécessitant le suivi des réponses DNS et d'IP dynamiques.

---

## 21. Modèle de sécurité

### 21.1 Menaces principales

- vol d'un JoinTicket ;
- replay d'une invitation ;
- device membre compromis ;
- leader compromis ;
- fausse annonce d'exit node ;
- fausse annonce de route ;
- détournement d'un bootstrap ;
- vol de clé device ;
- DNS leak ;
- route leak ;
- split-brain du control plane ;
- rollback vers un ancien état de membership ;
- peer révoqué continuant à communiquer avec des peers n'ayant pas reçu la révocation ;
- usurpation de rendez-vous ;
- exposition excessive via Cloudflare bootstrap ;
- terminaison TLS par Cloudflare : lecture ou altération des messages de bootstrap et des tokens OIDC ;
- exposition publique de Keycloak via le tunnel.

### 21.2 Contrôles

- signatures Ed25519 ;
- mTLS/Noise/QUIC authentifié pour le control plane ;
- état monotone avec terme/index ;
- expiration des invitations ;
- nonce/usage unique ;
- profils pauvres par défaut ;
- approbation renforcée pour capacités sensibles ;
- rotation WireGuard ;
- révocation distribuée ;
- séparation bootstrap/data plane ;
- limitation du chemin Cloudflare aux APIs nécessaires ;
- protocole de bootstrap chiffré et signé de bout en bout au-dessus de HTTPS (empreinte de la clé racine dans le seed) ;
- Keycloak : realm dédié uniquement, PKCE, tokens courts, console admin non exposée ;
- journal d'audit signé ou append-only ;
- limitation de débit et anti-bruteforce ;
- secret zéro dans QR en dehors des capacités temporaires prévues.

---

## 21 bis. Crypto-agilité et résistance post-quantique

### 21b.1 Objectif et périmètre

Le système doit résister à la menace **Harvest Now, Decrypt Later** : un attaquant peut enregistrer aujourd'hui les échanges chiffrés, puis tenter de les déchiffrer lorsque des capacités quantiques suffisantes existeront.

La résistance post-quantique concerne en priorité :

1. l'établissement des secrets de session ;
2. l'authentification cryptographique des devices ;
3. les signatures de l'état autoritatif ;
4. la capacité à faire évoluer les algorithmes sans recréer le mesh.

Le chiffrement symétrique du data plane reste assuré par **ChaCha20-Poly1305** dans WireGuard. Le projet ne modifie ni le format réseau ni le handshake interne de WireGuard : un pré-handshake hybride produit un secret de 32 octets injecté dans le champ standard `PresharedKey`.

```mermaid
flowchart TB
    A[Peer A]
    B[Peer B]
    NEG[Négociation de profil signée]
    X[X25519 classique]
    K[ML-KEM post-quantique]
    HK[HKDF lié au transcript]
    PSK[PSK WireGuard - 32 octets]
    WG[WireGuard kernel / userspace]
    DATA[ChaCha20-Poly1305]

    A --> NEG
    B --> NEG
    NEG --> X
    NEG --> K
    X --> HK
    K --> HK
    HK --> PSK
    PSK --> WG
    WG --> DATA
```

### 21b.2 Pourquoi un mode hybride

Un algorithme post-quantique récent ne remplace pas immédiatement toute la cryptographie classique. Le profil combine :

- **X25519**, éprouvé contre les attaques classiques ;
- **ML-KEM**, standard post-quantique NIST pour l'établissement de clés ;
- un KDF qui lie les deux contributions au transcript complet.

La session reste protégée si au moins l'une des deux familles demeure sûre. Cette construction réduit le risque d'une faiblesse future découverte dans ML-KEM sans renoncer à la résistance post-quantique.

Les signatures suivent la même logique :

- Ed25519 + ML-DSA pour les opérations ordinaires ;
- SLH-DSA en signature supplémentaire pour les actes racine rares, afin de diversifier les hypothèses cryptographiques.

### 21b.3 Profils d'assurance cryptographique

L'utilisateur choisit un **profil d'assurance**, jamais une combinaison libre d'algorithmes non testée.

| Niveau | Profil | Établissement de clé | Signature device | Usage recommandé |
|---:|---|---|---|---|
| 4 | `PQ-HYBRID-MAX` | X25519 + ML-KEM-1024 | Ed25519 + ML-DSA-87 | racine, leader, voters, exit nodes, flux longue confidentialité |
| 3 | `PQ-HYBRID-BALANCED` | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 | profil par défaut, laptops, téléphones récents, serveurs |
| 2 | `PQ-HYBRID-LIGHT` | X25519 + ML-KEM-512 | Ed25519 + ML-DSA optionnel | devices contraints et non privilégiés |
| 1 | `CLASSICAL-HARDENED` | X25519 + PSK distribué par le mesh | Ed25519 | migration et plateformes legacy |
| 0 | `WIREGUARD-NATIVE` | X25519 | Ed25519 | compatibilité explicite et fortement restreinte |

#### Profil `PQ-HYBRID-MAX`

```yaml
identity:
  classical: ed25519
  post_quantum: ml-dsa-87
key_establishment:
  classical: x25519
  post_quantum: ml-kem-1024
  kdf: hkdf-sha512
wireguard:
  preshared_key: required
  psk_rotation: 15m
downgrade: deny
```

#### Profil `PQ-HYBRID-BALANCED` - valeur par défaut

```yaml
identity:
  classical: ed25519
  post_quantum: ml-dsa-65
key_establishment:
  classical: x25519
  post_quantum: ml-kem-768
  kdf: hkdf-sha384
wireguard:
  preshared_key: required
  psk_rotation: 1h
downgrade: deny
```

#### Profil `PQ-HYBRID-LIGHT`

```yaml
identity:
  classical: ed25519
  post_quantum: optional
key_establishment:
  classical: x25519
  post_quantum: ml-kem-512
  kdf: hkdf-sha256
wireguard:
  preshared_key: required
  psk_rotation: 6h
downgrade: policy
```

Les niveaux 0 et 1 ne sont pas post-quantiques. Ils sont réservés à la migration et ne doivent pas donner accès aux capacités `voter`, `leader`, `exit-node`, `subnet-router` ou `inviter`.

### 21b.4 Négociation et protection contre le downgrade

Le profil sélectionné est le plus fort supporté par les deux peers, sous réserve :

```text
selected >= minimum(peer A)
selected >= minimum(peer B)
selected >= minimum(policy du mesh)
```

Si aucune intersection ne satisfait les minima, la connexion échoue. Aucun fallback silencieux n'est autorisé.

Exemple accepté :

```text
A supporte : 4, 3, 2
B supporte : 3, 2, 1
Policy     : minimum 3
Résultat   : profil 3
```

Exemple refusé :

```text
A supporte : 4, 3
B supporte : 2, 1
Policy     : minimum 3
Résultat   : refus, jamais un downgrade vers 2
```

La négociation est signée et incluse dans le transcript :

```yaml
mesh_id: ...
session_id: ...
initiator_node_id: ...
responder_node_id: ...
offered_profiles:
  - pq-hybrid-max
  - pq-hybrid-balanced
minimum_profile: pq-hybrid-balanced
selected_profile: pq-hybrid-balanced
algorithm_registry_version: 1
nonce: ...
timestamp: ...
transcript_hash: ...
signatures:
  classical: ...
  post_quantum: ...
```

L'identifiant du profil référence une définition immuable. Modifier un algorithme crée une nouvelle version de profil, jamais une mutation silencieuse d'un profil existant.

### 21b.5 Dérivation du PSK WireGuard

```text
classical_secret = X25519(...)
pq_secret        = ML-KEM.Decapsulate(...)

combined_secret = HKDF-Extract(
    salt = transcript_hash,
    IKM  = classical_secret || pq_secret
)

wireguard_psk = HKDF-Expand(
    combined_secret,
    "rust-mesh/wireguard-psk/v1" ||
    MeshId || NodeA || NodeB || SessionEpoch || SelectedProfile,
    32
)
```

Le transcript lie le secret :

- au mesh ;
- aux deux devices ;
- au profil négocié ;
- aux algorithmes exacts ;
- à l'epoch de session ;
- aux nonces anti-rejeu.

Les secrets intermédiaires sont effacés de la mémoire (`zeroize` côté Rust). Le PSK n'est jamais écrit en clair dans les logs ni stocké durablement après remplacement.

### 21b.6 Pré-handshake post-quantique

Le contrôle PQ ne doit pas être ajouté directement aux datagrammes du handshake WireGuard : les clés et ciphertexts ML-KEM augmentent fortement la taille, avec un risque de fragmentation UDP et de rejet par les middleboxes.

Le projet utilise un protocole compagnon :

1. ouverture d'un canal de contrôle authentifié ;
2. négociation signée du profil ;
3. échange X25519 + ML-KEM ;
4. génération du PSK ;
5. installation atomique du même PSK chez les deux peers ;
6. établissement ou renouvellement WireGuard ;
7. destruction des secrets intermédiaires.

Le canal peut être transporté par QUIC ou TLS 1.3. Lorsqu'un stack TLS compatible est disponible, le groupe hybride standardisé `X25519MLKEM768` est préféré pour `PQ-HYBRID-BALANCED`. Le protocole applicatif conserve malgré tout son propre binding au `MeshId`, aux NodeIds et au profil.

### 21b.7 Signatures et racine du mesh

Les signatures fréquentes utilisent :

```text
Ed25519 + ML-DSA-65       # BALANCED
Ed25519 + ML-DSA-87       # MAX
```

La racine du mesh et les opérations rares utilisent une triple signature :

```text
Ed25519 + ML-DSA-87 + SLH-DSA
```

Cela concerne notamment :

- Genesis ;
- rotation de la clé racine ;
- ajout ou retrait d'un voter ;
- modification du minimum cryptographique global ;
- snapshots autoritatifs périodiques ;
- procédure de récupération d'urgence.

SLH-DSA apporte une hypothèse fondée sur les fonctions de hachage, indépendante des constructions sur réseaux euclidiens de ML-DSA. Son coût supérieur est acceptable pour ces opérations rares.

### 21b.8 Rotation et rekeying

| Élément | Politique initiale |
|---|---:|
| Clés de session WireGuard | gérées par WireGuard |
| PSK `PQ-HYBRID-MAX` | 15 minutes |
| PSK `PQ-HYBRID-BALANCED` | 1 heure |
| PSK `PQ-HYBRID-LIGHT` | 6 heures |
| Changement d'endpoint | rotation immédiate |
| Reconnexion après veille longue | rotation immédiate |
| Clé WireGuard statique | 30 à 90 jours |
| Clé d'identité device | 1 à 3 ans ou incident |
| Clé racine du mesh | longue durée, rotation exceptionnelle |

Le renouvellement utilise deux epochs : l'epoch `N` reste actif pendant la préparation de `N+1`, avec une courte fenêtre de recouvrement. Si l'installation de `N+1` échoue, le tunnel existant reste actif, mais il n'y a jamais de fallback vers un profil plus faible.

```mermaid
sequenceDiagram
    participant A as Peer A
    participant B as Peer B
    participant WG as WireGuard

    Note over A,B: PSK epoch 104 actif
    A->>B: RekeyOffer(epoch 105, profils)
    B-->>A: RekeyAccept(profil sélectionné)
    par Échange hybride
        A->>B: Offre X25519 + ML-KEM
    and
        B->>A: Réponse X25519 + ML-KEM
    end
    A->>A: Dérive PSK 105
    B->>B: Dérive PSK 105
    A->>WG: Prépare PSK 105
    B->>WG: Prépare PSK 105
    A->>B: Commit epoch 105
    B-->>A: CommitAck epoch 105
    Note over A,B: Fenêtre de recouvrement courte
    A->>A: Efface secrets epoch 104
    B->>B: Efface secrets epoch 104
```

### 21b.9 Politique par rôle

| Capability / rôle | Minimum recommandé |
|---|---|
| racine du mesh | `PQ-HYBRID-MAX` + triple signature racine |
| leader / voter | `PQ-HYBRID-MAX` |
| exit node | `PQ-HYBRID-MAX` |
| subnet router | `PQ-HYBRID-BALANCED` |
| inviter | `PQ-HYBRID-BALANCED` |
| personal-device | `PQ-HYBRID-BALANCED` |
| guest / device contraint | `PQ-HYBRID-LIGHT` |
| legacy | niveaux 0/1, profil isolé, aucune capability sensible |

### 21b.10 Crypto-agilité opérationnelle

Le control plane réplique un registre signé des profils :

```yaml
algorithm_registry:
  version: 1
  profiles:
    pq-hybrid-balanced-v1:
      status: preferred
      not_before: ...
      deprecated_after: null
    classical-hardened-v1:
      status: legacy
      deprecated_after: ...
```

Les états possibles sont :

- `preferred` ;
- `allowed` ;
- `legacy` ;
- `deprecated` ;
- `forbidden`.

Une transition cryptographique suit :

1. publication de la nouvelle suite avec compatibilité parallèle ;
2. observation de la couverture des devices ;
3. passage en `preferred` ;
4. relèvement du minimum par rôle ;
5. période de grâce explicite ;
6. passage de l'ancienne suite en `forbidden`.

### 21b.11 Contraintes d'implémentation Rust

Exigences :

- ne pas implémenter soi-même ML-KEM, ML-DSA ou SLH-DSA ;
- utiliser des bibliothèques auditées et, si nécessaire, des bindings vers une implémentation reconnue ;
- vérifier la résistance aux attaques temporelles et la gestion des erreurs de décapsulation ;
- utiliser `zeroize`, types secrets non sérialisables par défaut et redaction automatique dans `Debug` ;
- tests par vecteurs NIST ;
- fuzzing du parseur et du state machine ;
- tests de downgrade, replay, confusion de profil et key-compromise impersonation ;
- SBOM et versions cryptographiques inventoriées ;
- possibilité de désactiver rapidement une suite par policy signée.

Le choix précis des crates fait l'objet d'un ADR et d'une revue de maturité. La conformité à un standard ne suffit pas : la qualité de l'implémentation, l'audit, la maintenance, les protections side-channel et la disponibilité sur toutes les plateformes sont déterminants.

### 21b.12 Configuration consolidée

```yaml
cryptography:
  policy:
    preferred: pq-hybrid-balanced-v1
    minimum: pq-hybrid-balanced-v1
    downgrade: deny

  role_minimums:
    mesh-root: pq-hybrid-max-v1
    leader: pq-hybrid-max-v1
    voter: pq-hybrid-max-v1
    exit-node: pq-hybrid-max-v1
    subnet-router: pq-hybrid-balanced-v1
    inviter: pq-hybrid-balanced-v1
    personal-device: pq-hybrid-balanced-v1
    guest: pq-hybrid-light-v1

  profiles:
    pq-hybrid-max-v1:
      kem: [x25519, ml-kem-1024]
      signatures: [ed25519, ml-dsa-87]
      kdf: hkdf-sha512
      psk_rotation: 15m

    pq-hybrid-balanced-v1:
      kem: [x25519, ml-kem-768]
      signatures: [ed25519, ml-dsa-65]
      kdf: hkdf-sha384
      psk_rotation: 1h

    pq-hybrid-light-v1:
      kem: [x25519, ml-kem-512]
      signatures: [ed25519]
      kdf: hkdf-sha256
      psk_rotation: 6h

  root:
    signatures: [ed25519, ml-dsa-87, slh-dsa]

  legacy:
    allowed_roles: [guest]
    forbidden_capabilities:
      - voter
      - leader
      - exit-node
      - subnet-router
      - inviter
```

### 21b.13 Limites et points ouverts

- le pré-handshake PQ augmente la taille et la latence du control plane ;
- le mobile doit limiter les renouvellements lorsqu'il dort, sans dépasser la durée maximale du profil ;
- les bibliothèques et APIs PQ des plateformes ne sont pas encore aussi homogènes que X25519/Ed25519 ;
- les profils doivent évoluer avec les recommandations NIST/IETF ;
- une PSK WireGuard dérivée par un échange PQ protège le futur trafic, mais ne transforme pas rétroactivement un ancien tunnel classique en tunnel post-quantique ;
- l'authentification post-quantique de Keycloak/TLS est un sujet distinct du tunnel P2P : le protocole de membership doit donc conserver ses signatures PQ de bout en bout.

---

## 22. Modèle de rôles indicatif

| Rôle | Join devices | Voter | Utiliser exit | Annoncer exit | Subnet router | Administrer |
|---|---:|---:|---:|---:|---:|---:|
| guest | non | non | non | non | non | non |
| personal-device | selon délégation | non | oui | non | non | non |
| server | non | optionnel | oui | non | oui si approuvé | non |
| trusted-router | non | optionnel | oui | oui si approuvé | oui | non |
| homelab-voter (seul éligible leader) | oui | oui | oui | optionnel | optionnel | limité |
| admin | oui | possible | oui | oui | oui | oui |

Ce tableau définit des profils par défaut, pas une limitation du moteur de policy.

---

## 23. État d'un nœud

Exemple conceptuel :

```yaml
node:
  id: 019c...
  name: phone-cyrille
  mesh_ip: 10.73.0.18/32

identity:
  algorithm: ed25519
  public_key: ...
  membership_certificate: ...

wireguard:
  public_key: ...
  rotated_at: ...

roles:
  - personal-device

capabilities:
  - rendezvous

observations:
  endpoints:
    - endpoint: ...
      type: observed
      expires_at: ...
  nat_type: ...
  last_seen: ...
```

---

## 24. Organisation Rust proposée

```text
rust-mesh/
├── mesh-core/           # primitives, IDs, modèles, erreurs
├── mesh-crypto/         # profils, KEM, signatures, KDF, rotation, zeroization
├── mesh-identity/       # identité device + intégration OIDC
├── mesh-membership/     # membership, rôles, policies
├── mesh-consensus/      # journal répliqué / élections
├── mesh-gossip/         # état éphémère
├── mesh-discovery/      # LAN, seeds, rendezvous
├── mesh-nat/            # STUN + hole punching
├── mesh-wireguard/      # abstraction kernel/userspace + injection PSK atomique
├── mesh-crypto-policy/  # registre versionné, négociation et anti-downgrade
├── mesh-routing/        # routes, marks, DNS, exit/subnet
├── mesh-invite/         # JoinTicket, QR/deeplink
├── mesh-bootstrap/      # transports bootstrap
│   ├── peer
│   ├── lan
│   └── cloudflare
├── mesh-storage/        # log, snapshots, cache local
├── mesh-agent/          # daemon
└── mesh-cli/            # administration
```

#### Technologies candidates

- Tokio : runtime async ;
- QUIC + rustls : control plane ;
- Ed25519 : identité/signatures ;
- WireGuard kernel lorsque disponible ;
- backend WireGuard userspace lorsque requis ;
- netlink/nftables sur Linux ;
- CBOR ou Protobuf pour messages versionnés ;
- OpenRaft ou implémentation équivalente pour le consensus ;
- SQLite/redb/sled-like à évaluer pour stockage local ;
- QR codec pour JoinTicket ;
- OIDC Keycloak.

Le choix de bibliothèque exact doit faire l'objet d'un spike de maintenance, portabilité, auditabilité et sécurité avant engagement.

---

## 25. API protocolaire indicative

Le protocole devrait être versionné dès le départ.

```text
/v1/bootstrap
/v1/join
/v1/invitations
/v1/members
/v1/routes
/v1/capabilities
/v1/revocations
/v1/state/snapshot
/v1/state/events
```

Exemples de messages internes :

```text
Hello
PeerIntroduction
CandidateEndpoint
PunchRequest
JoinRequest
JoinAccepted
JoinRejected
NotLeader
LeaderHint
StateSnapshot
StateDelta
RouteAnnouncement
CapabilityAnnouncement
Revocation
KeyRotation
```

Le protocole doit gérer explicitement les versions et l'ignorance de champs inconnus pour permettre une évolution progressive du mesh.

---

## 26. Machine à états d'un device

```mermaid
stateDiagram-v2
    [*] --> Uninitialized
    Uninitialized --> Seeded: QR / OTP / Certificat / Link
    Seeded --> Bootstrap: seed valide
    Bootstrap --> Authenticating: mesh trouvé
    Authenticating --> Pending: identité Keycloak valide
    Pending --> Member: approuvé
    Pending --> Rejected: refus / expiration
    Member --> Connected: peer direct trouvé
    Connected --> Reconnecting: changement réseau / peer perdu
    Reconnecting --> Connected: direct / invitation / rendezvous
    Reconnecting --> Bootstrap: aucun peer connu joignable
    Member --> Revoked: révocation
    Connected --> Revoked: révocation reçue
    Revoked --> [*]
```

---

## 27. Machine à états pour un chemin P2P

```mermaid
stateDiagram-v2
    [*] --> Unknown
    Unknown --> Candidate: endpoint connu
    Candidate --> Punching: coordination
    Punching --> Direct: handshake WireGuard OK
    Punching --> Failed: timeout
    Direct --> Degraded: pertes / endpoint change
    Degraded --> Direct: récupération
    Degraded --> Candidate: nouvel endpoint
    Failed --> Candidate: nouveau candidat
    Failed --> RelayCandidate: évolution future
```

---

## 28. Observabilité

L'agent devrait exposer localement :

- statut du mesh ;
- leader courant ;
- terme/index appliqué ;
- âge du dernier état autoritatif ;
- peers ;
- RTT ;
- transport actif : LAN/direct/relay futur ;
- endpoint local/distant ;
- état WireGuard ;
- routes ;
- exit node sélectionné ;
- bytes RX/TX ;
- changements d'endpoint ;
- tentatives de bootstrap ;
- erreurs NAT traversal ;
- profil cryptographique négocié ;
- epoch et âge du PSK ;
- échecs de négociation ou tentatives de downgrade ;
- couverture PQ des membres ;
- état consensus sur les voters.

Prometheus peut être un exporteur optionnel sur les nœuds serveur.

Exemple CLI :

```text
$ mesh status
Mesh       home-mesh
Node       laptop-cyrille
IP         10.73.0.21
State      connected
Leader     home-node-02
Term       73
Peer       home-node-02 direct 31ms
Exit       home-router-01
DNS        10.73.0.53
```

---

## 29. CLI envisagée

```bash
mesh init
mesh join <ticket>
mesh invite create
mesh invite create --profile personal-device --ttl 10m
mesh status
mesh peers
mesh routes
mesh exit-node list
mesh exit-node use home-router-01
mesh exit-node disable
mesh exit-node use home-router-01 --fail-closed
mesh node approve <id>
mesh node revoke <id>
mesh capability approve <node> exit-node
mesh debug nat
mesh debug path <peer>
mesh crypto status
mesh crypto profiles
mesh crypto coverage
mesh crypto rekey <peer>
```

---

## 30. Configuration indicative

```yaml
mesh:
  name: home-mesh
  address_space: 10.73.0.0/16

identity:
  oidc:
    issuer: https://keycloak.internal/realms/home
    client_id: rust-mesh

bootstrap:
  strategies:
    - connected_peer
    - lan
    - known_endpoint
    - invite_seed
    - known_leader
    - cloudflare

nat:
  reflection: mesh-peers
  public_stun: []             # optionnel, vide = aucun tiers
  upnp: false                 # aucun port entrant

consensus:
  voter: true                 # nœuds homelab uniquement
  leader_eligibility: homelab-only
  heartbeat_interval: 1s
  election_timeout_min: 4s
  election_timeout_max: 7s
  leadership_transfer:
    latency_threshold: 150ms  # à calibrer
    window: 5m
    min_interval: 30m

network:
  interface: mesh0
  listen_port: auto
  persistent_keepalive: adaptive

routing:
  subnet_router: false
  exit_node: false

dns:
  mode: mesh

security:
  default_join_profile: pending
  invitation_default_ttl: 10m

cryptography:
  preferred: pq-hybrid-balanced-v1
  minimum: pq-hybrid-balanced-v1
  downgrade: deny
```

La configuration complète des profils est définie au §21b.12.

---

## 31. Haute disponibilité et scénarios de panne

### Cloudflare indisponible

- peers connectés : aucun impact ;
- peers capables de retrouver un membre : aucun impact ;
- nouveau device sans seed peer utilisable : bootstrap distant indisponible jusqu'au retour d'un chemin ;
- device itinérant qui change de réseau sans autre peer joignable : reconnexion au homelab impossible si le NAT du homelab filtre le roaming. Il s'agit de la dépendance de re-rendez-vous assumée.

### Keycloak indisponible

- trafic existant : aucun impact ;
- tunnels P2P : aucun impact ;
- admission nécessitant OIDC : bloquée, sauf délégation préaccordée (§10.3) ;
- opérations sensibles nécessitant ré-authentification : bloquées selon policy.

### Leader indisponible

- data plane : aucun impact ;
- voters homelab élisent un nouveau leader ;
- la Bootstrap API relaie automatiquement vers le nouveau leader ;
- opérations autoritatives suspendues pendant l'élection ;
- état éphémère/discovery continue.

### Perte du quorum

- data plane existant : conservé ;
- aucune modification autoritative risquée ;
- système en lecture seule pour le membership ;
- pas de nouvelle validation de rôle sensible.

### Exit node indisponible

- profil fail-open : Internet local ;
- profil fail-closed : trafic bloqué ;
- secours : sélection d'un autre exit node approuvé si configuré.

---

## 32. Cohérence et partitions réseau

Le système doit privilégier la sécurité du membership plutôt que la disponibilité des mutations.

En partition :

- les tunnels déjà autorisés continuent ;
- les snapshots locaux permettent la validation cryptographique ;
- la minorité du consensus ne peut pas créer une nouvelle vérité autoritative ;
- les observations réseau continuent à évoluer localement ;
- les nouveaux membres nécessitant une décision autoritative attendent un quorum, sauf délégation cryptographiquement préaccordée.

Cela réduit le risque de split-brain du membership.

---

## 33. Révocation

Une révocation doit être un événement autoritatif de haute priorité.

Après réception :

1. retirer le peer des configurations WireGuard ;
2. retirer les routes annoncées par le peer ;
3. invalider ses capacités ;
4. refuser ses JoinTickets/délégations ;
5. interrompre les sessions de control plane ;
6. propager rapidement le delta de révocation.

Un peer restant hors ligne longtemps doit resynchroniser l'état avant d'être considéré pleinement opérationnel.

---

## 34. Rotation de clés

Il faut permettre :

- rotation WireGuard sans changement de NodeId ;
- rotation de clé identité avec procédure renforcée ;
- remplacement d'un device ;
- récupération contrôlée.

Exemple :

```text
NodeId constant
   |
   +-- Identity Key v3
   |
   +-- WG key #148
```

La rotation doit être journalisée et signée.

---

## 35. Audit

Événements à conserver :

- création du mesh ;
- login/admission ;
- invitations créées et consommées ;
- joins/refus ;
- changement de rôle ;
- approbation d'exit node ;
- annonce/retrait de routes ;
- révocations ;
- rotations de clés ;
- changements de voters ;
- élections ;
- changements de policy.

Le journal réseau très volumineux (RTT, endpoint observé) ne doit pas polluer l'audit autoritatif.

---

## 36. Portabilité

### Linux

Cible de référence du MVP :

- WireGuard kernel ;
- netlink ;
- nftables ;
- systemd facultatif ;
- binaire statique ou dépendances minimales.

### Windows

À prévoir :

- Wintun / backend WireGuard adapté ;
- service Windows ;
- gestion des routes/DNS native.

### macOS

- Network Extension/TUN selon distribution ;
- daemon + UI éventuelle.

### Android / iOS

- librairie Rust partagée ;
- enveloppe native ;
- APIs VPN système ;
- traitement spécifique des contraintes background/mobile.

L'objectif `ultra-léger` doit être mesuré sur :

- taille du binaire ;
- RAM idle ;
- CPU idle ;
- batterie mobile ;
- temps de reconnexion ;
- débit ;
- coût du chiffrement ;
- fréquence des wakeups.

---

## 37. Performance : objectifs initiaux

Les valeurs suivantes sont des objectifs à benchmarker, non des engagements :

- agent idle serveur : viser < 30-50 MiB RAM ;
- control plane idle : CPU quasi nul ;
- reconnexion simple sur endpoint connu : viser < 2 s ;
- changement Wi-Fi -> mobile avec rendez-vous : viser quelques secondes ;
- data plane Linux kernel : overhead proche de WireGuard natif ;
- état du control plane compact et delta-based ;
- aucun heartbeat consensus depuis les non-voters.

---

## 38. Utilisation des ressources et optimisation mobile

Sur téléphone :

- timers réduits ;
- gossip opportuniste ;
- pas de participation au consensus par défaut ;
- keepalive adaptatif ;
- batch des updates ;
- support des transitions réseau natives ;
- reconnexion événementielle plutôt que polling agressif.

---

## 39. UX cible

### Premier mesh

```text
Installer -> Login Keycloak -> Créer le mesh -> Terminé
```

### Ajouter son laptop

```text
Téléphone -> "Ajouter un appareil" -> QR
Laptop -> scanner -> Login Keycloak -> rejoindre
```

### Inviter à distance

```text
Créer invitation -> envoyer le lien par mail -> login -> admission -> P2P
```

### Activer une sortie homelab

```text
Exit Node -> Maison -> Activer
```

L'utilisateur ne doit pas avoir à comprendre STUN, NAT, WireGuard endpoint ou consensus dans le parcours normal.

---

## 40. Roadmap recommandée

Le NAT traversal est placé avant le bootstrap distant, car l'enrôlement externe (critère MVP n°6) suppose un chemin P2P fonctionnel. Le MVP du §41 correspond à la fin de la phase 5.

### Phase 0 - Spikes techniques

Valider avant le développement produit :

1. WireGuard kernel piloté depuis Rust ;
2. création TUN/backend userspace ;
3. UDP hole punching entre deux accès NAT réels ;
4. 4G/5G <-> fibre homelab ;
5. QUIC control plane ;
6. OIDC Keycloak ;
7. JoinTicket signé ;
8. passage Wi-Fi -> 5G ;
9. routage `0.0.0.0/0` via peer ;
10. nftables sans collision avec Docker/Kubernetes.

### Phase 1 - Mesh minimal Linux

- profils cryptographiques versionnés ;
- prototype X25519 + ML-KEM-768 -> PSK WireGuard ;
- négociation signée et anti-downgrade ;
- 2-3 agents Linux ;
- identité device ;
- membership statique ;
- découverte manuelle ;
- WireGuard P2P ;
- CLI status ;
- routing CIDR.

### Phase 2 - NAT traversal et rendez-vous

- réflexion d'endpoint par peer, STUN optionnel ;
- endpoint discovery ;
- hole punching coordonné ;
- keepalive adaptatif ;
- path selection ;
- diagnostics NAT.

### Phase 3 - Bootstrap / admission

- Keycloak OIDC ;
- Bootstrap API ;
- Cloudflare Tunnel ;
- invitations ;
- QR ;
- JoinTicket multi-seeds ;
- admission pending/approved.

### Phase 4 - Résilience distribuée

- voters ;
- consensus ;
- élection ;
- snapshots ;
- deltas ;
- révocation ;
- gossip état éphémère.

### Phase 5 - Routing avancé

- subnet router ;
- exit node ;
- fail-open/fail-closed ;
- DNS mesh ;
- plusieurs exit nodes ;
- failover.

### Phase 6 - Clients desktop/mobile

- Windows ;
- macOS ;
- Android ;
- iOS ;
- UI native minimale ;
- QR/camera/deep links.

### Phase 7 - Durcissement

- vecteurs NIST ML-KEM / ML-DSA / SLH-DSA ;
- tests side-channel et zeroization ;
- tests de downgrade et confusion de suite ;
- fuzzing protocole ;
- tests de partition ;
- tests de replay ;
- tests de révocation ;
- supply-chain/SBOM ;
- builds reproductibles ;
- signature des binaires ;
- audit sécurité externe si publication publique.

---

## 41. Critères de succès MVP

Le MVP est réussi si l'on peut démontrer :

1. trois machines Linux forment un mesh ;
2. aucun port n'est publié sur le homelab ;
3. un nouveau device distant atteint le bootstrap via Cloudflare ;
4. il s'authentifie via Keycloak ;
5. il obtient une identité de membre ;
6. Cloudflare sort du chemin une fois WireGuard établi ;
7. un changement de leader n'interrompt pas le trafic P2P ;
8. un device peut en inviter un deuxième ;
9. l'invitation fonctionne via l'inviteur ou un autre seed ;
10. le device distant peut accéder à un subnet privé ;
11. le device distant peut utiliser un exit node homelab ;
12. la révocation coupe effectivement le membre ;
13. une perte Cloudflare n'interrompt pas un mesh déjà formé ;
14. un device itinérant se reconnecte après un passage Wi-Fi → 5G ;
15. une élection de leader ne change pas l'URL de bootstrap ;
16. deux peers `BALANCED` établissent un PSK hybride puis utilisent WireGuard inchangé ;
17. une tentative de downgrade sous le minimum est refusée ;
18. la rotation d'un PSK ne coupe pas durablement le data plane.

---

## 42. Tests d'acceptation réseau importants

Matrice minimale :

| A | B | Attendu |
|---|---|---|
| LAN homelab | LAN homelab | P2P local |
| Fibre/NAT | Fibre/NAT | P2P après rendez-vous |
| 4G/5G | Fibre/NAT | P2P si traversable |
| 4G CGNAT | Fibre/NAT | hole punching ou diagnostic clair |
| NAT contraignant | NAT contraignant | failure explicite / futur relay |
| Wi-Fi public | homelab | P2P + exit node |
| Wi-Fi -> 5G | peer existant | reconnexion automatique |
| Leader coupé | peers établis | trafic maintenu + élection |
| Cloudflare coupé | peers établis | trafic maintenu |
| Keycloak coupé | peers établis | trafic maintenu |
| Wi-Fi -> 5G, Cloudflare coupé | homelab | reconnexion seulement si NAT permissif ou peer relais |

---

## 43. Tests de sécurité prioritaires

- JoinTicket expiré ;
- replay du même ticket ;
- ticket modifié ;
- ticket d'un autre MeshId ;
- device révoqué ;
- clé WireGuard non liée au certificat de membership ;
- ancien term du leader ;
- fausse annonce de `0.0.0.0/0` ;
- fausse route LAN ;
- perte du quorum ;
- peer compromis essayant de devenir voter ;
- DNS leakage en full tunnel ;
- fuite de trafic en profil fail-closed ;
- downgrade protocolaire ou cryptographique ;
- confusion entre profils/version d'algorithmes ;
- décapsulation ML-KEM invalide ;
- rejeu d'un pré-handshake PQ ;
- incohérence de PSK ou d'epoch entre peers ;
- fuite de secrets dans logs, dumps ou messages `Debug` ;
- bootstrap exposant accidentellement le LAN ;
- MITM du bootstrap sans capacité valide.

---

## 44. Points à trancher par ADR

Les décisions suivantes méritent chacune un ADR :

1. **WireGuard kernel vs backend userspace par plateforme** ;
2. **QUIC vs autre transport pour le control plane** ;
3. **CBOR vs Protobuf** ;
4. **OpenRaft vs autre stratégie de consensus** ;
5. **3 vs 5 voters par défaut** ;
6. **format du Membership Certificate** ;
7. **format/canonicalisation/signature du JoinTicket** ;
8. **stratégie de révocation offline** ;
9. **découverte du mapping NAT : réflexion par peer vs STUN public** ;
10. **relay optionnel et conditions d'utilisation** ;
11. **stockage local** ;
12. **DNS mesh** ;
13. **modèle de policy** ;
14. **rotation des clés** ;
15. **deep links et sécurité de l'invitation** ;
16. **fail-open/fail-closed de l'exit node** ;
17. **IPv6** ;
18. **récupération en cas de perte de tous les voters** ;
19. **protocole de bootstrap de bout en bout au-dessus d'un TLS terminé par Cloudflare** ;
20. **critères de transfert volontaire de leadership** ;
21. **architecture du pré-handshake PQ et injection du PSK WireGuard** ;
22. **profils d'assurance, registre d'algorithmes et anti-downgrade** ;
23. **bibliothèques Rust/FFI pour ML-KEM, ML-DSA et SLH-DSA** ;
24. **triple signature de la racine et stratégie de rotation** ;
25. **canal QUIC/TLS hybride et compatibilité RFC 10024**.

---

## 45. Risques principaux

### R1 - NAT traversal plus difficile que prévu

**Probabilité : élevée. Impact : élevé.**

La promesse « P2P sans relay » a des limites physiques/réseau.

Mitigation : spike très tôt sur accès 4G/5G, CGNAT, box opérateurs et NAT symétriques. Garder un relay souverain facultatif comme extension de conception.

### R2 - Complexité excessive du consensus

**Probabilité : moyenne. Impact : élevé.**

Mitigation : consensus réservé aux mutations autoritatives ; gossip pour le reste ; petit groupe de voters stables.

### R3 - Portabilité mobile

**Probabilité : élevée. Impact : moyen/élevé.**

Le cœur Rust est portable, mais les APIs VPN/background iOS/Android nécessitent des intégrations spécifiques.

### R4 - Routage système

**Probabilité : moyenne. Impact : élevé.**

Le route management multiplateforme est plus complexe que WireGuard lui-même.

### R5 - Compromission d'un peer privilégié

Mitigation : capacités explicites, quorum pour privilèges critiques, révocation, séparation des rôles.

### R6 - Dépendance de bootstrap Cloudflare

Ce n'est pas une dépendance du mesh nominal mais reste une dépendance pour certains scénarios de découverte externe.

Mitigation : JoinTickets multi-seeds, admission par peer, transports interchangeables, possibilité future d'ajouter un autre provider de bootstrap.

---


### R7 - Maturité et portabilité post-quantiques

**Probabilité : moyenne. Impact : élevé.**

Les standards sont finalisés, mais la maturité des bibliothèques, les audits, les protections contre les side-channels et l'intégration mobile restent hétérogènes.

Mitigation : profils hybrides, bibliothèques remplaçables, tests NIST, inventaire SBOM, déploiement progressif et possibilité de désactiver une suite par policy signée.

### R8 - Downgrade ou mauvaise crypto-agilité

**Probabilité : moyenne. Impact : critique.**

Un mécanisme trop flexible peut permettre une négociation vers une suite faible ou une confusion entre versions.

Mitigation : profils immuables et versionnés, minimum par rôle, transcript signé, aucun fallback silencieux et tests négatifs systématiques.

## 46. Principe de remplaçabilité de Cloudflare

Le code métier ne doit pas importer de concept Cloudflare.

Interface conceptuelle :

```rust
trait BootstrapTransport {
    async fn discover(&self, ticket: &JoinTicket) -> Result<Vec<Seed>>;
    async fn connect(&self, seed: &Seed) -> Result<BootstrapChannel>;
}
```

Implémentations :

```text
LanBootstrap
PeerBootstrap
CloudflareBootstrap
FutureProviderBootstrap
```

Cloudflare devient donc un adaptateur, pas une dépendance architecturale.

---

## 47. Principes de conception à conserver

1. **No mandatory central data plane.**
2. **Bootstrap transports are replaceable.**
3. **Human identity and device identity are separate.**
4. **Transport keys are rotatable independently.**
5. **Existing connectivity survives control-plane outages.**
6. **Authority is replicated, ephemeral topology is gossiped.**
7. **Invitation is discovery, not authorization.**
8. **Sensitive capabilities require explicit approval.**
9. **Linux networking primitives are orchestrated, not reimplemented.**
10. **Every dependency must be removable from the steady-state path where possible.**
11. **Cryptographic profiles are versioned, negotiated and downgrade-resistant.**
12. **Post-quantum protection is hybrid until the ecosystem justifies otherwise.**

---

## 48. Architecture cible consolidée

```mermaid
flowchart TB
    subgraph ID[Identity]
        KC[Keycloak]
        DI[Device Identity / Ed25519]
    end

    subgraph BS[Bootstrap transports]
        LANB[LAN discovery]
        PEERB[Existing peer / invitation]
        CFB[Cloudflare Tunnel]
    end

    subgraph CP[Distributed control plane]
        V1[Voter A]
        V2[Voter B]
        V3[Voter C]
        G[Gossip presence/endpoints]
    end

    subgraph DP[WireGuard Data Plane]
        D1[Device A]
        D2[Device B]
        D3[Device C]
        SR[Subnet Router]
        EX[Exit Node]
    end

    INTERNET[Internet]
    HOMELAN[Homelab / VLANs]

    KC -->|Initial user authentication| CP
    DI --> CP

    LANB --> CP
    PEERB --> CP
    CFB --> CP

    V1 <-->|authoritative log| V2
    V2 <-->|authoritative log| V3
    V3 <-->|authoritative log| V1
    CP --- G

    D1 <-->|WG P2P| D2
    D2 <-->|WG P2P| D3
    D1 <-->|WG P2P| SR
    D1 <-->|WG P2P| EX

    SR --> HOMELAN
    EX --> INTERNET
```

---

## 49. Séquence complète : invitation distante + Keycloak + P2P + exit node

```mermaid
sequenceDiagram
    actor U as Utilisateur
    participant A as Device membre A
    participant N as Nouveau device N
    participant CF as Cloudflare bootstrap
    participant L as Leader courant
    participant KC as Keycloak
    participant E as Exit node
    participant NET as Internet

    U->>A: Créer invitation
    A-->>U: QR / lien JoinTicket
    U->>N: Transfert du ticket

    alt A à proximité (même LAN)
        N->>A: Seed inviter
        A-->>N: Canal de bootstrap
    else N sur le LAN du homelab
        N->>L: Seed leader
        L-->>N: Canal de bootstrap
    else Device distant
        N->>CF: Bootstrap distant + JoinTicket
        CF->>L: Relais Bootstrap API vers le leader courant
        L-->>N: Canal de bootstrap chiffré de bout en bout
    end

    N->>KC: Authentification OIDC via le canal de bootstrap
    KC-->>N: Tokens courte durée
    N->>L: JoinRequest + DeviceKey + WGKey
    L->>L: Policy / admission / log
    L-->>N: Membership certificate + mesh state
    L->>A: PeerIntroduction(N, endpoints) via le mesh
    par Hole punching initié par A
        A-->>N: UDP
    and
        N-->>A: UDP
    end
    Note over A,N: WireGuard P2P établi

    U->>N: Sélectionner exit node homelab
    Note over N,E: WireGuard P2P (même mécanique d'introduction)
    N->>E: Route par défaut
    E->>NET: NAT / forwarding
```

---

## 50. Conclusion

Le projet ne doit pas être pensé comme « un serveur VPN en Rust », mais comme un **système distribué d'identité, de membership, de découverte et de routage dont le data plane est WireGuard**.

Son originalité repose sur cinq décisions structurantes :

1. le premier contact peut utiliser Cloudflare Tunnel sans créer de dépendance de data plane ;
2. chaque invitation contient plusieurs seeds et peut être émise par un membre autorisé ;
3. le membership autoritatif est répliqué, tandis que la topologie volatile est distribuée sans consensus fort ;
4. la disparition du leader, de Keycloak ou de Cloudflare ne casse pas un mesh déjà établi (seule la reconnexion d'un device itinérant isolé peut nécessiter Cloudflare pour le re-rendez-vous) ;
5. le mesh sait transporter non seulement du trafic node-to-node, mais également des routes privées et une sortie Internet via un exit node approuvé ;
6. le secret injecté dans WireGuard est dérivé d'un échange hybride X25519 + ML-KEM selon un profil d'assurance signé et non rétrogradable.

Le point technique à valider en premier n'est ni Rust ni WireGuard. C'est **la capacité à établir et rétablir de manière fiable un chemin P2P à travers des NAT réels, en particulier 4G/5G/CGNAT, tout en gardant Cloudflare strictement hors du chemin nominal**.

Une fois ce spike validé, l'architecture peut être construite progressivement sans imposer d'infrastructure centrale externe et tout en conservant une UX d'enrôlement simple : **seed -> authentification -> admission -> introduction -> P2P**.

---

## Annexe A - Glossaire

| Terme | Définition |
|---|---|
| **Mesh** | Ensemble des nœuds partageant le même `MeshId` et la même clé racine. |
| **Leader / registre primaire** | Voter homelab élu, qui sérialise les mutations autoritatives. « Registre » désigne le rôle, pas une machine fixe. |
| **Voter** | Nœud homelab participant au consensus. |
| **Bootstrap API** | Frontal sans état derrière `cloudflared` ; vérifie les seeds et relaie vers le leader courant. |
| **Seed** | Artefact (QR, OTP, certificat) permettant de retrouver le mesh et de prouver un droit d'entrée. |
| **JoinTicket** | Invitation signée multi-seeds émise par un membre disposant d'une délégation `invite`. |
| **Rendez-vous** | Échange d'endpoints candidats permettant le hole punching ; assuré par un peer ou par le bootstrap. |
| **Réflexion d'endpoint** | Un peer renvoie l'IP:port source observé, ce qui revient à un STUN interne au mesh. |
| **Subnet router / Exit node** | Capacités de routage annoncées et approuvées séparément. |

---

## Annexe B - Journal de revue de cohérence (v1.1)

| # | Incohérence relevée en v1.0 | Correction |
|---|---|---|
| 1 | Niveaux de titres mélangés (`##` pour §1-3, `#` ensuite) | Hiérarchie harmonisée |
| 2 | Le « premier device » était confondu avec le fondateur du mesh | §7 : Genesis du registre homelab, puis premier appairage, puis seed de ré-entrée |
| 3 | Keycloak contacté en direct depuis l'extérieur (§5, §8, §49) alors qu'il est interne | Accès via le tunnel, derrière la Bootstrap API |
| 4 | Cloudflare termine TLS, sans traitement de ce point | Bootstrap chiffré de bout en bout, empreinte racine dans le seed, tokens courts (§8, §21) |
| 5 | Seeds `inviter` et `leader` présentés comme joignables en direct depuis Internet malgré l'absence de port ouvert | §9 : seeds directs = proximité/LAN ; à distance, rendez-vous puis hole punching initié par l'interne |
| 6 | STUN cité alors qu'aucun serveur externe n'est voulu | §15 : réflexion par peer, STUN public optionnel, UPnP exclu |
| 7 | Pas de relay possible sans serveur externe | §15 : relay par un peer du mesh commun |
| 8 | « Cloudflare coupé = aucun impact » faux pour la mobilité | §2, §14, §31, §50 : dépendance de re-rendez-vous explicitée |
| 9 | Leader potentiellement hors homelab ; URL de bootstrap dépendante du leader | Éligibilité `homelab-only`, Bootstrap API stateless, `cloudflared` x2 |
| 10 | Besoin « changer de registre si ping élevé » écarté sans alternative | §12 : transfert volontaire de leadership avec hystérésis |
| 11 | Délégation hors quorum sans solution d'allocation IP | §10.3 : sous-pool pré-alloué, certificat court |
| 12 | Genesis à 1 voter sans mention du risque | §7 : ajout des voters 2 et 3 dès l'installation |
| 13 | Roadmap : NAT traversal (phase 4) après le bootstrap distant (phase 2) qui en dépend | Phases réordonnées |
| 14 | `election_timeout` exprimé différemment au §12 et au §30 | Harmonisé (min/max) |
| 15 | Rôle `registrar` non défini ailleurs | Renommé `homelab-voter` |
| 16 | Syntaxe Mermaid `<<->>` mal rendue par les versions anciennes (wiki Azure DevOps) | Remplacée par `par/and` et des notes |
| 17 | Hole punching représenté de façon unilatérale | Représenté simultané (`par`) et initié par l'interne |

---

## Annexe C - Amendement crypto-agilité et post-quantique (v1.2)

| # | Ajout | Décision |
|---|---|---|
| 1 | Protection post-quantique du data plane | Pré-handshake hybride, puis PSK injecté dans WireGuard inchangé |
| 2 | Profil par défaut | `PQ-HYBRID-BALANCED` : X25519 + ML-KEM-768, Ed25519 + ML-DSA-65 |
| 3 | Profil privilégié | `PQ-HYBRID-MAX` pour racine, leader, voters et exit nodes |
| 4 | Diversité cryptographique racine | Ed25519 + ML-DSA-87 + SLH-DSA |
| 5 | Downgrade | Refus si aucun profil commun ne satisfait les minima locaux et mesh |
| 6 | Crypto-agilité | Profils immuables, versionnés, signés et gouvernés par l'état autoritatif |
| 7 | WireGuard | Aucun fork ni modification du format réseau ; utilisation de `PresharedKey` |
| 8 | Rotation | PSK par epoch, fenêtre de recouvrement courte, pas de fallback faible |
| 9 | Legacy | Autorisation explicite, profil isolé, aucune capability sensible |
| 10 | Rust | Bibliothèques auditées, zeroization, vecteurs NIST, fuzzing et SBOM |

---

## Annexe D - Références normatives et travaux suivis

- NIST FIPS 203 : ML-KEM, mécanisme d'encapsulation de clé post-quantique.
- NIST FIPS 204 : ML-DSA, signatures post-quantiques sur réseaux euclidiens.
- NIST FIPS 205 : SLH-DSA, signatures post-quantiques fondées sur le hachage.
- IETF RFC 10024 : mécanismes hybrides PQ/traditionnels pour TLS 1.3, dont `X25519MLKEM768`.
- Internet-Draft `draft-liu-iotops-pqc-wireguard-01` : profil de bootstrap PQ pour WireGuard fondé sur ML-KEM/ML-DSA et le champ `PresharedKey` ; suivi comme travail en cours, non comme norme définitive.
- Travaux académiques 2026 sur PQ WireGuard et les KEM renforcés : à suivre pour une éventuelle évolution native, sans les adopter dans le MVP.
