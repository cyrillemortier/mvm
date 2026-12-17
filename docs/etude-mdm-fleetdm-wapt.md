# Étude comparative MDM : App & Fleet Manager natif `rust-mesh` vs FleetDM vs WAPT

## 1. Contexte et objectif

Dans le cadre de l'évolution `v0.14.x` de `rust-mesh`, l'objectif est de doter les flottes administrées (cabinets médicaux, groupements de santé, PME multi-sites) d'un **gestionnaire d'applications et d'inventaire natif** répliqué par Raft PQ, sans imposer d'agent tiers ni d'infrastructure lourde dès le démarrage.

Cette étude compare trois approches complémentaires :
1. L'**App & Fleet Manager natif `rust-mesh`** (`mesh-core::app_fleet` + `mesh-modules::app_fleet_runner`).
2. **FleetDM** basé sur l'agent `osquery` (+ capacités MDM Apple/Windows).
3. **WAPT** (Tranquil IT), orienté télédistribution applicative et gouvernance Windows/Linux/macOS.

## 2. Tableau comparatif synthétique

| Critère | `rust-mesh` Natif (`v0.14.x`) | FleetDM (`osquery`) | WAPT (Tranquil IT) |
| :--- | :--- | :--- | :--- |
| **Empreinte agent** | Zéro 2e agent (`mesh-modules` intégré) | Agent `fleetd` + `osqueryd` (~80–120 Mo RAM) | Agent Python/Service WAPT (~60–100 Mo RAM) |
| **Plan de contrôle** | Quorum Raft PQ intégré (ML-KEM-768 + Ed25519) | Serveur Go + MySQL + Redis | Serveur Python/Nginx + PostgreSQL |
| **Chaîne de confiance** | Signature Ed25519 obligatoire (`fail-closed`) + SHA-256 | Paquets signés + mTLS / certificats d'enrôlement | Certificats X.509 signés par l'administrateur |
| **Déploiement applicatif** | `msi`, `exe`, `deb`, `pkg`, `winget`, `apt`, `brew` | Scripts + installeurs logiciels / MDM | Paquets Python `.wapt` + WUA (Windows Update) |
| **Inventaire & télémétrie** | Matériel, OS, CPU/RAM/disque, paquets & scripts | Requêtes SQL temps réel sur tout l'OS (`osquery`) | Inventaire matériel, logiciels, registre, WUA |
| **Distribution binaire** | P2P Mesh-First + cache local par site | CDN / S3 / serveur central | Dépôts secondaires synchronisés par site |
| **MDM constructeur OS** | Non (hors périmètre noyau) | Oui (Apple DDM/APNs + Windows CSP) | Partiel (GPO/WUA, pas d'APNs Apple) |

## 3. Périmètre couvert en natif sans 2e agent (`rust-mesh`)

L'App & Fleet Manager natif couvre **~80 % des besoins d'exploitation quotidienne** directement au-dessus du mesh WireGuard PQ :

- **Inventaire matériel et applicatif** (`NodeInventoryReport`) : remontée périodique de l'OS, architecture, noyau/distribution (`/etc/os-release`), cœurs CPU, RAM totale (`/proc/meminfo`), espace disque libre, version d'agent, paquets déployés et scripts appliqués.
- **Déploiement déclaratif multi-OS** (`SignedPackageSpec`) : génération déterministe des commandes silencieuses (`msiexec /i ... /qn`, `winget install --exact --silent`, `apt-get install -y`, `dpkg -i`, `installer -pkg`, `brew install`) et vérification SHA-256 des artefacts locaux.
- **Scripts d'administration idempotents** (`SignedAdminScript`) : exécution bornée par timeout (`sh` / `powershell`), filtrage OS (`linux` / `windows` / `macos`) et traçabilité dans `fleet-state.json` (`applied_script_ids`) évitant toute ré-exécution involontaire.
- **Ciblage fin & modèle `fail-closed`** (`FleetTargetScope`) : portée par **Groupe** (`Group`), **Bâtiment** (`Building(MeshId)`), **Machine** (`Machine(NodeId)`) ou **Étiquette réseau** (`Tag`). Tout paquet ou script non signé ou issu d'une clé absente de `trusted_admin_pubkeys` est rejeté avant toute exécution.
- **Mode simulation (`dry_run`)** : validation préalable du plan d'exécution (`build_execution_plan`) avant bascule en production sur le parc.

## 4. Cas nécessitant un MDM OS complet

Un outil MDM dédié reste indispensable dès que la conformité ou l'exploitation exige les primitives propriétaires des éditeurs d'OS :

1. **Séquestre (escrow) et rotation des clés de chiffrement** : sauvegarde centralisée des clés de récupération **BitLocker** (Windows) et **FileVault** (macOS), souvent exigée en environnement **HDS** ou **ISO 27001**.
2. **Profils MDM Apple (DDM / APNs)** : enrôlement automatisé (ADE/DEP), gestion des extensions système/noyau sans validation manuelle, verrouillage Activation Lock et supervision iOS/iPadOS/macOS.
3. **Windows CSP / OMA-DM et GPO Active Directory** : durcissement système avant ouverture de session, configuration Wi-Fi 802.1X/EAP-TLS, pilotage fin de Windows Update for Business et restriction des périphériques USB.
4. **Conformité dynamique et forensique** : verrouillage ou effacement matériel à distance (*remote wipe*), et requêtes SQL d'audit continu sur les processus, sockets et certificats (`osquery`).

## 5. Architecture recommandée « Mesh-First »

Plutôt que d'exposer un serveur WAPT ou FleetDM sur Internet ou d'empiler deux réseaux privés virtuels, l'architecture **Mesh-First** confine l'infrastructure MDM *on-premise* dans l'espace d'adressage privé du mesh (`10.73.x.y`) :

```text
[Postes / Cabinets 10.73.x.y] <--- WireGuard PQ ---> [Serveur WAPT / FleetDM (10.73.0.x)]
        ^                                                     ^
        | (1) Amorçage agent via SignedPackageSpec            | (2) Zéro port ouvert Internet
        +----------- [Autorités Raft PQ rust-mesh] -----------+     (ACL NetworkPolicy + SSO Keycloak)
```

Principes clés de cette intégration :
- **Surface réseau nulle sur Internet** : aucun port entrant exposé ; les agents `osquery` ou `wapt` communiquent exclusivement via `10.73.x.y`.
- **Amorçage sélectif** : `rust-mesh` déploie automatiquement l'agent FleetDM ou WAPT via `SignedPackageSpec` uniquement sur les bâtiments ou tags soumis aux exigences MDM complètes.
- **Distribution P2P Mesh-First** : les installeurs lourds sont répliqués sur le réseau local du bâtiment avant installation, préservant les liens WAN des cabinets distants.
- **Identité & audit unifiés** : accès administrateur protégé par le SSO Keycloak du mesh et journalisation chaînée Ed25519 côté `rust-mesh`.

## 6. Matrice de décision par taille de structure

| Structure | Effectif | Choix recommandé | Justification |
| :--- | :--- | :--- | :--- |
| **Cabinet indépendant** | `< 25 postes` | **`rust-mesh` natif seul** | Aucun serveur supplémentaire à administrer ; inventaire, paquets (`winget`/`apt`/`brew`) et scripts signés suffisent. |
| **Groupement de santé** | `25 – 250 postes` | **Hybride Mesh-First (`rust-mesh` + FleetDM ou WAPT sur `10.73.x.y`)** | `rust-mesh` gère le mesh PQ, le déploiement rapide et l'amorçage ; **FleetDM** (parc mixte/macOS + audit HDS `osquery`) ou **WAPT** (parc Windows dominant) assure BitLocker/FileVault et les mises à jour OS. |
| **PME multi-sites** | `> 250 postes` | **MDM complet (FleetDM / WAPT Enterprise) + `rust-mesh` transport & secours** | Gouvernance Apple DDM / Windows CSP à grande échelle, `rust-mesh` conservé comme plan de connectivité inter-sites zéro port ouvert et outil de remédiation autonome en cas d'indisponibilité du MDM. |

## 7. Choix entre FleetDM et WAPT selon le profil du parc

- **Privilégier FleetDM (`osquery`)** lorsque le parc mêle macOS, Linux et Windows, que la gestion Apple MDM (FileVault + DDM) est requise ou que l'équipe sécurité souhaite des requêtes SQL d'audit HDS/SOC en continu.
- **Privilégier WAPT (Tranquil IT)** lorsque le parc est majoritairement Windows avec un besoin fort de catalogue applicatif packagé en Python, de contrôle granulaire de Windows Update (WUA) et de console francophone *on-premise* légère.

## 8. Recommandation opérationnelle

1. **Par défaut** : activer uniquement l'App & Fleet Manager natif `rust-mesh` pour limiter la dette d'exploitation et la surface d'attaque.
2. **Sur exigence formelle (HDS / BitLocker / FileVault / Apple DDM)** : déployer **FleetDM** (parc mixte/macOS) ou **WAPT** (parc Windows) en *on-premise* derrière `10.73.x.y`, amorcé par `SignedPackageSpec`.
3. **Plan de reprise** : conserver les scripts signés Ed25519 de `rust-mesh` comme canal de remédiation hors-bande indépendant du serveur MDM.

## 9. Références techniques internes

- Modèle déclaratif et signature canonique : `rust-mesh/crates/mesh-core/src/app_fleet.rs` (`SignedPackageSpec`, `SignedAdminScript`, `AppFleetPolicy`, `NodeInventoryReport`).
- Vérification `fail-closed`, inventaire et exécution idempotente : `rust-mesh/crates/mesh-modules/src/app_fleet_runner.rs` (`AppFleetRunner`, `collect_node_inventory`).
- Séparation de domaine Ed25519 : `RUST-MESH-APP-PKG-V1\0` et `RUST-MESH-ADMIN-SCRIPT-V1\0`.
