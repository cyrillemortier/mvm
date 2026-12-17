# Roadmap Produit — Offre Souveraine `rust-mesh` (`v0.16.6`)

> Vision : proposer une offre européenne de cybersécurité réseau B2B (sans dépendance imposée à un plan de contrôle hors Union européenne) articulée autour d'un démon autonome de **VPN Mesh P2P Post-Quantique (`mvm-core`, ~8,2 Mio VmRSS)**, complété par **quatre extensions fonctionnelles cohérentes signées Ed25519** activables à chaud par SSE (`10,6-35,1 ms` mesurés, `0` restart PID) et **deux options d'infrastructure**, chacune publiée avec son niveau de maturité vérifié.

---

## Principes directeurs

1. **Souveraineté & absence d'hébergement de données métier** : les flux et données applicatives demeurent sur l'infrastructure du client. La Tour de Contrôle (`mesh-tower`) ne reçoit que le compteur anonyme d'appareils actifs par identifiant réseau.
2. **Modèle de menace explicite & cryptographie post-quantique** :
   - Plan de données WireGuard `Noise_IKpsk2` + échange hybride **ML-KEM-768 (FIPS 203)** (`derive_wg_psk`, rotation horaire, `ZeroizeOnDrop`), moindre privilège (`fail-closed`).
   - **Zéro port entrant sur les sites protégés** : les pare-feu locaux conservent une règle de refus entrant par défaut ; le rendez-vous initial s'effectue via un tunnel sortant Cloudflare / Reverse Tunnel, un Pod K8s relais éphémère isolé (`scale-to-zero`) ou `Blind Discover`.
   - **Relais WSS chiffré de bout en bout** : le relais de secours ne détient aucune clé privée et ne peut déchiffrer aucune trame WireGuard PQ ; il observe uniquement les métadonnées externes de transport (IP publique, horodatage, volume) durant le transit relais avant perçage P2P.
3. **Architecture modulaire : Socle `mvm-core` + 4 Extensions SSE + 2 Options d'infrastructure** :
   - **Socle `mvm-core` (~4,5 Mo / ~8,2 Mio VmRSS — `Validé terrain`)** : VPN Mesh P2P WireGuard + ML-KEM-768, consensus Raft 3/3 (`openraft`) distinct de la garde à seuil FROST 2-sur-3 (`frost-ed25519`, RFC 9591), Split-DNS, `ServiceGuard`, roaming bidirectionnel `Wi-Fi <-> 4G` `< 0,6 s`.
   - **4 extensions fonctionnelles (`Qualifié E2E`)** : `ext-support` (`remote-desktop` + console GUI), `ext-identity-fleet` (`oidc-mdm` + `app-fleet` Ed25519), `ext-shield-siem` (`shield-ingress` + SIEM CEF/Syslog), `ext-collab` (`p2p-chat-av` WebRTC overlay).
   - **2 options d'infrastructure (`Qualifié E2E`)** : `infra-egress` (`egress-gw` RPZ / Unbound DNSSEC / SNI PQ) et `infra-si-souverain` (`mesh si-souverain init --mesh-ip` sur `10.73.x.y`).

---

## Jalons livrés (jusqu'à `v0.16.6`)

- **`v0.11.1`** *(livré)* — Revue de sécurité interne, **hybride ML-KEM-768** (WireGuard + transport Raft AEAD), installeur Windows `.exe` (NSIS + Wintun) et paquets Linux (`nfpm` : `.deb`, `.rpm`, `.pkg.tar.zst`).
- **`v0.12.0`** *(livré)* — Licence propriétaire (`LicenseRef-RustMesh-Proprietary`), Tour de Contrôle `mesh-tower` (`LicenseCert` signé Ed25519, compteur anonyme, push **SSE** `< 2 s`, mode continuité `512 Kbit/s`), portail bilingue FR/EN `vpn.mortier.live` et livrables techniques CRA (`/.well-known/security.txt` RFC 9116, SBOM CycloneDX 1.5).
- **`v0.13.0`** *(livré)* — Rôles asymétriques `Admin` / `Endpoint` cloisonnés par `mesh_id`, support distant à consentement signé (`mesh consent`), `NetworkPolicy` distribuée via Raft, SSO OIDC PKCE (Entra ID / Keycloak) et déploiement silencieux **Microsoft Intune** (`/S`).
- **`v0.14.0`** *(livré)* — Console multi-OS `mesh-admin-gui` (Windows, Linux, macOS `.dmg` universel, Android), hiérarchie `group-admin`, micro-segmentation Ingress `fail-closed` + quarantaine + `Strict Mesh Firewall` (`nftables`/WFP/`pf`), export SIEM CEF / Syslog RFC 5424 et gestionnaire de parc signé Ed25519.
- **`v0.15.0`** *(livré)* — Topologie Multi-Sites Hub & Spoke (`SiteGatewayConfig`), `Forced Exit` + `Kill-Switch` MDM, zones **RPZ**, validation **Unbound DNSSEC** (`EDNS0 DO` / `AD`), contrôle SNI sans MITM TLS et profils Santé FR & Microsoft 365.
- **`v0.16.0`** *(livré)* — Messagerie & Visio P2P OIDC (messages signés Ed25519 + appels WebRTC bornés aux IP overlay sans STUN/TURN tiers) et générateur **Pack SI Souverain On-Premise** (`mesh si-souverain init` sur `10.73.x.y`).
- **`v0.16.1 – v0.16.2`** *(livré)* — Cellulaire Android 4G/5G IPv6 natif (exclusion 464XLAT `192.0.0.0/24`), **3 modes de découverte** (`Blind Discover` sur `vpn.mortier.live/d/<mesh_id>`, Pod K8s relais éphémère `scale-to-zero` isolé par `mesh_id`, Ancre Reverse Tunnel On-Premise conservée à 100 %) et analytics sans cookie (`/api/pulse` HMAC-SHA256 en RAM) + `/llms.txt`.
- **`v0.16.3 – v0.16.5`** *(livré)* — Validation terrain double Android 4G `Orange F` (`61-82 ms` RTT, `0 %` perte) & k3s `3/3`, protocole de benchmarks reproductibles (`bench-throughput.sh`, `~3,40 Gbit/s` LAN PQ, `~8,2 Mio` VmRSS), dossier cryptographique RSSI (Raft != FROST 2/3) et consolidation du packaging B2B en 3 offres entreprise + 4 extensions.
- **`v0.16.6`** *(livré — version courante)* — **Qualification E2E Réelle `100 % PASS` sur Matériel Physique & `8/8` Plug-ins / Sidecars** :
  - **Topologie croisée matérielle (`k3s Raft 3/3` + PC Linux + OnePlus 9 + Crosscall Core-T4 en `LAN Wi-Fi <-> 4G pure`)** : roaming bidirectionnel automatique `Wi-Fi <-> 4G`, Split-DNS, Exit Node IPv4 / NAT66 IPv6, SSH + `ServiceGuard` et transferts de fichiers P2P `HTTP 206` vérifiés SHA-256 à **`4,49 Mbit/s`** en 4G vers 4G.
  - **Egress & Bouclier stateful L4** : inspection SNI TLS 1.3 Post-Quantique `X25519MLKEM768` au-delà de `MTU 1280` sans MITM, HTTP `:80` raw-IP, validation DNSSEC réelle (`AD=1`), filtre L4 stateful `Shield Ingress` et quarantaine latérale mesurée à **`112 ms`** avec maintien du canal forensic `Admin`.
  - **`8/8` sidecars qualifiés E2E & Hot-Plug SSE** : `remote-desktop` VNC `:5900` + `mesh consent` UDP direct + révocation `Admin`, transport réseau P2P `mesh chat` signé Ed25519 + ICE `strict_overlay_only`, `oidc-mdm` Keycloak RS256 + `mdm-policy.toml` en mode `Fleet`, `app-fleet` `mesh fleet sign` + `apply` sur `Endpoint`, `si-souverain --mesh-ip`, et hot-plug SSE `mesh-tower` en **`10,6-35,1 ms`** (`0` restart PID, `0 %` perte).

---

## Architecture Commerciale B2B & Packaging Cohérent (HT, -15 % en annuel)

- **Usage Personnel & Lab** :
  - **MVM Personnel** — **0 € / mois** *(jusqu'à 10 appareils personnels, usage non commercial uniquement)* : moteur `mvm-core` complet (WireGuard P2P + `ML-KEM-768`, 3 modes de découverte dont `Blind Discover` 4G/IPv6, Split-DNS, SSH & fichiers P2P).
- **3 Offres Entreprise** *(essai 14 jours, remise **-15 %** en engagement annuel)* :
  1. **MVM Core** — **3,50 € HT / machine / mois** *(minimum mensuel : **29 € HT / mois**, jusqu'à 8 machines incluses)* : socle `mvm-core` (`~8,2 Mio` RAM), relais WSS chiffré E2E, 3 modes de découverte, Split-DNS, SSH & fichiers P2P protégés par `ServiceGuard`, ACL réseau, support standard.
  2. **MVM Workplace** — **7,50 € HT / machine / mois** *(minimum mensuel : **59 € HT / mois**, économie face aux briques à l'unité / remplace 3 agents séparés)* : `MVM Core` + `ext-support` (`remote-desktop` à consentement signé + console multi-OS `mesh-admin-gui`) + `ext-identity-fleet` (`oidc-mdm` SSO Entra ID / Keycloak PKCE, kit silencieux Intune, déploiement applicatif `app-fleet` signé Ed25519).
  3. **MVM Zero-Trust & SecOps** — **12,00 € HT / machine / mois** *(minimum mensuel : **140 € HT / mois** ; > 250 machines, SLA dédié ou air-gapped : sur devis)* : `MVM Workplace` + `ext-shield-siem` (`shield-ingress`, quarantaine `112 ms`, Strict Firewall, SIEM CEF/Syslog) + Multi-Sites Hub & Spoke & Fédération + Quorum Raft 3/3 & garde FROST 2/3 + **1 Passerelle Egress DNSSEC incluse** (`25 €/mois` offerte).
- **Catalogue modulaire à la carte** *(activable à chaud en `10,6-35,1 ms` via SSE sans redémarrer `mvm-core`)* :
  - `mvm-core` : **3,50 € HT** / machine / mois (min. 29 €) · `~8,2 Mio` RAM · `4,5 Mo` · `Validé terrain`
  - `ext-support` : **+2,50 € HT** / machine équipée / mois · `+16 Mio` RAM · `+6,5 Mo` (session) · `Qualifié E2E`
  - `ext-identity-fleet` : **+2,50 € HT** / machine gérée / mois · `+5 Mio` RAM · `+2,8 Mo` · `Qualifié E2E`
  - `ext-shield-siem` : **+3,00 € HT** / machine protégée / mois · `+2 Mio` RAM · *in-engine* · `Qualifié E2E`
  - `ext-collab` : **+2,00 € HT** / utilisateur / mois · `+18 Mio` RAM · `+6,5 Mo` (en appel) · `Qualifié E2E`
  - `infra-egress` : **+25,00 € HT** / passerelle / mois (1 incluse dans SecOps) · `+12 Mio` RAM · `+3,2 Mo` (sur passerelle) · `Qualifié E2E`
  - `infra-si-souverain` : **Sur devis** / site On-Premise · Serveur dédié / NAS client · `Qualifié E2E`
- **Schéma `LicenseCert` Ed25519 & Séparation Licence != Sécurité** : `plan: "core" | "workplace" | "secops" | "custom"`, `features: { mesh_core, remote_support, identity_fleet, shield_siem, p2p_collab, egress_gateways }`. Une licence active un module à chaud mais ne remplace jamais un certificat membre, un rôle, un consentement signé ni une ACL `fail-closed`.

---

## Trajectoire `v0.16.6` -> `v1.0.0` — Matrice de Qualification en 10 Domaines

Paliers vérifiables : **`En qualification v1.0`** -> **`Qualifié E2E`** -> **`Validé terrain`** *(cible finale `v1.0.0` : `Validé production`)*.

| # | Domaine / Module | Preuves actuelles & critères de sortie `v1.0.0` | Maturité `v0.16.6` | Cible `v1.0.0` |
|---|---|---|---|---|
| 01 | **Core VPN (`mvm-core`)** | P2P IPv4/IPv6, croisé LAN Wi-Fi / double Android 4G `Orange F` (61-82 ms, 0 % perte), roaming bidirectionnel `Wi-Fi <-> 4G` `< 0,6 s`, transferts `HTTP 206` SHA-256 à `4,49 Mbit/s` en 4G vers 4G | `Validé terrain` | `Validé production` |
| 02 | **Cryptographie ML-KEM-768** | Hybride X25519 + FIPS 203 (`derive_wg_psk`, rotation horaire +1,4 ms, `ZeroizeOnDrop`) + audit externe v1.0 | `Validé terrain` | `Validé production` |
| 03 | **Raft 3/3, FROST 2/3 & Relais WSS** | Rolling update k3s 3/3 sans perte de quorum, Blind Discover 4G vers 4G, hot-plug SSE `mesh-tower` `10,6-35,1 ms` (`0` restart PID, `0 %` perte) | `Validé terrain` | `Validé production` |
| 04 | **Identité & MDM (`ext-identity-fleet`)** | Exécution E2E réelle Keycloak RS256 (PKCE), `mdm-policy.toml` en mode `Fleet`, rôles asymétriques et déploiement silencieux Intune `/S` | `Qualifié E2E` | `Validé production` |
| 05 | **Bouclier Zero-Trust & SIEM (`ext-shield-siem`)** | Filtre L4 stateful `Shield Ingress`, quarantaine latérale `112 ms` + canal forensic `Admin`, `Strict Mesh Firewall` et export CEF/Syslog | `Qualifié E2E` | `Validé production` |
| 06 | **Passerelle Egress DNSSEC (`infra-egress`)** | Validation DNSSEC réelle (`AD=1`), SNI TLS 1.3 Post-Quantique `X25519MLKEM768` > MTU 1280 sans MITM, HTTP `:80` raw-IP et Exit Node IPv4/NAT66 IPv6 | `Qualifié E2E` | `Validé production` |
| 07 | **Gestion de Parc Ed25519 (`app-fleet`)** | Qualification E2E `mesh fleet sign` + `apply` sur `Endpoint` avec vérification cryptographique Ed25519/SHA-256 `fail-closed` | `Qualifié E2E` | `Validé production` |
| 08 | **Multi-OS & Console GUI** | Packaging natif Linux/Android et tests E2E console multi-OS ; finalisation de la matrice d'installateurs signés Windows (`.exe`) et macOS (`.dmg`) avant v1.0.0 | `Qualifié E2E` | `Validé production` |
| 09 | **Performance & Endurance** | Protocole reproductible `bench-throughput.sh` (~3,40 Gbit/s LAN PQ, ~8,2 Mio VmRSS) ; campagne d'endurance longue durée avant v1.0.0 | `Qualifié E2E` | `Validé production` |
| 10 | **Support Distant, Collab P2P & SI Souverain** | Qualifiés E2E en exécution réelle (VNC `:5900` + `mesh consent` UDP direct + révocation `Admin`, `mesh chat` P2P Ed25519 + ICE `strict_overlay_only`, `si-souverain --mesh-ip`) ; étape restante avant `v1.0.0` : endurance longue durée et matrice d'installateurs finaux multi-OS Windows/macOS | `Qualifié E2E` | `Validé production` |

- **Dossier technique Cyber Resilience Act (UE 2024/2847 — Classe I VPN 2027)** : en complément des livrables techniques déjà fournis (SBOM CycloneDX 1.5, `security.txt` RFC 9116, artefacts signés SHA-256/Ed25519), réalisation d'un audit cryptographique et pentest externe indépendant et finalisation du dossier de marquage CE.
- **Facturation automatisée** : intégration d'un portail client B2B (Stripe Billing ou Merchant of Record européen) relié à `mesh-tower` (`/billing/{code}` + webhook HMAC-SHA256 -> mise à jour `LicenseCert` SSE `< 2 s`).
