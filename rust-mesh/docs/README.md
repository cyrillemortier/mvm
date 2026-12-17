# Documentation de rust-mesh

Point d'entrée de tous les documents du dossier `docs/`. **L'avancement et le reste à faire sont sur une seule page :** [SUIVI-AVANCEMENT.md](../../SUIVI-AVANCEMENT.md).

| Document | Rôle | Statut | Mise à jour |
| --- | --- | --- | --- |
| [CONTRACTS.md](CONTRACTS.md) | Contrats d'API et de protocole entre crates, `v1` à `v45` (formats, messages, variables d'environnement, limites). Référence pour écrire du code | **à jour**, cumulatif | 0.16.7 |
| [sbom.cdx.json](sbom.cdx.json) | Nomenclature logicielle **SBOM CycloneDX 1.5 JSON** (385 composants avec empreintes SHA-256 et licences SPDX auditées) + [THIRD-PARTY-NOTICES.txt](../../THIRD-PARTY-NOTICES.txt) | **à jour** | 0.16.7 |
| [docs/etude-mdm-fleetdm-wapt.md](../../docs/etude-mdm-fleetdm-wapt.md) | Étude comparative MDM / Fleet Manager (`FleetDM` / `WAPT` vs natif signé Ed25519) | **à jour** | 0.14.0 |
| [note-de-cadrage.md](note-de-cadrage.md) | Vision, principes, architecture cible, critères du MVP | **document d'origine** (23/11) ; les écarts décidés depuis sont listés en tête | 1.2 + écarts |
| [pki-interne.md](pki-interne.md) | Proposition de PKI interne du homelab (step-ca, racine hors ligne) | **proposition**, corrigée : machines seulement, HTTPS des navigateurs public | 25/11 |
| [benchmark-debit.md](benchmark-debit.md) | Banc de débit rust-mesh contre WireGuard noyau, méthode et résultats | **à jour** (3,4 Gbit/s sous Linux) | 23/11 |
| [spike-perf-dataplane.md](spike-perf-dataplane.md) | Spike d'optimisation du data plane (variantes v1 à v4) | **historique** : ce qui a été retenu est dans le produit et dans le banc de débit | 23/11 |
| [test-windows.md](test-windows.md) | Test du client Windows en VM | **historique** (0.1) ; à refaire avec la version courante | 23/11 |

## Autres documents du dépôt

| Document | Rôle |
| --- | --- |
| [ROADMAP.md](../../ROADMAP.md) | roadmap produit et jalons livrés (`v0.11.1` à `v0.16.0`, perspective `v1.0.0`) |
| [SUIVI-AVANCEMENT.md](../../SUIVI-AVANCEMENT.md) | avancement par domaine, reste à faire (par qui, dans quel ordre), problèmes connus, critères du MVP |
| [CHANGELOG.md](../../CHANGELOG.md) | ce qui change à chaque version |
| [PROGRESS.md](../PROGRESS.md) | journal technique daté : choix, tests, mesures, par session |
| [README.md](../../README.md) | présentation, licence, arborescence, développer, CI/CD |
| [docker/README.md](../docker/README.md) | image, variables `MESH_*`, **déployer un mesh** (k3s, nom public, Raft, nœud de sortie) |
| [packaging/README.md](../packaging/README.md) | installer et packager les clients Linux, macOS (DMG universel), Windows (NSIS), Intune et `mesh-admin-gui` |
| [packaging/intune/README-INTUNE.md](../packaging/intune/README-INTUNE.md) | déploiement entreprise silencieux Microsoft Intune (`.intunewin`, verrouillage MDM) |
| [packaging/si-souverain/README.md](../packaging/si-souverain/README.md) | kit **Pack SI Souverain *On-Premise*** (Unbound, Keycloak/`lldap`, Stalwart, Nextcloud/Matrix) |
| [android/README.md](../android/README.md) | client Android (APK `VpnService` et onglet Admin) |

## Décisions d'architecture (référentiel homelab-architecture)

| ADR | Décision |
| --- | --- |
| infra-0037 | rust-mesh : VPN mesh pair à pair maison en Rust |
| infra-0038 | portail d'enrôlement et relais WSS publiés par le tunnel Cloudflare, sans Keycloak pour l'instant |
| infra-0039 | trois réplicas Raft, FROST 2 sur 3, nom public `<uuid>.mortier.live` par mesh, pas de séquestre de clés |

## Règles

- Une fonction livrée met à jour, dans le même commit : CONTRACTS (si le protocole change), CHANGELOG, SUIVI-AVANCEMENT, PROGRESS.
- Un document dépassé n'est pas supprimé : il reçoit un bandeau « historique » qui renvoie au document à jour.
