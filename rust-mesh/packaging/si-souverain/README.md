# Pack « SI Souverain » On-Premise (`rust-mesh` v0.16.0)

Architecture souveraine clé-en-main pour PME, cabinets médicaux et cliniques : **zéro hébergement HDS chez l'éditeur**, **zéro port entrant ouvert sur Internet (WAN)**, exposition **exclusivement** sur l'overlay WireGuard post-quantique `rust-mesh` (`MESH_BIND_IP=10.73.x.y` ou ULA `fd00::/8`).

## Architecture & Composants

| Rôle | Brique déployée | Exposition |
| --- | --- | --- |
| Identité & SSO | **Keycloak** (`:8443` + proxy `:443`) + **`lldap`** (fédérable Entra ID / SAML / OIDC) | `auth.<domaine>` sur `MESH_BIND_IP` |
| DNS interne souverain | **Unbound** DNSSEC (`:53/udp`, `:53/tcp`) | `MESH_BIND_IP:53` |
| Reverse-proxy TLS interne | **Caddy** (TLS interne mTLS/ACME interne) | `MESH_BIND_IP:443` |
| Collaboration « Teams souverain » | **Nextcloud Hub + Talk** + **Collabora CODE** (ou OpenCloud) | `cloud.<domaine>`, `office.<domaine>` |
| Messagerie administrative interne | **Stalwart Mail** (SMTP/IMAP **OAUTHBEARER** OIDC) + **Roundcube** | `mail.<domaine>`, `webmail.<domaine>` |
| Chat & Visio E2EE (optionnel) | **Matrix Synapse + Element Web** (`--profile matrix`) | `chat.<domaine>`, `matrix.<domaine>` |
| Base de données interne | **PostgreSQL 16** (réseau Docker interne uniquement, **aucun port hôte**) | Interne uniquement |

## Séparation stricte Administrative vs Médicale (MSSanté / Mailiz)

- **Stalwart + Roundcube (`mail.<domaine>`, `webmail.<domaine>`)** gèrent exclusivement la messagerie administrative et interne (authentifiée par OIDC `OAUTHBEARER` via Keycloak, sans exposition WAN).
- Les échanges de données de santé externes vers des correspondants de ville ou établissements doivent continuer de passer par les canaux réglementaires dédiés (**MSSanté / Mailiz** via client/connecteur homologué séparé) — `rust-mesh` refuse explicitement tout domaine interne usurpant `*.mssante.fr`.
- Les appels Audio/Vidéo et le chat P2P intégrés à `rust-mesh` (`mesh-proto::chat`) fonctionnent **sans serveur STUN/TURN tiers**, uniquement sur les IP overlay `10.73.0.0/16` / `fd00::/8`.

## Déploiement rapide

```bash
cd packaging/si-souverain
MESH_BIND_IP=10.73.0.10 SI_SOUVERAIN_DOMAIN=cabinet.internal SI_SOUVERAIN_ADMIN_EMAIL=admin@cabinet.internal ./install-si-souverain.sh
docker compose -f compose.si-souverain.yml up -d
# Avec l'option Matrix Synapse + Element Web E2EE :
docker compose -f compose.si-souverain.yml --profile matrix up -d
```
