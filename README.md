# <img src="rust-mesh/assets/icon.svg" alt="Logo MVM" width="34" height="34" valign="middle" /> MVM — Mortier VPN Mesh (`rust-mesh`)

**Réseau privé maillé post-quantique, administration des postes et sécurité Zero-Trust en un seul agent Rust (~8,2 Mio RAM).**

- **Portail officiel & téléchargements** : [https://vpn.mortier.live](https://vpn.mortier.live)
- **Miroir GitHub Pages** : [https://cyrillemortier.github.io/mvm/](https://cyrillemortier.github.io/mvm/)
- **Documentation technique & SBOM CycloneDX 1.5** : [https://vpn.mortier.live/doc](https://vpn.mortier.live/doc)
- **Modèle Open Core & code 100 % auditable** : [LICENSE](LICENSE) · [LICENSE-APACHE](LICENSE-APACHE) · [LICENSE-ENTERPRISE](LICENSE-ENTERPRISE) · [CONTRIBUTING.md](CONTRIBUTING.md)

---

## Présentation (`v0.16.7`)

**MVM (`rust-mesh`)** sépare strictement le **plan de contrôle** (quorum Raft 3/3 et signature à seuil FROST 2/3 Ed25519) et le **plan de données** (tunnels directs WireGuard en espace utilisateur + échange hybride post-quantique **X25519 + ML-KEM-768 / FIPS 203**).

1. **Maillage direct P2P & traversée CGNAT/4G** : traversée UDP directe (LAN, IPv4, IPv6 GUA) avec repli automatique sur relais WebSocket TLS chiffré de bout en bout (`Zero-Knowledge Relay`, aveugle aux payloads applicatifs) et handover `< 1 s` Wi-Fi ↔ 4G.
2. **Noyau léger multi-plateforme** : un binaire natif en Rust (Edition 2024, ~8,2 Mio RSS sur le socle `mvm-core`) couvrant **Linux (`x86_64` / `ARM64`)**, **Windows 10/11 (`x86_64`)**, **macOS Universel (`Apple Silicon` + `Intel`)** et **Android 8+ (`ARM64` JNI `VpnService`)**.
3. **Modularité à chaud (`LicenseCert` Ed25519)** : activation ou retrait des modules professionnels en moins de 2 secondes par SSE sans redémarrer le démon ni couper les sessions réseau actives.

---

## Modèle Open Core & Code 100 % Auditable

L'intégralité du code source de MVM est **publique et auditable** dans ce dépôt afin de permettre aux RSSI, auditeurs sécurité et contributeurs d'inspecter chaque primitive cryptographique, chaque règle de pare-feu et la nomenclature complète des dépendances ([rust-mesh/docs/sbom.cdx.json](rust-mesh/docs/sbom.cdx.json) & [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)).

| Périmètre | Chemins | Licence |
| --- | --- | --- |
| **Socle Open Source & Connecteurs Communautaires** | `rust-mesh/crates/{mesh-core,mesh-crypto,mesh-ipc,mesh-android,mesh-tray,mesh-winsvc}` et `contrib/*` | **Apache License 2.0** ([LICENSE-APACHE](LICENSE-APACHE)) |
| **Moteur Dataplane, Quorum & Modules Entreprise B2B** | `rust-mesh/crates/{mesh-dataplane,mesh-raft,mesh-node,mesh-daemon,mesh-agent,mesh-modules,mesh-egress,mesh-oidc,mesh-audit,mesh-admin-gui,mesh-web,mesh-tower,mesh-proto,mesh-platform}` | **MVM Source-Available Enterprise License** ([LICENSE-ENTERPRISE](LICENSE-ENTERPRISE)) — **Gratuit jusqu'à 10 appareils personnels** (hors usage commercial), licence commerciale requise en entreprise |

### Intégrations communautaires (`contrib/`, Apache-2.0)

Les contributions communautaires sont encouragées sur le socle et l'écosystème domotique / routeurs via [contrib/](contrib/README.md) :

- **Home Assistant** (`contrib/home-assistant/`) — Add-on / conteneur sidecar pour exposer une instance Home Assistant sans ouvrir de port WAN.
- **Jeedom** (`contrib/jeedom/`) — Intégration démon `rust-mesh` pour box domotiques Debian/ARM64.
- **MikroTik RouterOS v7+** (`contrib/mikrotik-routeros/`) — Conteneur OCI `ARM64`/`x86_64` pour routeurs RB5009 / CCR2004 / hAP ax³.
- **OpenWrt** (`contrib/openwrt/`) — Paquet `procd` léger pour routeurs Linux embarqués.

Consultez [CONTRIBUTING.md](CONTRIBUTING.md) et [CLA.md](CLA.md) avant d'ouvrir une Pull Request.

---

## Arborescence du dépôt

| Chemin | Contenu |
| --- | --- |
| `rust-mesh/crates/` | Workspace Rust (20 crates : noyau cryptographique, dataplane WireGuard + ML-KEM-768, quorum Raft/FROST, passerelle Egress DNSSEC/RPZ/SNI, OIDC/MDM, GUI d'administration, JNI Android, service Windows, Tour de Contrôle `mesh-tower`) |
| `contrib/` | Connecteurs et intégrations communautaires sous Apache-2.0 (`home-assistant`, `jeedom`, `mikrotik-routeros`, `openwrt`) |
| `rust-mesh/packaging/` | Paquets Linux (`.deb`, `.rpm`, `.pkg.tar.zst`), installeur Windows NSIS + kit Microsoft Intune, DMG macOS universel, Pack **SI Souverain** *On-Premise* |
| `rust-mesh/android/` | Application mobile Android (`VpnService` natif JNI Rust, enrôlement QR/lien/SSO, passerelle de sortie) |
| `rust-mesh/docs/` | Architecture, contrats protocolaires `v1` à `v40`, PKI interne et **SBOM CycloneDX 1.5** (`sbom.cdx.json`) |
| `site/` | Portail web bilingue FR/EN ([vpn.mortier.live](https://vpn.mortier.live)), auto-détection OS/CPU, simulateur tarifaire et documentation |

---

## Compilation & Vérification

```bash
cd rust-mesh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Pour reproduire le banc de débit en espace de noms réseau isolé sous Linux (sans privilèges root) :

```bash
cd rust-mesh
unshare -rn bash scripts/bench-throughput.sh
```

---

## Divulgation responsable de vulnérabilités

Toute vulnérabilité potentielle peut être signalée de manière confidentielle selon la procédure décrite dans [SECURITY.md](SECURITY.md) et `https://vpn.mortier.live/.well-known/security.txt`.

---

Copyright © 2026 Cyrille Mortier — [vpn.mortier.live](https://vpn.mortier.live).
