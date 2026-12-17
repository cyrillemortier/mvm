# Intégrations Communautaires MVM (`contrib/`)

*Licence : **`Apache-2.0`** (voir [`../LICENSE-APACHE`](../LICENSE-APACHE))*

Ce répertoire regroupe les connecteurs, paquets systèmes et intégrations domotiques/réseaux communautaires construits autour de **MVM (Mortier VPN Mesh)**.

---

## Architecture d'extension découplée & sécurité IPC

Afin de préserver l'intégrité cryptographique et la légèreté du démon `mvm-core` (~8,2 Mio RAM), les intégrations tierces ne chargent aucun code dans l'espace mémoire du démon et **n'accèdent jamais aux clés privées WireGuard (`X25519`), `ML-KEM-768` ou `Ed25519`** stockées sous `/var/lib/rust-mesh/`.

La communication s'effectue exclusivement par le **canal IPC local découplé** (`rust-mesh/crates/mesh-ipc`, sous licence `Apache-2.0`) :

- **Point d'accès Unix** : `/run/rust-mesh/meshd.sock` (macOS : `/var/run/rust-mesh/meshd.sock`, Windows : `\\.\pipe\rust-mesh`, surchargeable via `MESH_SOCKET`).
- **Protocole** : requêtes/réponses JSON délimitées par saut de ligne (`\n`), une requête par connexion locale.
- **Moindre privilège (`status:read`)** : un connecteur de supervision ou d'intégration domotique interroge uniquement l'état de connectivité (`{"cmd":"status"}` / `{"cmd":"meshes"}`) via un socket ou compte de service appartenant au groupe `rust-mesh` limité à la lecture d'état (`status:read`). Aucune clé privée ni jeton d'autorité n'est jamais sérialisé sur le socket IPC.
- **Actions explicites** : lorsqu'une intégration pilote le routage de sortie (ex. bascule d'un *Exit Node* depuis Home Assistant), elle émet uniquement la commande bornée correspondante (`mesh exit use <node|auto|off>`) sous contrôle des ACL du réseau.

Exemple de requête minimale en lecture seule sur `/run/rust-mesh/meshd.sock` :

```sh
printf '{"cmd":"status"}\n' | socat - UNIX-CONNECT:/run/rust-mesh/meshd.sock
```

---

## Cibles communautaires prioritaires

| Répertoire | Plateforme cible | Usage principal | Licence |
| :--- | :--- | :--- | :--- |
| [`home-assistant/`](home-assistant/README.md) | **Home Assistant OS / Supervised** | Add-on exposant les capteurs de présence/RTT des pairs et un sélecteur *Exit Node* natif | `Apache-2.0` |
| [`jeedom/`](jeedom/README.md) | **Jeedom (Debian / Box Smart & Luna)** | Plugin démon d'accès distant 4G/CGNAT sans ouverture de port entrant ni DNS dynamique | `Apache-2.0` |
| [`mikrotik-routeros/`](mikrotik-routeros/README.md) | **MikroTik RouterOS v7 (`container.npk`)** | Conteneur OCI ARM64/ARM `< 10 Mo` utilisant `/dev/net/tun` pour raccorder un LAN distant | `Apache-2.0` |
| [`openwrt/`](openwrt/README.md) | **OpenWrt 23.05+ (`procd` / UCI)** | Paquet `.ipk` / `.apk` léger (`musl`) avec service `procd` et configuration `/etc/config/mvm` | `Apache-2.0` |

---

## Proposer une nouvelle intégration

Consultez [`../CONTRIBUTING.md`](../CONTRIBUTING.md) et [`../TRADEMARK.md`](../TRADEMARK.md). Tout connecteur ajouté sous `contrib/` est distribué sous licence `Apache-2.0`.
