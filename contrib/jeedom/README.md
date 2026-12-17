# Plug-in communautaire pour MVM — Jeedom

*Licence : **`Apache-2.0`** ([`../../LICENSE-APACHE`](../../LICENSE-APACHE))*

Spécification et gabarit du plugin démon Jeedom permettant l'accès distant chiffré de bout en bout aux box domotiques **Jeedom** (Debian 11/12/13 `amd64` et `arm64`, Jeedom Smart / Luna / Raspberry Pi), y compris derrière un routeur **4G/5G sous CGNAT** ou Starlink, sans ouverture de port ni DNS dynamique.

---

## Architecture cible

1. **Gestion du démon par Jeedom (`deamon_info` / `deamon_start` / `deamon_stop`)** :
   - S'appuie sur le paquet officiel `rust-mesh` (`systemd` `rust-mesh.service`) installé sur l'hôte Debian.
   - L'utilisateur système `www-data` ne dispose d'aucun droit `root` permanent : la lecture de l'état de santé passe par `/run/rust-mesh/meshd.sock` en périmètre restreint (`status:read`), et l'enrôlement initial passe par un helper `sudoers.d` strictement borné à `mesh join` / `mesh status`.
2. **Équipements & commandes Jeedom exposés** :
   - Adresse IP privée du mesh (`10.73.x.y`) directement joignable en HTTPS depuis l'application mobile Android MVM ou un poste autorisé ;
   - État du tunnel post-quantique (`ML-KEM-768`), nombre de pairs connectés, latence RTT et mode de liaison (UDP direct IPv4/IPv6 ou relais WSS `:443` de secours).

## Avantages opérationnels

- Zéro dépendance à un relais HTTP déchiffrant le trafic applicatif : la session HTTPS vers Jeedom reste chiffrée de bout en bout dans le tunnel WireGuard + `ML-KEM-768`.
- Empreinte mémoire résidente d'environ `8,2 Mio`, compatible avec les box ARM à mémoire contrainte (1 à 2 Go de RAM).
