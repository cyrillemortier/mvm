# Installation de rust-mesh

Le binaire s'appelle `mesh` (`cargo build --release -p mesh-agent`). Le démon
(`mesh up`) exige les droits root / administrateur.

Le binaire `mesh` joue deux rôles : le **démon** (`mesh daemon`, root, géré par
systemd / service Windows / container) et le **client** (`mesh up|down|status|join|invite|leave`,
via IPC : socket Unix `/run/rust-mesh/meshd.sock` ou pipe `\\.\pipe\rust-mesh`, surchargeable par `MESH_SOCKET`).

Parcours « Tailscale-like » :

1. Premier nœud (autorité) : démon lancé avec `MESH_INIT_MESH_NAME=MON_MESH` (voir `/etc/default/rust-mesh`),
   puis `mesh invite --ttl 1h --uses 1` affiche une invitation `rminv1.…`.
2. Chaque nouveau nœud : `mesh join <rminv1…>` (en ligne : contacte les seeds de l'invitation), puis `mesh status`.
3. `mesh down` / `mesh up` ; `mesh leave` oublie le mesh (les clés sont conservées).

Le parcours hors-ligne reste disponible : `mesh init`, `mesh request`, `mesh admit`, `mesh apply`.

Variables d'environnement du démon : `MESH_STATE_DIR`, `MESH_SOCKET`, `MESH_INVITE`, `MESH_NODE_NAME`,
`MESH_LISTEN_PORT`, `MESH_SEEDS` (virgules), `MESH_AUTO_UP`, `MESH_INIT_MESH_NAME`, `MESH_INIT_CIDR`, `RUST_LOG`.
Voir aussi `docker/README.md`.

## Linux (systemd, paquets & GUI)

Paquets natifs générés via `packaging/linux/nfpm.yaml` (`.deb`, `.rpm`, `.pkg.tar.zst`) incluant le binaire `mesh`, le service systemd et l'entrée desktop pour `mesh-admin-gui`. Installation manuelle depuis les sources :

```sh
cargo build --release -p mesh-agent -p mesh-admin-gui
sudo packaging/linux/install.sh        # copie /usr/local/bin/mesh, crée le groupe rust-mesh,
                                       # y ajoute $SUDO_USER, installe et active l'unité
mesh join <rminv1...>                  # (après reconnexion pour le groupe)
journalctl -u rust-mesh -f
sudo packaging/linux/install.sh --uninstall
```

Également disponible : le sidecar graphique `mesh-admin-gui` (consoles d'administration, flotte, micro-segmentation, chat/A-V P2P).

État : `/var/lib/rust-mesh`. Socket : `/run/rust-mesh/meshd.sock` (0660, groupe `rust-mesh`).
Options persistantes (ex. `MESH_INIT_MESH_NAME`) : `/etc/default/rust-mesh`. Le rôle
subnet router nécessite `nft` et l'accès en écriture à `/proc/sys` (déjà autorisé par l'unité).

## macOS (DMG universel & launchd)

Le plus simple : le `.dmg` universel (Intel + Apple Silicon) de la GitHub Release (`rust-mesh-vX.Y.Z-macos-universal.dmg`, construit par `scripts/ci-build-macos-dmg.sh`). Il embarque `mesh`, le sidecar `mesh-admin-gui`, `Installer.command`, `Console Admin.command` et `Desinstaller.command` : double-clic sur `Installer.command` pour installer le démon, puis `Console Admin.command` pour ouvrir la console graphique. Non signé : si macOS bloque, Réglages Système > Confidentialité et sécurité > « Ouvrir quand même ». Installation manuelle :

```sh
sudo install -m 0755 mesh /usr/local/bin/mesh
sudo install -m 0755 mesh-admin-gui /usr/local/bin/mesh-admin-gui
sudo install -m 0644 packaging/macos/com.rustmesh.agent.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.rustmesh.agent.plist
```

Socket du démon : `/var/run/rust-mesh/meshd.sock` (groupe `rust-mesh`, créé par `Installer.command`).

État : `/Library/Application Support/rust-mesh`. Journaux : `/var/log/rust-mesh.log`.

## Windows (NSIS & Microsoft Intune)

- **Installeur natif NSIS** (`rust-mesh-0.16.0-windows-x86_64-setup.exe`, script `packaging/windows/installer.nsi`, doc `packaging/windows/README.md`) : installe le service Windows `mesh-service.exe`, le systray `mesh-tray.exe`, le sidecar `mesh-admin-gui` et `wintun.dll`.
- **Déploiement parc Microsoft Intune** (`.intunewin`) : voir le kit complet dans [packaging/intune/README-INTUNE.md](intune/README-INTUNE.md) (installation silencieuse via `install-intune.ps1`, détection, verrouillage MDM `mdm-policy.toml` et rôle `Endpoint`).
- **Installation manuelle PowerShell** (administrateur) : placer `mesh.exe`, `mesh-service.exe`, `mesh-tray.exe` et `wintun.dll` dans le même dossier, puis exécuter `.\packaging\windows\install-service.ps1` et `Start-Service RustMesh`.

État : `%ProgramData%\RustMesh`.

## Pack SI Souverain (*On-Premise*)

Pour déployer le pack souverain complet chez le client (Unbound DNSSEC, Keycloak + `lldap`, Stalwart + Roundcube, Nextcloud Hub + Talk + Collabora ou Matrix/Element) lié exclusivement à l'IP mesh : voir [packaging/si-souverain/README.md](si-souverain/README.md) (`mesh si-souverain init`).
