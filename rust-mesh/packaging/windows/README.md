# Rust Mesh sous Windows

Composants :

| Fichier | Rôle |
|---|---|
| `mesh.exe` | CLI (`mesh status`, `mesh join`, `mesh up`, `mesh down`, `mesh invite`…), parle au service par IPC (`\\.\pipe\rust-mesh`) |
| `mesh-service.exe` | Service Windows `RustMesh` (LocalSystem, démarrage automatique, redémarrage sur échec) hébergeant le démon |
| `mesh-tray.exe` | Icône de notification : vert = connecté, gris = arrêté/service absent, orange = démarrage ou réseau à rejoindre, rouge = erreur |
| `wintun.dll` | Pilote TUN (à placer à côté des exécutables) |

Menu de l'icône : statut, Connecter, Déconnecter, Rejoindre un réseau… (lit l'invitation `rminv1.…`
dans le presse-papiers), Copier mon IP, Quitter.

## Installation

1. Rassembler dans un dossier : `mesh.exe`, `mesh-service.exe`, `mesh-tray.exe`, `wintun.dll`, `install.ps1`.
2. PowerShell **administrateur** : `.\install.ps1` (option `-Source`, `-InstallDir`).
   Le script copie dans `C:\Program Files\RustMesh`, ajoute ce dossier au PATH machine, installe et
   démarre le service, enregistre le tray dans `HKLM\...\Run` et le lance.
3. Rejoindre un réseau : copier l'invitation, puis menu de l'icône « Rejoindre un réseau… »,
   ou `mesh join rminv1.…`, puis `mesh up`.

Désinstallation : `.\uninstall.ps1` (`-Purge` supprime aussi `%ProgramData%\rust-mesh`).

## Fichiers et diagnostic

- État du démon : `%ProgramData%\rust-mesh` ; journal : `%ProgramData%\rust-mesh\service.log`
  (niveau via la variable machine `RUST_LOG`).
- Debug en premier plan (console administrateur, service arrêté) : `mesh-service.exe console`.
- Variables d'environnement du démon : `MESH_STATE_DIR`, `MESH_SOCKET`, `MESH_INVITE`, etc. (voir `docs/CONTRACTS.md`).
- Sous-commandes de `mesh-service.exe` : `install`, `uninstall`, `run` (réservé au SCM), `console`.

## Compiler depuis Linux

Prérequis : `rustup target add x86_64-pc-windows-gnu` et `mingw-w64` (`x86_64-w64-mingw32-gcc`).

```sh
cargo build --release --target x86_64-pc-windows-gnu -p mesh-agent -p mesh-winsvc -p mesh-tray
# binaires : target/x86_64-pc-windows-gnu/release/{mesh,mesh-service,mesh-tray}.exe
```

### wintun.dll

Télécharger Wintun **0.14.1** depuis <https://www.wintun.net/> (`wintun-0.14.1.zip`), vérifier :

```sh
echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  wintun-0.14.1.zip" | sha256sum -c
unzip wintun-0.14.1.zip   # utiliser wintun/bin/amd64/wintun.dll
```

Copier `wintun.dll` avec les `.exe` et `install.ps1`, puis transférer le dossier sur la machine Windows.
