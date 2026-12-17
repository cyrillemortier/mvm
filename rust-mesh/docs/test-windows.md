# Test du client Windows

> **Historique : test de la version 0.1 en VM.** Les releases suivantes publient un zip Windows (onglet Releases) ; le test est à refaire avec la version courante (Windows ne peut ni offrir ni utiliser un nœud de sortie pour l'instant). Index : [README.md](README.md).

**Date :** 23 novembre 2026
**Banc :** [`dist/test-windows/`](../dist/test-windows/), non versionné. Le principe est décrit ci-dessous.

## Montage

```mermaid
flowchart LR
    subgraph host[Poste Fedora - Docker]
        subgraph net[réseau docker meshnet 172.30.0.0/24]
            L[mesh-linux<br/>Fedora 44<br/>autorité 10.73.0.1<br/>172.30.0.10]
            W[mesh-windows<br/>dockurr/windows<br/>VM KVM Windows 10 LTSC<br/>10.73.0.2]
        end
    end
    W <-->|WireGuard + Hello UDP| L
    W -->|HTTP PUT rapport toutes les 20 s<br/>via le tunnel| L
```

- **Nœud Linux** : container Fedora (`NET_ADMIN`, `/dev/net/tun`) qui fait tourner `mesh` en autorité, avec un récepteur HTTP écoutant sur l'IP mesh `10.73.0.1:8080`.
- **Nœud Windows** : VM Windows 10 LTSC (évaluation) lancée par `dockurr/windows`, qui s'installe sans intervention. Le script OEM `install.bat` fait trois choses :
  - il copie `mesh.exe` et `wintun.dll` (0.14.1, SHA-256 vérifié) ;
  - il ouvre le pare-feu (UDP 51821, ICMP et TCP depuis 10.73.0.0/16) ;
  - il lance `mesh up` en tâche planifiée SYSTEM.
- **Enrôlement** : fait hors ligne côté Linux (`init` / `request` / `admit` / `join`). Le state dir est copié tel quel dans la VM, ce qui montre que l'état est portable entre OS.
- **Preuve de connectivité** : la VM envoie toutes les 20 s, via `curl.exe` **à travers le tunnel**, un rapport contenant `mesh status`, ping, `ipconfig`, routes et logs.

## Résultats

| Vérification | Résultat |
|---|:---:|
| Création de l'adaptateur wintun `rust-mesh` | ✅ `10.73.0.2/255.255.0.0` |
| Route du mesh ajoutée automatiquement | ✅ `10.73.0.0/16 On-link` |
| Hello + handshake WireGuard avec le nœud Linux | ✅ « pair connecté » en ~130 ms |
| Ping Windows → Linux (10.73.0.1) | ✅ 0 % de perte, < 1 ms |
| Ping Linux → Windows (10.73.0.2) | ✅ 0 % de perte, ~1,4 ms |
| TCP (HTTP PUT) Windows → Linux via le tunnel | ✅ un rapport reçu toutes les 20 s |
| `mesh status` sous Windows | ✅ le pair `linux-a` est vu `connected` |
| Endpoint observé (≈ STUN) | ✅ `172.30.0.20:51821` |
| Binaire autonome | ✅ aucune DLL MinGW, seulement des DLL système et `wintun.dll` |

## Points à corriger (mineurs)

- **Accents mal affichés** dans la console Windows (codepage 850). Il faut appeler `SetConsoleOutputCP(65001)` au démarrage du CLI, ou retirer les accents de la sortie.
- **Codes couleur ANSI** dans le fichier de log quand la sortie n'est pas un terminal. Il faut désactiver `with_ansi` dans ce cas.

## Pas encore testé sous Windows

Ce test a utilisé le binaire de la phase 1 (`mesh up` en premier plan). Les éléments suivants n'ont donc pas tourné sous Windows :
- service Windows (`mesh-service.exe install`) ;
- icône systray (`mesh-tray.exe`) ;
- IPC par named pipe et démon v2 (`mesh join <invitation>`) ;
- scripts `packaging/windows/install.ps1` et `uninstall.ps1`.

Prochaine étape : rejouer ce banc avec les binaires v2 et le script `install.ps1`.
