# Déploiement Entreprise Microsoft Intune (Win32 App) — Rust Mesh `v0.16.0+`

Ce dossier contient les scripts nécessaires pour empaqueter et déployer **Rust Mesh** sur un parc Windows 10/11 via **Microsoft Intune** avec verrouillage MDM (`mdm-policy.toml`), rôle `Endpoint` forcé et consentement explicite de prise de contrôle.

## 1. Prérequis

- L'installeur Windows natif `rust-mesh-0.16.0-windows-x86_64-setup.exe` (téléchargé depuis les releases ou `https://vpn.mortier.live`).
- L'outil officiel Microsoft **`IntuneWinAppUtil.exe`** (Microsoft Win32 Content Prep Tool).
- L'identifiant du réseau cible (`UUID` ou code réseau `RM-XXXX-XXXX`) et l'URL HTTPS de votre point d'accroche (`https://vpn.entreprise.fr`).

## 2. Préparer le package `.intunewin`

Placez `rust-mesh-0.16.0-windows-x86_64-setup.exe` dans un dossier source avec les scripts de ce répertoire :

```powershell
mkdir C:\IntuneBuild\RustMesh
copy rust-mesh-0.16.0-windows-x86_64-setup.exe C:\IntuneBuild\RustMesh\
copy install-intune.ps1 C:\IntuneBuild\RustMesh\
copy uninstall-intune.ps1 C:\IntuneBuild\RustMesh\

.\IntuneWinAppUtil.exe `
  -c C:\IntuneBuild\RustMesh `
  -s install-intune.ps1 `
  -o C:\IntuneBuild\Out `
  -q
```

Cela génère `C:\IntuneBuild\Out\install-intune.intunewin`.

## 3. Configuration dans Microsoft Intune

Dans **Intune Admin Center → Applications → Windows → Ajouter → Application Windows (Win32)** :

- **Fichier de package** : `install-intune.intunewin`
- **Commande d'installation** :
  ```text
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File install-intune.ps1 -Network "<UUID_OU_CODE_RESEAU>" -Anchor "https://vpn.entreprise.fr" -Role "endpoint"
  ```
  *(Pour un serveur sans écran nécessitant une prise de contrôle sans consentement interactif, ajoutez `-Unattended`.)*
- **Commande de désinstallation** :
  ```text
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File uninstall-intune.ps1
  ```
- **Comportement d'installation** : `Système` (`SYSTEM`)
- **Règle de détection** : `Utiliser un script de détection personnalisé` → téléversez `detect-intune.ps1` (exécuter en 64 bits : **Oui**).

## 4. Ce que garantit le verrouillage MDM

1. L'installeur NSIS écrit `%ProgramData%\RustMesh\mdm-policy.toml` avec des ACL NTFS strictes (`SYSTEM` + `Administrators` uniquement via SIDs `*S-1-5-18` et `*S-1-5-32-544`).
2. Un utilisateur standard ne peut ni modifier la politique ni rattacher le poste à un autre réseau VPN.
3. Le poste est enrôlé en rôle **`endpoint`** :
   - Il ne voit que les nœuds `Admin` / autorités (pas la topologie des autres postes).
   - Il ne peut pas initier SSH ou prise d'écran vers un `Admin` (bloqué en *fail-closed* dans `ServiceGuard`).
   - Toute prise de contrôle `Admin → Endpoint` déclenche une boîte de dialogue de consentement dans `mesh-tray` (ou `mesh consent accept`).
   - L'utilisateur conserve son autonomie locale **ON/OFF** (`Connecter` / `Déconnecter`).

## 5. Intégration SSO Microsoft Entra ID (élévation `Admin` & tableau de bord)

1. Créez une **Inscription d'application** (*App Registration*) dans Microsoft Entra ID (`client_id` public avec Device Code Flow / OAuth 2.1 + PKCE).
2. Activez l'émission des claims `groups` (ou App Roles `roles`, ex. `Mesh.Admin`).
3. Configurez la `NetworkPolicy` sur l'autorité (répliquée en AEAD post-quantique sur le quorum Raft) avec :
   - `provider = "entra-id"`
   - `issuer = "https://login.microsoftonline.com/<TENANT_ID>/v2.0"`
   - `client_id = "<CLIENT_ID>"`
   - `admin_groups = ["Mesh.Admin"]`
   - `allow_role_elevation = true`
   - `allow_dashboard_unlock = true`
4. Toute élévation `Endpoint → Admin` via `mesh role set <poste> admin --id-token <jwt>` ou `/api/console/nodes/<poste>/elevate` est vérifiée cryptographiquement et consignée dans `authority/audit.jsonl`.
