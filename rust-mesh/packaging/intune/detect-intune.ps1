# Script de détection Microsoft Intune (Win32 App) pour Rust Mesh v0.16.0+
# Code de sortie 0 + sortie stdout non vide = Application détectée et conforme.

$MinVersion = [version]"0.16.7"
$RegPath = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\RustMesh"
$PolicyPath = Join-Path $env:ProgramData "RustMesh\mdm-policy.toml"

try {
    # 1. Vérifier la version installée dans le registre
    if (-not (Test-Path $RegPath)) { exit 1 }
    $props = Get-ItemProperty -Path $RegPath -ErrorAction Stop
    $installedVer = [version]$props.DisplayVersion
    if ($installedVer -lt $MinVersion) { exit 1 }

    # 2. Vérifier le service Windows RustMesh
    $svc = Get-Service -Name "RustMesh" -ErrorAction Stop
    if ($svc.Status -ne "Running") { exit 1 }

    # 3. Vérifier la présence et la cohérence de la politique MDM verrouillée
    if (-not (Test-Path $PolicyPath)) { exit 1 }
    $content = Get-Content -Path $PolicyPath -Raw -ErrorAction Stop
    if ($content -notmatch 'locked_network\s*=\s*"[^"]+"' -or $content -notmatch 'locked_anchor\s*=\s*"https://[^"]+"') {
        exit 1
    }

    Write-Output "Detected Rust Mesh $installedVer (service Running, mdm-policy.toml OK)"
    exit 0
}
catch {
    exit 1
}
