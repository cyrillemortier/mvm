# Script d'installation silencieuse Microsoft Intune (Win32 App) pour Rust Mesh v0.16.0+
# Exemple de ligne de commande Intune :
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File install-intune.ps1 -Network "<UUID_OU_CODE>" -Anchor "https://vpn.entreprise.fr" -Role "endpoint"

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Network,

    [Parameter(Mandatory = $true)]
    [string]$Anchor,

    [ValidateSet("endpoint", "admin")]
    [string]$Role = "endpoint",

    [switch]$Unattended
)

$ErrorActionPreference = "Stop"

$logDir = Join-Path $env:ProgramData "RustMesh"
if (-not (Test-Path $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}
$logFile = Join-Path $logDir "intune-install.log"
Start-Transcript -Path $logFile -Append | Out-Null

try {
    $setup = Get-ChildItem -Path $PSScriptRoot -Filter "rust-mesh-*-windows-x86_64-setup.exe" | Select-Object -First 1
    if (-not $setup) {
        $setup = Get-Item (Join-Path $PSScriptRoot "rust-mesh-setup.exe") -ErrorAction SilentlyContinue
    }
    if (-not $setup) {
        throw "Installeur NSIS introuvable dans $PSScriptRoot (attendu : rust-mesh-*-windows-x86_64-setup.exe ou rust-mesh-setup.exe)"
    }

    $unattendedVal = if ($Unattended) { "true" } else { "false" }
    $args = @(
        "/S",
        "/NETWORK=$Network",
        "/ANCHOR=$Anchor",
        "/ROLE=$Role",
        "/UNATTENDED=$unattendedVal"
    )

    Write-Host "Installation de $($setup.Name) avec MDM : Network=$Network Anchor=$Anchor Role=$Role Unattended=$unattendedVal"
    $proc = Start-Process -FilePath $setup.FullName -ArgumentList $args -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Échec de l'installeur NSIS (code sortie $($proc.ExitCode))"
    }

    # Vérification post-installation
    $policyPath = Join-Path $logDir "mdm-policy.toml"
    if (-not (Test-Path $policyPath)) {
        throw "Politique MDM non créée : $policyPath"
    }
    $svc = Get-Service -Name "RustMesh" -ErrorAction Stop
    if ($svc.Status -ne "Running") {
        Start-Service -Name "RustMesh"
    }
    Write-Host "Installation Rust Mesh terminée avec succès."
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
finally {
    Stop-Transcript | Out-Null
}
