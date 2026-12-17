# Script de désinstallation silencieuse Microsoft Intune (Win32 App) pour Rust Mesh
# Ligne de commande Intune :
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File uninstall-intune.ps1

[CmdletBinding()]
param(
    [switch]$PurgePolicy
)

$ErrorActionPreference = "Stop"

$uninst = Join-Path $env:ProgramFiles "RustMesh\uninstall.exe"
if (Test-Path $uninst) {
    $proc = Start-Process -FilePath $uninst -ArgumentList "/S" -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        Write-Error "Échec de la désinstallation (code $($proc.ExitCode))"
        exit $proc.ExitCode
    }
}

if ($PurgePolicy) {
    $policyPath = Join-Path $env:ProgramData "RustMesh\mdm-policy.toml"
    if (Test-Path $policyPath) {
        Remove-Item -Path $policyPath -Force
    }
}

exit 0
