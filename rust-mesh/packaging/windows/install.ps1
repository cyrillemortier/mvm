#Requires -RunAsAdministrator
# Installe Rust Mesh : service Windows "RustMesh" + icône de notification.
# Les fichiers mesh.exe, mesh-service.exe, mesh-tray.exe et wintun.dll doivent être dans $Source.
param(
    [string]$Source = $PSScriptRoot,
    [string]$InstallDir = "$env:ProgramFiles\RustMesh"
)
$ErrorActionPreference = "Stop"

foreach ($f in "mesh.exe", "mesh-service.exe", "mesh-tray.exe", "wintun.dll") {
    if (-not (Test-Path "$Source\$f")) { throw "Fichier manquant : $Source\$f" }
}

# Si déjà installé : arrêter l'ancien service et fermer le tray avant de copier.
if (Get-Service -Name RustMesh -ErrorAction SilentlyContinue) {
    Stop-Service RustMesh -ErrorAction SilentlyContinue
    & "$InstallDir\mesh-service.exe" uninstall 2>$null
}
Get-Process mesh-tray -ErrorAction SilentlyContinue | Stop-Process -Force

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
foreach ($f in "mesh.exe", "mesh-service.exe", "mesh-tray.exe", "wintun.dll") {
    Copy-Item "$Source\$f" $InstallDir -Force
}

# PATH machine
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if (($machinePath -split ";") -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable("Path", "$machinePath;$InstallDir", "Machine")
    Write-Host "PATH machine mis à jour (rouvrez vos terminaux)."
}

# Service
& "$InstallDir\mesh-service.exe" install
Start-Service RustMesh

# Tray au démarrage de session utilisateur (ne jamais lancer mesh-tray.exe en Administrateur depuis cet installeur)
$run = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
Set-ItemProperty -Path $run -Name "RustMeshTray" -Value "`"$InstallDir\mesh-tray.exe`""

Write-Host "Rust Mesh installé dans $InstallDir. L'icône tray démarrera à la prochaine ouverture de session (ou lancez `"$InstallDir\mesh-tray.exe`" en tant qu'utilisateur normal)."
