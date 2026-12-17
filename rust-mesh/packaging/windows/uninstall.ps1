#Requires -RunAsAdministrator
# Désinstalle Rust Mesh (le dossier d'état %ProgramData%\rust-mesh est conservé sauf -Purge).
param(
    [string]$InstallDir = "$env:ProgramFiles\RustMesh",
    [switch]$Purge
)
$ErrorActionPreference = "Continue"

Get-Process mesh-tray -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "RustMeshTray" -ErrorAction SilentlyContinue

if (Test-Path "$InstallDir\mesh-service.exe") {
    & "$InstallDir\mesh-service.exe" uninstall
} elseif (Get-Service -Name RustMesh -ErrorAction SilentlyContinue) {
    Stop-Service RustMesh -ErrorAction SilentlyContinue
    sc.exe delete RustMesh | Out-Null
}

$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$new = (($machinePath -split ";") | Where-Object { $_ -and $_ -ne $InstallDir }) -join ";"
[Environment]::SetEnvironmentVariable("Path", $new, "Machine")

Start-Sleep -Seconds 1
Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
if ($Purge) { Remove-Item -Recurse -Force "$env:ProgramData\rust-mesh" -ErrorAction SilentlyContinue }
Write-Host "Rust Mesh désinstallé."
