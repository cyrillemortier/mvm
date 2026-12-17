#!/bin/bash
# Installe rust-mesh sur macOS (double-clic depuis le DMG) : binaire, démon launchd, groupe rust-mesh.
# Non signé : si macOS bloque, Réglages Système > Confidentialité et sécurité > « Ouvrir quand même ».
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
echo "Installation de rust-mesh (mot de passe administrateur demandé)…"
sudo install -d -m 0755 /usr/local/bin
sudo install -m 0755 "$HERE/mesh" /usr/local/bin/mesh
sudo xattr -d com.apple.quarantine /usr/local/bin/mesh 2>/dev/null || true
if [ -f "$HERE/mesh-admin-gui" ]; then
  sudo install -m 0755 "$HERE/mesh-admin-gui" /usr/local/bin/mesh-admin-gui
  sudo xattr -d com.apple.quarantine /usr/local/bin/mesh-admin-gui 2>/dev/null || true
fi
# Groupe rust-mesh : accès au socket du démon sans sudo (mesh status, join, up/down).
if ! dscl . -read /Groups/rust-mesh >/dev/null 2>&1; then
  sudo dseditgroup -o create rust-mesh
fi
sudo dseditgroup -o edit -a "$USER" -t user rust-mesh
sudo install -m 0644 "$HERE/com.rustmesh.agent.plist" /Library/LaunchDaemons/com.rustmesh.agent.plist
sudo launchctl bootout system/com.rustmesh.agent 2>/dev/null || true
sudo launchctl bootstrap system /Library/LaunchDaemons/com.rustmesh.agent.plist
echo
echo "Installé. Rejoindre un mesh :  mesh join <invitation rminv1.…>"
echo "État :                        mesh status      (journaux : /var/log/rust-mesh.log)"
echo "Ouvrez un nouveau terminal pour que l'appartenance au groupe rust-mesh soit prise en compte."
read -r -p "Entrée pour fermer…" _
