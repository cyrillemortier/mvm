#!/bin/bash
# Désinstalle rust-mesh (l'état /Library/Application Support/rust-mesh est conservé).
set -euo pipefail
sudo launchctl bootout system/com.rustmesh.agent 2>/dev/null || true
sudo rm -f /Library/LaunchDaemons/com.rustmesh.agent.plist /usr/local/bin/mesh
echo "rust-mesh désinstallé (état conservé dans /Library/Application Support/rust-mesh)."
read -r -p "Entrée pour fermer…" _
