#!/bin/bash
# Ouvre le sidecar graphique d'administration MVM sur macOS.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -x /usr/local/bin/mesh-admin-gui ]; then
  exec /usr/local/bin/mesh-admin-gui --open
elif [ -x "$HERE/mesh-admin-gui" ]; then
  exec "$HERE/mesh-admin-gui" --open
else
  echo "mesh-admin-gui introuvable. Lancez d'abord Installer.command."
  read -r -p "Entrée pour fermer…" _
  exit 1
fi
