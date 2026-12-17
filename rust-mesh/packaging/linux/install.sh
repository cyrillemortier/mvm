#!/usr/bin/env bash
# Installe (ou désinstalle avec --uninstall) le service rust-mesh. Idempotent. À lancer avec sudo.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BIN_DST=/usr/local/bin/mesh
UNIT_DST=/etc/systemd/system/rust-mesh.service
ICON_DST=/usr/share/icons/hicolor/scalable/apps/rust-mesh.svg
DESKTOP_DST=/usr/share/applications/rust-mesh.desktop
GROUP=rust-mesh

[ "$(id -u)" = 0 ] || { echo "à lancer avec sudo" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
  systemctl disable --now rust-mesh 2>/dev/null || true
  rm -f "$UNIT_DST" "$BIN_DST" "$ICON_DST" "$DESKTOP_DST"
  systemctl daemon-reload
  echo "Désinstallé. L'état (/var/lib/rust-mesh) et le groupe $GROUP sont conservés."
  exit 0
fi

BIN_SRC=${MESH_BIN:-}
if [ -z "$BIN_SRC" ]; then
  for c in "$ROOT/target/release/mesh" "$HERE/mesh" "$ROOT/target/debug/mesh"; do
    [ -x "$c" ] && { BIN_SRC=$c; break; }
  done
fi
[ -n "$BIN_SRC" ] && [ -x "$BIN_SRC" ] || { echo "binaire introuvable : cargo build --release -p mesh-agent (ou MESH_BIN=...)" >&2; exit 1; }

install -m 0755 "$BIN_SRC" "$BIN_DST"
getent group "$GROUP" >/dev/null || groupadd --system "$GROUP"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
  id -nG "$SUDO_USER" | tr ' ' '\n' | grep -qx "$GROUP" || {
    usermod -aG "$GROUP" "$SUDO_USER"
    echo "$SUDO_USER ajouté au groupe $GROUP (reconnectez-vous ou 'newgrp $GROUP')."
  }
fi
install -m 0644 "$HERE/rust-mesh.service" "$UNIT_DST"
if [ -f "$ROOT/assets/icon.svg" ]; then
  install -Dm 0644 "$ROOT/assets/icon.svg" "$ICON_DST"
fi
if [ -f "$HERE/rust-mesh.desktop" ]; then
  install -Dm 0644 "$HERE/rust-mesh.desktop" "$DESKTOP_DST"
fi
systemctl daemon-reload
systemctl enable --now rust-mesh
echo
echo "rust-mesh est installé et démarré. Ensuite :"
echo "  mesh join <invitation rminv1...>   # rejoindre un mesh"
echo "  mesh status                        # état"
echo "  mesh invite                        # (autorité) créer une invitation"
