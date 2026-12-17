#!/bin/sh
# Installeur Linux pour rust-mesh (https://vpn.mortier.live/install.sh)
# Usage : curl -fsSL https://vpn.mortier.live/install.sh | sudo sh
set -eu

BASE_URL="${RUST_MESH_BASE_URL:-https://vpn.mortier.live/downloads}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Erreur : lancer avec sudo (ex. curl -fsSL https://vpn.mortier.live/install.sh | sudo sh)" >&2
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64"; TAR_ARCH="x86_64" ;;
  aarch64|arm64) ARCH="arm64"; TAR_ARCH="arm64" ;;
  *) echo "Architecture non supportée : $ARCH_RAW" >&2; exit 1 ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "→ Récupération de la liste des empreintes SHA-256…"
curl -fsSL "$BASE_URL/SHA256SUMS" -o "$TMP/SHA256SUMS"

pick_and_verify() {
  PATTERN="$1"
  FILE="$(awk '{print $2}' "$TMP/SHA256SUMS" | grep -E "$PATTERN" | head -n1 || true)"
  [ -n "$FILE" ] || return 1
  echo "→ Téléchargement de $FILE…" >&2
  curl -fsSL "$BASE_URL/$FILE" -o "$TMP/$FILE"
  (cd "$TMP" && grep -F "  $FILE" SHA256SUMS | sha256sum -c - >&2)
  echo "$TMP/$FILE"
}

if command -v dpkg >/dev/null 2>&1 && PKG="$(pick_and_verify "^rust-mesh-.*-linux-${ARCH}\.deb$")"; then
  echo "→ Installation du paquet Debian/Ubuntu…"
  dpkg -i "$PKG"
elif command -v rpm >/dev/null 2>&1 && PKG="$(pick_and_verify "^rust-mesh-.*-linux-${ARCH}\.rpm$")"; then
  echo "→ Installation du paquet RPM…"
  rpm -Uvh --replacepkgs "$PKG"
elif command -v pacman >/dev/null 2>&1 && PKG="$(pick_and_verify "^rust-mesh-.*-linux-${ARCH}\.pkg\.tar\.zst$")"; then
  echo "→ Installation du paquet Arch Linux…"
  pacman -U --noconfirm "$PKG"
else
  TAR="$(pick_and_verify "^rust-mesh-.*-linux-${TAR_ARCH}\.tar\.gz$")"
  echo "→ Installation depuis l'archive générique…"
  tar -xzf "$TAR" -C "$TMP"
  MESH_BIN="$TMP/mesh" "$TMP/packaging/linux/install.sh"
fi

if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  if ! id -nG "$SUDO_USER" | tr ' ' '\n' | grep -qx "rust-mesh"; then
    usermod -aG rust-mesh "$SUDO_USER" || true
    echo "→ $SUDO_USER ajouté au groupe rust-mesh (rouvrez une session ou lancez 'newgrp rust-mesh')."
  fi
fi

echo
echo "[OK] rust-mesh est installé et démarré."
echo "  Rejoindre un mesh : mesh join <lien-ou-code>"
echo "  Vérifier l'état   : mesh status"
