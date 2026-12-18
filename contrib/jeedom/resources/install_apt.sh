#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cyrille Mortier
#
# Script d'installation des dépendances du plugin Jeedom MVM (rust-mesh).
# Compatible Debian 11 / 12 / 13 (amd64 & arm64 : Jeedom Luna, Smart, Atlas, Raspberry Pi, VM).

set -euo pipefail

PROGRESS_FILE="${1:-/tmp/jeedom/mvm/dependance}"
BASE_URL="${RUST_MESH_BASE_URL:-https://vpn.mortier.live/downloads}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "$(dirname "$PROGRESS_FILE")"
TMP_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "$TMP_DIR"
  rm -f "$PROGRESS_FILE"
}
trap cleanup EXIT

set_progress() {
  echo "$1" > "$PROGRESS_FILE"
}

echo "=========================================================="
echo " Installation des dépendances MVM (rust-mesh) pour Jeedom "
echo "=========================================================="
set_progress 0

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Erreur : ce script doit être exécuté en tant que root." >&2
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    echo "Erreur : architecture matérielle non supportée ($ARCH_RAW). Attendu : amd64 ou arm64." >&2
    exit 1
    ;;
esac

set_progress 10
echo "[1/5] Vérification des prérequis système (curl, ca-certificates, sudo, coreutils)..."
export DEBIAN_FRONTEND=noninteractive
NEED_APT=0
for bin in curl sha256sum sudo dpkg; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    NEED_APT=1
  fi
done
if [[ "$NEED_APT" -eq 1 ]] || [[ ! -d /etc/ssl/certs ]]; then
  apt-get update -y
  apt-get install -y --no-install-recommends curl ca-certificates sudo coreutils
fi

set_progress 30
echo "[2/5] Récupération et vérification SHA-256 du paquet officiel rust-mesh ($ARCH)..."
curl -fsSL "$BASE_URL/SHA256SUMS" -o "$TMP_DIR/SHA256SUMS"

DEB_FILE="$(awk '{print $2}' "$TMP_DIR/SHA256SUMS" | sed 's/^\*//' | grep -E "^rust-mesh-.*-linux-${ARCH}\.deb$" | head -n1 || true)"
if [[ -z "$DEB_FILE" ]]; then
  echo "Erreur : aucun paquet .deb pour l'architecture ${ARCH} trouvé dans $BASE_URL/SHA256SUMS" >&2
  exit 1
fi

echo "  -> Téléchargement de $DEB_FILE depuis $BASE_URL..."
curl -fsSL "$BASE_URL/$DEB_FILE" -o "$TMP_DIR/$DEB_FILE"

echo "  -> Vérification cryptographique SHA-256..."
(
  cd "$TMP_DIR"
  awk -v target="$DEB_FILE" '$2 == target || $2 == "*" target { print $1 "  " target; found=1 } END { if (!found) exit 1 }' SHA256SUMS \
    | sha256sum -c -
)

set_progress 60
echo "[3/5] Installation du paquet Debian $DEB_FILE..."
dpkg -i "$TMP_DIR/$DEB_FILE"

set_progress 80
echo "[4/5] Installation du wrapper sécurisé jeedom-mvm-ctl et de la règle sudoers..."
install -o root -g root -m 0755 "$SCRIPT_DIR/jeedom-mvm-ctl" /usr/local/bin/jeedom-mvm-ctl

install -d -m 0750 /etc/sudoers.d
install -o root -g root -m 0440 "$SCRIPT_DIR/sudoers.d/jeedom-mvm" "$TMP_DIR/jeedom-mvm.sudoers"
if command -v visudo >/dev/null 2>&1; then
  visudo -cf "$TMP_DIR/jeedom-mvm.sudoers"
fi
mv "$TMP_DIR/jeedom-mvm.sudoers" /etc/sudoers.d/jeedom-mvm
chown root:root /etc/sudoers.d/jeedom-mvm
chmod 0440 /etc/sudoers.d/jeedom-mvm

# Ajoute www-data au groupe rust-mesh pour permettre également la lecture directe du socket IPC 0660
if getent group rust-mesh >/dev/null 2>&1 && id -u www-data >/dev/null 2>&1; then
  usermod -aG rust-mesh www-data || true
fi

set_progress 90
echo "[5/5] Activation et démarrage du service systemd rust-mesh.service..."
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable --now rust-mesh.service
fi

set_progress 100
echo "[OK] Dépendances MVM (rust-mesh) installées et opérationnelles."
