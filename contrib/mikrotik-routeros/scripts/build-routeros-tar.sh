#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Construit l'archive conteneur `.tar` pour MikroTik RouterOS v7.6+ (container.npk) :
#   - mvm-routeros-arm64.tar (RB5009, CCR2004, hAP ax2, hAP ax3, Chateau 5G, CRS3xx ARM64)
#   - mvm-routeros-amd64.tar (CHR, routeurs x86_64)
#
# L'archive générée utilise le format `docker-archive` (manifest.json + couches tar non-zstd),
# directement importable par SCP / SFTP / WinBox + `/container/add file=usb1/mvm-routeros-arm64.tar`.

set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_DIR="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"

TARGET_ARCH="arm64"
MESH_VERSION="${MESH_VERSION:-v0.16.7}"
MESH_DOWNLOAD_BASE="${MESH_DOWNLOAD_BASE:-https://vpn.mortier.live/downloads}"
MESH_BIN_PATH="${MESH_BIN:-}"
MESH_SHA256="${MESH_SHA256:-}"
OUT_DIR="${PROJECT_DIR}/dist"
IMAGE_REPO="${IMAGE_REPO:-ghcr.io/cyrillemortier/mvm}"
ENGINE="${CONTAINER_ENGINE:-}"
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: build-routeros-tar.sh [OPTIONS]

Options:
  --arch <arm64|amd64|all>   Architecture cible RouterOS (défaut : arm64)
  --version <vX.Y.Z|latest>  Version MVM / rust-mesh à télécharger (défaut : v0.16.7)
  --mesh-bin <chemin>        Binaire `mesh` local précompilé (désactive le téléchargement distant)
  --mesh-sha256 <hex64>      Empreinte SHA-256 attendue du binaire ou de l'archive
  --download-base <url>      URL de téléchargement (défaut : https://vpn.mortier.live/downloads)
  --out-dir <dossier>        Dossier de sortie des archives .tar (défaut : ./dist)
  --engine <docker|podman>   Moteur de conteneur (auto-détecté par défaut)
  --dry-run                  Valide les paramètres et affiche les commandes sans construire
  -h, --help                 Affiche cette aide

Exemples :
  # Construire l'archive ARM64 pour RB5009 / hAP ax3 depuis la release officielle :
  ./scripts/build-routeros-tar.sh --arch arm64 --version v0.16.7

  # Construire ARM64 + AMD64 (CHR) en une passe :
  ./scripts/build-routeros-tar.sh --arch all

  # Construire hors-ligne avec un binaire local compilé par Cargo :
  ./scripts/build-routeros-tar.sh --arch arm64 \
    --mesh-bin ../../rust-mesh/target/aarch64-unknown-linux-gnu/release/mesh
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --arch)
            [ "$#" -ge 2 ] || { echo "Erreur : --arch attend un argument" >&2; exit 2; }
            TARGET_ARCH="$2"
            shift 2
            ;;
        --version)
            [ "$#" -ge 2 ] || { echo "Erreur : --version attend un argument" >&2; exit 2; }
            MESH_VERSION="$2"
            shift 2
            ;;
        --mesh-bin)
            [ "$#" -ge 2 ] || { echo "Erreur : --mesh-bin attend un chemin" >&2; exit 2; }
            MESH_BIN_PATH="$2"
            shift 2
            ;;
        --mesh-sha256)
            [ "$#" -ge 2 ] || { echo "Erreur : --mesh-sha256 attend une empreinte hexadécimale" >&2; exit 2; }
            MESH_SHA256="$2"
            shift 2
            ;;
        --download-base)
            [ "$#" -ge 2 ] || { echo "Erreur : --download-base attend une URL" >&2; exit 2; }
            MESH_DOWNLOAD_BASE="$2"
            shift 2
            ;;
        --out-dir)
            [ "$#" -ge 2 ] || { echo "Erreur : --out-dir attend un dossier" >&2; exit 2; }
            OUT_DIR="$2"
            shift 2
            ;;
        --engine)
            [ "$#" -ge 2 ] || { echo "Erreur : --engine attend docker ou podman" >&2; exit 2; }
            ENGINE="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Erreur : option inconnue : $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$TARGET_ARCH" in
    arm64) ARCH_LIST="arm64" ;;
    amd64) ARCH_LIST="amd64" ;;
    all)   ARCH_LIST="arm64 amd64" ;;
    *)
        echo "Erreur : architecture invalide '${TARGET_ARCH}' (attendu : arm64, amd64 ou all)." >&2
        exit 2
        ;;
esac

if [ -n "$MESH_BIN_PATH" ]; then
    if [ "$TARGET_ARCH" = "all" ]; then
        echo "Erreur : --mesh-bin ne peut pas être combiné avec --arch all (un binaire est spécifique à une architecture)." >&2
        exit 2
    fi
    if [ ! -f "$MESH_BIN_PATH" ]; then
        echo "Erreur : fichier --mesh-bin introuvable : ${MESH_BIN_PATH}" >&2
        exit 2
    fi
fi

if [ -n "$MESH_SHA256" ]; then
    if ! printf '%s' "$MESH_SHA256" | grep -Eq '^[0-9a-fA-F]{64}$'; then
        echo "Erreur : --mesh-sha256 doit être une empreinte SHA-256 de 64 caractères hexadécimaux." >&2
        exit 2
    fi
fi

detect_engine() {
    if [ -n "$ENGINE" ]; then
        case "$ENGINE" in
            docker|podman) return 0 ;;
            *)
                echo "Erreur : moteur '${ENGINE}' non supporté (attendu : docker ou podman)." >&2
                exit 2
                ;;
        esac
    fi
    if command -v docker >/dev/null 2>&1; then
        ENGINE="docker"
    elif command -v podman >/dev/null 2>&1; then
        ENGINE="podman"
    elif [ "$DRY_RUN" -eq 1 ]; then
        ENGINE="docker"
    else
        echo "Erreur : ni docker ni podman n'est installé dans le PATH." >&2
        exit 1
    fi
}

detect_engine

STAGE_DIR=""
cleanup_stage() {
    if [ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ]; then
        rm -rf "$STAGE_DIR"
    fi
}
trap cleanup_stage EXIT INT TERM

BUILD_CTX="$PROJECT_DIR"
REL_MESH_BIN=""

if [ -n "$MESH_BIN_PATH" ] && [ "$DRY_RUN" -eq 0 ]; then
    STAGE_DIR="$(mktemp -d)"
    cp "${PROJECT_DIR}/Dockerfile" "${STAGE_DIR}/Dockerfile"
    cp -R "${PROJECT_DIR}/rootfs" "${STAGE_DIR}/rootfs"
    mkdir -p "${STAGE_DIR}/.local-bin"
    cp "$MESH_BIN_PATH" "${STAGE_DIR}/.local-bin/mesh"
    chmod 0755 "${STAGE_DIR}/.local-bin/mesh"
    BUILD_CTX="$STAGE_DIR"
    REL_MESH_BIN=".local-bin/mesh"
elif [ -n "$MESH_BIN_PATH" ]; then
    REL_MESH_BIN=".local-bin/mesh"
fi

if [ "$DRY_RUN" -eq 0 ]; then
    mkdir -p "$OUT_DIR"
    OUT_DIR="$(CDPATH= cd -- "$OUT_DIR" && pwd)"
fi

build_one_arch() {
    arch="$1"
    tar_path="${OUT_DIR}/mvm-routeros-${arch}.tar"
    ver_clean="${MESH_VERSION#v}"
    image_tag="${IMAGE_REPO}:${ver_clean}-routeros-${arch}"

    echo "=== Construction de l'archive MikroTik RouterOS (${arch}) ==="
    echo "  Moteur       : ${ENGINE}"
    echo "  Version MVM  : ${MESH_VERSION}"
    echo "  Archive .tar : ${tar_path}"

    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] ${ENGINE} build --platform linux/${arch} -t ${image_tag} -> ${tar_path}"
        return 0
    fi

    rm -f "$tar_path" "${tar_path}.sha256"

    if [ "$ENGINE" = "docker" ]; then
        if docker buildx version >/dev/null 2>&1; then
            docker buildx build \
                --platform "linux/${arch}" \
                --build-arg "MESH_VERSION=${MESH_VERSION}" \
                --build-arg "MESH_DOWNLOAD_BASE=${MESH_DOWNLOAD_BASE}" \
                --build-arg "MESH_SHA256=${MESH_SHA256}" \
                --build-arg "MESH_BIN=${REL_MESH_BIN}" \
                -t "$image_tag" \
                --output "type=docker,dest=${tar_path}" \
                "$BUILD_CTX"
        else
            docker build \
                --platform "linux/${arch}" \
                --build-arg "MESH_VERSION=${MESH_VERSION}" \
                --build-arg "MESH_DOWNLOAD_BASE=${MESH_DOWNLOAD_BASE}" \
                --build-arg "MESH_SHA256=${MESH_SHA256}" \
                --build-arg "MESH_BIN=${REL_MESH_BIN}" \
                -t "$image_tag" \
                "$BUILD_CTX"
            docker save -o "$tar_path" "$image_tag"
        fi
    else
        podman build \
            --arch "$arch" \
            --os linux \
            --format docker \
            --build-arg "MESH_VERSION=${MESH_VERSION}" \
            --build-arg "MESH_DOWNLOAD_BASE=${MESH_DOWNLOAD_BASE}" \
            --build-arg "MESH_SHA256=${MESH_SHA256}" \
            --build-arg "MESH_BIN=${REL_MESH_BIN}" \
            -t "$image_tag" \
            "$BUILD_CTX"
        podman save --format docker-archive -o "$tar_path" "$image_tag"
    fi

    if [ ! -s "$tar_path" ]; then
        echo "Erreur : l'archive ${tar_path} n'a pas été produite ou est vide." >&2
        exit 1
    fi

    (
        cd "$OUT_DIR"
        base_tar="$(basename "$tar_path")"
        sha256sum "$base_tar" > "${base_tar}.sha256"
    )

    size_bytes="$(wc -c < "$tar_path" | tr -d ' ')"
    size_mib="$(awk -v b="$size_bytes" 'BEGIN { printf "%.2f", b / 1048576 }')"
    echo "  -> OK : ${tar_path} (${size_mib} Mio)"
    echo "  -> SHA-256 : $(cat "${tar_path}.sha256")"
    echo "  -> Import RouterOS :"
    echo "       scp ${tar_path} admin@192.168.88.1:/usb1/$(basename "$tar_path")"
    echo "       /import file-name=mvm-setup.rsc"
}

for a in $ARCH_LIST; do
    build_one_arch "$a"
done
