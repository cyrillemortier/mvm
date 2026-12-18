#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Installation directe légère de MVM (rust-mesh) sur routeur OpenWrt 23.05 / 24.10+ (aarch64 ou x86_64)
# sans reconstruire le SDK complet OpenWrt.
#
# Deux modes d'exécution :
#   1. Depuis un poste d'administration via SSH :
#        sh scripts/install-openwrt-direct.sh --target root@192.168.1.1 [--with-luci]
#   2. Directement sur le routeur OpenWrt :
#        sh install-openwrt-direct.sh [--version 0.16.7] [--with-luci]

set -eu

VERSION="${MVM_VERSION:-0.16.7}"
REPO_URL="${MVM_REPO_URL:-https://github.com/cyrillemortier/mvm}"
TARGET_SSH=""
SSH_PORT="22"
LOCAL_BINARY=""
EXPECTED_SHA256=""
INSTALL_LUCI="auto"
SKIP_DEPS="0"
ARCH_OVERRIDE=""

usage() {
	cat <<'EOF'
Usage: install-openwrt-direct.sh [OPTIONS]

Options:
  --target <user@host>   Déploie à distance en SSH sur le routeur OpenWrt (ex: root@192.168.1.1)
  --port <port>          Port SSH distant (défaut: 22)
  --version <X.Y.Z>      Version MVM à installer depuis GitHub Releases (défaut: 0.16.7)
  --binary <chemin>      Utiliser un binaire local pré-téléchargé au lieu de télécharger
  --sha256 <empreinte>   Empreinte SHA-256 attendue (64 hex) du binaire mesh
  --arch <aarch64|x86_64> Forcer l'architecture cible (défaut: uname -m)
  --with-luci            Installer également luci-app-mvm (vue JS + ACL rpcd)
  --no-luci              Ne pas installer luci-app-mvm
  --skip-deps            Ne pas exécuter opkg/apk pour installer kmod-tun, ca-bundle, ip-full
  -h, --help             Afficher cette aide
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--target)
			TARGET_SSH="$2"
			shift 2
			;;
		--port)
			SSH_PORT="$2"
			shift 2
			;;
		--version)
			VERSION="${2#v}"
			shift 2
			;;
		--binary)
			LOCAL_BINARY="$2"
			shift 2
			;;
		--sha256)
			EXPECTED_SHA256="$(printf '%s' "$2" | tr 'A-F' 'a-f')"
			shift 2
			;;
		--arch)
			ARCH_OVERRIDE="$2"
			shift 2
			;;
		--with-luci)
			INSTALL_LUCI="yes"
			shift
			;;
		--no-luci)
			INSTALL_LUCI="no"
			shift
			;;
		--skip-deps)
			SKIP_DEPS="1"
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			printf 'Erreur : option inconnue : %s\n' "$1" >&2
			usage >&2
			exit 1
			;;
	esac
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PKG_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"

# Mode déploiement distant en SSH : expédie l'archive contrib/openwrt via tar+ssh (compatible BusyBox sans sftp)
if [ -n "$TARGET_SSH" ]; then
	printf '==> Déploiement distant de MVM v%s vers %s (port %s)...\n' "$VERSION" "$TARGET_SSH" "$SSH_PORT"
	REMOTE_TMP="/tmp/mvm-openwrt-install.$$"
	STAGE_TMP="$(mktemp -d)"
	trap 'rm -rf "$STAGE_TMP"' EXIT INT TERM

	cp -R "${PKG_ROOT}/mvm" "${PKG_ROOT}/luci-app-mvm" "${PKG_ROOT}/scripts" "$STAGE_TMP/"
	REMOTE_ARGS="--version '$VERSION'"
	if [ "$INSTALL_LUCI" = "yes" ]; then
		REMOTE_ARGS="$REMOTE_ARGS --with-luci"
	elif [ "$INSTALL_LUCI" = "no" ]; then
		REMOTE_ARGS="$REMOTE_ARGS --no-luci"
	fi
	if [ "$SKIP_DEPS" = "1" ]; then
		REMOTE_ARGS="$REMOTE_ARGS --skip-deps"
	fi
	if [ -n "$EXPECTED_SHA256" ]; then
		REMOTE_ARGS="$REMOTE_ARGS --sha256 '$EXPECTED_SHA256'"
	fi
	if [ -n "$LOCAL_BINARY" ]; then
		[ -f "$LOCAL_BINARY" ] || {
			printf 'Erreur : binaire local introuvable : %s\n' "$LOCAL_BINARY" >&2
			exit 1
		}
		cp "$LOCAL_BINARY" "$STAGE_TMP/mesh.prebuilt"
		REMOTE_ARGS="$REMOTE_ARGS --binary '${REMOTE_TMP}/mesh.prebuilt'"
	fi

	tar -C "$STAGE_TMP" -czf - . | ssh -p "$SSH_PORT" "$TARGET_SSH" \
		"set -eu; mkdir -p '$REMOTE_TMP'; tar -C '$REMOTE_TMP' -xzf -; sh '$REMOTE_TMP/scripts/install-openwrt-direct.sh' $REMOTE_ARGS; rm -rf '$REMOTE_TMP'"
	printf '==> Déploiement terminé sur %s.\n' "$TARGET_SSH"
	exit 0
fi

# Mode local sur le routeur OpenWrt (ou racine sandbox MVM_DEST_ROOT pour tests)
DEST_ROOT="${MVM_DEST_ROOT:-/}"
DEST_ROOT="${DEST_ROOT%/}"

fetch_url() {
	local url="$1"
	local out="$2"
	if command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -q -O "$out" "$url"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$out" "$url"
	elif command -v curl >/dev/null 2>&1; then
		curl -fsSL -o "$out" "$url"
	else
		printf 'Erreur : aucun client HTTPS disponible (uclient-fetch, wget ou curl requis).\n' >&2
		exit 1
	fi
}

compute_sha256() {
	local file="$1"
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$file" | awk '{print tolower($1)}'
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$file" | awk '{print tolower($NF)}'
	else
		printf 'Erreur : sha256sum introuvable pour vérifier le binaire.\n' >&2
		exit 1
	fi
}

ARCH="${ARCH_OVERRIDE:-$(uname -m)}"
case "$ARCH" in
	aarch64|arm64)
		ASSET_NAME="mesh-linux-arm64"
		;;
	x86_64|amd64)
		ASSET_NAME="mesh-linux-amd64"
		;;
	*)
		printf 'Erreur : architecture "%s" non prise en charge en installation directe.\n' "$ARCH" >&2
		printf 'Compilez le paquet via le SDK OpenWrt (contrib/openwrt/mvm/Makefile).\n' >&2
		exit 1
		;;
esac

# 1. Dépendances système OpenWrt (opkg 23.05/24.10 ou apk 24.10+)
if [ "$SKIP_DEPS" != "1" ] && [ -z "$DEST_ROOT" ]; then
	if command -v opkg >/dev/null 2>&1; then
		NEED_PKGS=""
		for pkg in kmod-tun ca-bundle ip-full; do
			if ! opkg list-installed 2>/dev/null | grep -q "^${pkg} -"; then
				NEED_PKGS="${NEED_PKGS} ${pkg}"
			fi
		done
		if [ -n "$NEED_PKGS" ]; then
			printf '==> Installation des dépendances OpenWrt (opkg) :%s\n' "$NEED_PKGS"
			opkg update
			# shellcheck disable=SC2086
			opkg install $NEED_PKGS
		fi
	elif command -v apk >/dev/null 2>&1 && [ -f /etc/openwrt_release ]; then
		printf '==> Installation des dépendances OpenWrt (apk) : kmod-tun ca-bundle ip-full\n'
		apk add --no-cache kmod-tun ca-bundle ip-full
	fi
fi

# 2. Téléchargement (ou copie) et vérification stricte SHA-256 du binaire mesh
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT INT TERM

BIN_CANDIDATE="${WORK_DIR}/${ASSET_NAME}"
RELEASE_BASE="${REPO_URL}/releases/download/v${VERSION}"

if [ -n "$LOCAL_BINARY" ]; then
	[ -f "$LOCAL_BINARY" ] || {
		printf 'Erreur : binaire introuvable : %s\n' "$LOCAL_BINARY" >&2
		exit 1
	}
	cp "$LOCAL_BINARY" "$BIN_CANDIDATE"
else
	printf '==> Téléchargement de %s (v%s)...\n' "$ASSET_NAME" "$VERSION"
	fetch_url "${RELEASE_BASE}/${ASSET_NAME}" "$BIN_CANDIDATE"
	if [ -z "$EXPECTED_SHA256" ]; then
		SUMS_FILE="${WORK_DIR}/SHA256SUMS"
		fetch_url "${RELEASE_BASE}/SHA256SUMS" "$SUMS_FILE"
		EXPECTED_SHA256="$(awk -v asset="$ASSET_NAME" '$2 == asset || $2 == ("*" asset) { print tolower($1); exit }' "$SUMS_FILE")"
	fi
fi

if [ -z "$EXPECTED_SHA256" ]; then
	printf 'Erreur : empreinte SHA-256 attendue introuvable pour %s (fournissez --sha256).\n' "$ASSET_NAME" >&2
	exit 1
fi

case "$EXPECTED_SHA256" in
	[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
		;;
	*)
		printf 'Erreur : format SHA-256 attendu invalide : %s\n' "$EXPECTED_SHA256" >&2
		exit 1
		;;
esac

ACTUAL_SHA256="$(compute_sha256 "$BIN_CANDIDATE")"
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
	printf 'ERREUR DE SÉCURITÉ : SHA-256 invalide !\n  Attendu : %s\n  Obtenu  : %s\n' \
		"$EXPECTED_SHA256" "$ACTUAL_SHA256" >&2
	exit 1
fi
printf '==> Vérification SHA-256 validée (%s).\n' "$ACTUAL_SHA256"

# 3. Installation atomique des fichiers mvm (UCI / procd / hotplug / fw4)
mkdir -p \
	"${DEST_ROOT}/usr/bin" \
	"${DEST_ROOT}/etc/config" \
	"${DEST_ROOT}/etc/init.d" \
	"${DEST_ROOT}/etc/hotplug.d/iface" \
	"${DEST_ROOT}/etc/uci-defaults" \
	"${DEST_ROOT}/etc/mvm"

chmod 0700 "${DEST_ROOT}/etc/mvm"

cp "$BIN_CANDIDATE" "${DEST_ROOT}/usr/bin/mesh.new"
chmod 0755 "${DEST_ROOT}/usr/bin/mesh.new"
mv "${DEST_ROOT}/usr/bin/mesh.new" "${DEST_ROOT}/usr/bin/mesh"

if [ ! -f "${DEST_ROOT}/etc/config/mvm" ]; then
	cp "${PKG_ROOT}/mvm/files/mvm.config" "${DEST_ROOT}/etc/config/mvm"
	chmod 0600 "${DEST_ROOT}/etc/config/mvm"
else
	cp "${PKG_ROOT}/mvm/files/mvm.config" "${DEST_ROOT}/etc/config/mvm-new"
	chmod 0600 "${DEST_ROOT}/etc/config/mvm-new"
fi

cp "${PKG_ROOT}/mvm/files/mvm.init" "${DEST_ROOT}/etc/init.d/mvm"
chmod 0755 "${DEST_ROOT}/etc/init.d/mvm"

cp "${PKG_ROOT}/mvm/files/95-mvm.hotplug" "${DEST_ROOT}/etc/hotplug.d/iface/95-mvm"
chmod 0644 "${DEST_ROOT}/etc/hotplug.d/iface/95-mvm"

cp "${PKG_ROOT}/mvm/files/99-mvm-fw4.uci-defaults" "${DEST_ROOT}/etc/uci-defaults/99-mvm-fw4"
chmod 0755 "${DEST_ROOT}/etc/uci-defaults/99-mvm-fw4"

# Persistance sysupgrade
SYSUPGRADE_CONF="${DEST_ROOT}/etc/sysupgrade.conf"
touch "$SYSUPGRADE_CONF"
for entry in "/etc/mvm/" "/etc/config/mvm"; do
	if ! grep -Fxq "$entry" "$SYSUPGRADE_CONF" 2>/dev/null; then
		printf '%s\n' "$entry" >> "$SYSUPGRADE_CONF"
	fi
done

# 4. Installation optionnelle de luci-app-mvm
DO_LUCI="0"
if [ "$INSTALL_LUCI" = "yes" ]; then
	DO_LUCI="1"
elif [ "$INSTALL_LUCI" = "auto" ] && [ -d "${DEST_ROOT}/www/luci-static/resources/view" ]; then
	DO_LUCI="1"
fi

if [ "$DO_LUCI" = "1" ] && [ -d "${PKG_ROOT}/luci-app-mvm" ]; then
	printf '==> Installation de luci-app-mvm (vue client-side JS & rpcd)...\n'
	mkdir -p \
		"${DEST_ROOT}/www/luci-static/resources/view/mvm" \
		"${DEST_ROOT}/usr/libexec/rpcd" \
		"${DEST_ROOT}/usr/share/rpcd/acl.d" \
		"${DEST_ROOT}/usr/share/luci/menu.d"

	cp "${PKG_ROOT}/luci-app-mvm/htdocs/luci-static/resources/view/mvm/config.js" \
		"${DEST_ROOT}/www/luci-static/resources/view/mvm/config.js"
	chmod 0644 "${DEST_ROOT}/www/luci-static/resources/view/mvm/config.js"

	cp "${PKG_ROOT}/luci-app-mvm/root/usr/libexec/rpcd/luci.mvm" \
		"${DEST_ROOT}/usr/libexec/rpcd/luci.mvm"
	chmod 0755 "${DEST_ROOT}/usr/libexec/rpcd/luci.mvm"

	cp "${PKG_ROOT}/luci-app-mvm/root/usr/share/rpcd/acl.d/luci-app-mvm.json" \
		"${DEST_ROOT}/usr/share/rpcd/acl.d/luci-app-mvm.json"
	chmod 0644 "${DEST_ROOT}/usr/share/rpcd/acl.d/luci-app-mvm.json"

	cp "${PKG_ROOT}/luci-app-mvm/root/usr/share/luci/menu.d/luci-app-mvm.json" \
		"${DEST_ROOT}/usr/share/luci/menu.d/luci-app-mvm.json"
	chmod 0644 "${DEST_ROOT}/usr/share/luci/menu.d/luci-app-mvm.json"
fi

# 5. Application UCI / fw4 et activation procd si exécution sur le routeur réel
if [ -z "$DEST_ROOT" ]; then
	if command -v uci >/dev/null 2>&1; then
		sh /etc/uci-defaults/99-mvm-fw4 && rm -f /etc/uci-defaults/99-mvm-fw4
	fi
	if [ "$DO_LUCI" = "1" ]; then
		rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null || true
		[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1 || true
	fi
	if [ -x /etc/init.d/mvm ]; then
		/etc/init.d/mvm enable >/dev/null 2>&1 || true
	fi
fi

printf '==> MVM v%s installé avec succès dans %s.\n' "$VERSION" "${DEST_ROOT:-/}"
printf '    Configurez /etc/config/mvm (uci set mvm.main.enabled=1; uci set mvm.main.invite=...) puis /etc/init.d/mvm start\n'
