# syntax=docker/dockerfile:1
# SPDX-License-Identifier: Apache-2.0
#
# Image OCI ultra-légère MVM (rust-mesh) pour MikroTik RouterOS v7.6+ (container.npk)
# Cibles :
#   - linux/arm64 : RB5009, CCR2004, hAP ax2, hAP ax3, Chateau 5G / LTE18 ax, CRS3xx ARM64
#   - linux/amd64 : MikroTik CHR (Cloud Hosted Router) & routeurs x86_64
#
# Exemples de build :
#   # Téléchargement officiel vérifié par SHA-256 :
#   docker buildx build --platform linux/arm64 \
#     --output type=docker,dest=dist/mvm-routeros-arm64.tar .
#
#   # Build hors-ligne à partir d'un binaire local précompilé :
#   docker buildx build --platform linux/arm64 \
#     --build-arg MESH_BIN=.build/mesh \
#     --output type=docker,dest=dist/mvm-routeros-arm64.tar .

ARG ALPINE_VERSION=3.20

FROM alpine:${ALPINE_VERSION} AS fetcher

ARG TARGETARCH
ARG MESH_VERSION=v0.16.7
ARG MESH_DOWNLOAD_BASE=https://vpn.mortier.live/downloads
ARG MESH_SHA256=""
ARG MESH_BIN=""

RUN apk add --no-cache ca-certificates curl tar

WORKDIR /work
COPY . /ctx/

RUN set -eu; \
    mkdir -p /out; \
    if [ -n "${MESH_BIN}" ]; then \
        if [ ! -f "/ctx/${MESH_BIN}" ]; then \
            echo "Erreur : binaire local introuvable dans le contexte : ${MESH_BIN}" >&2; \
            exit 1; \
        fi; \
        if [ -n "${MESH_SHA256}" ]; then \
            printf '%s  %s\n' "${MESH_SHA256}" "/ctx/${MESH_BIN}" | sha256sum -c -; \
        fi; \
        cp "/ctx/${MESH_BIN}" /out/mesh; \
    else \
        case "${TARGETARCH:-}" in \
            amd64) TAR_ARCH="x86_64" ;; \
            arm64) TAR_ARCH="arm64" ;; \
            *) \
                echo "Erreur : architecture TARGETARCH non supportée : '${TARGETARCH:-}' (attendu : arm64 ou amd64)" >&2; \
                exit 1; \
                ;; \
        esac; \
        if [ "${MESH_VERSION}" = "latest" ]; then \
            curl -fsSL "${MESH_DOWNLOAD_BASE}/SHA256SUMS" -o SHA256SUMS; \
            ARCHIVE="$(awk '{print $2}' SHA256SUMS | sed 's/^\*//' | grep -E "^rust-mesh-v[0-9]+\.[0-9]+\.[0-9]+-linux-${TAR_ARCH}\.tar\.gz$" | head -n 1)"; \
            if [ -z "${ARCHIVE}" ]; then \
                echo "Erreur : aucune archive linux-${TAR_ARCH} trouvée dans SHA256SUMS" >&2; \
                exit 1; \
            fi; \
        else \
            VER_TAG="v${MESH_VERSION#v}"; \
            ARCHIVE="rust-mesh-${VER_TAG}-linux-${TAR_ARCH}.tar.gz"; \
        fi; \
        echo "Téléchargement de ${MESH_DOWNLOAD_BASE}/${ARCHIVE}..."; \
        curl -fsSL "${MESH_DOWNLOAD_BASE}/${ARCHIVE}" -o "${ARCHIVE}"; \
        if [ -n "${MESH_SHA256}" ]; then \
            printf '%s  %s\n' "${MESH_SHA256}" "${ARCHIVE}" | sha256sum -c -; \
        else \
            curl -fsSL "${MESH_DOWNLOAD_BASE}/SHA256SUMS" -o SHA256SUMS; \
            EXPECTED_LINE="$(grep -E "[[:space:]]\*?${ARCHIVE}\$" SHA256SUMS | head -n 1 || true)"; \
            if [ -z "${EXPECTED_LINE}" ]; then \
                echo "Erreur : empreinte SHA-256 introuvable pour ${ARCHIVE} dans SHA256SUMS" >&2; \
                exit 1; \
            fi; \
            EXPECTED_HASH="$(printf '%s\n' "${EXPECTED_LINE}" | awk '{print $1}')"; \
            printf '%s  %s\n' "${EXPECTED_HASH}" "${ARCHIVE}" | sha256sum -c -; \
        fi; \
        mkdir -p extracted; \
        tar -xzf "${ARCHIVE}" -C extracted; \
        FOUND_BIN="$(find extracted -type f -name mesh | head -n 1)"; \
        if [ -z "${FOUND_BIN}" ]; then \
            echo "Erreur : binaire 'mesh' absent de l'archive ${ARCHIVE}" >&2; \
            exit 1; \
        fi; \
        cp "${FOUND_BIN}" /out/mesh; \
    fi; \
    chmod 0755 /out/mesh


FROM alpine:${ALPINE_VERSION}

ARG MESH_VERSION=v0.16.7

LABEL org.opencontainers.image.title="MVM RouterOS Container (rust-mesh)" \
      org.opencontainers.image.description="Agent VPN mesh WireGuard Zero-Trust MVM pour MikroTik RouterOS v7.6+ (container.npk)" \
      org.opencontainers.image.version="${MESH_VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.url="https://vpn.mortier.live" \
      org.opencontainers.image.source="https://github.com/cyrillemortier/mvm"

# Rootfs minimal (< 12 Mo hors binaire mesh) :
# - ca-certificates : validation TLS (portail d'enrôlement, relais WSS)
# - iproute2        : configuration interface TUN mesh0 et routes
# - nftables / iptables : routage inter-interfaces et masquerade sélectif optionnel
# - socat           : client IPC Unix meshd.sock et sonde HTTP locale /healthz pour Netwatch
# - gcompat + libgcc : compatibilité transparente avec les binaires officiels Linux (glibc ou musl)
RUN apk add --no-cache \
        ca-certificates \
        gcompat \
        iproute2 \
        iptables \
        libgcc \
        nftables \
        socat \
    && rm -rf /var/cache/apk/* /tmp/* /usr/share/man /usr/share/doc /usr/lib/tc \
    && mkdir -p /var/lib/rust-mesh /run/rust-mesh \
    && chmod 0700 /var/lib/rust-mesh

COPY --from=fetcher /out/mesh /usr/local/bin/mesh
COPY rootfs/usr/local/bin/entrypoint-routeros.sh /usr/local/bin/entrypoint-routeros.sh
COPY rootfs/usr/local/bin/mvm-healthcheck.sh /usr/local/bin/mvm-healthcheck.sh

RUN chmod 0755 \
        /usr/local/bin/mesh \
        /usr/local/bin/entrypoint-routeros.sh \
        /usr/local/bin/mvm-healthcheck.sh

ENV MESH_STATE_DIR=/var/lib/rust-mesh \
    MESH_SOCKET=/run/rust-mesh/meshd.sock \
    MESH_LISTEN_PORT=51820 \
    MESH_AUTO_UP=true \
    MVM_HEALTH_PORT=8089 \
    RUST_LOG=info

WORKDIR /var/lib/rust-mesh
VOLUME ["/var/lib/rust-mesh"]

EXPOSE 51820/udp 8089/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/mvm-healthcheck.sh"]

ENTRYPOINT ["/usr/local/bin/entrypoint-routeros.sh"]
CMD ["mesh", "daemon"]
