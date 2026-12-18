# SPDX-License-Identifier: Apache-2.0
ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base:3.21
FROM ${BUILD_FROM}

ARG BUILD_ARCH=amd64
ARG MVM_VERSION=0.16.7
ARG MVM_DOWNLOADS_URL=https://vpn.mortier.live/downloads

RUN apk add --no-cache \
      bash \
      ca-certificates \
      curl \
      gcompat \
      iproute2 \
      libgcc \
      nftables \
      python3 \
    && case "${BUILD_ARCH}" in \
         amd64) TAR_ARCH="x86_64" ;; \
         aarch64) TAR_ARCH="arm64" ;; \
         *) echo "Unsupported BUILD_ARCH: ${BUILD_ARCH}" >&2; exit 1 ;; \
       esac \
    && TMP_DIR="$(mktemp -d)" \
    && curl -fsSL "${MVM_DOWNLOADS_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS" \
    && ARCHIVE="rust-mesh-v${MVM_VERSION}-linux-${TAR_ARCH}.tar.gz" \
    && if ! grep -Fq "  ${ARCHIVE}" "${TMP_DIR}/SHA256SUMS"; then \
         ARCHIVE="$(awk '{print $2}' "${TMP_DIR}/SHA256SUMS" | grep -E "^rust-mesh-v[0-9]+\.[0-9]+\.[0-9]+-linux-${TAR_ARCH}\.tar\.gz$" | head -n1)"; \
       fi \
    && test -n "${ARCHIVE}" \
    && curl -fsSL "${MVM_DOWNLOADS_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}" \
    && (cd "${TMP_DIR}" && grep -F "  ${ARCHIVE}" SHA256SUMS | sha256sum -c -) \
    && tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}" \
    && install -m 0755 "${TMP_DIR}/mesh" /usr/local/bin/mesh \
    && rm -rf "${TMP_DIR}"

COPY rootfs /

RUN chmod 0755 /usr/bin/run-mvm.sh /usr/bin/mvm_ha_bridge.py

ENTRYPOINT ["/usr/bin/run-mvm.sh"]
