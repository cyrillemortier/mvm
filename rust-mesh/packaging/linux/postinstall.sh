#!/bin/sh
set -e
getent group rust-mesh >/dev/null 2>&1 || groupadd --system rust-mesh || true
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable --now rust-mesh.service || true
fi
