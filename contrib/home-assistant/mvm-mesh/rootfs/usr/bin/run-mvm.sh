#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Home Assistant Add-on entrypoint for MVM (Mortier VPN Mesh / rust-mesh).
# Reads /data/options.json via Python 3 (no external bashio dependency),
# launches `mesh daemon`, applies runtime IPC preferences, and supervises
# the Home Assistant telemetry bridge (`mvm_ha_bridge.py`).

set -euo pipefail

OPTIONS_FILE="${MVM_OPTIONS_FILE:-/data/options.json}"
export MESH_STATE_DIR="${MESH_STATE_DIR:-/data/rust-mesh}"
export MESH_SOCKET="${MESH_SOCKET:-/run/rust-mesh/meshd.sock}"
export MESH_AUTO_UP="true"

MESH_PID=""
BRIDGE_PID=""
SHUTTING_DOWN=0

log_info()  { printf '%s [INFO] run-mvm: %s\n'  "$(date -Iseconds)" "$*"; }
log_warn()  { printf '%s [WARN] run-mvm: %s\n'  "$(date -Iseconds)" "$*" >&2; }
log_error() { printf '%s [ERROR] run-mvm: %s\n' "$(date -Iseconds)" "$*" >&2; }

cleanup() {
  if [ "${SHUTTING_DOWN}" -eq 1 ]; then
    return
  fi
  SHUTTING_DOWN=1
  log_info "Received termination signal, stopping telemetry bridge and mesh daemon..."

  if [ -n "${BRIDGE_PID}" ] && kill -0 "${BRIDGE_PID}" 2>/dev/null; then
    kill -TERM "${BRIDGE_PID}" 2>/dev/null || true
    wait "${BRIDGE_PID}" 2>/dev/null || true
  fi

  if [ -n "${MESH_PID}" ] && kill -0 "${MESH_PID}" 2>/dev/null; then
    kill -TERM "${MESH_PID}" 2>/dev/null || true
    wait "${MESH_PID}" 2>/dev/null || true
  fi

  log_info "MVM add-on stopped cleanly."
}

trap cleanup SIGTERM SIGINT

read_option() {
  local key="$1"
  local default_val="$2"
  python3 - "$OPTIONS_FILE" "$key" "$default_val" <<'PY'
import json
import os
import sys

path, key, default_val = sys.argv[1], sys.argv[2], sys.argv[3]
if not os.path.isfile(path):
    sys.stdout.write(default_val)
    sys.exit(0)

try:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception:
    sys.stdout.write(default_val)
    sys.exit(0)

if not isinstance(data, dict) or key not in data or data[key] is None:
    sys.stdout.write(default_val)
    sys.exit(0)

val = data[key]
if isinstance(val, bool):
    sys.stdout.write("true" if val else "false")
else:
    sys.stdout.write(str(val).strip())
PY
}

is_node_enrolled() {
  if [ -f "${MESH_STATE_DIR}/mesh.toml" ]; then
    return 0
  fi
  if [ -d "${MESH_STATE_DIR}/meshes" ] && find "${MESH_STATE_DIR}/meshes" -mindepth 2 -maxdepth 2 -name "mesh.toml" 2>/dev/null | grep -q .; then
    return 0
  fi
  return 1
}

ipc_apply_settings() {
  local exit_node="$1"
  local mesh_dns="$2"
  local use_shared_dns="$3"

  python3 - "${MESH_SOCKET}" "${exit_node}" "${mesh_dns}" "${use_shared_dns}" <<'PY'
import json
import socket
import sys
import time

sock_path, exit_node, mesh_dns_raw, shared_dns_raw = sys.argv[1:5]
mesh_dns = mesh_dns_raw.lower() == "true"
use_shared_dns = shared_dns_raw.lower() == "true"

def call_ipc(payload: dict) -> dict:
    wire = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(sock_path)
        s.sendall(wire)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    line = buf.split(b"\n", 1)[0].decode("utf-8").strip()
    return json.loads(line) if line else {"ok": False, "error": "empty IPC response"}

# Wait up to 30s for meshd.sock to accept connections and finish any active enrollment
daemon_state = "starting"
for _ in range(60):
    try:
        resp = call_ipc({"cmd": "status"})
        if resp.get("ok"):
            st = resp.get("status") or {}
            daemon_state = st.get("state", "unknown")
            if daemon_state != "joining":
                break
    except OSError:
        pass
    time.sleep(0.5)
else:
    print("[WARN] run-mvm: timed out waiting for meshd IPC readiness", file=sys.stderr)
    sys.exit(0)

if daemon_state == "needs-join":
    print(
        "[INFO] run-mvm: node is awaiting enrollment (needs-join); "
        "set 'invite_token' in Add-on options to join your MVM network."
    )
    sys.exit(0)

commands: list[tuple[str, dict]] = [
    ("mesh_dns", {"cmd": "dns", "on": mesh_dns}),
    (
        "use_shared_dns",
        {"cmd": "dns-share", "op": "use-on" if use_shared_dns else "use-off"},
    ),
]

exit_clean = exit_node.strip()
if not exit_clean or exit_clean.lower() in ("off", "none", "direct"):
    commands.append(("exit_node=off", {"cmd": "exit-off"}))
else:
    commands.append((f"exit_node={exit_clean}", {"cmd": "exit-use", "target": exit_clean}))

for label, req in commands:
    try:
        res = call_ipc(req)
        if res.get("ok"):
            print(f"[INFO] run-mvm: applied IPC setting {label}")
        else:
            print(
                f"[WARN] run-mvm: IPC setting {label} returned error: {res.get('error')}",
                file=sys.stderr,
            )
    except Exception as exc:
        print(f"[WARN] run-mvm: failed to apply IPC setting {label}: {exc}", file=sys.stderr)
PY
}

mkdir -p "${MESH_STATE_DIR}" "$(dirname "${MESH_SOCKET}")"
chmod 0700 "${MESH_STATE_DIR}"

INVITE_TOKEN="$(read_option "invite_token" "")"
NODE_NAME="$(read_option "node_name" "homeassistant")"
LISTEN_PORT="$(read_option "listen_port" "51820")"
USE_SHARED_DNS="$(read_option "use_shared_dns" "true")"
MESH_DNS="$(read_option "mesh_dns" "true")"
EXIT_NODE="$(read_option "exit_node" "off")"
TELEMETRY_INTERVAL_SECS="$(read_option "telemetry_interval_secs" "15")"
LOG_LEVEL="$(read_option "log_level" "info")"

export RUST_LOG="${LOG_LEVEL}"
export MESH_LISTEN_PORT="${LISTEN_PORT}"

if [ -n "${NODE_NAME}" ]; then
  export MESH_NODE_NAME="${NODE_NAME}"
fi

if is_node_enrolled; then
  unset MESH_INVITE || true
  log_info "Existing MVM node identity found in ${MESH_STATE_DIR}; ignoring invite_token."
elif [ -n "${INVITE_TOKEN}" ]; then
  export MESH_INVITE="${INVITE_TOKEN}"
  log_info "Node not yet enrolled; exporting MESH_INVITE for initial online admission."
else
  unset MESH_INVITE || true
  log_warn "Node is not enrolled and 'invite_token' is empty; daemon will wait in 'needs-join' state."
fi

log_info "Starting MVM daemon (node=${NODE_NAME}, udp_port=${LISTEN_PORT}, log_level=${LOG_LEVEL})..."
mesh daemon &
MESH_PID=$!

ipc_apply_settings "${EXIT_NODE}" "${MESH_DNS}" "${USE_SHARED_DNS}"

if ! kill -0 "${MESH_PID}" 2>/dev/null; then
  log_error "mesh daemon exited prematurely during startup."
  wait "${MESH_PID}"
fi

log_info "Starting Home Assistant IPC telemetry bridge (interval=${TELEMETRY_INTERVAL_SECS}s)..."
python3 /usr/bin/mvm_ha_bridge.py \
  --socket "${MESH_SOCKET}" \
  --interval "${TELEMETRY_INTERVAL_SECS}" \
  --log-level "${LOG_LEVEL}" &
BRIDGE_PID=$!

# Supervise both background processes; exit if either terminates unexpectedly.
while [ "${SHUTTING_DOWN}" -eq 0 ]; do
  if ! kill -0 "${MESH_PID}" 2>/dev/null; then
    EXIT_CODE=0
    wait "${MESH_PID}" || EXIT_CODE=$?
    log_error "mesh daemon terminated (exit=${EXIT_CODE}); stopping add-on."
    cleanup
    exit "${EXIT_CODE}"
  fi
  if ! kill -0 "${BRIDGE_PID}" 2>/dev/null; then
    EXIT_CODE=0
    wait "${BRIDGE_PID}" || EXIT_CODE=$?
    log_error "mvm_ha_bridge.py terminated (exit=${EXIT_CODE}); stopping add-on."
    cleanup
    exit "${EXIT_CODE}"
  fi
  sleep 2 &
  wait $! || true
done
