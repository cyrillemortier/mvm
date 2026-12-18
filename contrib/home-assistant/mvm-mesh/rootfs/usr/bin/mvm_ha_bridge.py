#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""MVM (rust-mesh) -> Home Assistant Core IPC Telemetry Bridge.

Queries the local MVM Unix domain socket (/run/rust-mesh/meshd.sock) with
read-only {"cmd":"status"} requests and publishes connectivity and peer
presence binary_sensor states to the Home Assistant Core REST API via the
Supervisor proxy (http://supervisor/core/api/states/<entity_id>).

Standard library only — zero external pip dependencies.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import socket
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from typing import Any

DEFAULT_SOCKET_PATH = "/run/rust-mesh/meshd.sock"
DEFAULT_HA_API_URL = "http://supervisor/core/api"
DEFAULT_INTERVAL_SECS = 15
MAX_IPC_RESPONSE_BYTES = 1024 * 1024
POST_QUANTUM_SUITE = "X25519+ML-KEM-768"

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9]+")
LOGGER = logging.getLogger("mvm_ha_bridge")


def sanitize_slug(raw: str, fallback: str = "") -> str:
    """Convert an arbitrary peer or node name into a safe Home Assistant object_id slug."""
    def _clean(value: str) -> str:
        normalized = unicodedata.normalize("NFKD", value)
        ascii_only = "".join(ch for ch in normalized if not unicodedata.combining(ch))
        ascii_lower = ascii_only.encode("ascii", "ignore").decode("ascii").lower()
        return _SLUG_CLEAN_RE.sub("_", ascii_lower).strip("_")

    slug = _clean(raw)
    if slug:
        return slug
    fallback_slug = _clean(fallback)[:12].strip("_")
    return fallback_slug if fallback_slug else "unknown"


def ipc_call(
    socket_path: str,
    request_obj: dict[str, Any],
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Execute a single newline-delimited JSON IPC exchange over a Unix stream socket."""
    wire = (json.dumps(request_obj, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(socket_path)
        sock.sendall(wire)

        chunks: list[bytes] = []
        total = 0
        while True:
            buf = sock.recv(4096)
            if not buf:
                break
            nl_idx = buf.find(b"\n")
            if nl_idx != -1:
                chunks.append(buf[:nl_idx])
                break
            chunks.append(buf)
            total += len(buf)
            if total > MAX_IPC_RESPONSE_BYTES:
                raise ValueError("IPC response exceeded maximum permitted line length")

    raw_line = b"".join(chunks).decode("utf-8").strip()
    if not raw_line:
        raise ConnectionError("MVM daemon closed IPC socket without sending a response")
    parsed = json.loads(raw_line)
    if not isinstance(parsed, dict):
        raise ValueError("MVM IPC response root must be a JSON object")
    return parsed


def query_status(socket_path: str, timeout: float = 5.0) -> dict[str, Any]:
    """Request {"cmd":"status"} from meshd.sock."""
    return ipc_call(socket_path, {"cmd": "status"}, timeout=timeout)


def resolve_daemon_status(ipc_response: dict[str, Any] | None) -> dict[str, Any] | None:
    """Extract DaemonStatus from a mesh_ipc::Response payload."""
    if not isinstance(ipc_response, dict) or not ipc_response.get("ok", False):
        return None

    direct_status = ipc_response.get("status")
    if isinstance(direct_status, dict):
        return direct_status

    meshes = ipc_response.get("meshes")
    if isinstance(meshes, list):
        for entry in meshes:
            if isinstance(entry, dict) and entry.get("state") == "running":
                st = entry.get("status")
                if isinstance(st, dict):
                    return st
        for entry in meshes:
            if isinstance(entry, dict) and isinstance(entry.get("status"), dict):
                return entry["status"]

    return None


def is_peer_online(peer: dict[str, Any]) -> bool:
    """Return True when a PeerStatus has an active WireGuard session and is not marked offline."""
    return peer.get("state") == "connected" and not bool(peer.get("offline", False))


def classify_transport_mode(peer: dict[str, Any]) -> str:
    """Normalize mesh_dataplane PeerStatus.path into 'direct', 'relay', or 'unknown'."""
    path = str(peer.get("path") or "").strip().lower()
    if path == "relay":
        return "relay"
    if path in ("lan", "internet"):
        return "direct"
    if not path and peer.get("endpoint"):
        return "direct"
    return "unknown"


def build_ha_entities(
    ipc_response: dict[str, Any] | None,
) -> list[tuple[str, dict[str, Any]]]:
    """Transform a mesh_ipc::Response into Home Assistant REST state payloads."""
    daemon_status = resolve_daemon_status(ipc_response)
    if daemon_status is None:
        return [
            (
                "binary_sensor.mvm_mesh_connected",
                {
                    "state": "off",
                    "attributes": {
                        "friendly_name": "MVM Mesh Connected",
                        "device_class": "connectivity",
                        "mesh_ip": None,
                        "mesh_name": "",
                        "node_name": "",
                        "peers_online": 0,
                        "peers_total": 0,
                        "post_quantum": POST_QUANTUM_SUITE,
                        "is_authority": False,
                    },
                },
            )
        ]

    raw_mesh = daemon_status.get("mesh")
    mesh: dict[str, Any] = raw_mesh if isinstance(raw_mesh, dict) else {}
    raw_peers = mesh.get("peers")
    peers: list[dict[str, Any]] = (
        [p for p in raw_peers if isinstance(p, dict)] if isinstance(raw_peers, list) else []
    )

    daemon_running = daemon_status.get("state") == "running"
    mesh_ip = mesh.get("mesh_ip")
    mesh_connected = bool(daemon_running and mesh_ip)

    peers_total = len(peers)
    peers_online = sum(1 for p in peers if mesh_connected and is_peer_online(p))

    entities: list[tuple[str, dict[str, Any]]] = [
        (
            "binary_sensor.mvm_mesh_connected",
            {
                "state": "on" if mesh_connected else "off",
                "attributes": {
                    "friendly_name": "MVM Mesh Connected",
                    "device_class": "connectivity",
                    "mesh_ip": mesh_ip,
                    "mesh_name": str(mesh.get("mesh_name") or ""),
                    "node_name": str(mesh.get("node_name") or ""),
                    "peers_online": peers_online,
                    "peers_total": peers_total,
                    "post_quantum": POST_QUANTUM_SUITE,
                    "is_authority": bool(daemon_status.get("is_authority", False)),
                },
            },
        )
    ]

    used_slugs: set[str] = set()
    for index, peer in enumerate(peers):
        peer_name = str(peer.get("name") or "")
        node_id = str(peer.get("node_id") or "")
        slug = sanitize_slug(peer_name, fallback=node_id)
        if slug in used_slugs:
            suffix = sanitize_slug(node_id[:8], fallback=str(index + 1))
            slug = f"{slug}_{suffix}"
        used_slugs.add(slug)

        entity_id = f"binary_sensor.mvm_peer_{slug}"
        display_name = peer_name.strip() or (node_id[:12] if node_id else slug)
        peer_online = mesh_connected and is_peer_online(peer)

        raw_routes = peer.get("routes")
        routes = [str(r) for r in raw_routes] if isinstance(raw_routes, list) else []

        entities.append(
            (
                entity_id,
                {
                    "state": "on" if peer_online else "off",
                    "attributes": {
                        "friendly_name": f"MVM Peer {display_name}",
                        "device_class": "connectivity",
                        "mesh_ip": peer.get("mesh_ip"),
                        "rtt_ms": peer.get("rtt_ms"),
                        "transport_mode": classify_transport_mode(peer),
                        "rx_bytes": int(peer.get("rx_bytes") or 0),
                        "tx_bytes": int(peer.get("tx_bytes") or 0),
                        "routes": routes,
                    },
                },
            )
        )

    return entities


def push_entity_state(
    ha_api_url: str,
    supervisor_token: str,
    entity_id: str,
    payload: dict[str, Any],
    timeout: float = 10.0,
) -> int:
    """Publish a single entity state to Home Assistant Core REST API."""
    url = f"{ha_api_url.rstrip('/')}/states/{entity_id}"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url=url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {supervisor_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        resp.read()
        return int(resp.status)


def sync_once(
    socket_path: str,
    ha_api_url: str,
    supervisor_token: str | None,
) -> list[tuple[str, dict[str, Any]]]:
    """Poll MVM IPC once and publish all computed entities to Home Assistant Core."""
    try:
        ipc_resp = query_status(socket_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        LOGGER.warning("Unable to read MVM IPC status (%s): %s", socket_path, exc)
        ipc_resp = None

    entities = build_ha_entities(ipc_resp)
    if not supervisor_token:
        LOGGER.debug(
            "SUPERVISOR_TOKEN is not set; skipping REST push (%d entities computed)",
            len(entities),
        )
        return entities

    for entity_id, payload in entities:
        try:
            status_code = push_entity_state(ha_api_url, supervisor_token, entity_id, payload)
            LOGGER.debug(
                "Published %s=%s (HTTP %d)",
                entity_id,
                payload.get("state"),
                status_code,
            )
        except urllib.error.HTTPError as exc:
            LOGGER.error(
                "Home Assistant API rejected %s (HTTP %d): %s",
                entity_id,
                exc.code,
                exc.reason,
            )
        except (urllib.error.URLError, OSError) as exc:
            LOGGER.warning("Failed to reach Home Assistant Core API for %s: %s", entity_id, exc)

    return entities


def _configure_logging(level_name: str) -> None:
    mapping = {
        "trace": logging.DEBUG,
        "debug": logging.DEBUG,
        "info": logging.INFO,
        "warn": logging.WARNING,
        "warning": logging.WARNING,
        "error": logging.ERROR,
    }
    level = mapping.get(level_name.strip().lower(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="MVM (rust-mesh) IPC telemetry bridge for Home Assistant Core",
    )
    parser.add_argument(
        "--socket",
        default=os.environ.get("MESH_SOCKET", DEFAULT_SOCKET_PATH),
        help="Path to meshd Unix domain socket",
    )
    parser.add_argument(
        "--ha-api-url",
        default=os.environ.get("HA_CORE_API_URL", DEFAULT_HA_API_URL),
        help="Home Assistant Core REST API base URL",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=int(os.environ.get("MVM_TELEMETRY_INTERVAL", str(DEFAULT_INTERVAL_SECS))),
        help="Polling interval in seconds (minimum 5)",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("MVM_LOG_LEVEL", "info"),
        help="Log level (trace, debug, info, warn, error)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single telemetry sync cycle and exit",
    )
    args = parser.parse_args(argv)

    _configure_logging(args.log_level)
    interval = max(5, int(args.interval))
    supervisor_token = os.environ.get("SUPERVISOR_TOKEN", "").strip() or None
    if supervisor_token is None:
        LOGGER.warning(
            "SUPERVISOR_TOKEN not found in environment; running in dry-run observation mode"
        )

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: Any) -> None:
        LOGGER.info("Received signal %d, stopping MVM Home Assistant bridge...", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    LOGGER.info(
        "Starting MVM Home Assistant telemetry bridge (socket=%s, interval=%ds)",
        args.socket,
        interval,
    )

    while not stop_event.is_set():
        sync_once(args.socket, args.ha_api_url, supervisor_token)
        if args.once:
            break
        stop_event.wait(timeout=interval)

    LOGGER.info("MVM Home Assistant telemetry bridge stopped cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
