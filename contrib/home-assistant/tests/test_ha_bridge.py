# SPDX-License-Identifier: Apache-2.0
"""Unit and Unix-socket integration tests for MVM Home Assistant telemetry bridge."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import re
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

BRIDGE_PATH = (
    Path(__file__).resolve().parent.parent
    / "mvm-mesh"
    / "rootfs"
    / "usr"
    / "bin"
    / "mvm_ha_bridge.py"
)

_SPEC = importlib.util.spec_from_file_location("mvm_ha_bridge", BRIDGE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
mvm_ha_bridge = importlib.util.module_from_spec(_SPEC)
sys.modules["mvm_ha_bridge"] = mvm_ha_bridge
_SPEC.loader.exec_module(mvm_ha_bridge)


def sample_ipc_status_response() -> dict[str, Any]:
    """Build a realistic mesh_ipc::Response matching DaemonStatus + mesh_dataplane::Status."""
    daemon_status: dict[str, Any] = {
        "state": "running",
        "pending_auth": None,
        "error": None,
        "is_authority": False,
        "raft": None,
        "mesh": {
            "version": "0.16.7",
            "mesh_name": "domotique",
            "mesh_uuid": "4f8c2e10-7b3d-4a91-9e12-0c5a8f1b2d3e",
            "node_id": "9f8e7d6c5b4a392817263544536271809f8e7d6c5b4a39281726354453627180",
            "node_name": "homeassistant",
            "mesh_ip": "100.64.0.10",
            "listen_port": 51820,
            "public_endpoints": ["198.51.100.42:51820"],
            "observed_endpoints": ["198.51.100.42:51820"],
            "local_endpoints": ["192.168.1.25:51820"],
            "updated_at": 1766059200,
            "dns_enabled": True,
            "dns_suffix": "domotique.mesh",
            "dns_use_shared": True,
            "peers": [
                {
                    "node_id": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
                    "name": "Routeur-Salon",
                    "mesh_ip": "100.64.0.1",
                    "endpoint": "192.168.1.1:51820",
                    "state": "connected",
                    "last_handshake_secs": 14,
                    "tx_bytes": 1048576,
                    "rx_bytes": 2097152,
                    "tx_packets": 4120,
                    "rx_packets": 6890,
                    "rtt_ms": 2,
                    "routes": ["192.168.1.0/24", "10.20.0.0/24"],
                    "path": "lan",
                    "offline": False,
                    "last_seen_secs": 1,
                    "roles": ["authority", "exit", "dns"],
                    "pq_active": True,
                    "version": "0.16.7",
                },
                {
                    "node_id": "222233334444555566667777888899990000aaaabbbbccccddddeeeeffff1111",
                    "name": "Téléphone Cyrille (5G)",
                    "mesh_ip": "100.64.0.21",
                    "endpoint": None,
                    "state": "connected",
                    "last_handshake_secs": 42,
                    "tx_bytes": 65536,
                    "rx_bytes": 131072,
                    "tx_packets": 320,
                    "rx_packets": 510,
                    "rtt_ms": 37,
                    "routes": [],
                    "path": "relay",
                    "offline": False,
                    "last_seen_secs": 4,
                    "roles": ["member"],
                    "pq_active": True,
                    "version": "0.16.7",
                },
                {
                    "node_id": "33334444555566667777888899990000aaaabbbbccccddddeeeeffff11112222",
                    "name": "Chalet-Montagne",
                    "mesh_ip": "100.64.0.35",
                    "endpoint": None,
                    "state": "no-endpoint",
                    "last_handshake_secs": None,
                    "tx_bytes": 0,
                    "rx_bytes": 0,
                    "rtt_ms": None,
                    "routes": ["192.168.20.0/24"],
                    "path": "inconnu",
                    "offline": True,
                    "last_seen_secs": 3600,
                    "roles": ["member"],
                    "pq_active": False,
                    "version": "0.16.7",
                },
            ],
        },
    }
    return {
        "ok": True,
        "error": None,
        "status": daemon_status,
        "meshes": [
            {
                "name": "domotique",
                "uuid": "4f8c2e10-7b3d-4a91-9e12-0c5a8f1b2d3e",
                "range": "100.64.0.0/16",
                "mesh_ip": "100.64.0.10",
                "interface": "mesh0",
                "state": "running",
                "status": daemon_status,
            }
        ],
    }


class TestEntitySanitization(unittest.TestCase):
    """Validate Home Assistant entity_id slug sanitization rules."""

    ENTITY_RE = re.compile(r"^binary_sensor\.mvm_peer_[a-z0-9_]+$")

    def test_sanitize_accents_spaces_and_punctuation(self) -> None:
        slug = mvm_ha_bridge.sanitize_slug("Téléphone Cyrille (5G) — Été!")
        self.assertEqual(slug, "telephone_cyrille_5g_ete")
        self.assertRegex(f"binary_sensor.mvm_peer_{slug}", self.ENTITY_RE)

    def test_sanitize_hyphens_and_uppercase(self) -> None:
        self.assertEqual(
            mvm_ha_bridge.sanitize_slug("__Routeur-Salon--01__"),
            "routeur_salon_01",
        )

    def test_fallback_to_node_id_when_name_has_no_alphanumerics(self) -> None:
        slug = mvm_ha_bridge.sanitize_slug("??? / !!!", fallback="abcdef01234567899999")
        self.assertEqual(slug, "abcdef012345")
        self.assertRegex(f"binary_sensor.mvm_peer_{slug}", self.ENTITY_RE)

    def test_fallback_to_unknown_when_both_empty(self) -> None:
        self.assertEqual(mvm_ha_bridge.sanitize_slug("", fallback=""), "unknown")

    def test_duplicate_peer_slugs_are_disambiguated(self) -> None:
        resp = {
            "ok": True,
            "status": {
                "state": "running",
                "is_authority": False,
                "mesh": {
                    "mesh_name": "domotique",
                    "node_name": "ha",
                    "mesh_ip": "100.64.0.10",
                    "peers": [
                        {
                            "node_id": "aaaa1111bbbb2222",
                            "name": "Capteur Garage",
                            "mesh_ip": "100.64.0.41",
                            "state": "connected",
                            "path": "lan",
                            "offline": False,
                            "rx_bytes": 10,
                            "tx_bytes": 20,
                            "routes": [],
                        },
                        {
                            "node_id": "cccc3333dddd4444",
                            "name": "capteur-garage",
                            "mesh_ip": "100.64.0.42",
                            "state": "connected",
                            "path": "internet",
                            "offline": False,
                            "rx_bytes": 30,
                            "tx_bytes": 40,
                            "routes": [],
                        },
                    ],
                },
            },
        }
        entities = dict(mvm_ha_bridge.build_ha_entities(resp))
        self.assertIn("binary_sensor.mvm_peer_capteur_garage", entities)
        self.assertIn("binary_sensor.mvm_peer_capteur_garage_cccc3333", entities)


class TestPayloadGeneration(unittest.TestCase):
    """Validate Home Assistant payload generation from real MVM IPC structs."""

    def test_running_mesh_and_peers_payloads(self) -> None:
        entities = dict(mvm_ha_bridge.build_ha_entities(sample_ipc_status_response()))
        self.assertEqual(len(entities), 4)

        global_sensor = entities["binary_sensor.mvm_mesh_connected"]
        self.assertEqual(global_sensor["state"], "on")
        attrs = global_sensor["attributes"]
        self.assertEqual(attrs["mesh_ip"], "100.64.0.10")
        self.assertEqual(attrs["mesh_name"], "domotique")
        self.assertEqual(attrs["node_name"], "homeassistant")
        self.assertEqual(attrs["peers_online"], 2)
        self.assertEqual(attrs["peers_total"], 3)
        self.assertEqual(attrs["post_quantum"], "X25519+ML-KEM-768")
        self.assertFalse(attrs["is_authority"])

        direct_peer = entities["binary_sensor.mvm_peer_routeur_salon"]
        self.assertEqual(direct_peer["state"], "on")
        self.assertEqual(direct_peer["attributes"]["mesh_ip"], "100.64.0.1")
        self.assertEqual(direct_peer["attributes"]["rtt_ms"], 2)
        self.assertEqual(direct_peer["attributes"]["transport_mode"], "direct")
        self.assertEqual(direct_peer["attributes"]["rx_bytes"], 2097152)
        self.assertEqual(direct_peer["attributes"]["tx_bytes"], 1048576)
        self.assertEqual(
            direct_peer["attributes"]["routes"],
            ["192.168.1.0/24", "10.20.0.0/24"],
        )

        relay_peer = entities["binary_sensor.mvm_peer_telephone_cyrille_5g"]
        self.assertEqual(relay_peer["state"], "on")
        self.assertEqual(relay_peer["attributes"]["transport_mode"], "relay")
        self.assertEqual(relay_peer["attributes"]["rtt_ms"], 37)

        offline_peer = entities["binary_sensor.mvm_peer_chalet_montagne"]
        self.assertEqual(offline_peer["state"], "off")
        self.assertIsNone(offline_peer["attributes"]["rtt_ms"])
        self.assertEqual(offline_peer["attributes"]["transport_mode"], "unknown")
        self.assertEqual(offline_peer["attributes"]["routes"], ["192.168.20.0/24"])

    def test_meshes_list_fallback_when_top_level_status_absent(self) -> None:
        resp = sample_ipc_status_response()
        resp["status"] = None
        entities = dict(mvm_ha_bridge.build_ha_entities(resp))
        self.assertEqual(entities["binary_sensor.mvm_mesh_connected"]["state"], "on")
        self.assertEqual(
            entities["binary_sensor.mvm_mesh_connected"]["attributes"]["peers_online"],
            2,
        )

    def test_disconnected_when_daemon_unreachable_or_needs_join(self) -> None:
        for degraded in (
            None,
            {"ok": False, "error": "daemon unavailable"},
            {"ok": True, "status": {"state": "needs-join", "is_authority": False, "mesh": None}},
        ):
            entities = dict(mvm_ha_bridge.build_ha_entities(degraded))
            self.assertEqual(len(entities), 1)
            root = entities["binary_sensor.mvm_mesh_connected"]
            self.assertEqual(root["state"], "off")
            self.assertEqual(root["attributes"]["peers_online"], 0)
            self.assertEqual(root["attributes"]["post_quantum"], "X25519+ML-KEM-768")


class TestUnixSocketIpcAndRestPush(unittest.TestCase):
    """End-to-end test over a real temporary Unix stream socket and HTTP REST server."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="mvm-ha-test-")
        self.sock_path = os.path.join(self.tmp_dir.name, "meshd.sock")
        self.received_ipc_cmds: list[dict[str, Any]] = []
        self._stop_sock = threading.Event()

        self.unix_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.unix_server.bind(self.sock_path)
        self.unix_server.listen(8)
        self.unix_server.settimeout(0.2)
        self.sock_thread = threading.Thread(target=self._serve_unix, daemon=True)
        self.sock_thread.start()

    def tearDown(self) -> None:
        self._stop_sock.set()
        self.sock_thread.join(timeout=2.0)
        self.unix_server.close()
        self.tmp_dir.cleanup()

    def _serve_unix(self) -> None:
        while not self._stop_sock.is_set():
            try:
                conn, _ = self.unix_server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                raw = b""
                while b"\n" not in raw:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                if not raw:
                    continue
                req = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
                self.received_ipc_cmds.append(req)
                cmd = req.get("cmd")
                if cmd == "status":
                    reply = sample_ipc_status_response()
                elif cmd in ("exit-use", "exit-off", "dns", "dns-share"):
                    reply = {"ok": True}
                else:
                    reply = {"ok": False, "error": f"unsupported cmd: {cmd}"}
                conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))

    def test_unix_socket_ipc_commands_and_ha_supervisor_push(self) -> None:
        # 1. Test runtime control IPC requests matching run-mvm.sh contract
        self.assertTrue(
            mvm_ha_bridge.ipc_call(self.sock_path, {"cmd": "dns", "on": True})["ok"]
        )
        self.assertTrue(
            mvm_ha_bridge.ipc_call(
                self.sock_path, {"cmd": "dns-share", "op": "use-on"}
            )["ok"]
        )
        self.assertTrue(
            mvm_ha_bridge.ipc_call(
                self.sock_path, {"cmd": "exit-use", "target": "auto"}
            )["ok"]
        )
        self.assertTrue(
            mvm_ha_bridge.ipc_call(self.sock_path, {"cmd": "exit-off"})["ok"]
        )

        # 2. Mock Home Assistant Supervisor Core API HTTP server
        published_states: dict[str, dict[str, Any]] = {}
        auth_headers: list[str] = []

        class MockHaHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                auth_headers.append(self.headers.get("Authorization", ""))
                entity_id = self.path.removeprefix("/core/api/states/")
                published_states[entity_id] = body
                resp_bytes = json.dumps({"entity_id": entity_id, **body}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                self.wfile.write(resp_bytes)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        http_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHaHandler)
        port = http_server.server_address[1]
        http_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
        http_thread.start()
        try:
            ha_url = f"http://127.0.0.1:{port}/core/api"
            entities = mvm_ha_bridge.sync_once(
                socket_path=self.sock_path,
                ha_api_url=ha_url,
                supervisor_token="test-supervisor-jwt",
            )
            self.assertEqual(len(entities), 4)
            self.assertEqual(len(published_states), 4)
            self.assertTrue(
                all(h == "Bearer test-supervisor-jwt" for h in auth_headers)
            )
            self.assertEqual(
                published_states["binary_sensor.mvm_mesh_connected"]["state"],
                "on",
            )
            self.assertEqual(
                published_states["binary_sensor.mvm_peer_routeur_salon"]["attributes"][
                    "transport_mode"
                ],
                "direct",
            )
            self.assertEqual(
                published_states["binary_sensor.mvm_peer_telephone_cyrille_5g"][
                    "attributes"
                ]["transport_mode"],
                "relay",
            )
        finally:
            http_server.shutdown()
            http_server.server_close()
            http_thread.join(timeout=2.0)

        self.assertEqual(
            [c["cmd"] for c in self.received_ipc_cmds],
            ["dns", "dns-share", "exit-use", "exit-off", "status"],
        )

    def test_missing_socket_gracefully_reports_disconnected(self) -> None:
        missing_sock = os.path.join(self.tmp_dir.name, "nonexistent.sock")
        entities = dict(
            mvm_ha_bridge.sync_once(
                socket_path=missing_sock,
                ha_api_url="http://127.0.0.1:9/core/api",
                supervisor_token=None,
            )
        )
        self.assertEqual(entities["binary_sensor.mvm_mesh_connected"]["state"], "off")


if __name__ == "__main__":
    unittest.main()
