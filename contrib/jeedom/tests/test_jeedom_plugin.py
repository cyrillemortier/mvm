#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cyrille Mortier
"""Suite de tests automatisés du plugin communautaire Jeedom v4.4+ MVM (`mvm`)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent


def strip_php_comments_and_strings(source: str) -> str:
    """Neutralise le contenu des chaînes et commentaires PHP pour vérifier l'équilibre syntaxique."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Commentaire ligne // ou #
        if (ch == "/" and nxt == "/") or ch == "#":
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Commentaire bloc /* ... */
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue

        # Chaîne simple ou double quote
        if ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == quote:
                    out.append(quote)
                    i += 1
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def simulate_daemon_telemetry(raw_json: str) -> dict[str, object]:
    """Réplique fidèle du contrat `normalizeDaemonStatus` + `extractTelemetry` de `mvm.class.php`."""
    payload = json.loads(raw_json)
    daemon_status = None

    if isinstance(payload, dict) and "ok" in payload:
        if not payload["ok"]:
            raise RuntimeError(payload.get("error", "Erreur IPC rust-mesh"))
        if isinstance(payload.get("status"), dict):
            daemon_status = payload["status"]
        elif isinstance(payload.get("meshes"), list) and payload["meshes"]:
            first = payload["meshes"][0]
            if isinstance(first, dict) and isinstance(first.get("status"), dict):
                daemon_status = first["status"]
    elif isinstance(payload, dict) and isinstance(payload.get("state"), str):
        daemon_status = payload
    elif isinstance(payload, list) and payload and isinstance(payload[0], dict):
        if isinstance(payload[0].get("status"), dict):
            daemon_status = payload[0]["status"]

    if daemon_status is None:
        return {
            "connected": 0,
            "state": "unreachable",
            "mesh_ip": "",
            "mesh_name": "",
            "peers_online": 0,
            "peers_total": 0,
            "min_rtt_ms": 0,
        }

    state = str(daemon_status.get("state", "unknown"))
    mesh = daemon_status.get("mesh") if isinstance(daemon_status.get("mesh"), dict) else {}
    mesh_ip = mesh.get("mesh_ip") if isinstance(mesh.get("mesh_ip"), str) else ""
    mesh_name = mesh.get("mesh_name") if isinstance(mesh.get("mesh_name"), str) else ""
    peers = mesh.get("peers") if isinstance(mesh.get("peers"), list) else []

    peers_total = len(peers)
    peers_online = 0
    min_rtt: int | None = None

    for peer in peers:
        if not isinstance(peer, dict):
            continue
        online = not bool(peer.get("offline", False))
        if online:
            peers_online += 1
        rtt = peer.get("rtt_ms")
        if online and isinstance(rtt, int):
            min_rtt = rtt if min_rtt is None else min(min_rtt, rtt)

    connected = 1 if (state == "running" and mesh_ip != "") else 0
    return {
        "connected": connected,
        "state": state,
        "mesh_ip": mesh_ip,
        "mesh_name": mesh_name,
        "peers_online": peers_online,
        "peers_total": peers_total,
        "min_rtt_ms": min_rtt if min_rtt is not None else 0,
    }


class TestJeedomMvmPlugin(unittest.TestCase):
    """Vérifie la structure, la sécurité, la syntaxe et le contrat IPC du plugin Jeedom `mvm`."""

    REQUIRED_FILES = [
        "plugin_info/info.json",
        "plugin_info/install.php",
        "plugin_info/configuration.php",
        "resources/install_apt.sh",
        "resources/sudoers.d/jeedom-mvm",
        "resources/jeedom-mvm-ctl",
        "core/class/mvm.class.php",
        "core/ajax/mvm.ajax.php",
        "desktop/php/mvm.php",
        "desktop/js/mvm.js",
        "README.md",
    ]

    def test_required_files_exist(self) -> None:
        for rel in self.REQUIRED_FILES:
            path = PLUGIN_ROOT / rel
            self.assertTrue(path.is_file(), f"Fichier manquant : {rel}")
            self.assertGreater(path.stat().st_size, 0, f"Fichier vide : {rel}")

    def test_info_json_manifest(self) -> None:
        info_path = PLUGIN_ROOT / "plugin_info/info.json"
        data = json.loads(info_path.read_text(encoding="utf-8"))

        self.assertEqual(data.get("id"), "mvm")
        self.assertEqual(data.get("name"), "MVM (Mortier VPN Mesh)")
        self.assertEqual(data.get("licence"), "Apache-2.0")
        self.assertEqual(data.get("require"), "4.4")
        self.assertIs(data.get("hasDependency"), True)
        self.assertIs(data.get("hasOwnDeamon"), True)
        self.assertEqual(data.get("maxDependancyInstallTime"), 5)

    def test_bash_syntax_and_permissions(self) -> None:
        for rel in ("resources/install_apt.sh", "resources/jeedom-mvm-ctl"):
            script = PLUGIN_ROOT / rel
            self.assertTrue(os.access(script, os.X_OK), f"Script non exécutable : {rel}")
            proc = subprocess.run(
                ["bash", "-n", str(script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Erreur de syntaxe bash dans {rel} : {proc.stderr}",
            )

        install_src = (PLUGIN_ROOT / "resources/install_apt.sh").read_text(encoding="utf-8")
        self.assertIn("/tmp/jeedom/mvm/dependance", install_src)
        self.assertIn("https://vpn.mortier.live/downloads", install_src)
        self.assertIn("sha256sum -c -", install_src)
        self.assertIn("rust-mesh.service", install_src)

    def test_sudoers_minimal_and_strict(self) -> None:
        sudoers_path = PLUGIN_ROOT / "resources/sudoers.d/jeedom-mvm"
        content = sudoers_path.read_text(encoding="utf-8")
        active_lines = [
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertIn(
            "www-data ALL=(root) NOPASSWD: /usr/local/bin/jeedom-mvm-ctl",
            active_lines,
        )
        self.assertTrue(any("env_reset" in line and "secure_path=" in line for line in active_lines))
        for line in active_lines:
            self.assertNotIn("*", line, f"Joker interdit dans sudoers : {line}")

    def test_ctl_anti_injection_and_whitelist(self) -> None:
        ctl = str(PLUGIN_ROOT / "resources/jeedom-mvm-ctl")
        ctl_src = (PLUGIN_ROOT / "resources/jeedom-mvm-ctl").read_text(encoding="utf-8")
        ctl_code = "\n".join(
            line for line in ctl_src.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotRegex(ctl_code, r"\beval\b", "eval est strictement interdit dans jeedom-mvm-ctl")

        invalid_invocations = [
            [],
            ["arbitrary-cmd"],
            ["status-json", "--extra"],
            ["up", ";id"],
            ["down", "|cat"],
            ["exit-off", "extra"],
            ["service-state", "extra"],
            ["join"],
            ["join", "rminv1.validtoken12345;id"],
            ["join", "rminv1.validtoken12345|cat"],
            ["join", "rminv1.validtoken12345$(whoami)"],
            ["join", "rminv1.validtoken12345`id`"],
            ["join", "rminv1.valid token with spaces"],
            ["join", "rminv1.validtoken12345\nid"],
            ["join", "http://vpn.mortier.live/insecure-http"],
            ["join", "--help"],
            ["join", "rminv1.validtoken12345678", "bad;name"],
            ["join", "rminv1.validtoken12345678", "bad name"],
            ["join", "rminv1.validtoken12345678", "$(id)"],
            ["join", "rminv1.validtoken12345678", "-leading-dash"],
            ["exit-use"],
            ["exit-use", "node;id"],
            ["exit-use", "node|id"],
            ["exit-use", "node$(id)"],
            ["exit-use", "node with space"],
            ["exit-use", "--kill-switch"],
            ["dns-shared"],
            ["dns-shared", "yes"],
            ["dns-shared", "on;id"],
        ]

        for args in invalid_invocations:
            proc = subprocess.run(
                ["bash", ctl, *args],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                2,
                f"L'invocation dangereuse {args!r} devait être rejetée avec le code 2 (reçu {proc.returncode}, stderr={proc.stderr!r})",
            )

        # Vérifie que des arguments légitimes franchissent la validation sans toucher au démon hôte
        valid_validation_checks = [
            ["validate", "join", "rminv1.ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "jeedom-luna-01"],
            ["validate", "join", "https://vpn.mortier.live/d/12345678-abcd?lan=192.0.2.10:8080"],
            ["validate", "exit-use", "auto"],
            ["validate", "exit-use", "sortie-paris"],
            ["validate", "dns-shared", "on"],
            ["validate", "dns-shared", "off"],
            ["service-state"],
        ]
        for args in valid_validation_checks:
            proc = subprocess.run(
                ["bash", ctl, *args],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"L'invocation légitime {args!r} a échoué : code={proc.returncode}, stderr={proc.stderr!r}",
            )

    def test_php_syntax_or_structural_integrity(self) -> None:
        php_files = [
            PLUGIN_ROOT / "plugin_info/install.php",
            PLUGIN_ROOT / "plugin_info/configuration.php",
            PLUGIN_ROOT / "core/class/mvm.class.php",
            PLUGIN_ROOT / "core/ajax/mvm.ajax.php",
            PLUGIN_ROOT / "desktop/php/mvm.php",
        ]

        php_bin = shutil.which("php")
        if php_bin:
            for php_file in php_files:
                proc = subprocess.run(
                    [php_bin, "-l", str(php_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"Erreur php -l sur {php_file}: {proc.stderr}")

        # Vérification structurelle systématique (même sans binaire php installé)
        pairs = {"{": "}", "(": ")", "[": "]"}
        closing = set(pairs.values())
        for php_file in php_files:
            raw = php_file.read_text(encoding="utf-8")
            cleaned = strip_php_comments_and_strings(raw)
            stack: list[str] = []
            for idx, ch in enumerate(cleaned):
                if ch in pairs:
                    stack.append(pairs[ch])
                elif ch in closing:
                    self.assertTrue(
                        stack and stack[-1] == ch,
                        f"Délimiteur {ch!r} non équilibré dans {php_file.name} (offset {idx})",
                    )
                    stack.pop()
            self.assertEqual(stack, [], f"Délimiteurs non fermés dans {php_file.name}: {stack}")

        install_php = (PLUGIN_ROOT / "plugin_info/install.php").read_text(encoding="utf-8")
        for fn_name in ("mvm_install", "mvm_update", "mvm_remove"):
            self.assertRegex(install_php, rf"function\s+{fn_name}\s*\(")

        core_php = (PLUGIN_ROOT / "core/class/mvm.class.php").read_text(encoding="utf-8")
        self.assertIn("class mvm extends eqLogic", core_php)
        self.assertIn("class mvmCmd extends cmd", core_php)
        for method in (
            "dependancy_info",
            "dependancy_install",
            "deamon_info",
            "deamon_start",
            "deamon_stop",
            "cron",
            "execute",
        ):
            self.assertRegex(core_php, rf"function\s+{method}\s*\(")

        # Aucun appel shell dangereux côté PHP
        for forbidden_fn in ("shell_exec", "passthru", "system(", "popen("):
            self.assertNotIn(forbidden_fn, core_php)
        self.assertIn("proc_open", core_php)
        self.assertIn("/run/rust-mesh/meshd.sock", core_php)
        self.assertIn('{\\"cmd\\":\\"status\\"}\\n', core_php)

        for cmd_id in (
            "connected",
            "state",
            "mesh_ip",
            "mesh_name",
            "peers_online",
            "peers_total",
            "min_rtt_ms",
            "up",
            "down",
            "exit_off",
            "refresh",
        ):
            self.assertIn(f"'{cmd_id}'", core_php, f"Commande Jeedom manquante : {cmd_id}")

    def test_daemon_status_ipc_and_cli_simulation(self) -> None:
        ipc_response = json.dumps(
            {
                "ok": True,
                "status": {
                    "state": "running",
                    "is_authority": False,
                    "mesh": {
                        "version": "0.16.7",
                        "mesh_name": "domotique",
                        "mesh_uuid": "11111111-2222-3333-4444-555555555555",
                        "node_id": "abcdef0123456789abcdef0123456789",
                        "node_name": "jeedom-luna",
                        "mesh_ip": "10.73.0.14",
                        "listen_port": 51820,
                        "peers": [
                            {
                                "node_id": "11112222333344445555666677778888",
                                "name": "smartphone-admin",
                                "mesh_ip": "10.73.0.2",
                                "state": "connected",
                                "tx_bytes": 48200,
                                "rx_bytes": 91300,
                                "rtt_ms": 24,
                                "routes": [],
                                "path": "relay",
                                "offline": False,
                                "pq_active": True,
                                "version": "0.16.7",
                            },
                            {
                                "node_id": "9999aaaabbbbccccddddeeeeffff0000",
                                "name": "passerelle-fibre",
                                "mesh_ip": "10.73.0.1",
                                "state": "connected",
                                "tx_bytes": 128000,
                                "rx_bytes": 256000,
                                "rtt_ms": 9,
                                "routes": [],
                                "path": "internet",
                                "offline": False,
                                "pq_active": True,
                                "version": "0.16.7",
                            },
                            {
                                "node_id": "00001111222233334444555566667777",
                                "name": "tablette-eteinte",
                                "mesh_ip": "10.73.0.9",
                                "state": "idle",
                                "tx_bytes": 0,
                                "rx_bytes": 0,
                                "rtt_ms": 3,
                                "routes": [],
                                "path": "inconnu",
                                "offline": True,
                                "pq_active": False,
                            },
                        ],
                    },
                },
            }
        )

        telemetry = simulate_daemon_telemetry(ipc_response)
        self.assertEqual(telemetry["connected"], 1)
        self.assertEqual(telemetry["state"], "running")
        self.assertEqual(telemetry["mesh_ip"], "10.73.0.14")
        self.assertEqual(telemetry["mesh_name"], "domotique")
        self.assertEqual(telemetry["peers_total"], 3)
        self.assertEqual(telemetry["peers_online"], 2)
        self.assertEqual(telemetry["min_rtt_ms"], 9)

        needs_join = json.dumps({"state": "needs-join", "is_authority": False, "mesh": None})
        telemetry_unjoined = simulate_daemon_telemetry(needs_join)
        self.assertEqual(telemetry_unjoined["connected"], 0)
        self.assertEqual(telemetry_unjoined["state"], "needs-join")
        self.assertEqual(telemetry_unjoined["mesh_ip"], "")

    def test_zero_internal_homelab_leak(self) -> None:
        forbidden_patterns = [
            r"\." + "nuc" + r"\.mortier\.live",
            r"\." + "priv" + r"\.mortier\.live",
            r"192\.168\." + r"60\.",
            "2a" + "01:",
        ]
        for path in PLUGIN_ROOT.rglob("*"):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            for pattern in forbidden_patterns:
                self.assertNotRegex(
                    text,
                    pattern,
                    f"Fuite d'adresse interne interdite ({pattern}) détectée dans {path.relative_to(PLUGIN_ROOT)}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
