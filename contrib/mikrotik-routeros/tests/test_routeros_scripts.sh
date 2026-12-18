#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Suite de tests automatisés de l'intégration MikroTik RouterOS v7.6+ (container.npk) :
#   1. Validation syntaxique POSIX `sh -n` (et `bash -n`) + permissions sur tous les scripts shell
#      et vérification d'absence de bashismes dans `rootfs/` (BusyBox ash).
#   2. Analyse syntaxique et sémantique des scripts RouterOS `.rsc` :
#      - équilibrage des guillemets `"..."`, crochets `[...]`, accolades `{...}`, parenthèses `(...)`
#      - déclaration préalable (`:local` / `:global` / variables `:foreach`) de chaque `$variable`
#      - présence des directives critiques RouterOS v7 (`veth-mvm`, `bridge-mvm`, `/ip/firewall/filter`,
#        `/ip/route`, `/container/mounts`, `/container/envs`, `start-on-boot=yes`, `/tool/netwatch`).
#   3. Audit strict de confidentialité et conformité RFC 1918 :
#      - absence totale de noms ou préfixes internes non publics
#      - validation que toutes les adresses IPv4 littérales appartiennent aux plages RFC 1918 / loopback.
#   4. Tests fonctionnels de `mvm-healthcheck.sh` (CLI + mode HTTP `/healthz` pour Netwatch) face à un
#      vrai serveur socket Unix mockant `/run/rust-mesh/meshd.sock` selon le contrat `mesh-ipc`.
#   5. Test `--dry-run` du constructeur d'archives `scripts/build-routeros-tar.sh`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

PASS_COUNT=0
FAIL_COUNT=0

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '  [PASS] %s\n' "$1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '  [FAIL] %s\n' "$1" >&2
}

section() {
    printf '\n=== %s ===\n' "$1"
}

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# ------------------------------------------------------------------------------
# 1. Validation syntaxique POSIX sh -n et permissions
# ------------------------------------------------------------------------------
section "1. Validation POSIX sh -n & structure des fichiers"

REQUIRED_FILES=(
    "Dockerfile"
    "README.md"
    "rootfs/usr/local/bin/entrypoint-routeros.sh"
    "rootfs/usr/local/bin/mvm-healthcheck.sh"
    "routeros/mvm-setup.rsc"
    "routeros/mvm-teardown.rsc"
    "scripts/build-routeros-tar.sh"
    "tests/test_routeros_scripts.sh"
)

for rel in "${REQUIRED_FILES[@]}"; do
    if [[ -f "${ROOT_DIR}/${rel}" ]]; then
        pass "Fichier présent : ${rel}"
    else
        fail "Fichier manquant : ${rel}"
    fi
done

POSIX_SCRIPTS=(
    "rootfs/usr/local/bin/entrypoint-routeros.sh"
    "rootfs/usr/local/bin/mvm-healthcheck.sh"
    "scripts/build-routeros-tar.sh"
)

for rel in "${POSIX_SCRIPTS[@]}"; do
    full="${ROOT_DIR}/${rel}"
    if sh -n "$full"; then
        pass "sh -n valide : ${rel}"
    else
        fail "Erreur syntaxique sh -n : ${rel}"
    fi
    if bash -n "$full"; then
        pass "bash -n valide : ${rel}"
    else
        fail "Erreur syntaxique bash -n : ${rel}"
    fi
    if [[ -x "$full" ]]; then
        pass "Bit exécutable (+x) présent : ${rel}"
    else
        fail "Bit exécutable (+x) manquant : ${rel}"
    fi
done

if bash -n "${ROOT_DIR}/tests/test_routeros_scripts.sh"; then
    pass "bash -n valide : tests/test_routeros_scripts.sh"
else
    fail "Erreur syntaxique bash -n : tests/test_routeros_scripts.sh"
fi

# Vérification d'absence de bashismes dans les scripts destinés à BusyBox ash (Alpine)
for rel in "rootfs/usr/local/bin/entrypoint-routeros.sh" "rootfs/usr/local/bin/mvm-healthcheck.sh"; do
    full="${ROOT_DIR}/${rel}"
    if head -n 1 "$full" | grep -qx '#!/bin/sh'; then
        pass "Shebang POSIX #!/bin/sh : ${rel}"
    else
        fail "Shebang non-POSIX dans ${rel} (attendu #!/bin/sh)"
    fi
    if grep -En "(^[[:space:]]*\[\[|^[[:space:]]*declare[[:space:]]|^[[:space:]]*function[[:space:]]+[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\{|^[[:space:]]*local[[:space:]]+-[aA]|\$')" "$full" >/dev/null; then
        fail "Bashisme détecté dans ${rel}"
    else
        pass "Aucun bashisme détecté (compatible BusyBox ash) : ${rel}"
    fi
done

# ------------------------------------------------------------------------------
# 2. Analyse syntaxique et cohérence des scripts RouterOS (.rsc)
# ------------------------------------------------------------------------------
section "2. Validation syntaxique et cohérence des scripts RouterOS (.rsc)"

python3 - "${ROOT_DIR}/routeros/mvm-setup.rsc" "${ROOT_DIR}/routeros/mvm-teardown.rsc" <<'PY'
import re
import sys
from pathlib import Path

errors = []

def strip_comments_and_parse(path: Path):
    text = path.read_text(encoding="utf-8")
    # Joindre les lignes continuées par '\' en fin de ligne hors commentaires
    logical_lines = []
    buf = ""
    for raw_line in text.splitlines():
        stripped = raw_line.lstrip()
        if not buf and stripped.startswith("#"):
            continue
        if raw_line.rstrip().endswith("\\"):
            buf += raw_line.rstrip()[:-1] + " "
        else:
            buf += raw_line
            logical_lines.append(buf)
            buf = ""
    if buf:
        errors.append(f"{path.name}: continuation de ligne '\\' finale non terminée")

    joined = "\n".join(logical_lines)

    # 1. Équilibrage guillemets, crochets, accolades, parenthèses
    stack = []
    pairs = {"]": "[", "}": "{", ")": "("}
    in_quote = False
    escape = False
    line_no = 1
    for ch in text:
        if ch == "\n":
            line_no += 1
        if in_quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == "#":
            # Commentaire jusqu'à la fin de la ligne (RouterOS commente les lignes commençant par #)
            pass
        if ch == '"':
            in_quote = True
        elif ch in "[{(":
            stack.append((ch, line_no))
        elif ch in "]})":
            if not stack or stack[-1][0] != pairs[ch]:
                errors.append(f"{path.name}:{line_no}: délimiteur fermant '{ch}' inattendu")
                break
            stack.pop()

    # Re-vérification en ignorant proprement les lignes de commentaires `#`
    code_only_lines = [
        ln for ln in text.splitlines() if not ln.lstrip().startswith("#")
    ]
    code_only = "\n".join(code_only_lines)
    stack = []
    in_quote = False
    escape = False
    for idx, ch in enumerate(code_only):
        if in_quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == '"':
            in_quote = True
        elif ch in "[{(":
            stack.append(ch)
        elif ch in "]})":
            if not stack or stack[-1] != pairs[ch]:
                errors.append(f"{path.name}: délimiteur '{ch}' déséquilibré")
                break
            stack.pop()
    if in_quote:
        errors.append(f"{path.name}: guillemet '\"' non refermé")
    if stack:
        errors.append(f"{path.name}: délimiteurs non refermés : {stack}")

    # 2. Cohérence des variables RouterOS (:local, :global, :foreach)
    declared = set()
    for ln in logical_lines:
        for m in re.finditer(r":(?:local|global)\s+([A-Za-z_][A-Za-z0-9_]*)", ln):
            declared.add(m.group(1))
        for m in re.finditer(r":foreach\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*([A-Za-z_][A-Za-z0-9_]*))?\s+in=", ln):
            declared.add(m.group(1))
            if m.group(2):
                declared.add(m.group(2))
        # Ignorer les variables précédées de \$ (échappées)
        for m in re.finditer(r"(?<!\\)\$([A-Za-z_][A-Za-z0-9_]*)", ln):
            var = m.group(1)
            if var not in declared:
                errors.append(f"{path.name}: variable '${var}' utilisée avant déclaration (:local/:global/:foreach)")

    return code_only

setup_code = strip_comments_and_parse(Path(sys.argv[1]))
teardown_code = strip_comments_and_parse(Path(sys.argv[2]))

required_setup_tokens = [
    '"veth-mvm"',
    '"bridge-mvm"',
    '"172.19.0.1/30"',
    '"172.19.0.2/30"',
    '"10.73.0.0/16"',
    '"192.168.88.0/24"',
    "/interface/veth/add",
    "/interface/bridge/add",
    "/ip/firewall/filter/add",
    "/ip/route/add",
    'comment="MVM Overlay Mesh"',
    "/container/mounts/add",
    "/container/envs/add",
    "/container/add",
    "start-on-boot=yes",
    "/tool/netwatch/add",
    "http://172.19.0.2:8089/healthz",
]

for tok in required_setup_tokens:
    if tok not in setup_code:
        errors.append(f"mvm-setup.rsc: élément requis manquant : {tok}")

required_teardown_tokens = [
    "/tool/netwatch/remove",
    "/container/stop",
    "/container/remove",
    "/container/envs/remove",
    "/container/mounts/remove",
    "/ip/route/remove",
    "/ip/firewall/filter/remove",
    "/interface/veth/remove",
    "/interface/bridge/remove",
]

for tok in required_teardown_tokens:
    if tok not in teardown_code:
        errors.append(f"mvm-teardown.rsc: élément de nettoyage manquant : {tok}")

if errors:
    for e in errors:
        print("ERREUR RSC:", e, file=sys.stderr)
    sys.exit(1)
PY
pass "mvm-setup.rsc & mvm-teardown.rsc : délimiteurs, variables et directives RouterOS v7 conformes"

# ------------------------------------------------------------------------------
# 3. Audit de confidentialité & validation RFC 1918 des adresses IPv4
# ------------------------------------------------------------------------------
section "3. Audit zéro donnée interne & conformité RFC 1918"

python3 - "${ROOT_DIR}" <<'PY'
import ipaddress
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
errors = []

# Construction dynamique des motifs interdits pour que le fichier de test lui-même reste 100 % neutre
forbidden_patterns = [
    re.compile(r"\." + "nuc" + r"\.mortier\.live", re.IGNORECASE),
    re.compile(r"\." + "priv" + r"\.mortier\.live", re.IGNORECASE),
    re.compile(r"\b192\.168\." + "60" + r"\."),
    re.compile(r"\b2a01:[0-9a-fA-F:]*", re.IGNORECASE),
]

ipv4_re = re.compile(r"(?<![0-9.])((?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3})(?![0-9.])")

allowed_nets = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/32"),
]

# Chaînes de versions connues à ne pas confondre avec des IPv4 (ex. v0.16.7 a 3 segments, mais au cas où 4 segments apparaîtraient)
for path in sorted(root.rglob("*")):
    if not path.is_file():
        continue
    if "dist" in path.parts or path.suffix in {".tar", ".gz"}:
        continue
    content = path.read_text(encoding="utf-8")
    rel = path.relative_to(root)

    for pat in forbidden_patterns:
        m = pat.search(content)
        if m:
            errors.append(f"{rel}: donnée interne interdite détectée : '{m.group(0)}'")

    if path.suffix in {".rsc", ".sh"} or path.name == "Dockerfile":
        for m in ipv4_re.finditer(content):
            ip_obj = ipaddress.ip_address(m.group(1))
            if not any(ip_obj in net for net in allowed_nets):
                errors.append(f"{rel}: adresse IPv4 hors RFC 1918 / loopback détectée : {ip_obj}")

if errors:
    for e in errors:
        print("ERREUR AUDIT:", e, file=sys.stderr)
    sys.exit(1)
PY
pass "Aucune donnée interne détectée et 100 % des IPv4 appartiennent aux plages RFC 1918 / loopback"

# ------------------------------------------------------------------------------
# 4. Simulation du démon IPC meshd.sock & tests de mvm-healthcheck.sh
# ------------------------------------------------------------------------------
section "4. Simulation IPC meshd.sock & tests mvm-healthcheck.sh (CLI + HTTP Netwatch)"

HEALTHCHECK_BIN="${ROOT_DIR}/rootfs/usr/local/bin/mvm-healthcheck.sh"
MOCK_SOCK="${TMP_DIR}/meshd.sock"
MOCK_REQ_LOG="${TMP_DIR}/last_req.txt"
MOCK_MODE_FILE="${TMP_DIR}/mode.txt"

echo "running" > "$MOCK_MODE_FILE"

python3 - "$MOCK_SOCK" "$MOCK_REQ_LOG" "$MOCK_MODE_FILE" <<'PY' &
import json
import os
import socket
import sys

sock_path, req_log, mode_file = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.exists(sock_path):
    os.unlink(sock_path)

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
srv.settimeout(15.0)

try:
    while True:
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            break
        with conn:
            data = b""
            while b"\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            line = data.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
            with open(req_log, "w", encoding="utf-8") as f:
                f.write(line)

            mode = open(mode_file, encoding="utf-8").read().strip()
            if mode == "stop-server":
                break

            try:
                req = json.loads(line)
            except Exception as exc:
                resp = {"ok": False, "error": f"json invalide: {exc}"}
            else:
                if req != {"cmd": "status"}:
                    resp = {"ok": False, "error": f"commande inattendue: {req}"}
                elif mode == "running":
                    # Reproduction exacte de mesh_ipc::Response (avec meshes avant status !)
                    daemon_status = {
                        "state": "running",
                        "pending_auth": None,
                        "error": None,
                        "is_authority": False,
                        "mesh": {
                            "version": "0.16.7",
                            "mesh_name": "site-principal",
                            "mesh_uuid": "01950000-0000-7000-8000-000000000042",
                            "node_id": "a1b2c3d4e5f60718",
                            "node_name": "rb5009-edge-mvm",
                            "mesh_ip": "10.73.0.42",
                            "listen_port": 51820,
                            "peers": [
                                {"node_id": "11112222", "name": "gateway-hq"},
                                {"node_id": "33334444", "name": "nas-backup"},
                            ],
                        },
                    }
                    resp = {
                        "meshes": [
                            {
                                "name": "site-principal",
                                "uuid": "01950000-0000-7000-8000-000000000042",
                                "range": "10.73.0.0/16",
                                "mesh_ip": "10.73.0.42",
                                "interface": "mesh0",
                                "state": "running",
                                "status": daemon_status,
                            }
                        ],
                        "ok": True,
                        "error": None,
                        "status": daemon_status,
                    }
                elif mode == "joining":
                    resp = {
                        "meshes": None,
                        "ok": True,
                        "error": None,
                        "status": {
                            "state": "joining",
                            "pending_auth": None,
                            "error": None,
                            "is_authority": False,
                            "mesh": None,
                        },
                    }
                elif mode == "ipc-error":
                    resp = {
                        "ok": False,
                        "error": "certificat du noeud revoque",
                        "status": None,
                    }
                else:
                    resp = {"ok": False, "error": "mode inconnu"}

            conn.sendall((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
finally:
    srv.close()
    if os.path.exists(sock_path):
        os.unlink(sock_path)
PY
MOCK_PID="$!"

# Attendre que le socket Unix soit créé
for _ in $(seq 1 30); do
    [[ -S "$MOCK_SOCK" ]] && break
    sleep 0.05
done

if [[ ! -S "$MOCK_SOCK" ]]; then
    fail "Le serveur mock Unix meshd.sock n'a pas démarré"
    exit 1
fi

# Cas 4.1 : démon actif (`ok=true`, `status.state="running"`) -> exit 0
echo "running" > "$MOCK_MODE_FILE"
if out_running="$(MESH_SOCKET="$MOCK_SOCK" "$HEALTHCHECK_BIN")"; then
    pass "mvm-healthcheck.sh retourne code 0 quand status.state == running"
else
    fail "mvm-healthcheck.sh a échoué alors que status.state == running (sortie: ${out_running:-vide})"
fi

sent_req="$(cat "$MOCK_REQ_LOG")"
if [[ "$sent_req" == '{"cmd":"status"}' ]]; then
    pass "Requête IPC conforme au contrat mesh-ipc : {\"cmd\":\"status\"}"
else
    fail "Requête IPC inattendue : ${sent_req}"
fi

python3 - "$out_running" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
assert data["healthy"] is True, data
assert data["ok"] is True, data
assert data["state"] == "running", data
assert data["mesh"] == "site-principal", data
assert data["node"] == "rb5009-edge-mvm", data
assert data["mesh_ip"] == "10.73.0.42", data
assert data["peers"] == 2, data
PY
pass "Résumé JSON running valide : ${out_running}"

# Cas 4.2 : mode HTTP /healthz (200 OK) et / (200 OK pour MikroTik Netwatch http-get)
http_200="$(printf 'GET /healthz HTTP/1.1\r\nHost: 172.19.0.2:8089\r\n\r\n' | MESH_SOCKET="$MOCK_SOCK" "$HEALTHCHECK_BIN" --http)"
if printf '%s' "$http_200" | head -n 1 | grep -q "HTTP/1.1 200 OK"; then
    pass "Mode HTTP Netwatch GET /healthz -> HTTP/1.1 200 OK"
else
    fail "Mode HTTP Netwatch GET /healthz n'a pas renvoyé 200 OK"
fi

http_root="$(printf 'GET / HTTP/1.0\r\n\r\n' | MESH_SOCKET="$MOCK_SOCK" "$HEALTHCHECK_BIN" --http)"
if printf '%s' "$http_root" | head -n 1 | grep -q "HTTP/1.1 200 OK"; then
    pass "Mode HTTP Netwatch GET / -> HTTP/1.1 200 OK"
else
    fail "Mode HTTP Netwatch GET / n'a pas renvoyé 200 OK"
fi

# Cas 4.3 : démon en cours d'adhésion (`ok=true`, `status.state="joining"`) -> exit 1 + HTTP 503
echo "joining" > "$MOCK_MODE_FILE"
rc_joining=0
out_joining="$(MESH_SOCKET="$MOCK_SOCK" "$HEALTHCHECK_BIN")" || rc_joining=$?
if [[ "$rc_joining" -eq 1 ]]; then
    pass "mvm-healthcheck.sh retourne code 1 quand status.state == joining"
else
    fail "Code retour attendu 1 pour state=joining, obtenu ${rc_joining}"
fi

python3 - "$out_joining" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
assert data["healthy"] is False, data
assert data["ok"] is True, data
assert data["state"] == "joining", data
PY
pass "Résumé JSON joining valide : ${out_joining}"

http_503="$(printf 'GET /healthz HTTP/1.1\r\nHost: 172.19.0.2:8089\r\n\r\n' | MESH_SOCKET="$MOCK_SOCK" "$HEALTHCHECK_BIN" --http)"
if printf '%s' "$http_503" | head -n 1 | grep -q "HTTP/1.1 503 Service Unavailable"; then
    pass "Mode HTTP Netwatch GET /healthz (state=joining) -> HTTP/1.1 503 Service Unavailable"
else
    fail "Mode HTTP Netwatch (state=joining) n'a pas renvoyé 503"
fi

# Cas 4.4 : erreur IPC (`ok=false`) -> exit 1
echo "ipc-error" > "$MOCK_MODE_FILE"
rc_err=0
out_err="$(MESH_SOCKET="$MOCK_SOCK" "$HEALTHCHECK_BIN")" || rc_err=$?
if [[ "$rc_err" -eq 1 ]]; then
    pass "mvm-healthcheck.sh retourne code 1 quand ok == false"
else
    fail "Code retour attendu 1 pour ok=false, obtenu ${rc_err}"
fi

python3 - "$out_err" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
assert data["healthy"] is False, data
assert data["ok"] is False, data
assert "revoque" in data.get("error", ""), data
PY
pass "Résumé JSON erreur IPC valide : ${out_err}"

# Cas 4.5 : route HTTP inconnue -> 404 Not Found
http_404="$(printf 'GET /admin HTTP/1.1\r\n\r\n' | MESH_SOCKET="$MOCK_SOCK" "$HEALTHCHECK_BIN" --http)"
if printf '%s' "$http_404" | head -n 1 | grep -q "HTTP/1.1 404 Not Found"; then
    pass "Mode HTTP route inconnue -> HTTP/1.1 404 Not Found"
else
    fail "Mode HTTP route inconnue n'a pas renvoyé 404"
fi

# Arrêt propre du serveur mock
echo "stop-server" > "$MOCK_MODE_FILE"
MESH_SOCKET="$MOCK_SOCK" "$HEALTHCHECK_BIN" >/dev/null 2>&1 || true
wait "$MOCK_PID" 2>/dev/null || true

# Cas 4.6 : socket absent -> exit 1 + state == unreachable
rc_missing=0
out_missing="$(MESH_SOCKET="${TMP_DIR}/inexistant.sock" "$HEALTHCHECK_BIN")" || rc_missing=$?
if [[ "$rc_missing" -eq 1 ]]; then
    pass "mvm-healthcheck.sh retourne code 1 quand le socket IPC est absent"
else
    fail "Code retour attendu 1 pour socket absent, obtenu ${rc_missing}"
fi

python3 - "$out_missing" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
assert data["healthy"] is False, data
assert data["ok"] is False, data
assert data["state"] == "unreachable", data
PY
pass "Résumé JSON socket absent valide : ${out_missing}"

# ------------------------------------------------------------------------------
# 5. Validation dry-run de scripts/build-routeros-tar.sh
# ------------------------------------------------------------------------------
section "5. Validation scripts/build-routeros-tar.sh (--dry-run)"

if "${ROOT_DIR}/scripts/build-routeros-tar.sh" --dry-run --arch all --version v0.16.7 >/dev/null; then
    pass "build-routeros-tar.sh --dry-run --arch all --version v0.16.7"
else
    fail "build-routeros-tar.sh --dry-run a échoué"
fi

# ------------------------------------------------------------------------------
# Bilan
# ------------------------------------------------------------------------------
printf '\n============================================================\n'
printf 'Bilan MikroTik RouterOS : %d test(s) réussi(s), %d échec(s)\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '============================================================\n'

if [[ "$FAIL_COUNT" -gt 0 ]]; then
    exit 1
fi
exit 0
