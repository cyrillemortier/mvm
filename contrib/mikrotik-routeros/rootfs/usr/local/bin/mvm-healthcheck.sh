#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Sonde de santé IPC & HTTP lecture seule pour MVM (rust-mesh) sur MikroTik RouterOS v7.
#
# Modes d'exécution :
#   1) CLI / Docker HEALTHCHECK (défaut) :
#      Interroge ${MESH_SOCKET:-/run/rust-mesh/meshd.sock} avec {"cmd":"status"}
#      Retourne 0 si ok == true et status.state == "running", 1 sinon,
#      et affiche un résumé JSON compact sur une ligne.
#
#   2) Répondeur HTTP lecture seule (--http, invoqué par socat sur l'IP veth 172.19.0.2:8089) :
#      Expose GET /healthz (ainsi que GET / et GET /readyz pour MikroTik /tool/netwatch)
#      -> HTTP 200 OK si state == "running", HTTP 503 Service Unavailable sinon.

set -eu

SOCKET_PATH="${MESH_SOCKET:-/run/rust-mesh/meshd.sock}"
IPC_TIMEOUT="${MVM_IPC_TIMEOUT:-3}"

json_escape() {
    printf '%s' "$1" | awk '
    BEGIN { ORS="" }
    {
        gsub(/\\/, "\\\\")
        gsub(/"/, "\\\"")
        gsub(/\r/, "\\r")
        gsub(/\t/, "\\t")
        if (NR > 1) printf "\\n"
        printf "%s", $0
    }'
}

emit_unreachable() {
    reason="$(json_escape "$1")"
    printf '{"healthy":false,"ok":false,"state":"unreachable","error":"%s"}\n' "$reason"
    return 1
}

query_ipc_socket() {
    sock="$1"
    req='{"cmd":"status"}'

    if [ ! -S "$sock" ]; then
        return 1
    fi

    if command -v socat >/dev/null 2>&1; then
        printf '%s\n' "$req" | socat -T "$IPC_TIMEOUT" - "UNIX-CONNECT:${sock}" 2>/dev/null | head -n 1
        return $?
    fi

    if command -v nc >/dev/null 2>&1 && nc -h 2>&1 | grep -q -- '-U'; then
        printf '%s\n' "$req" | nc -U -w "$IPC_TIMEOUT" "$sock" 2>/dev/null | head -n 1
        return $?
    fi

    if command -v python3 >/dev/null 2>&1; then
        python3 - "$sock" "$IPC_TIMEOUT" "$req" <<'PY' 2>/dev/null
import socket
import sys

sock_path = sys.argv[1]
timeout_s = float(sys.argv[2])
payload = (sys.argv[3] + "\n").encode("utf-8")

client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.settimeout(timeout_s)
try:
    client.connect(sock_path)
    client.sendall(payload)
    buf = b""
    while b"\n" not in buf:
        chunk = client.recv(65536)
        if not chunk:
            break
        buf += chunk
    line = buf.split(b"\n", 1)[0].decode("utf-8", errors="replace")
    if not line:
        sys.exit(1)
    print(line)
finally:
    client.close()
PY
        return $?
    fi

    return 2
}

evaluate_ipc_response() {
    raw_json="$1"
    printf '%s\n' "$raw_json" | awk '
    function cur_path(d,    k, p) {
        p = ""
        for (k = 1; k <= d; k++) {
            if (ctx[k] == "obj" && key[k] != "") {
                p = p "." key[k]
            } else if (ctx[k] == "arr") {
                p = p ".[*]"
            }
        }
        return p
    }
    {
        buf = buf $0
    }
    END {
        n = length(buf)
        i = 1
        depth = 0
        saw_root = 0
        parse_err = 0
        peers_count = 0
        has_peers = 0

        while (i <= n) {
            c = substr(buf, i, 1)
            if (c == " " || c == "\t" || c == "\r" || c == "\n") {
                i++
                continue
            }
            if (c == "{") {
                if (depth == 0) {
                    saw_root = 1
                }
                if (depth == 4 && cur_path(4) == ".status.mesh.peers.[*]") {
                    peers_count++
                }
                depth++
                ctx[depth] = "obj"
                key[depth] = ""
                expect_val[depth] = 0
                i++
                continue
            }
            if (c == "}") {
                depth--
                if (depth < 0) {
                    parse_err = 1
                    break
                }
                if (depth > 0 && ctx[depth] == "obj") {
                    expect_val[depth] = 0
                }
                i++
                continue
            }
            if (c == "[") {
                if (depth == 3 && cur_path(3) == ".status.mesh.peers") {
                    has_peers = 1
                }
                depth++
                ctx[depth] = "arr"
                key[depth] = "[*]"
                expect_val[depth] = 1
                i++
                continue
            }
            if (c == "]") {
                depth--
                if (depth < 0) {
                    parse_err = 1
                    break
                }
                if (depth > 0 && ctx[depth] == "obj") {
                    expect_val[depth] = 0
                }
                i++
                continue
            }
            if (c == ":") {
                expect_val[depth] = 1
                i++
                continue
            }
            if (c == ",") {
                if (ctx[depth] == "obj") {
                    expect_val[depth] = 0
                    key[depth] = ""
                } else {
                    expect_val[depth] = 1
                }
                i++
                continue
            }
            if (c == "\"") {
                val = ""
                j = i + 1
                closed = 0
                while (j <= n) {
                    ch = substr(buf, j, 1)
                    if (ch == "\\") {
                        val = val substr(buf, j, 2)
                        j += 2
                    } else if (ch == "\"") {
                        closed = 1
                        i = j + 1
                        break
                    } else {
                        val = val ch
                        j++
                    }
                }
                if (!closed) {
                    parse_err = 1
                    break
                }
                if (ctx[depth] == "obj" && expect_val[depth] == 0) {
                    key[depth] = val
                } else {
                    p = cur_path(depth)
                    str_val[p] = val
                    has_str[p] = 1
                    if (ctx[depth] == "obj") {
                        expect_val[depth] = 0
                    }
                }
                continue
            }
            j = i
            while (j <= n) {
                ch = substr(buf, j, 1)
                if (ch == " " || ch == "\t" || ch == "\r" || ch == "\n" || ch == "," || ch == "}" || ch == "]") {
                    break
                }
                j++
            }
            if (j == i) {
                parse_err = 1
                break
            }
            tok = substr(buf, i, j - i)
            i = j
            p = cur_path(depth)
            prim_val[p] = tok
            if (ctx[depth] == "obj") {
                expect_val[depth] = 0
            }
        }

        if (!saw_root || depth != 0 || parse_err) {
            printf "{\"healthy\":false,\"ok\":false,\"state\":\"invalid-response\",\"error\":\"réponse JSON IPC invalide\"}\n"
            exit 1
        }

        ok_bool = (prim_val[".ok"] == "true") ? "true" : "false"
        if (has_str[".status.state"]) {
            state = str_val[".status.state"]
        } else if (ok_bool == "false") {
            state = "error"
        } else {
            state = "unknown"
        }

        healthy = (ok_bool == "true" && state == "running") ? "true" : "false"

        err_msg = ""
        has_err = 0
        if (has_str[".error"]) {
            err_msg = str_val[".error"]
            has_err = 1
        } else if (has_str[".status.error"]) {
            err_msg = str_val[".status.error"]
            has_err = 1
        }

        printf "{\"healthy\":%s,\"ok\":%s,\"state\":\"%s\"", healthy, ok_bool, state
        if (has_str[".status.mesh.mesh_name"]) {
            printf ",\"mesh\":\"%s\"", str_val[".status.mesh.mesh_name"]
        }
        if (has_str[".status.mesh.node_name"]) {
            printf ",\"node\":\"%s\"", str_val[".status.mesh.node_name"]
        }
        if (has_str[".status.mesh.mesh_ip"]) {
            printf ",\"mesh_ip\":\"%s\"", str_val[".status.mesh.mesh_ip"]
        }
        if (has_peers) {
            printf ",\"peers\":%d", peers_count
        }
        if (has_err) {
            printf ",\"error\":\"%s\"", err_msg
        }
        printf "}\n"

        if (healthy == "true") {
            exit 0
        }
        exit 1
    }'
}

run_check() {
    if [ ! -S "$SOCKET_PATH" ]; then
        emit_unreachable "socket IPC absent (${SOCKET_PATH})"
        return 1
    fi

    resp=""
    rc=0
    resp="$(query_ipc_socket "$SOCKET_PATH")" || rc=$?
    if [ "$rc" -eq 2 ]; then
        emit_unreachable "aucun client socket Unix disponible (socat/nc/python3)"
        return 1
    fi
    if [ "$rc" -ne 0 ] || [ -z "$resp" ]; then
        emit_unreachable "échec de connexion au socket IPC (${SOCKET_PATH})"
        return 1
    fi

    evaluate_ipc_response "$resp"
}

send_http_response() {
    http_status="$1"
    body="$2"
    method="$3"
    body_with_nl="${body}
"
    len="$(printf '%s' "$body_with_nl" | wc -c | tr -d ' ')"
    printf 'HTTP/1.1 %s\r\n' "$http_status"
    printf 'Content-Type: application/json\r\n'
    printf 'Cache-Control: no-store\r\n'
    printf 'Connection: close\r\n'
    printf 'Content-Length: %s\r\n' "$len"
    printf '\r\n'
    if [ "$method" != "HEAD" ]; then
        printf '%s' "$body_with_nl"
    fi
}

serve_http_once() {
    CR="$(printf '\r')"
    if ! IFS= read -r req_line; then
        exit 0
    fi
    req_line="${req_line%"$CR"}"
    method="$(printf '%s' "$req_line" | awk '{print $1}')"
    raw_target="$(printf '%s' "$req_line" | awk '{print $2}')"
    path="${raw_target%%\?*}"

    # Drainer les en-têtes HTTP entrants jusqu'à la ligne vide
    while IFS= read -r hdr; do
        hdr="${hdr%"$CR"}"
        [ -z "$hdr" ] && break
    done

    if [ "$method" != "GET" ] && [ "$method" != "HEAD" ]; then
        send_http_response "405 Method Not Allowed" '{"healthy":false,"error":"method not allowed"}' "$method"
        exit 0
    fi

    case "$path" in
        /|/healthz|/readyz)
            if summary="$(run_check)"; then
                send_http_response "200 OK" "$summary" "$method"
            else
                send_http_response "503 Service Unavailable" "$summary" "$method"
            fi
            ;;
        *)
            send_http_response "404 Not Found" '{"healthy":false,"error":"not found"}' "$method"
            ;;
    esac
}

case "${1:-}" in
    --http)
        serve_http_once
        ;;
    -h|--help)
        cat <<'EOF'
Usage: mvm-healthcheck.sh [--http]

Options:
  (aucune)  Vérifie /run/rust-mesh/meshd.sock via {"cmd":"status"}, affiche un résumé JSON et sort avec 0 (running) ou 1.
  --http    Lit une requête HTTP sur stdin et répond 200 OK ou 503 Service Unavailable sur /healthz (pour socat + MikroTik Netwatch).
EOF
        ;;
    "")
        run_check
        ;;
    *)
        echo "Option inconnue : $1" >&2
        exit 2
        ;;
esac
