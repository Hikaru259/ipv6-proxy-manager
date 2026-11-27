#!/usr/bin/env bash
set -euo pipefail

# End-to-end live VPS smoke test for ipv6proxy on Ubuntu 22.04 and 24.04.
# Run ONLY against a disposable or staging VPS.

BUNDLE_DIR=""
BASE_URL=""
AUTH_TOKEN=""
ALLOW_INSECURE_HTTP=0
SUBNET_CIDR=""
PRIMARY_IPV6=""
GATEWAY_IPV6=""
NET_IFACE=""
ROUTING_MODE=""
KEEP_INSTALLED=0

WORK_DIR=""
HTTP_SERVER_PID=""
INSTALLED_BY_SMOKE=0
UNINSTALL_COMPLETED=0

log() {
    printf '[smoke-test] %s\n' "$*"
}

pass() {
    printf '[smoke-test][PASS] %s\n' "$*"
}

warn() {
    printf '[smoke-test][WARN] %s\n' "$*" >&2
}

die() {
    printf '[smoke-test][FAIL] %s\n' "$*" >&2
    exit 1
}

stop_http_server() {
    if [[ -n "${HTTP_SERVER_PID}" ]]; then
        kill "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        wait "${HTTP_SERVER_PID}" >/dev/null 2>&1 || true
        HTTP_SERVER_PID=""
    fi
}

cleanup() {
    local exit_code=$?
    unset SMOKE_UI_PASS || true
    stop_http_server

    if [[ "${INSTALLED_BY_SMOKE}" -eq 1 && "${KEEP_INSTALLED}" -eq 0 && "${UNINSTALL_COMPLETED}" -eq 0 ]]; then
        if [[ -x /usr/local/bin/ipv6proxy ]]; then
            warn "Running cleanup uninstall after failure/interruption..."
            /usr/local/bin/ipv6proxy uninstall --yes >/dev/null 2>&1 || true
        fi
    fi

    if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
        rm -rf -- "${WORK_DIR}"
    fi
    return "${exit_code}"
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: vps-smoke-test.sh [OPTIONS]

Run end-to-end live verification of ipv6proxy on a disposable Ubuntu 22.04 / 24.04 VPS.

Options:
  --bundle-dir <dir>              Local directory containing manifest.sha256, ipv6proxy-bundle.tar.gz, and install.sh
  --base-url <url>                Release base URL hosting manifest.sha256, ipv6proxy-bundle.tar.gz, and install.sh
  --token <bearer>                Optional Bearer token for --base-url downloads
  --allow-insecure-http           Allow plain http:// release URLs during staging tests
  --subnet <cidr>                 Override auto-detected IPv6 subnet CIDR
  --primary-ipv6 <ip>             Override auto-detected primary IPv6 address
  --gateway <ip>                  Override auto-detected IPv6 gateway
  --iface <iface>                 Override auto-detected network interface
  --mode <mode>                   Routing mode: local-route-ndppd | local-route | interface-addr
  --keep-installed                Skip final 'ipv6proxy uninstall --yes'
  -h, --help                      Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --bundle-dir)
                [[ $# -ge 2 ]] || die "--bundle-dir requires a directory argument"
                BUNDLE_DIR="$2"
                shift 2
                ;;
            --base-url)
                [[ $# -ge 2 ]] || die "--base-url requires a URL argument"
                BASE_URL="$2"
                shift 2
                ;;
            --token)
                [[ $# -ge 2 ]] || die "--token requires a bearer token argument"
                AUTH_TOKEN="$2"
                shift 2
                ;;
            --allow-insecure-http)
                ALLOW_INSECURE_HTTP=1
                shift
                ;;
            --subnet)
                [[ $# -ge 2 ]] || die "--subnet requires a CIDR argument"
                SUBNET_CIDR="$2"
                shift 2
                ;;
            --primary-ipv6)
                [[ $# -ge 2 ]] || die "--primary-ipv6 requires an IPv6 address argument"
                PRIMARY_IPV6="$2"
                shift 2
                ;;
            --gateway)
                [[ $# -ge 2 ]] || die "--gateway requires an IPv6 address argument"
                GATEWAY_IPV6="$2"
                shift 2
                ;;
            --iface)
                [[ $# -ge 2 ]] || die "--iface requires an interface name argument"
                NET_IFACE="$2"
                shift 2
                ;;
            --mode)
                [[ $# -ge 2 ]] || die "--mode requires a routing mode argument"
                ROUTING_MODE="$2"
                shift 2
                ;;
            --keep-installed)
                KEEP_INSTALLED=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Unknown argument: $1 (use --help for usage)"
                ;;
        esac
    done
}

validate_inputs() {
    if [[ -n "${BUNDLE_DIR}" && -n "${BASE_URL}" ]]; then
        die "Specify either --bundle-dir or --base-url, not both."
    fi
    if [[ -z "${BUNDLE_DIR}" && -z "${BASE_URL}" ]]; then
        die "Either --bundle-dir or --base-url is required."
    fi

    if [[ -n "${ROUTING_MODE}" ]]; then
        case "${ROUTING_MODE}" in
            local-route-ndppd|local-route|interface-addr) ;;
            *) die "Invalid --mode '${ROUTING_MODE}'. Expected local-route-ndppd, local-route, or interface-addr." ;;
        esac
    fi

    if [[ -n "${BASE_URL}" ]]; then
        BASE_URL="${BASE_URL%/}"
        local lower_url="${BASE_URL,,}"
        if [[ "${lower_url}" == http://* && "${ALLOW_INSECURE_HTTP}" -ne 1 ]]; then
            die "Insecure http:// --base-url requires --allow-insecure-http."
        elif [[ "${lower_url}" != https://* && "${lower_url}" != http://* ]]; then
            die "Unsupported scheme in --base-url: ${BASE_URL}"
        fi
    fi
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "This smoke test must be run as root (e.g., via sudo)."
    fi
}

require_tools() {
    local tool
    for tool in python3 curl systemctl ss ps awk grep; do
        command -v "${tool}" >/dev/null 2>&1 || die "Required command not found: ${tool}"
    done
}

record_os_and_kernel() {
    [[ -r /etc/os-release ]] || die "Cannot read /etc/os-release."
    local os_id os_ver pretty_name kernel_ver
    os_id="$(awk -F= '$1=="ID"{gsub(/"/, "", $2); print $2}' /etc/os-release)"
    os_ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/, "", $2); print $2}' /etc/os-release)"
    pretty_name="$(awk -F= '$1=="PRETTY_NAME"{gsub(/"/, "", $2); print $2}' /etc/os-release)"
    kernel_ver="$(uname -r)"

    if [[ "${os_id}" != "ubuntu" ]] || [[ "${os_ver}" != "22.04" && "${os_ver}" != "24.04" ]]; then
        die "Unsupported OS '${os_id:-unknown} ${os_ver:-unknown}'. Only Ubuntu 22.04 and 24.04 are supported."
    fi

    printf '======================================================================\n'
    printf 'ipv6proxy Live VPS Smoke Test Report\n'
    printf 'OS Pretty Name : %s\n' "${pretty_name:-Ubuntu ${os_ver}}"
    printf 'OS Version ID  : %s\n' "${os_ver}"
    printf 'Kernel         : %s\n' "${kernel_ver}"
    printf 'Note           : Validated ONLY on Ubuntu %s (do not extrapolate to other LTS releases).\n' "${os_ver}"
    printf '======================================================================\n'
}

download_file() {
    local url="$1"
    local dest="$2"
    local proto_spec="=https"
    if [[ "${ALLOW_INSECURE_HTTP}" -eq 1 ]]; then
        proto_spec="=https,http"
    fi

    if [[ -n "${AUTH_TOKEN}" ]]; then
        local escaped="${AUTH_TOKEN//\\/\\\\}"
        escaped="${escaped//\"/\\\"}"
        printf 'header = "Authorization: Bearer %s"\n' "${escaped}" | \
            curl -K - --fail --show-error --silent --location --proto "${proto_spec}" -o "${dest}" "${url}"
    else
        curl --fail --show-error --silent --location --proto "${proto_spec}" -o "${dest}" "${url}"
    fi
}

prepare_staging() {
    WORK_DIR="$(mktemp -d /tmp/ipv6proxy-smoke.XXXXXX)"
    mkdir -p "${WORK_DIR}/tamper-dist"

    if [[ -n "${BUNDLE_DIR}" ]]; then
        BUNDLE_DIR="$(cd "${BUNDLE_DIR}" && pwd)"
        [[ -f "${BUNDLE_DIR}/manifest.sha256" ]] || die "Missing manifest.sha256 in ${BUNDLE_DIR}"
        [[ -f "${BUNDLE_DIR}/ipv6proxy-bundle.tar.gz" ]] || die "Missing ipv6proxy-bundle.tar.gz in ${BUNDLE_DIR}"

        local installer_candidate="${BUNDLE_DIR}/install.sh"
        if [[ ! -f "${installer_candidate}" ]]; then
            local repo_installer
            repo_installer="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/install.sh"
            [[ -f "${repo_installer}" ]] || die "Missing install.sh in ${BUNDLE_DIR} and ${repo_installer}"
            installer_candidate="${repo_installer}"
        fi
        INSTALL_SH_PATH="${installer_candidate}"

        cp "${INSTALL_SH_PATH}" "${WORK_DIR}/tamper-dist/install.sh"
        cp "${BUNDLE_DIR}/manifest.sha256" "${WORK_DIR}/tamper-dist/manifest.sha256"
        cp "${BUNDLE_DIR}/ipv6proxy-bundle.tar.gz" "${WORK_DIR}/tamper-dist/ipv6proxy-bundle.tar.gz"
    else
        mkdir -p "${WORK_DIR}/fetched-dist"
        download_file "${BASE_URL}/install.sh" "${WORK_DIR}/fetched-dist/install.sh"
        download_file "${BASE_URL}/manifest.sha256" "${WORK_DIR}/fetched-dist/manifest.sha256"
        download_file "${BASE_URL}/ipv6proxy-bundle.tar.gz" "${WORK_DIR}/fetched-dist/ipv6proxy-bundle.tar.gz"
        chmod 755 "${WORK_DIR}/fetched-dist/install.sh"
        INSTALL_SH_PATH="${WORK_DIR}/fetched-dist/install.sh"

        cp "${WORK_DIR}/fetched-dist/install.sh" "${WORK_DIR}/tamper-dist/install.sh"
        cp "${WORK_DIR}/fetched-dist/manifest.sha256" "${WORK_DIR}/tamper-dist/manifest.sha256"
        cp "${WORK_DIR}/fetched-dist/ipv6proxy-bundle.tar.gz" "${WORK_DIR}/tamper-dist/ipv6proxy-bundle.tar.gz"
    fi
}

start_local_http_server() {
    local serve_dir="$1"
    local port_file="${WORK_DIR}/http_port"
    rm -f "${port_file}"

    python3 - "${serve_dir}" "${port_file}" >/dev/null 2>&1 <<'PY' &
import functools
import http.server
from pathlib import Path
import sys

serve_dir = sys.argv[1]
port_file = Path(sys.argv[2])

class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        return

handler = functools.partial(QuietHandler, directory=serve_dir)
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
port_file.write_text(str(server.server_address[1]), encoding="utf-8")
server.serve_forever()
PY
    HTTP_SERVER_PID=$!

    local attempt=0
    while [[ ! -s "${port_file}" ]]; do
        attempt=$((attempt + 1))
        if [[ "${attempt}" -ge 50 ]]; then
            die "Local HTTP test server failed to start within 5s."
        fi
        sleep 0.1
    done
    LOCAL_HTTP_PORT="$(cat "${port_file}")"
}

assert_1_tamper_and_http_rejection() {
    log "Assertion 1: Tamper rejection & insecure HTTP rejection..."

    # Flip 1 byte of the staged bundle copy while keeping manifest.sha256 unchanged.
    python3 - "${WORK_DIR}/tamper-dist/ipv6proxy-bundle.tar.gz" <<'PY'
from pathlib import Path
import sys

p = Path(sys.argv[1])
data = bytearray(p.read_bytes())
if not data:
    raise SystemExit("Bundle copy is empty")
data[0] ^= 0xFF
p.write_bytes(bytes(data))
PY

    start_local_http_server "${WORK_DIR}/tamper-dist"
    local local_url="http://127.0.0.1:${LOCAL_HTTP_PORT}"

    # 1a: Plain http:// without --allow-insecure-http MUST be rejected.
    set +e
    local out_no_flag rc_no_flag
    out_no_flag="$(bash "${INSTALL_SH_PATH}" --base-url "${local_url}" 2>&1)"
    rc_no_flag=$?
    set -e
    if [[ "${rc_no_flag}" -eq 0 ]]; then
        die "install.sh unexpectedly accepted plain http:// without --allow-insecure-http!"
    fi

    # 1b: Corrupted 1-byte bundle over --allow-insecure-http MUST fail SHA-256 verification.
    set +e
    local out_tamper rc_tamper
    out_tamper="$(bash "${INSTALL_SH_PATH}" --base-url "${local_url}" --allow-insecure-http 2>&1)"
    rc_tamper=$?
    set -e
    if [[ "${rc_tamper}" -eq 0 ]]; then
        die "install.sh unexpectedly succeeded on 1-byte tampered ipv6proxy-bundle.tar.gz!"
    fi

    stop_http_server
    pass "Assertion 1 passed: http:// without override rejected (rc=${rc_no_flag}) and 1-byte tampered bundle rejected (rc=${rc_tamper})."
}

run_installer_clean_or_update() {
    local mode_flag="${1:-}"
    local -a cmd=(bash "${INSTALL_SH_PATH}")

    if [[ -n "${BUNDLE_DIR}" ]]; then
        cmd+=(--local-bundle "${BUNDLE_DIR}")
    else
        cmd+=(--base-url "${BASE_URL}")
        if [[ -n "${AUTH_TOKEN}" ]]; then
            cmd+=(--token "${AUTH_TOKEN}")
        fi
        if [[ "${ALLOW_INSECURE_HTTP}" -eq 1 ]]; then
            cmd+=(--allow-insecure-http)
        fi
    fi

    if [[ -n "${mode_flag}" ]]; then
        cmd+=("${mode_flag}")
    fi

    "${cmd[@]}"
}

assert_2_clean_install_and_update() {
    log "Assertion 2: Clean install, idempotent --update, and UI inactive by default..."

    INSTALLED_BY_SMOKE=1
    run_installer_clean_or_update ""
    run_installer_clean_or_update "--update"

    local status_json
    status_json="$(ipv6proxy status --json)"
    python3 - <<'PY' "${status_json}"
import json
import sys

data = json.loads(sys.argv[1])
if "services" not in data or "ipv6proxy-ui" not in data["services"]:
    raise SystemExit("ipv6proxy status --json missing services.ipv6proxy-ui")
if data["services"]["ipv6proxy-ui"].get("active") is not False:
    raise SystemExit("Expected ipv6proxy-ui service to be inactive by default")
PY

    if systemctl is-active --quiet ipv6proxy-ui.service; then
        die "ipv6proxy-ui.service is active by default (expected inactive / 0 MB RAM)!"
    fi

    pass "Assertion 2 passed: clean install + idempotent update succeeded, ipv6proxy-ui inactive by default."
}

probe_proxy_ipv6() {
    local proto="$1"
    local host="$2"
    local port="$3"
    local user="$4"
    local pass_val="$5"
    local scheme="http"
    if [[ "${proto}" == "socks5" ]]; then
        scheme="socks5h"
    fi

    local observed=""
    local endpoint
    for endpoint in "https://api6.ipify.org" "https://ipv6.icanhazip.com"; do
        set +e
        observed="$(printf 'proxy = "%s://%s:%s"\nproxy-user = "%s:%s"\n' \
            "${scheme}" "${host}" "${port}" "${user}" "${pass_val}" | \
            curl -fsS --max-time 12 -K - "${endpoint}" 2>/dev/null | tr -d '\r\n[:space:]')"
        local rc=$?
        set -e
        if [[ "${rc}" -eq 0 && -n "${observed}" ]]; then
            printf '%s\n' "${observed}"
            return 0
        fi
    done
    return 1
}

assert_ipv6_equal() {
    local observed="$1"
    local expected="$2"
    python3 - "${observed}" "${expected}" <<'PY'
import ipaddress
import sys

obs = ipaddress.IPv6Address(sys.argv[1].strip())
exp = ipaddress.IPv6Address(sys.argv[2].strip())
if obs != exp:
    raise SystemExit(f"IPv6 mismatch: observed {obs} != expected {exp}")
PY
}

assert_ipv4_fail_closed() {
    local proto="$1"
    local host="$2"
    local port="$3"
    local user="$4"
    local pass_val="$5"
    local public_ipv4="$6"
    local scheme="http"
    if [[ "${proto}" == "socks5" ]]; then
        scheme="socks5h"
    fi

    local target out rc
    for target in "http://1.1.1.1" "https://api4.ipify.org"; do
        set +e
        out="$(printf 'proxy = "%s://%s:%s"\nproxy-user = "%s:%s"\n' \
            "${scheme}" "${host}" "${port}" "${user}" "${pass_val}" | \
            curl -fsS --max-time 8 -K - "${target}" 2>/dev/null)"
        rc=$?
        set -e
        if [[ "${rc}" -eq 0 ]]; then
            die "IPv4 fail-closed violation on ${proto} port ${port} for ${target}: returned '${out}'!"
        fi
        if [[ -n "${public_ipv4}" && "${out}" == *"${public_ipv4}"* ]]; then
            die "IPv4 leak detected on ${proto} port ${port}: output contained VPS public IPv4!"
        fi
    done
}

assert_3_network_egress_no_ipv4_leak_and_rotation() {
    log "Assertion 3: IPv6 net-setup, HTTP & SOCKS5 egress, no-IPv4-leak, and rotation..."

    local -a net_args=(net-setup --auto --json)
    [[ -n "${SUBNET_CIDR}" ]] && net_args+=(--subnet "${SUBNET_CIDR}")
    [[ -n "${PRIMARY_IPV6}" ]] && net_args+=(--primary-ipv6 "${PRIMARY_IPV6}")
    [[ -n "${GATEWAY_IPV6}" ]] && net_args+=(--gateway "${GATEWAY_IPV6}")
    [[ -n "${NET_IFACE}" ]] && net_args+=(--iface "${NET_IFACE}")
    [[ -n "${ROUTING_MODE}" ]] && net_args+=(--mode "${ROUTING_MODE}")

    local net_json
    net_json="$(ipv6proxy "${net_args[@]}")"

    local host_and_pub
    host_and_pub="$(python3 - "${net_json}" <<'PY'
import json
import sys

cfg = json.loads(sys.argv[1])
bind_ip = (cfg.get("bind_ipv4") or "").strip()
proxy_host = "127.0.0.1" if bind_ip in ("", "0.0.0.0") else bind_ip
pub_ip = (cfg.get("public_ipv4") or "").strip()
print(f"{proxy_host}\t{pub_ip}")
PY
)"
    PROXY_HOST="${host_and_pub%%$'\t'*}"
    PUBLIC_IPV4="${host_and_pub#*$'\t'}"

    local create_json
    create_json="$(ipv6proxy create --count 4 --protocol both --auth-mode random --replace --json)"

    local proxy_rows
    proxy_rows="$(python3 - "${create_json}" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
created = data.get("created", [])
if len(created) != 4:
    raise SystemExit(f"Expected 4 created proxies, got {len(created)}")
protos = [item["protocol"] for item in created]
if protos.count("http") != 2 or protos.count("socks5") != 2:
    raise SystemExit(f"Expected 2 http and 2 socks5 proxies, got {protos}")
for item in created:
    print(f"{item['port']}\t{item['protocol']}\t{item['ipv6']}\t{item['username']}\t{item['password']}")
PY
)"

    local first_http_port="" first_http_ipv6="" first_http_user="" first_http_pass=""
    local first_socks_port="" first_socks_ipv6="" first_socks_user="" first_socks_pass=""

    while IFS=$'\t' read -r p_port p_proto p_ipv6 p_user p_pass; do
        local observed_ip
        observed_ip="$(probe_proxy_ipv6 "${p_proto}" "${PROXY_HOST}" "${p_port}" "${p_user}" "${p_pass}")" \
            || die "IPv6 egress check failed for ${p_proto} proxy on port ${p_port}"
        assert_ipv6_equal "${observed_ip}" "${p_ipv6}"

        if [[ "${p_proto}" == "http" && -z "${first_http_port}" ]]; then
            first_http_port="${p_port}"
            first_http_ipv6="${p_ipv6}"
            first_http_user="${p_user}"
            first_http_pass="${p_pass}"
        elif [[ "${p_proto}" == "socks5" && -z "${first_socks_port}" ]]; then
            first_socks_port="${p_port}"
            first_socks_ipv6="${p_ipv6}"
            first_socks_user="${p_user}"
            first_socks_pass="${p_pass}"
        fi
    done <<< "${proxy_rows}"

    assert_ipv4_fail_closed "http" "${PROXY_HOST}" "${first_http_port}" "${first_http_user}" "${first_http_pass}" "${PUBLIC_IPV4}"
    assert_ipv4_fail_closed "socks5" "${PROXY_HOST}" "${first_socks_port}" "${first_socks_user}" "${first_socks_pass}" "${PUBLIC_IPV4}"

    # Rotate 2 proxies (1 HTTP + 1 SOCKS5) keeping ports and assert new IPv6 egress.
    local rotate_json rotated_rows
    rotate_json="$(ipv6proxy rotate --ports "${first_http_port},${first_socks_port}" --json)"
    rotated_rows="$(python3 - "${rotate_json}" "${first_http_port}" "${first_http_ipv6}" "${first_socks_port}" "${first_socks_ipv6}" <<'PY'
import ipaddress
import json
import sys

data = json.loads(sys.argv[1])
old_map = {
    int(sys.argv[2]): ipaddress.IPv6Address(sys.argv[3]),
    int(sys.argv[4]): ipaddress.IPv6Address(sys.argv[5]),
}
rotated = data.get("rotated", [])
if len(rotated) != 2:
    raise SystemExit(f"Expected 2 rotated entries, got {len(rotated)}")
for item in rotated:
    port = int(item["port"])
    if port not in old_map:
        raise SystemExit(f"Unexpected rotated port {port}")
    new_ip = ipaddress.IPv6Address(item["ipv6"])
    if new_ip == old_map[port]:
        raise SystemExit(f"Port {port} IPv6 did not change after rotation ({new_ip})")
    print(f"{port}\t{item['protocol']}\t{item['ipv6']}\t{item['username']}\t{item['password']}")
PY
)"

    while IFS=$'\t' read -r r_port r_proto r_ipv6 r_user r_pass; do
        local rot_observed
        rot_observed="$(probe_proxy_ipv6 "${r_proto}" "${PROXY_HOST}" "${r_port}" "${r_user}" "${r_pass}")" \
            || die "Post-rotation IPv6 egress check failed for ${r_proto} port ${r_port}"
        assert_ipv6_equal "${rot_observed}" "${r_ipv6}"
    done <<< "${rotated_rows}"

    pass "Assertion 3 passed: 4 HTTP/SOCKS5 proxies egress matched assigned IPv6, IPv4 failed closed, and 2-proxy rotation verified."
}

assert_4_checker_and_optin_webui() {
    log "Assertion 4: Built-in live checker and opt-in Web UI HTTPS API..."

    local check_json
    check_json="$(ipv6proxy check --json)"
    python3 - "${check_json}" <<'PY'
import json
import sys

summary = json.loads(sys.argv[1])
if summary.get("total") != 4 or summary.get("passed") != 4 or summary.get("failed") != 0:
    raise SystemExit(f"Expected total=4, passed=4, failed=0; got {summary}")
PY

    SMOKE_UI_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    export SMOKE_UI_PASS

    ipv6proxy ui enable --bind 127.0.0.1 --port 8443 --user smokeadmin --pass-env SMOKE_UI_PASS --json >/dev/null

    # Wait for HTTPS listener to become ready.
    local attempt=0
    while ! python3 -c 'import socket; s=socket.create_connection(("127.0.0.1", 8443), timeout=1); s.close()' >/dev/null 2>&1; do
        attempt=$((attempt + 1))
        if [[ "${attempt}" -ge 30 ]]; then
            die "Web UI did not start listening on 127.0.0.1:8443 within 6s."
        fi
        sleep 0.2
    done

    local cookie_jar="${WORK_DIR}/ui_cookies.txt"
    local login_resp login_body login_code csrf_token
    login_resp="$(python3 - <<'PY' | curl -k -sS -c "${cookie_jar}" -H "Content-Type: application/json" -d @- -w '\n%{http_code}' https://127.0.0.1:8443/api/login
import json
import os

print(json.dumps({"username": "smokeadmin", "password": os.environ["SMOKE_UI_PASS"]}))
PY
)"
    unset SMOKE_UI_PASS

    login_code="${login_resp##*$'\n'}"
    login_body="${login_resp%$'\n'*}"
    [[ "${login_code}" == "200" ]] || die "POST /api/login returned HTTP ${login_code} (expected 200)."

    csrf_token="$(python3 - "${login_body}" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
if not data.get("ok") or not data.get("csrf_token"):
    raise SystemExit("Login response missing ok/csrf_token")
print(data["csrf_token"])
PY
)"

    local status_resp status_code status_body
    status_resp="$(curl -k -sS -b "${cookie_jar}" -w '\n%{http_code}' https://127.0.0.1:8443/api/status)"
    status_code="${status_resp##*$'\n'}"
    status_body="${status_resp%$'\n'*}"
    [[ "${status_code}" == "200" ]] || die "GET /api/status returned HTTP ${status_code} (expected 200)."
    python3 - "${status_body}" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
if data.get("authenticated") is not True:
    raise SystemExit("GET /api/status did not report authenticated=true")
PY

    local ui_check_resp ui_check_code ui_check_body
    ui_check_resp="$(curl -k -sS -b "${cookie_jar}" -H "Content-Type: application/json" -H "X-CSRF-Token: ${csrf_token}" -d '{}' -w '\n%{http_code}' https://127.0.0.1:8443/api/proxies/check)"
    ui_check_code="${ui_check_resp##*$'\n'}"
    ui_check_body="${ui_check_resp%$'\n'*}"
    [[ "${ui_check_code}" == "200" ]] || die "POST /api/proxies/check returned HTTP ${ui_check_code} (expected 200)."
    python3 - "${ui_check_body}" <<'PY'
import json
import sys

data = json.loads(sys.argv[1])
if data.get("passed") != 4 or data.get("failed") != 0:
    raise SystemExit(f"Web UI check unexpected result: {data}")
PY

    ipv6proxy ui disable --json >/dev/null
    if systemctl is-active --quiet ipv6proxy-ui.service; then
        die "ipv6proxy-ui.service still active after ui disable!"
    fi
    if python3 -c 'import socket; s=socket.create_connection(("127.0.0.1", 8443), timeout=1); s.close()' >/dev/null 2>&1; then
        die "Port 127.0.0.1:8443 still accepting connections after ui disable!"
    fi

    pass "Assertion 4 passed: ipv6proxy check passed=4/4, Web UI HTTPS login/status/check returned 200 OK, and ui disable closed service & port."
}

assert_5_restart_ufw_ram_and_uninstall() {
    log "Assertion 5: Service restart persistence, UFW SSH guard, RSS budget (<200MB), and clean uninstall..."

    systemctl restart ipv6proxy-net.service
    if systemctl is-active --quiet ndppd; then
        systemctl restart ndppd
    fi
    systemctl restart 3proxy
    sleep 2

    systemctl is-active --quiet ipv6proxy-net.service || die "ipv6proxy-net.service not active after restart!"
    systemctl is-active --quiet 3proxy || die "3proxy service not active after restart!"

    local post_restart_check
    set +e; post_restart_check="$(ipv6proxy check --json 2>&1)"; local check_rc=$?; set -e
    if [[ "${check_rc}" -ne 0 ]]; then
        die "Post-restart 'ipv6proxy check --json' failed (rc=${check_rc}): ${post_restart_check}"
    fi
    python3 - "${post_restart_check}" <<'PY'
import json
import sys

summary = json.loads(sys.argv[1])
if summary.get("total") != 4 or summary.get("passed") != 4 or summary.get("failed") != 0:
    raise SystemExit(f"Post-restart check failed: {summary}")
PY

    # UFW SSH guard + coalesced ipv6proxy-port check.
    local ufw_out ssh_port
    ufw_out="$(ufw status)"
    ssh_port=$(ss -tlpn 2>/dev/null | python3 -c "import re, sys; print(next((m.group(1) for l in sys.stdin if 'sshd' in l and len(l.split()) >= 4 for m in [re.search(r':([0-9]+)$', l.split()[3])] if m), ''))" || true)
    ssh_port="${ssh_port:-22}"

    if ! grep -Eq "(^|[[:space:]])${ssh_port}/tcp([[:space:]]|$)|OpenSSH" <<< "${ufw_out}"; then
        die "Active SSH port (${ssh_port}/tcp) not found allowed in 'ufw status'!"
    fi
    if ! grep -q "ipv6proxy-port" <<< "${ufw_out}"; then
        die "Coalesced 'ipv6proxy-port' UFW rule not found in 'ufw status'!"
    fi

    # Combined RSS of 3proxy + ndppd must be < 200 MB.
    local rss_kb rss_mb
    rss_kb="$(ps -eo comm=,rss= | awk '$1=="3proxy" || $1=="ndppd" {sum += $2} END {print sum+0}')"
    if [[ "${rss_kb}" -le 0 ]]; then
        die "3proxy process RSS not found (rss_kb=${rss_kb})!"
    fi
    if [[ "${rss_kb}" -ge 204800 ]]; then
        die "Combined 3proxy + ndppd RSS (${rss_kb} KB) exceeds 200 MB budget!"
    fi
    rss_mb="$(python3 -c "print(round(${rss_kb} / 1024.0, 2))")"
    log "Observed combined 3proxy + ndppd RSS: ${rss_mb} MB (< 200 MB)."

    if [[ "${KEEP_INSTALLED}" -eq 0 ]]; then
        ipv6proxy uninstall --yes --json >/dev/null
        UNINSTALL_COMPLETED=1

        local post_ufw
        post_ufw="$(ufw status || true)"
        if grep -Eq "ipv6proxy-port|ipv6proxy-ui" <<< "${post_ufw}"; then
            die "Remaining ipv6proxy-port or ipv6proxy-ui UFW rules detected after uninstall!"
        fi
        if systemctl is-active --quiet ipv6proxy-ui.service || \
           systemctl is-active --quiet ipv6proxy-net.service || \
           systemctl is-active --quiet 3proxy; then
            die "Managed systemd service still active after uninstall!"
        fi
        pass "Assertion 5 passed: restart persistence verified, UFW SSH guard & proxy ports intact, RSS=${rss_mb} MB, clean uninstall verified."
    else
        pass "Assertion 5 passed: restart persistence verified, UFW SSH guard & proxy ports intact, RSS=${rss_mb} MB (--keep-installed skipped uninstall)."
    fi
}

main() {
    parse_args "$@"
    validate_inputs
    require_root
    require_tools
    record_os_and_kernel
    prepare_staging

    assert_1_tamper_and_http_rejection
    assert_2_clean_install_and_update
    assert_3_network_egress_no_ipv4_leak_and_rotation
    assert_4_checker_and_optin_webui
    assert_5_restart_ufw_ram_and_uninstall

    log "ALL 5 SMOKE TEST ASSERTIONS PASSED."
}

main "$@"
