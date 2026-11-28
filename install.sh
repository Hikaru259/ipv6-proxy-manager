#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# User-configurable release defaults (1-line customization for self-hosting)
# ==============================================================================
SCRIPT_BASE_URL="${SCRIPT_BASE_URL:-https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download}"
SCRIPT_RELEASE_TAG="${SCRIPT_RELEASE_TAG:-latest}"
SCRIPT_AUTH_TOKEN="${SCRIPT_AUTH_TOKEN:-}"
EXPECTED_MANIFEST_SHA256="${EXPECTED_MANIFEST_SHA256:-}"
IPV6PROXY_LANG="${IPV6PROXY_LANG:-vi}"

readonly INSTALLER_VERSION="1.0.0"
readonly INSTALL_DIR="/opt/ipv6proxy"
readonly BIN_LINK="/usr/local/bin/ipv6proxy"
readonly ETC_DIR="/etc/ipv6proxy"
readonly CONFIG_PATH="${ETC_DIR}/config.json"
readonly SYSTEMD_DIR="/etc/systemd/system"
readonly MIN_RAM_MB=1800
readonly MIN_DISK_MB=5120

ALLOW_INSECURE_HTTP=0
WITH_UI=0
LOCAL_BUNDLE_DIR=""
UPDATE_MODE=0
UNINSTALL_MODE=0
EXPLICIT_BASE_URL=0
WORK_DIR=""

msg() {
    if [[ "${IPV6PROXY_LANG,,}" == "en" ]]; then
        printf '%s' "$2"
    else
        printf '%s' "$1"
    fi
}

log() {
    printf '[install] %s\n' "$*"
}

warn() {
    printf '[install][WARN] %s\n' "$*" >&2
}

die() {
    printf '[install][ERROR] %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
        rm -rf -- "${WORK_DIR}"
    fi
}
trap cleanup EXIT

usage() {
    if [[ "${IPV6PROXY_LANG,,}" == "en" ]]; then
        cat <<'EOF'
Usage: install.sh [OPTIONS]

Bootstrap installer for ipv6proxy on Ubuntu 22.04 and 24.04.

Options:
  --lang <vi|en>                    Installer & CLI language (default: vi)
  --base-url <url>                  Base URL hosting manifest.sha256 and ipv6proxy-bundle.tar.gz
  --token <bearer>                  Bearer token for authenticated release downloads
  --expected-manifest-sha256 <hex>  Expected SHA-256 hex digest of manifest.sha256
  --allow-insecure-http             Allow plain http:// downloads (NOT recommended)
  --with-ui                         Enable optional Web UI after installation
  --local-bundle <dir>              Install from local directory containing manifest.sha256 and bundle
  --update                          Update installation while preserving /etc/ipv6proxy/{config,state,ui_auth}.json
  --uninstall                       Uninstall ipv6proxy via /usr/local/bin/ipv6proxy uninstall --yes
  --version                         Show installer version and exit
  -h, --help                        Show this help message and exit

Environment overrides:
  IPV6PROXY_LANG                    Language preference: vi or en (default: vi)
  SCRIPT_BASE_URL                   Default release base URL
  SCRIPT_RELEASE_TAG                Release tag label (default: latest)
  SCRIPT_AUTH_TOKEN                 Optional Bearer token for downloads
  EXPECTED_MANIFEST_SHA256          Optional SHA-256 pin for manifest.sha256
EOF
    else
        cat <<'EOF'
Cách dùng: install.sh [TÙY CHỌN]

Trình cài đặt ipv6proxy cho Ubuntu 22.04 và 24.04.

Tùy chọn:
  --lang <vi|en>                    Ngôn ngữ cài đặt & CLI (mặc định: vi)
  --base-url <url>                  URL gốc chứa manifest.sha256 và ipv6proxy-bundle.tar.gz
  --token <bearer>                  Bearer token để tải bản phát hành từ server riêng tư
  --expected-manifest-sha256 <hex>  Mã SHA-256 hex 64 ký tự để ghim file manifest.sha256
  --allow-insecure-http             Cho phép tải qua http:// không mã hóa (KHÔNG khuyến nghị)
  --with-ui                         Kích hoạt Web UI tùy chọn sau khi cài đặt
  --local-bundle <dir>              Cài từ thư mục cục bộ chứa manifest.sha256 và bundle
  --update                          Cập nhật mã nguồn và giữ nguyên /etc/ipv6proxy/{config,state,ui_auth}.json
  --uninstall                       Gỡ cài đặt ipv6proxy qua /usr/local/bin/ipv6proxy uninstall --yes
  --version                         Hiển thị phiên bản trình cài đặt và thoát
  -h, --help                        Hiển thị hướng dẫn này và thoát

Biến môi trường:
  IPV6PROXY_LANG                    Ngôn ngữ hiển thị: vi hoặc en (mặc định: vi)
  SCRIPT_BASE_URL                   URL gốc mặc định của gói cài đặt
  SCRIPT_RELEASE_TAG                Nhãn phiên bản khi ghi log (mặc định: latest)
  SCRIPT_AUTH_TOKEN                 Bearer token tùy chọn khi tải artifact
  EXPECTED_MANIFEST_SHA256          Mã SHA-256 ghim sẵn cho manifest.sha256
EOF
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --lang)
                [[ $# -ge 2 ]] || die "$(msg "--lang yêu cầu giá trị 'vi' hoặc 'en'" "--lang requires 'vi' or 'en'")"
                IPV6PROXY_LANG="${2,,}"
                if [[ "${IPV6PROXY_LANG}" != "vi" && "${IPV6PROXY_LANG}" != "en" ]]; then
                    die "$(msg "Ngôn ngữ không hợp lệ '${IPV6PROXY_LANG}'. Chỉ hỗ trợ 'vi' hoặc 'en'." "Invalid language '${IPV6PROXY_LANG}'. Supported values: 'vi' or 'en'.")"
                fi
                shift 2
                ;;
            --base-url)
                [[ $# -ge 2 ]] || die "$(msg "--base-url yêu cầu tham số URL" "--base-url requires a URL argument")"
                SCRIPT_BASE_URL="$2"
                EXPLICIT_BASE_URL=1
                shift 2
                ;;
            --token)
                [[ $# -ge 2 ]] || die "$(msg "--token yêu cầu tham số bearer token" "--token requires a bearer token argument")"
                SCRIPT_AUTH_TOKEN="$2"
                shift 2
                ;;
            --expected-manifest-sha256)
                [[ $# -ge 2 ]] || die "$(msg "--expected-manifest-sha256 yêu cầu chuỗi hex 64 ký tự" "--expected-manifest-sha256 requires a 64-char hex digest")"
                EXPECTED_MANIFEST_SHA256="$2"
                shift 2
                ;;
            --allow-insecure-http)
                ALLOW_INSECURE_HTTP=1
                shift
                ;;
            --with-ui)
                WITH_UI=1
                shift
                ;;
            --local-bundle)
                [[ $# -ge 2 ]] || die "$(msg "--local-bundle yêu cầu đường dẫn thư mục" "--local-bundle requires a directory path")"
                LOCAL_BUNDLE_DIR="$2"
                shift 2
                ;;
            --update)
                UPDATE_MODE=1
                shift
                ;;
            --uninstall)
                UNINSTALL_MODE=1
                shift
                ;;
            --version)
                printf 'ipv6proxy-installer %s\n' "${INSTALLER_VERSION}"
                exit 0
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "$(msg "Tham số không hợp lệ: $1 (dùng --help để xem hướng dẫn)" "Unknown argument: $1 (use --help for usage)")"
                ;;
        esac
    done
}

validate_inputs() {
    IPV6PROXY_LANG="${IPV6PROXY_LANG,,}"
    if [[ "${IPV6PROXY_LANG}" != "vi" && "${IPV6PROXY_LANG}" != "en" ]]; then
        die "$(msg "Ngôn ngữ không hợp lệ '${IPV6PROXY_LANG}'. Chỉ hỗ trợ 'vi' hoặc 'en'." "Invalid language '${IPV6PROXY_LANG}'. Supported values: 'vi' or 'en'.")"
    fi

    if [[ -n "${EXPECTED_MANIFEST_SHA256}" ]]; then
        if ! [[ "${EXPECTED_MANIFEST_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
            die "$(msg "Giá trị --expected-manifest-sha256 không hợp lệ: cần đúng 64 ký tự hex." "Invalid --expected-manifest-sha256 value: must be 64 hex characters.")"
        fi
    fi

    if [[ "${UNINSTALL_MODE}" -eq 1 ]]; then
        return 0
    fi

    if [[ -n "${LOCAL_BUNDLE_DIR}" ]]; then
        [[ -d "${LOCAL_BUNDLE_DIR}" ]] || die "$(msg "Không tìm thấy thư mục bundle cục bộ: ${LOCAL_BUNDLE_DIR}" "Local bundle directory not found: ${LOCAL_BUNDLE_DIR}")"
        [[ -f "${LOCAL_BUNDLE_DIR}/manifest.sha256" ]] || die "$(msg "Thiếu manifest.sha256 trong ${LOCAL_BUNDLE_DIR}" "Missing manifest.sha256 in ${LOCAL_BUNDLE_DIR}")"
        [[ -f "${LOCAL_BUNDLE_DIR}/ipv6proxy-bundle.tar.gz" ]] || die "$(msg "Thiếu ipv6proxy-bundle.tar.gz trong ${LOCAL_BUNDLE_DIR}" "Missing ipv6proxy-bundle.tar.gz in ${LOCAL_BUNDLE_DIR}")"
        return 0
    fi

    SCRIPT_BASE_URL="${SCRIPT_BASE_URL%/}"
    [[ -n "${SCRIPT_BASE_URL}" ]] || die "$(msg "SCRIPT_BASE_URL không được để trống." "SCRIPT_BASE_URL cannot be empty.")"

    local lower_url="${SCRIPT_BASE_URL,,}"
    if [[ "${lower_url}" == http://* ]]; then
        if [[ "${ALLOW_INSECURE_HTTP}" -ne 1 ]]; then
            die "$(msg "Từ chối URL http:// không an toàn ('${SCRIPT_BASE_URL}'). Hãy dùng https:// hoặc truyền --allow-insecure-http để ghi đè." "Insecure http:// URL rejected ('${SCRIPT_BASE_URL}'). Use https:// or pass --allow-insecure-http to override.")"
        fi
        warn "======================================================================"
        warn "$(msg "[SECURITY WARNING] Đang bật chế độ --allow-insecure-http!" "[SECURITY WARNING] --allow-insecure-http is active!")"
        warn "$(msg "Tải gói cài đặt qua HTTP không mã hóa có thể bị can thiệp trên đường truyền." "Downloading release artifacts over unencrypted HTTP exposes traffic")"
        warn "$(msg "Khuyên dùng HTTPS và --expected-manifest-sha256." "to network tampering. Prefer HTTPS and --expected-manifest-sha256.")"
        warn "======================================================================"
    elif [[ "${lower_url}" != https://* ]]; then
        die "$(msg "Giao thức URL không được hỗ trợ trong '${SCRIPT_BASE_URL}'. Chỉ hỗ trợ https:// (hoặc http:// kèm --allow-insecure-http)." "Unsupported URL scheme in '${SCRIPT_BASE_URL}'. Only https:// (or http:// with --allow-insecure-http) is allowed.")"
    fi

    if [[ "${SCRIPT_AUTH_TOKEN}" == *$'\n'* || "${SCRIPT_AUTH_TOKEN}" == *$'\r'* ]]; then
        die "$(msg "SCRIPT_AUTH_TOKEN không hợp lệ: không được chứa ký tự xuống dòng." "Invalid SCRIPT_AUTH_TOKEN: must not contain newline characters.")"
    fi
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "$(msg "Trình cài đặt cần quyền root (ví dụ chạy với sudo)." "This installer must be run as root (e.g., via sudo).")"
    fi
}

preflight_os_and_resources() {
    [[ -r /etc/os-release ]] || die "$(msg "Không thể đọc /etc/os-release; hệ điều hành không được hỗ trợ." "Cannot read /etc/os-release; unsupported operating system.")"

    local os_id os_ver
    os_id="$(awk -F= '$1=="ID"{gsub(/"/, "", $2); print $2}' /etc/os-release)"
    os_ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/, "", $2); print $2}' /etc/os-release)"

    if [[ "${os_id}" != "ubuntu" ]] || [[ "${os_ver}" != "22.04" && "${os_ver}" != "24.04" ]]; then
        die "$(msg "Hệ điều hành không được hỗ trợ '${os_id:-unknown} ${os_ver:-unknown}'. Chỉ hỗ trợ Ubuntu 22.04 và Ubuntu 24.04." "Unsupported OS '${os_id:-unknown} ${os_ver:-unknown}'. Only Ubuntu 22.04 and Ubuntu 24.04 are supported.")"
    fi

    if [[ -r /proc/meminfo ]]; then
        local mem_kb mem_mb
        mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
        if [[ -n "${mem_kb}" ]]; then
            mem_mb=$((mem_kb / 1024))
            if [[ "${mem_mb}" -lt "${MIN_RAM_MB}" ]]; then
                warn "$(msg "RAM khả dụng là ${mem_mb} MB (< mức khuyến nghị ${MIN_RAM_MB} MB)." "Available RAM is ${mem_mb} MB (< ${MIN_RAM_MB} MB recommended).")"
            fi
        fi
    fi

    local avail_mb
    avail_mb="$(df -Pm / | awk 'NR==2 {print $4}')"
    if [[ -n "${avail_mb}" && "${avail_mb}" -lt "${MIN_DISK_MB}" ]]; then
        warn "$(msg "Dung lượng ổ đĩa trống trên / là ${avail_mb} MB (< mức khuyến nghị ${MIN_DISK_MB} MB)." "Available disk space on / is ${avail_mb} MB (< ${MIN_DISK_MB} MB recommended).")"
    fi
}

install_apt_prerequisites() {
    command -v apt-get >/dev/null 2>&1 || die "$(msg "Không tìm thấy apt-get; không thể cài gói phụ thuộc." "apt-get not found; cannot install prerequisites.")"
    log "$(msg "Đang cài đặt các gói phụ thuộc qua apt..." "Installing apt prerequisites...")"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        curl ca-certificates iproute2 ndppd ufw openssl logrotate python3 gnupg
}

verify_python_version() {
    command -v python3 >/dev/null 2>&1 || die "$(msg "Cần python3 nhưng chưa được cài đặt." "python3 is required but not installed.")"
    if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
        die "$(msg "Yêu cầu Python >= 3.10 (hiện tại: $(python3 --version 2>&1))." "Python >= 3.10 is required (found: $(python3 --version 2>&1)).")"
    fi
}

download_release_file() {
    local url="$1"
    local dest="$2"
    local proto_spec="=https"
    if [[ "${ALLOW_INSECURE_HTTP}" -eq 1 ]]; then
        proto_spec="=https,http"
    fi

    if [[ -n "${SCRIPT_AUTH_TOKEN}" ]]; then
        local escaped_token="${SCRIPT_AUTH_TOKEN//\\/\\\\}"
        escaped_token="${escaped_token//\"/\\\"}"
        printf 'header = "Authorization: Bearer %s"\n' "${escaped_token}" | \
            curl -K - --fail --show-error --silent --location --proto "${proto_spec}" -o "${dest}" "${url}"
    else
        curl --fail --show-error --silent --location --proto "${proto_spec}" -o "${dest}" "${url}"
    fi
}

fetch_and_verify_bundle() {
    WORK_DIR="$(mktemp -d /tmp/ipv6proxy-install.XXXXXX)"

    if [[ -n "${LOCAL_BUNDLE_DIR}" ]]; then
        log "$(msg "Đang chuẩn bị gói cài đặt cục bộ từ ${LOCAL_BUNDLE_DIR}..." "Staging local release bundle from ${LOCAL_BUNDLE_DIR}...")"
        cp "${LOCAL_BUNDLE_DIR}/manifest.sha256" "${WORK_DIR}/manifest.sha256"
        cp "${LOCAL_BUNDLE_DIR}/ipv6proxy-bundle.tar.gz" "${WORK_DIR}/ipv6proxy-bundle.tar.gz"
    else
        log "$(msg "Đang tải manifest và gói cài đặt (tag=${SCRIPT_RELEASE_TAG}) từ ${SCRIPT_BASE_URL}..." "Downloading release manifest and bundle (tag=${SCRIPT_RELEASE_TAG}) from ${SCRIPT_BASE_URL}...")"
        download_release_file "${SCRIPT_BASE_URL}/manifest.sha256" "${WORK_DIR}/manifest.sha256"
        download_release_file "${SCRIPT_BASE_URL}/ipv6proxy-bundle.tar.gz" "${WORK_DIR}/ipv6proxy-bundle.tar.gz"
    fi

    if [[ -n "${EXPECTED_MANIFEST_SHA256}" ]]; then
        log "$(msg "Đang kiểm tra manifest.sha256 với EXPECTED_MANIFEST_SHA256..." "Verifying manifest.sha256 against EXPECTED_MANIFEST_SHA256...")"
        printf '%s  %s\n' "${EXPECTED_MANIFEST_SHA256,,}" "${WORK_DIR}/manifest.sha256" | sha256sum -c -
    fi

    log "$(msg "Đang kiểm tra SHA-256 của ipv6proxy-bundle.tar.gz theo manifest.sha256..." "Verifying ipv6proxy-bundle.tar.gz SHA-256 against manifest.sha256...")"
    (
        cd "${WORK_DIR}"
        if ! grep -Eq '^[0-9a-fA-F]{64}  ipv6proxy-bundle\.tar\.gz$' manifest.sha256; then
            die "$(msg "manifest.sha256 thiếu dòng SHA-256 hợp lệ cho ipv6proxy-bundle.tar.gz" "manifest.sha256 missing a valid SHA-256 entry for ipv6proxy-bundle.tar.gz")"
        fi
        grep -E '  ipv6proxy-bundle\.tar\.gz$' manifest.sha256 | sha256sum -c -
    )
}

extract_and_install_bundle() {
    log "$(msg "Đang giải nén gói cài đặt vào ${INSTALL_DIR}..." "Extracting bundle into ${INSTALL_DIR}...")"
    install -d -m 0755 -o root -g root "${INSTALL_DIR}"
    tar --no-same-owner -xzf "${WORK_DIR}/ipv6proxy-bundle.tar.gz" -C "${INSTALL_DIR}"

    chmod 755 "${INSTALL_DIR}/bin/ipv6proxy" "${INSTALL_DIR}"/scripts/*.sh
    ln -sf "${INSTALL_DIR}/bin/ipv6proxy" "${BIN_LINK}"

    install -d -m 0755 "${SYSTEMD_DIR}"
    install -m 0644 "${INSTALL_DIR}/systemd/ipv6proxy-net.service" "${SYSTEMD_DIR}/ipv6proxy-net.service"
    install -m 0644 "${INSTALL_DIR}/systemd/ipv6proxy-ui.service" "${SYSTEMD_DIR}/ipv6proxy-ui.service"
}

install_threeproxy() {
    log "$(msg "Đang chạy trình cài đặt 3proxy..." "Running 3proxy installer...")"
    "${INSTALL_DIR}/scripts/install-3proxy.sh" --override-src "${INSTALL_DIR}/systemd/3proxy-override.conf"
}

configure_systemd_services() {
    log "$(msg "Đang cấu hình systemd services..." "Configuring systemd services...")"
    systemctl daemon-reload
    systemctl enable ipv6proxy-net.service

    if [[ "${WITH_UI}" -eq 1 ]]; then
        log "$(msg "Đang bật Web UI tùy chọn (--with-ui)..." "Enabling optional Web UI (--with-ui)...")"
        "${BIN_LINK}" --lang "${IPV6PROXY_LANG}" ui enable
    elif [[ "${UPDATE_MODE}" -eq 1 ]]; then
        if systemctl is-active --quiet ipv6proxy-ui.service; then
            log "$(msg "Đang khởi động lại ipv6proxy-ui.service sau khi cập nhật..." "Restarting active ipv6proxy-ui.service after update...")"
            systemctl restart ipv6proxy-ui.service
        fi
    else
        systemctl disable ipv6proxy-ui.service >/dev/null 2>&1 || true
    fi
}

record_config_base_url() {
    install -d -m 0750 -o root -g root "${ETC_DIR}"

    local url_to_record=""
    if [[ "${SCRIPT_BASE_URL}" != *"<OWNER>/<REPO>"* ]]; then
        url_to_record="${SCRIPT_BASE_URL}"
    fi

    PYTHONPATH="${INSTALL_DIR}/src" \
    CFG_PATH="${CONFIG_PATH}" \
    RECORD_URL="${url_to_record}" \
    UPDATE_MODE="${UPDATE_MODE}" \
    python3 - <<'PY'
import json
import os
import tempfile
from pathlib import Path

from ipv6proxy.models import AppConfig

cfg_path = Path(os.environ["CFG_PATH"])
record_url = os.environ["RECORD_URL"]
update_mode = os.environ["UPDATE_MODE"] == "1"

if cfg_path.exists():
    with cfg_path.open("r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise SystemExit(f"Invalid config JSON object in {cfg_path}")
    if update_mode or raw.get("script_base_url"):
        raise SystemExit(0)
    if not record_url:
        raise SystemExit(0)
    raw["script_base_url"] = record_url
    validated = AppConfig.from_dict(raw).to_dict()
else:
    validated = AppConfig(script_base_url=record_url).to_dict()

cfg_path.parent.mkdir(parents=True, exist_ok=True)
fd, tmp_name = tempfile.mkstemp(prefix=".config-", suffix=".json.tmp", dir=str(cfg_path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(validated, fh, indent=2)
        fh.write("\n")
    os.chmod(tmp_name, 0o640)
    os.replace(tmp_name, cfg_path)
except BaseException:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
}

main() {
    parse_args "$@"
    validate_inputs
    require_root

    if [[ "${UNINSTALL_MODE}" -eq 1 ]]; then
        [[ -x "${BIN_LINK}" ]] || die "$(msg "Không tìm thấy ipv6proxy CLI tại ${BIN_LINK}; không thể gỡ cài đặt." "ipv6proxy CLI not found at ${BIN_LINK}; cannot uninstall.")"
        exec "${BIN_LINK}" --lang "${IPV6PROXY_LANG}" uninstall --yes
    fi

    preflight_os_and_resources
    install_apt_prerequisites
    verify_python_version

    # Step ordering: download/verify/extract BEFORE running install-3proxy.sh.
    fetch_and_verify_bundle
    extract_and_install_bundle
    install_threeproxy
    configure_systemd_services
    record_config_base_url

    log "$(msg "Cài đặt hoàn tất. Chạy 'ipv6proxy' (menu), 'ipv6proxy status' hoặc 'ipv6proxy net-setup --auto' để cấu hình proxy." "Installation complete. Run 'ipv6proxy' (menu), 'ipv6proxy status', or 'ipv6proxy net-setup --auto' to configure proxies.")"
}

main "$@"
