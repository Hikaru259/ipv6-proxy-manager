#!/usr/bin/env bash
set -euo pipefail

# Pinned 3proxy release configuration.
# Overriding THREEPROXY_VERSION via environment requires an explicit SHA-256
# checksum (THREEPROXY_DEB_SHA256 / THREEPROXY_DEB_SHA256_X86_64 /
# THREEPROXY_DEB_SHA256_AARCH64 / THREEPROXY_SRC_SHA256).
readonly THREEPROXY_DEFAULT_VERSION="0.9.4"
THREEPROXY_VERSION="${THREEPROXY_VERSION:-${THREEPROXY_DEFAULT_VERSION}}"

# Official 3proxy OpenPGP release signing key (RSA-4096) and pinned fingerprint.
readonly THREEPROXY_GPG_KEY_URL="https://3proxy.org/repo/3proxy-release-key.asc"
readonly THREEPROXY_GPG_FINGERPRINT="FC12214499FCC7BA1CFF6CDC0312384E3A73940B"
readonly THREEPROXY_APT_REPO_URI="https://3proxy.org/repo/deb"

# Optional pinned SHA-256 checksums (64 lowercase/uppercase hex chars).
# When unset for the pinned default version, the installer verifies artifacts
# using GPG-signed release checksums or the GPG-verified official 3proxy APT repo
# (key fingerprint FC12214499FCC7BA1CFF6CDC0312384E3A73940B) and fails closed if
# neither verification path succeeds.
THREEPROXY_DEB_SHA256="${THREEPROXY_DEB_SHA256:-}"
THREEPROXY_DEB_SHA256_X86_64="${THREEPROXY_DEB_SHA256_X86_64:-}"
THREEPROXY_DEB_SHA256_AARCH64="${THREEPROXY_DEB_SHA256_AARCH64:-}"
THREEPROXY_SRC_SHA256="${THREEPROXY_SRC_SHA256:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OVERRIDE_SRC="${SCRIPT_DIR}/../systemd/3proxy-override.conf"
DRY_RUN=0
CHECK_ONLY=0
FORCE_SOURCE=0
ARCH_OVERRIDE=""
WORK_DIR=""
CREATED_WORK_DIR=0

log() {
    printf '[install-3proxy] %s\n' "$*"
}

warn() {
    printf '[install-3proxy][WARN] %s\n' "$*" >&2
}

die() {
    printf '[install-3proxy][ERROR] %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [[ "${CREATED_WORK_DIR}" -eq 1 && -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
        rm -rf -- "${WORK_DIR}"
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: install-3proxy.sh [OPTIONS]

Install pinned 3proxy on Ubuntu 22.04/24.04 with integrity verification,
systemd unit override, runtime directories, and logrotate configuration.

Options:
  --dry-run              Print planned actions without modifying the system
  --check-only           Verify 3proxy binary, systemd override, and logrotate
  --override-src <path>  Path to systemd/3proxy-override.conf
  --force-source         Build from pinned source tarball instead of .deb/repo
  --arch <arch>          Override Debian architecture (amd64 or arm64)
  -h, --help             Show this help message

Environment:
  THREEPROXY_VERSION            Default: 0.9.4 (override requires explicit SHA-256)
  THREEPROXY_DEB_SHA256         Explicit SHA-256 for target architecture .deb
  THREEPROXY_DEB_SHA256_X86_64  Explicit SHA-256 for amd64/x86_64 .deb
  THREEPROXY_DEB_SHA256_AARCH64 Explicit SHA-256 for arm64/aarch64 .deb
  THREEPROXY_SRC_SHA256         Explicit SHA-256 for pinned source tarball
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            --check-only)
                CHECK_ONLY=1
                shift
                ;;
            --override-src)
                [[ $# -ge 2 ]] || die "--override-src requires a file path"
                OVERRIDE_SRC="$2"
                shift 2
                ;;
            --force-source)
                FORCE_SOURCE=1
                shift
                ;;
            --arch)
                [[ $# -ge 2 ]] || die "--arch requires an architecture value"
                ARCH_OVERRIDE="$2"
                shift 2
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Unknown argument: $1"
                ;;
        esac
    done
}

run_cmd() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] %s\n' "$*"
        return 0
    fi
    "$@"
}

detect_arch() {
    local deb_arch
    if [[ -n "${ARCH_OVERRIDE}" ]]; then
        deb_arch="${ARCH_OVERRIDE}"
    else
        command -v dpkg >/dev/null 2>&1 || die "dpkg not found; cannot determine architecture"
        deb_arch="$(dpkg --print-architecture)"
    fi

    case "${deb_arch}" in
        amd64)
            DEB_ARCH="amd64"
            ARCH_TAG="x86_64"
            EXPECTED_DEB_SHA256="${THREEPROXY_DEB_SHA256:-${THREEPROXY_DEB_SHA256_X86_64}}"
            ;;
        arm64)
            DEB_ARCH="arm64"
            ARCH_TAG="aarch64"
            EXPECTED_DEB_SHA256="${THREEPROXY_DEB_SHA256:-${THREEPROXY_DEB_SHA256_AARCH64}}"
            ;;
        *)
            die "Unsupported architecture '${deb_arch}'. Supported architectures: amd64 (x86_64), arm64 (aarch64)."
            ;;
    esac
}

validate_version_pinning() {
    if [[ "${THREEPROXY_VERSION}" != "${THREEPROXY_DEFAULT_VERSION}" ]]; then
        if [[ "${FORCE_SOURCE}" -eq 1 ]]; then
            [[ -n "${THREEPROXY_SRC_SHA256}" ]] || die \
                "Overriding THREEPROXY_VERSION to '${THREEPROXY_VERSION}' with --force-source requires explicit THREEPROXY_SRC_SHA256."
        else
            [[ -n "${EXPECTED_DEB_SHA256}" || -n "${THREEPROXY_SRC_SHA256}" ]] || die \
                "Overriding THREEPROXY_VERSION to '${THREEPROXY_VERSION}' requires explicit THREEPROXY_DEB_SHA256 (or arch-specific / THREEPROXY_SRC_SHA256)."
        fi
    fi
}

verify_sha256_format() {
    local checksum="$1"
    [[ "${checksum}" =~ ^[0-9a-fA-F]{64}$ ]] || die "Invalid SHA-256 format: '${checksum}'"
}

verify_file_sha256() {
    local file_path="$1"
    local expected_sha256="$2"
    verify_sha256_format "${expected_sha256}"
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] printf "%s  %s\\n" | sha256sum -c -\n' "${expected_sha256}" "${file_path}"
        return 0
    fi
    printf '%s  %s\n' "${expected_sha256}" "${file_path}" | sha256sum -c -
}

fetch_verified_gpg_key() {
    local key_asc="$1"
    local gpg_home="$2"
    local fpr_output

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] curl -fsSL %s -o %s\n' "${THREEPROXY_GPG_KEY_URL}" "${key_asc}"
        printf '[dry-run] gpg --show-keys --with-colons %s | grep -q "^fpr:::::::::%s:"\n' \
            "${key_asc}" "${THREEPROXY_GPG_FINGERPRINT}"
        return 0
    fi

    command -v gpg >/dev/null 2>&1 || die "gpg is required for release signature verification"
    curl -fsSL "${THREEPROXY_GPG_KEY_URL}" -o "${key_asc}"
    fpr_output="$(gpg --show-keys --with-colons "${key_asc}")"
    if ! printf '%s\n' "${fpr_output}" | grep -q "^fpr:::::::::${THREEPROXY_GPG_FINGERPRINT}:"; then
        die "3proxy GPG key fingerprint mismatch! Expected ${THREEPROXY_GPG_FINGERPRINT}."
    fi
    chmod 0700 "${gpg_home}"
    GNUPGHOME="${gpg_home}" gpg --batch --import "${key_asc}" >/dev/null 2>&1
}

try_verify_github_release_gpg_checksum() {
    local artifact_path="$1"
    local artifact_name="$2"
    local base_release_url="$3"
    local sum_file="${WORK_DIR}/SHA256SUMS"
    local asc_file="${WORK_DIR}/SHA256SUMS.asc"
    local key_asc="${WORK_DIR}/3proxy-release-key.asc"
    local gpg_home="${WORK_DIR}/gnupg"
    local candidates=("SHA256SUMS-${ARCH_TAG}" "SHA256SUMS" "${artifact_name}.sha256")
    local candidate

    mkdir -p "${gpg_home}"
    for candidate in "${candidates[@]}"; do
        if curl -fsSL "${base_release_url}/${candidate}" -o "${sum_file}" 2>/dev/null \
            && curl -fsSL "${base_release_url}/${candidate}.asc" -o "${asc_file}" 2>/dev/null; then
            fetch_verified_gpg_key "${key_asc}" "${gpg_home}"
            GNUPGHOME="${gpg_home}" gpg --batch --verify "${asc_file}" "${sum_file}" >/dev/null 2>&1 \
                || die "GPG signature verification failed for ${candidate}."
            local expected_line
            expected_line="$(grep -E "  (\./)?${artifact_name}$" "${sum_file}" | head -n 1 || true)"
            [[ -n "${expected_line}" ]] || die "Artifact ${artifact_name} not listed in verified ${candidate}."
            local expected_hash
            expected_hash="$(printf '%s\n' "${expected_line}" | awk '{print $1}')"
            verify_file_sha256 "${artifact_path}" "${expected_hash}"
            return 0
        fi
    done

    return 1
}

install_via_signed_apt_repo() {
    local key_asc="${WORK_DIR}/3proxy-release-key.asc"
    local gpg_home="${WORK_DIR}/gnupg"
    local keyring_path="/usr/share/keyrings/3proxy.gpg"
    local sources_path="/etc/apt/sources.list.d/3proxy.sources"

    log "Installing 3proxy from official GPG-verified 3proxy.org APT repository (suite: lts)..."
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] curl -fsSL %s -o %s && verify fingerprint %s\n' \
            "${THREEPROXY_GPG_KEY_URL}" "${key_asc}" "${THREEPROXY_GPG_FINGERPRINT}"
        printf '[dry-run] gpg --dearmor -o %s %s\n' "${keyring_path}" "${key_asc}"
        printf '[dry-run] write %s (URIs: %s, Suites: lts, Components: main, Signed-By: %s)\n' \
            "${sources_path}" "${THREEPROXY_APT_REPO_URI}" "${keyring_path}"
        printf '[dry-run] apt-get update && apt-get install -y 3proxy\n'
        return 0
    fi

    mkdir -p "${gpg_home}" /usr/share/keyrings /etc/apt/sources.list.d
    fetch_verified_gpg_key "${key_asc}" "${gpg_home}"
    gpg --batch --yes --dearmor -o "${keyring_path}" "${key_asc}"
    chmod 0644 "${keyring_path}"

    cat > "${sources_path}" <<EOF
Types: deb
URIs: ${THREEPROXY_APT_REPO_URI}
Suites: lts
Components: main
Signed-By: ${keyring_path}
EOF
    chmod 0644 "${sources_path}"

    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y 3proxy
}

install_deb_release() {
    local deb_filename="3proxy-${THREEPROXY_VERSION}.${ARCH_TAG}.deb"
    local deb_url="https://github.com/3proxy/3proxy/releases/download/${THREEPROXY_VERSION}/${deb_filename}"
    local base_release_url="https://github.com/3proxy/3proxy/releases/download/${THREEPROXY_VERSION}"
    local deb_path="${WORK_DIR}/${deb_filename}"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        if [[ -n "${EXPECTED_DEB_SHA256}" ]]; then
            printf '[dry-run] curl -fsSL %s -o %s\n' "${deb_url}" "${deb_path}"
            verify_file_sha256 "${deb_path}" "${EXPECTED_DEB_SHA256}"
            printf '[dry-run] dpkg -i %s || apt-get install -f -y\n' "${deb_path}"
        else
            printf '[dry-run] curl -fsSL %s -o %s\n' "${deb_url}" "${deb_path}"
            printf '[dry-run] verify %s via GPG-signed release SHA256SUMS (fpr %s) or fallback to GPG-verified 3proxy.org APT repo (suite lts)\n' \
                "${deb_filename}" "${THREEPROXY_GPG_FINGERPRINT}"
            printf '[dry-run] dpkg -i %s || apt-get install -f -y\n' "${deb_path}"
        fi
        return 0
    fi

    if [[ -n "${EXPECTED_DEB_SHA256}" ]]; then
        log "Downloading pinned .deb: ${deb_url}"
        curl -fsSL "${deb_url}" -o "${deb_path}"
        verify_file_sha256 "${deb_path}" "${EXPECTED_DEB_SHA256}"
        dpkg -i "${deb_path}" || DEBIAN_FRONTEND=noninteractive apt-get install -f -y
        return 0
    fi

    if curl -fsSL "${deb_url}" -o "${deb_path}" 2>/dev/null \
        && try_verify_github_release_gpg_checksum "${deb_path}" "${deb_filename}" "${base_release_url}"; then
        dpkg -i "${deb_path}" || DEBIAN_FRONTEND=noninteractive apt-get install -f -y
        return 0
    fi

    if [[ "${THREEPROXY_VERSION}" == "${THREEPROXY_DEFAULT_VERSION}" ]]; then
        install_via_signed_apt_repo
        return 0
    fi

    die "No pinned SHA-256 or GPG-signed release checksum available for ${deb_filename}; refusing unverified install."
}

install_from_source() {
    local src_filename="${THREEPROXY_VERSION}.tar.gz"
    local src_url="https://github.com/3proxy/3proxy/archive/refs/tags/${THREEPROXY_VERSION}.tar.gz"
    local base_release_url="https://github.com/3proxy/3proxy/releases/download/${THREEPROXY_VERSION}"
    local src_tar="${WORK_DIR}/${src_filename}"
    local src_extract="${WORK_DIR}/src"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] curl -fsSL %s -o %s\n' "${src_url}" "${src_tar}"
        if [[ -n "${THREEPROXY_SRC_SHA256}" ]]; then
            verify_file_sha256 "${src_tar}" "${THREEPROXY_SRC_SHA256}"
        else
            printf '[dry-run] verify %s via THREEPROXY_SRC_SHA256 or GPG-signed SHA256SUMS-src (fpr %s); fail closed if unavailable\n' \
                "${src_filename}" "${THREEPROXY_GPG_FINGERPRINT}"
        fi
        printf '[dry-run] ensure temporary build tools (gcc, make) installed on demand\n'
        printf '[dry-run] tar -xzf %s -C %s && make -C %s/3proxy-%s -f Makefile.Linux\n' \
            "${src_tar}" "${src_extract}" "${src_extract}" "${THREEPROXY_VERSION}"
        printf '[dry-run] install -m 0755 %s/3proxy-%s/bin/3proxy /usr/bin/3proxy\n' \
            "${src_extract}" "${THREEPROXY_VERSION}"
        return 0
    fi

    log "Downloading pinned source tarball: ${src_url}"
    curl -fsSL "${src_url}" -o "${src_tar}"

    if [[ -n "${THREEPROXY_SRC_SHA256}" ]]; then
        verify_file_sha256 "${src_tar}" "${THREEPROXY_SRC_SHA256}"
    elif ! try_verify_github_release_gpg_checksum "${src_tar}" "${src_filename}" "${base_release_url}"; then
        die "Source tarball verification requires THREEPROXY_SRC_SHA256 or a GPG-signed release checksum; refusing unverified build."
    fi

    local missing_pkgs=()
    command -v gcc >/dev/null 2>&1 || missing_pkgs+=(gcc)
    command -v make >/dev/null 2>&1 || missing_pkgs+=(make)
    if [[ "${#missing_pkgs[@]}" -gt 0 ]]; then
        log "Installing temporary build tools: ${missing_pkgs[*]}"
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing_pkgs[@]}"
    fi

    mkdir -p "${src_extract}"
    tar -xzf "${src_tar}" -C "${src_extract}"

    local build_dir="${src_extract}/3proxy-${THREEPROXY_VERSION}"
    [[ -d "${build_dir}" ]] || build_dir="$(find "${src_extract}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    [[ -d "${build_dir}" && -f "${build_dir}/Makefile.Linux" ]] || die "Makefile.Linux not found in extracted 3proxy source."

    make -C "${build_dir}" -f Makefile.Linux
    [[ -f "${build_dir}/bin/3proxy" ]] || die "Compiled binary bin/3proxy not found after make."
    install -m 0755 "${build_dir}/bin/3proxy" /usr/bin/3proxy
}

ensure_binary_path() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] verify /usr/bin/3proxy exists (or symlink from detected 3proxy binary)\n'
        return 0
    fi

    if [[ ! -x /usr/bin/3proxy ]]; then
        local found_bin
        found_bin="$(command -v 3proxy || true)"
        if [[ -n "${found_bin}" && -x "${found_bin}" ]]; then
            ln -sf "${found_bin}" /usr/bin/3proxy
        elif [[ -x /bin/3proxy ]]; then
            ln -sf /bin/3proxy /usr/bin/3proxy
        else
            die "3proxy binary not found at /usr/bin/3proxy after installation."
        fi
    fi
}

setup_directories() {
    run_cmd install -d -m 0750 -o root -g root /var/log/3proxy
    run_cmd install -d -m 0750 -o root -g root /etc/3proxy
}

install_systemd_units() {
    [[ -f "${OVERRIDE_SRC}" ]] || die "Override template not found: ${OVERRIDE_SRC}"

    run_cmd install -d -m 0755 /etc/systemd/system/3proxy.service.d
    run_cmd install -m 0644 "${OVERRIDE_SRC}" /etc/systemd/system/3proxy.service.d/override.conf

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] install base /etc/systemd/system/3proxy.service if missing\n'
        printf '[dry-run] systemctl daemon-reload\n'
        return 0
    fi

    if [[ ! -f /etc/systemd/system/3proxy.service \
        && ! -f /lib/systemd/system/3proxy.service \
        && ! -f /usr/lib/systemd/system/3proxy.service ]]; then
        cat > /etc/systemd/system/3proxy.service <<'EOF'
[Unit]
Description=3proxy tiny proxy server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/3proxy /etc/3proxy/3proxy.cfg
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
        chmod 0644 /etc/systemd/system/3proxy.service
    fi

    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
    fi
}

install_logrotate() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] write /etc/logrotate.d/ipv6proxy-3proxy (daily, rotate 3, compress, delaycompress, missingok, notifempty, maxsize 25M, copytruncate)\n'
        return 0
    fi

    install -d -m 0755 /etc/logrotate.d
    cat > /etc/logrotate.d/ipv6proxy-3proxy <<'EOF'
/var/log/3proxy/3proxy.log {
    daily
    rotate 3
    compress
    delaycompress
    missingok
    notifempty
    maxsize 25M
    copytruncate
}
EOF
    chmod 0644 /etc/logrotate.d/ipv6proxy-3proxy
}

check_only() {
    local ok=0
    local checks=(
        "-x:/usr/bin/3proxy"
        "-f:/etc/systemd/system/3proxy.service.d/override.conf"
        "-f:/etc/logrotate.d/ipv6proxy-3proxy"
        "-d:/var/log/3proxy"
        "-d:/etc/3proxy"
    )
    local item op path
    for item in "${checks[@]}"; do
        op="${item%%:*}"
        path="${item#*:}"
        if test "${op}" "${path}"; then
            log "OK: ${path}"
        else
            warn "MISSING: ${path}"
            ok=1
        fi
    done
    return "${ok}"
}

main() {
    parse_args "$@"

    if [[ "${CHECK_ONLY}" -eq 1 ]]; then
        check_only || exit $?
        exit 0
    fi

    detect_arch
    validate_version_pinning

    if [[ "${DRY_RUN}" -eq 0 && "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "This installer must be run as root (use --dry-run to preview without root)."
    fi

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        WORK_DIR="/tmp/install-3proxy.dry-run"
    else
        WORK_DIR="$(mktemp -d /tmp/install-3proxy.XXXXXX)"
        CREATED_WORK_DIR=1
    fi

    log "Target 3proxy version=${THREEPROXY_VERSION} deb_arch=${DEB_ARCH} release_arch=${ARCH_TAG} force_source=${FORCE_SOURCE}"

    if [[ "${FORCE_SOURCE}" -eq 1 ]]; then
        install_from_source
    else
        install_deb_release
    fi

    ensure_binary_path
    setup_directories
    install_systemd_units
    install_logrotate

    log "3proxy installation and hardening complete."
}

main "$@"
