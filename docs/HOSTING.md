# Hướng dẫn Hosting, Đóng gói Release & Kiểm thử VPS / Hosting, Release Packaging & VPS Verification Guide

[Tiếng Việt](#tieng-viet) | [English](#english)

> [!CAUTION]
> **Bảo mật / Secret Hygiene:** Không bao giờ commit IP VPS thật, SSH private key, mật khẩu, Personal Access Token (PAT), Bearer token hoặc file `.env` lên Git. Luôn truyền thông tin nhạy cảm lúc chạy (runtime).

---

<a id="tieng-viet"></a>
## Tiếng Việt

Tài liệu này hướng dẫn cách đóng gói bản phát hành chuẩn xác cho `ipv6proxy`, lưu trữ trên **GitHub** hoặc **server HTTP/HTTPS tự host (`SCRIPT_BASE_URL`)**, nâng cấp từ dev lên production và chạy kiểm thử đầu-cuối trên VPS Ubuntu 22.04 / 24.04.

### 1. Đóng gói Release Artifacts

Cả `scripts/build-release.sh` (Linux/macOS/Git Bash) và `scripts/build_release.py` (Python 3.10+ đa nền tảng, gồm cả Windows) đều tạo gói release đồng nhất (deterministic):

```bash
# Trên Linux / macOS / Git Bash:
./scripts/build-release.sh --out dist

# Hoặc đa nền tảng bằng Python:
python scripts/build_release.py --out dist
```

Các file tạo ra trong `dist/`:

| File | Mục đích |
| :--- | :--- |
| `dist/ipv6proxy-bundle.tar.gz` | File nén PAX deterministic (`mtime=0`, `uid/gid=0`, `0755` cho `bin/` & `scripts/*.sh`, `0644` cho Python/systemd). |
| `dist/install.sh` | Bản sao `install.sh` đồng bộ với bundle. |
| `dist/manifest.sha256` | Mã SHA-256 của cả `ipv6proxy-bundle.tar.gz` và `install.sh`. |

Lấy mã SHA-256 của `manifest.sha256` để ghim bảo mật (`--expected-manifest-sha256`):

```bash
sha256sum dist/manifest.sha256
```

### 2. Phương án A: Hosting trên GitHub

#### A1. Public GitHub Repository (Mặc định GitHub Releases / Tùy chọn nhánh `dist/`)

Mặc định trong `install.sh`:
```bash
SCRIPT_BASE_URL="${SCRIPT_BASE_URL:-https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download}"
IPV6PROXY_LANG="${IPV6PROXY_LANG:-vi}"
```

Cài đặt từ bản phát hành mới nhất trên GitHub Releases (mặc định Tiếng Việt `--lang vi`, hoặc thêm `--lang en` / `IPV6PROXY_LANG=en`):
```bash
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | \
  sudo bash -s -- --lang vi --base-url https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download
```

Hoặc tùy chọn cài trực tiếp từ thư mục `dist/` trên nhánh `main`:
```bash
curl -fsSL https://raw.githubusercontent.com/Hikaru259/ipv6-proxy-manager/main/dist/install.sh | \
  sudo bash -s -- --lang vi --base-url https://raw.githubusercontent.com/Hikaru259/ipv6-proxy-manager/main/dist
```

#### A2. GitHub Releases (Khuyên dùng cho bản gắn tag cố định)

```bash
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/download/<TAG>/install.sh | \
  sudo SCRIPT_RELEASE_TAG="<TAG>" bash -s -- \
    --base-url https://github.com/Hikaru259/ipv6-proxy-manager/releases/download/<TAG> \
    --expected-manifest-sha256 <64-HEX-SHA256>
```

#### A3. Private GitHub Repository (dùng PAT)

Tạo **fine-grained PAT** chỉ đọc `Contents` và truyền lúc chạy qua `SCRIPT_AUTH_TOKEN` hoặc `--token`:
```bash
curl -fsSL -H "Authorization: Bearer <GITHUB_PAT>" \
  https://raw.githubusercontent.com/Hikaru259/ipv6-proxy-manager/main/dist/install.sh | \
  sudo SCRIPT_AUTH_TOKEN="<GITHUB_PAT>" bash -s -- \
    --base-url https://raw.githubusercontent.com/Hikaru259/ipv6-proxy-manager/main/dist
```

Khi cập nhật sau này:
```bash
export SCRIPT_AUTH_TOKEN="<GITHUB_PAT>"
sudo -E ipv6proxy update --token-env SCRIPT_AUTH_TOKEN
unset SCRIPT_AUTH_TOKEN
```

### 3. Phương án B: Server Tự Host (`SCRIPT_BASE_URL`: Dev -> Production)

#### Giai đoạn 1: Dev Server tạm thời (HTTP)

Phục vụ thư mục `dist/` cục bộ bằng Python:
```bash
python3 -m http.server 8080 --directory dist --bind 127.0.0.1
```

`install.sh` **từ chối `http://`** trừ khi truyền `--allow-insecure-http` (nên luôn kèm `--expected-manifest-sha256`):
```bash
curl -fsSL http://scripts.example.com:8080/install.sh | sudo bash -s -- \
  --base-url http://scripts.example.com:8080 \
  --allow-insecure-http \
  --expected-manifest-sha256 <64-HEX-SHA256>
```

#### Giai đoạn 2: Production Custom HTTPS Server

1. Cấu hình **Nginx** ([nginx-selfhost.conf.example](nginx-selfhost.conf.example)) hoặc **Caddy** ([caddy-selfhost.Caddyfile.example](caddy-selfhost.Caddyfile.example)) phục vụ `/srv/ipv6proxy/dist` qua HTTPS.
2. Tải 3 file trong `dist/` (`install.sh`, `ipv6proxy-bundle.tar.gz`, `manifest.sha256`) lên `/srv/ipv6proxy/dist/`.
3. Tùy chỉnh `SCRIPT_BASE_URL` ở dòng 7 của `install.sh` (rồi build lại `dist/`) hoặc truyền `--base-url https://scripts.example.com` lúc cài:
   ```bash
   curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- \
     --base-url https://scripts.example.com \
     --expected-manifest-sha256 <64-HEX-SHA256>
   ```
4. `install.sh` tự lưu `script_base_url` vào `/etc/ipv6proxy/config.json`. Khi nâng cấp (`--update` hoặc `ipv6proxy update`), nếu Web UI (`ipv6proxy-ui.service`) đang bật, `install.sh` sẽ tự động restart service để phục vụ giao diện mới ngay lập tức.

### 4. Tổng quan tính năng vận hành (CLI & Web UI)

- **3 chế độ xác thực proxy**: `random` (user/pass ngẫu nhiên từng cổng), `shared` (dùng chung user/pass), và `none` (proxy mở không cần mật khẩu).
  > [!WARNING]
  > **Bảo mật chế độ `none`:** Bất kỳ nguồn IP nào truy cập được `IP:Port` đều dùng được proxy không cần xác thực. Chỉ bật `none` khi có firewall/IP allowlist bảo vệ.
- **Định dạng xuất (`ipv6proxy export --format ...`)**: `ip:port:user:pass`, `ipv6`, `ipv6:port:user:pass`, `url`, `json`.
- **Web UI (`--with-ui` hoặc `ipv6proxy ui enable`)**: hỗ trợ nút chuyển **VI / EN**, **Copy All IPv6**, **Create IPv6** (chọn cổng bắt đầu & 3 chế độ xác thực), và **Quick Delete by Port**.

### 5. Kiểm thử Smoke Test trên VPS (`scripts/vps-smoke-test.sh`)

```bash
python3 scripts/build_release.py --out dist
ssh ipv6-test-vps 'mkdir -p /tmp/ipv6proxy-smoke'
scp -r dist scripts/vps-smoke-test.sh ipv6-test-vps:/tmp/ipv6proxy-smoke/
ssh ipv6-test-vps 'sudo bash /tmp/ipv6proxy-smoke/vps-smoke-test.sh --bundle-dir /tmp/ipv6proxy-smoke/dist'
ssh ipv6-test-vps 'sudo rm -rf /tmp/ipv6proxy-smoke'
```

---

<a id="english"></a>
## English

This guide covers building deterministic release artifacts for `ipv6proxy`, hosting them on **GitHub** or a **self-hosted HTTP/HTTPS server (`SCRIPT_BASE_URL`)**, migrating seamlessly from a temporary dev server to production, and running end-to-end verification on a disposable Ubuntu 22.04 / 24.04 VPS.

### 1. Build Release Artifacts

Both `scripts/build-release.sh` (Linux/macOS/Git Bash) and `scripts/build_release.py` (cross-platform Python 3.10+, including Windows) build deterministic release artifacts:

```bash
# On Linux / macOS / Git Bash:
./scripts/build-release.sh --out dist

# Or cross-platform via Python (Windows or Linux):
python scripts/build_release.py --out dist
```

Generated files inside `dist/`:

| Artifact | Purpose |
| :--- | :--- |
| `dist/ipv6proxy-bundle.tar.gz` | Deterministic PAX tar.gz (`mtime=0`, `uid/gid=0`, `0755` on `bin/` & `scripts/*.sh`, `0644` on Python/systemd assets). |
| `dist/install.sh` | Copy of root `install.sh` matching the release bundle. |
| `dist/manifest.sha256` | SHA-256 digests for both `ipv6proxy-bundle.tar.gz` and `install.sh`. |

Before packing, `build_release.py` verifies that all packaged files and `install.sh` use strict LF (`\n`) line endings with zero CRLF (`\r\n`).

Compute the manifest pin hash (optional, for `--expected-manifest-sha256`):

```bash
sha256sum dist/manifest.sha256
```

### 2. Option A: Hosting on GitHub

#### A1. Public GitHub Repository (Default GitHub Releases / Optional Branch `dist/`)

By default, `install.sh` sets:

```bash
SCRIPT_BASE_URL="${SCRIPT_BASE_URL:-https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download}"
IPV6PROXY_LANG="${IPV6PROXY_LANG:-vi}"
```

Install from the latest GitHub Release (with English or Vietnamese output via `--lang <vi|en>` or `IPV6PROXY_LANG`):

```bash
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | \
  sudo bash -s -- --lang en --base-url https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download
```

Or optionally install directly from the branch-hosted `dist/` directory on `main`:

```bash
curl -fsSL https://raw.githubusercontent.com/Hikaru259/ipv6-proxy-manager/main/dist/install.sh | \
  sudo bash -s -- --lang en --base-url https://raw.githubusercontent.com/Hikaru259/ipv6-proxy-manager/main/dist
```

#### A2. GitHub Releases (Recommended for Pinned Tagged Versions)

1. Tag your release and build `dist/`:
   ```bash
   python3 scripts/build_release.py --out dist
   ```
2. Upload the 3 files from `dist/` (`install.sh`, `ipv6proxy-bundle.tar.gz`, `manifest.sha256`) as release assets on GitHub Releases for tag `<TAG>`.
3. Install on an Ubuntu 22.04 / 24.04 VPS:
   ```bash
   curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/download/<TAG>/install.sh | \
     sudo SCRIPT_RELEASE_TAG="<TAG>" IPV6PROXY_LANG=en bash -s -- \
       --base-url https://github.com/Hikaru259/ipv6-proxy-manager/releases/download/<TAG> \
       --expected-manifest-sha256 <64-HEX-SHA256>
   ```

#### A3. Private GitHub Repository (with PAT)

Create a **fine-grained Personal Access Token** with read-only `Contents` access to the repository, and pass it at runtime via `SCRIPT_AUTH_TOKEN` or `--token`:

```bash
curl -fsSL -H "Authorization: Bearer <GITHUB_PAT>" \
  https://raw.githubusercontent.com/Hikaru259/ipv6-proxy-manager/main/dist/install.sh | \
  sudo SCRIPT_AUTH_TOKEN="<GITHUB_PAT>" bash -s -- \
    --lang en \
    --base-url https://raw.githubusercontent.com/Hikaru259/ipv6-proxy-manager/main/dist
```

For future upgrades via `ipv6proxy update`:

```bash
export SCRIPT_AUTH_TOKEN="<GITHUB_PAT>"
sudo -E ipv6proxy --lang en update --token-env SCRIPT_AUTH_TOKEN
unset SCRIPT_AUTH_TOKEN
```

### 3. Option B: Self-Hosted Server (Temporary Dev -> Production)

#### Phase 1: Temporary Dev Server (HTTP)

During local/staging testing, you can serve `dist/` directly over plain HTTP using Python's built-in file server:

```bash
python3 -m http.server 8080 --directory dist --bind 127.0.0.1
```

On a test VPS pointing at a temporary plain-HTTP server, `install.sh` **rejects `http://` unless `--allow-insecure-http` is explicitly passed**. Always combine it with `--expected-manifest-sha256`:

```bash
curl -fsSL http://scripts.example.com:8080/install.sh | sudo bash -s -- \
  --lang en \
  --base-url http://scripts.example.com:8080 \
  --allow-insecure-http \
  --expected-manifest-sha256 <64-HEX-SHA256>
```

#### Phase 2: Production Custom HTTPS Server

1. Configure **Nginx** ([nginx-selfhost.conf.example](nginx-selfhost.conf.example)) or **Caddy** ([caddy-selfhost.Caddyfile.example](caddy-selfhost.Caddyfile.example)) on `scripts.example.com` to serve `/srv/ipv6proxy/dist` over HTTPS.
2. Upload the contents of `dist/` (`install.sh`, `ipv6proxy-bundle.tar.gz`, `manifest.sha256`) to `/srv/ipv6proxy/dist/`.
3. Choose one of two ways to point installers to the production server:
   - **1-line `install.sh` customization (cleanest for 1-line `curl | bash`):**
     Edit line 7 of `install.sh`:
     ```bash
     SCRIPT_BASE_URL="${SCRIPT_BASE_URL:-https://scripts.example.com}"
     ```
     Then rebuild `dist/` (`python3 scripts/build_release.py --out dist`) so `dist/install.sh` and `dist/manifest.sha256` match!
   - **Runtime flag override (no repo edit required):**
     Pass `--base-url https://scripts.example.com` (or `SCRIPT_BASE_URL="https://scripts.example.com"`).
4. Pin `EXPECTED_MANIFEST_SHA256` in `install.sh` or pass `--expected-manifest-sha256 <64-HEX-SHA256>` on the command line:
   ```bash
   curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- \
     --lang en \
     --base-url https://scripts.example.com \
     --expected-manifest-sha256 <64-HEX-SHA256>
   ```
5. `install.sh` records `script_base_url` into `/etc/ipv6proxy/config.json`. During `--update`, if `ipv6proxy-ui.service` is already active, `install.sh` automatically restarts it to serve the updated Web UI. Subsequent CLI updates only require:
   ```bash
   sudo ipv6proxy --lang en update --expected-manifest-sha256 <NEW_64_HEX_SHA256>
   ```

### 4. Operational Features Summary (CLI & Web UI)

- **3 Proxy Auth Modes**: `random` (unique credentials per proxy), `shared` (single user/pass pair), and `none` (unauthenticated open proxy).
  > [!WARNING]
  > **Security Note for `none`:** Anyone able to connect to `IP:Port` can use an unauthenticated proxy. Restrict client IPs via firewall/allowlist when using `--auth-mode none`.
- **Export Formats (`ipv6proxy export --format ...`)**: `ip:port:user:pass`, `ipv6`, `ipv6:port:user:pass`, `url`, `json`.
- **Optional Web UI (`--with-ui` or `ipv6proxy ui enable`)**: includes a live **VI / EN toggle**, **Copy All IPv6**, **Create IPv6** (start port + all 3 auth modes), and **Quick Delete by Port**.

### 5. Safe Live VPS Smoke Testing (`scripts/vps-smoke-test.sh`)

Run `scripts/vps-smoke-test.sh` only against a **disposable / staging Ubuntu 22.04 or 24.04 VPS** using runtime SSH aliases or keys:

1. Build the release bundle locally:
   ```bash
   python3 scripts/build_release.py --out dist
   ```
2. Copy `dist/` and `scripts/vps-smoke-test.sh` to the test VPS at runtime (example using an SSH config alias `ipv6-test-vps` defined in your private `~/.ssh/config`):
   ```bash
   ssh ipv6-test-vps 'mkdir -p /tmp/ipv6proxy-smoke'
   scp -r dist scripts/vps-smoke-test.sh ipv6-test-vps:/tmp/ipv6proxy-smoke/
   ```
3. Run the smoke test on the VPS:
   ```bash
   ssh ipv6-test-vps 'sudo bash /tmp/ipv6proxy-smoke/vps-smoke-test.sh --bundle-dir /tmp/ipv6proxy-smoke/dist'
   ```
   Optional flags supported by `scripts/vps-smoke-test.sh`:
   - `--base-url <url>`: Test downloading from a release server instead of `--bundle-dir`.
   - `--subnet <cidr>` / `--gateway <ip>`: Override auto-detected IPv6 subnet/gateway when the VPS requires explicit settings.
   - `--keep-installed`: Skip final `uninstall --yes` if you want to inspect the test VPS afterward.
4. Clean up temporary staging files on the test VPS:
   ```bash
   ssh ipv6-test-vps 'sudo rm -rf /tmp/ipv6proxy-smoke'
   ```

Record the exact `/etc/os-release` (`Ubuntu 22.04` or `Ubuntu 24.04`) and kernel version (`uname -r`) observed during the run. Do not extrapolate a pass on one Ubuntu LTS version to the other without running it there too.
