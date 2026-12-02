# IPv6 Proxy Manager (`ipv6proxy`)

[Tiếng Việt](#tieng-viet) | [English](#english)

---

<a id="tieng-viet"></a>
## Tiếng Việt

Công cụ quản lý **IPv6 HTTP / SOCKS5 Proxy** hiệu năng cao cho Ubuntu VPS, sử dụng **3proxy** ở tầng data-plane và **Bash + Python 3 stdlib** ở tầng control-plane (không cài Docker, Node.js, database hay `pip` lên VPS).

- **Song ngữ Tiếng Việt (mặc định) / English**: Hỗ trợ chuyển đổi ngôn ngữ tức thì trong menu tương tác (`ipv6proxy`), cờ `--lang {vi,en}`, biến môi trường `IPV6PROXY_LANG`, `install.sh` và Web UI.
- **3 chế độ xác thực proxy**: `shared` (dùng chung 1 tài khoản), `random` (ngẫu nhiên từng proxy) và `none` (không xác thực — mở theo IP:Port).
- **Đa dạng định dạng xuất**: `ip:port:user:pass`, `ipv6` (chỉ danh sách IPv6), `ipv6:port:user:pass`, `url`, `json`.
- **Web UI tùy chọn** (mặc định **TẮT = 0 MB RAM**): Nút chuyển ngôn ngữ **VI / EN**, **Copy All IPv6**, **Create IPv6** (chọn cổng bắt đầu & 3 chế độ xác thực), **Quick Delete by Port**, bảo vệ bằng PBKDF2-HMAC-SHA256, session cookie `HttpOnly; SameSite=Strict`, CSRF token, rate limit và HTTPS TLS >= 1.2.
- **Kiểm tra sống/chết & Exit IPv6 thực tế (`ipv6proxy check`)** qua HTTP CONNECT và SOCKS5 (RFC 1928/1929), đối chiếu đúng địa chỉ IPv6 egress đã gán.
- **Fail-closed IPv6 egress**: Chặn IPv4 fallback mặc định để không rò rỉ IPv4 chính của VPS.
- **Cài đặt 1 dòng có kiểm tra SHA-256**: Hỗ trợ cả GitHub Repo lẫn self-hosted server (`SCRIPT_BASE_URL`).

### 1. Yêu cầu hệ thống

| Thành phần | Yêu cầu |
| :--- | :--- |
| **Hệ điều hành** | **Ubuntu 22.04 LTS** (Python 3.10+) hoặc **Ubuntu 24.04 LTS** (Python 3.12+). `install.sh` từ chối CentOS/RHEL và các distro khác. |
| **Cấu hình tối thiểu** | **1 vCPU / 2 GB RAM / 40 GB Disk** (`install.sh` cảnh báo nếu RAM < `1800 MB` hoặc disk trống < `5120 MB`). |
| **Ảo hóa & Mạng** | **KVM VPS** (hoặc bare-metal) được cấp IPv6 subnet dạng **routed** hoặc **on-link** (`/48`, `/56`, `/64`, `/80`, `/112`, hỗ trợ tới `/126`; từ chối `/127` và `/128`). |
| **Kiến trúc CPU** | `amd64` (`x86_64`) hoặc `arm64` (`aarch64`). |
| **Quyền thực thi** | `root` (hoặc `sudo`). |

> [!NOTE]
> Mặc định `3proxy` giới hạn mềm `proxy_soft_limit = 1000` và giới hạn cứng `proxy_hard_limit = 2000`. Trên `arm64`, `stacksize` tối thiểu được tự động nâng lên `131072` bytes.

### 2. Cài đặt nhanh 1 dòng (`install.sh`)

#### 2.1. Cài từ GitHub Repo (mặc định Tiếng Việt `--lang vi`)

```bash
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | sudo bash
```

Cài đặt với giao diện tiếng Anh (`--lang en` hoặc `IPV6PROXY_LANG=en`):

```bash
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | sudo bash -s -- --lang en
# Hoặc qua biến môi trường:
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | sudo IPV6PROXY_LANG=en bash
```

#### 2.2. Cài từ Self-Hosted Server (`SCRIPT_BASE_URL` / `--base-url`)

Lưu ý: `https://scripts.example.com` bên dưới chỉ là tên miền ví dụ — hãy thay bằng tên miền server tự host của bạn.

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- --base-url https://scripts.example.com
```

Hoặc truyền qua biến môi trường `SCRIPT_BASE_URL`:

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo SCRIPT_BASE_URL="https://scripts.example.com" bash
```

#### 2.3. Cài kèm Web UI (`--with-ui`) và ghim SHA-256 (`--expected-manifest-sha256`)

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- \
  --base-url https://scripts.example.com \
  --expected-manifest-sha256 <64-HEX-SHA256> \
  --with-ui
```

#### 2.4. Cài từ Private Repo / Server có Bearer Token (`--token` / `SCRIPT_AUTH_TOKEN`)

```bash
curl -fsSL -H "Authorization: Bearer <TOKEN>" https://scripts.example.com/install.sh | \
  sudo SCRIPT_AUTH_TOKEN="<TOKEN>" bash -s -- --base-url https://scripts.example.com
```

> [!TIP]
> `install.sh` truyền header `Authorization: Bearer ...` cho `curl` qua stdin (`curl -K -`), nên token không bị lộ trong danh sách tiến trình (`ps`).

#### 2.5. Chế độ HTTP tạm thời cho môi trường dev (`--allow-insecure-http`)

> [!WARNING]
> **CẢNH BÁO BẢO MẬT:** `install.sh` và `ipv6proxy update` **từ chối `http://` theo mặc định**. Chỉ dùng `--allow-insecure-http` khi thử nghiệm trên server dev/LAN tạm thời, và luôn kết hợp `--expected-manifest-sha256`.

```bash
curl -fsSL http://scripts.example.com/install.sh | sudo bash -s -- \
  --base-url http://scripts.example.com \
  --allow-insecure-http \
  --expected-manifest-sha256 <64-HEX-SHA256>
```

#### 2.6. Cập nhật, cài offline và gỡ cài đặt

- **Cập nhật (`--update`)** — giữ nguyên `/etc/ipv6proxy/{config,state,ui_auth}.json` và tự động restart `ipv6proxy-ui.service` nếu Web UI đang chạy:
  ```bash
  # Cách 1: Cập nhật nhanh từ CLI (dùng URL đã lưu)
  sudo ipv6proxy update

  # Cách 2: Chạy trực tiếp từ GitHub Releases
  curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | sudo bash -s -- --update
  ```
- **Cài từ thư mục bundle cục bộ (`--local-bundle`)**:
  ```bash
  sudo bash install.sh --local-bundle ./dist
  ```
- **Gỡ cài đặt (`--uninstall`)**:
  ```bash
  sudo bash install.sh --uninstall
  ```

#### 2.7. Bảng tham số & biến môi trường của `install.sh`

| Cờ / Biến môi trường | Mô tả |
| :--- | :--- |
| `--lang <vi\|en>` / `IPV6PROXY_LANG` | Ngôn ngữ installer và CLI (mặc định: `vi`). |
| `--base-url <url>` / `SCRIPT_BASE_URL` | URL gốc chứa `manifest.sha256` và `ipv6proxy-bundle.tar.gz`. |
| `SCRIPT_RELEASE_TAG` | Nhãn release dùng để ghi log khi tải (mặc định: `latest`). |
| `--token <bearer>` / `SCRIPT_AUTH_TOKEN` | Bearer token khi tải artifact từ server hoặc repo riêng tư. |
| `--expected-manifest-sha256 <hex>` / `EXPECTED_MANIFEST_SHA256` | Chuỗi 64 ký tự hex SHA-256 để ghim toàn vẹn `manifest.sha256`. |
| `--allow-insecure-http` | Cho phép tải qua `http://` không mã hóa (chỉ dùng cho dev/test). |
| `--with-ui` | Kích hoạt Web UI tùy chọn (`ipv6proxy ui enable`) ngay sau khi cài xong. |
| `--local-bundle <dir>` | Cài trực tiếp từ thư mục cục bộ. |
| `--update` | Cập nhật mã nguồn/systemd/3proxy mà giữ nguyên cấu hình, tự restart UI nếu đang chạy. |
| `--uninstall` | Gỡ cài đặt qua `/usr/local/bin/ipv6proxy uninstall --yes`. |
| `--version` / `-h, --help` | In phiên bản hoặc trợ giúp theo ngôn ngữ đã chọn. |

### 3. Quy trình sử dụng nhanh sau khi cài

1. Kiểm tra trạng thái và cấu hình mạng tự động:
   ```bash
   sudo ipv6proxy status
   sudo ipv6proxy net-setup --auto
   ```
2. Tạo hàng loạt proxy (chọn một trong 3 chế độ xác thực `shared`, `random`, hoặc `none`):
   ```bash
   # Dùng chung tài khoản (khuyên dùng --pass-env để tránh lộ mật khẩu trong shell history):
   export PROXY_PASS="MyStrongProxyPass123"
   sudo -E ipv6proxy create --count 50 --start-port 10000 --protocol http --auth-mode shared --user proxyuser --pass-env PROXY_PASS
   unset PROXY_PASS

   # Tài khoản ngẫu nhiên riêng cho từng proxy:
   sudo ipv6proxy create --count 20 --start-port 10100 --protocol both --auth-mode random

   # Không xác thực (CHỈ dùng khi firewall / IP nguồn đã được kiểm soát chặt):
   sudo ipv6proxy create --count 10 --start-port 10200 --protocol http --auth-mode none
   ```
3. Kiểm tra live IPv6 egress của toàn bộ proxy:
   ```bash
   sudo ipv6proxy check --workers 25 --timeout 8.0
   ```
4. Xuất danh sách proxy sẵn sàng cho client:
   ```bash
   sudo ipv6proxy export --format ip:port:user:pass --output /root/proxies.txt
   sudo ipv6proxy export --format ipv6 --output /root/ipv6-only.txt
   sudo ipv6proxy export --format ipv6:port:user:pass --output /root/ipv6-auth.txt
   ```

> [!WARNING]
> **Lưu ý bảo mật chế độ `--auth-mode none`:** Proxy không xác thực cho phép **bất kỳ ai** kết nối tới `IP:Port` sử dụng băng thông và IPv6 của VPS mà không cần username/password. Chỉ sử dụng trên mạng nội bộ, kết hợp IP allowlist/firewall chặt chẽ, hoặc chuyển lại sang `--auth-mode shared` / `--auth-mode random` khi không còn nhu cầu.

### 4. Tham chiếu Menu tương tác & CLI (`ipv6proxy`)

#### 4.1. Menu tương tác (mặc định Tiếng Việt, hỗ trợ đổi ngôn ngữ trực tiếp)

Chạy `sudo ipv6proxy` (hoặc `sudo ipv6proxy menu` / `sudo ipv6proxy --lang en`):

```text
 1. Kiểm tra & Bật IPv6 / Trạng thái hệ thống
 2. Quản lý Web UI (khuyên dùng: bật Web UI để khai báo IPv6 & tạo Proxy dễ dàng)
 3. Cấu hình IPv6 chính / Netmask / Gateway (dòng lệnh)
 4. Tạo hàng loạt IPv6 Proxy
 5. Xem & Xuất danh sách Proxy
 6. Đổi User/Pass hoặc chế độ xác thực Proxy
 7. Xoay (Rotate) IPv6 mới
 8. Kiểm tra sống/chết & Exit IPv6
 9. Xóa Proxy
10. Cập nhật công cụ
11. Gỡ cài đặt hoàn toàn
12. Chuyển ngôn ngữ -> English (EN)
 0. Thoát
```

#### 4.2. Cờ chung & Lệnh con (Subcommands)

Cờ gốc: `ipv6proxy --version`, `ipv6proxy --lang {vi,en}`, `ipv6proxy -h` / `--help`. Biến môi trường mặc định: `IPV6PROXY_LANG=vi|en` (mặc định `vi`).

- `ipv6proxy menu [--lang {vi,en}]`: Mở menu tương tác.
- `ipv6proxy status [--json]`: Hiển thị trạng thái hệ thống, RAM/disk, subnet, proxy, Web UI và các service (`3proxy`, `ndppd`, `ipv6proxy-net`, `ipv6proxy-ui`).
- `ipv6proxy net-setup [--subnet CIDR] [--gateway IP] [--iface IFACE] [--mode {interface-addr,local-route,local-route-ndppd}] [--public-ipv4 IP] [--bind-ipv4 IP] [--primary-ipv6 IP] [--auto] [--json]`: Phát hiện hoặc cấu hình mạng IPv6.
- `ipv6proxy net-apply` / `ipv6proxy net-clear`: Áp dụng hoặc gỡ sysctl + routing do công cụ quản lý.
- `ipv6proxy create --count N [--start-port 10000] [--protocol {http,socks5,both}] [--auth-mode {shared,random,none}] [--user U] [--pass P | --pass-env VAR] [--replace] [--force-ssh-port PORT] [--json]`: Tạo hàng loạt proxy.
- `ipv6proxy list [--protocol {http,socks5}] [--json]`: Liệt kê proxy đang cấu hình.
- `ipv6proxy export [--output FILE] [--protocol {http,socks5}] [--format {ip:port:user:pass,ipv6,ipv6:port:user:pass,url,json}]`:
  - `ip:port:user:pass`: `<host>:<port>:<user>:<pass>` (hoặc `<host>:<port>` nếu proxy ở chế độ `none`).
  - `ipv6`: Mỗi dòng một địa chỉ IPv6 egress đã cấp phát.
  - `ipv6:port:user:pass`: `[<ipv6>]:<port>:<user>:<pass>` (hoặc `[<ipv6>]:<port>` nếu chế độ `none`).
  - `url`: `<proto>://<user>:<pass>@<host>:<port>` (hoặc `<proto>://<host>:<port>` nếu chế độ `none`).
  - `json`: Mảng JSON đầy đủ thông tin (schema `--json` giữ nguyên key tiếng Anh ổn định).
- `ipv6proxy rotate (--all | --ports P1,P2,...) [--json]`: Xoay IPv6 mới.
- `ipv6proxy passwd [--auth-mode {shared,random,none}] [--no-auth] [--random] [--user U] [--pass P | --pass-env VAR] [--ports P1,P2,...] [--json]`: Đổi user/pass hoặc chuyển chế độ xác thực (ví dụ `--no-auth` hoặc `--auth-mode none` để tắt xác thực trên các cổng đã chọn).
- `ipv6proxy check [--ports P1,P2,...] [--workers 25] [--timeout 8.0] [--allow-partial] [--json]`: Kiểm tra sống/chết & exit IPv6 thực tế.
- `ipv6proxy delete (--all | --ports P1,P2,...) [--force-ssh-port PORT] [--json]`: Xóa proxy, tái tạo `3proxy.cfg` và đồng bộ UFW.
- `ipv6proxy ui {enable,disable,passwd,status,serve}`: Quản lý Web UI tùy chọn.
- `ipv6proxy update [--base-url URL] [--token-env VAR] [--allow-insecure-http] [--expected-manifest-sha256 HEX]`: Cập nhật qua SHA-256.
- `ipv6proxy uninstall [--yes] [--keep-config] [--json]`: Gỡ cài đặt hoàn toàn.

### 5. Hướng dẫn Web UI tùy chọn

Mặc định Web UI **tắt hoàn toàn (`ui_enabled = false`)** để tiết kiệm RAM (`0 MB`) và thu hẹp bề mặt tấn công.

- **Tính năng trên Web UI**:
  - **Chuyển ngôn ngữ VI / EN**: Nút chuyển đổi ngôn ngữ trực tiếp trên thanh header (lưu tùy chọn tại trình duyệt).
  - **Copy All IPv6**: Sao chép nhanh toàn bộ danh sách IPv6 (hoặc danh sách đang lọc) chỉ với 1 lần nhấn.
  - **Create IPv6**: Tạo hàng loạt proxy ngay trên giao diện web với tùy chọn cổng bắt đầu (`start_port`), giao thức (`http` / `socks5` / `both`) và đủ **3 chế độ xác thực** (`random`, `shared`, `none`).
  - **Quick Delete by Port**: Xóa nhanh một hoặc nhiều cổng proxy (ví dụ `10000,10001`) trực tiếp từ danh sách hoặc ô nhập nhanh.

#### Cách 1: Khuyên dùng — Bind `127.0.0.1` + SSH Tunnel

```bash
export UI_PASS="MatKhauAdminRatManh123"
sudo -E ipv6proxy ui enable --bind 127.0.0.1 --port 8443 --user admin --pass-env UI_PASS
unset UI_PASS

# Trên máy cá nhân:
ssh -N -L 8443:127.0.0.1:8443 root@<VPS_IP>
```
Truy cập `https://127.0.0.1:8443`.

#### Cách 2: Mở Public HTTPS (`0.0.0.0`)

```bash
export UI_PASS="MatKhauAdminRatManh123"
sudo -E ipv6proxy ui enable --bind 0.0.0.0 --port 8443 --user admin --pass-env UI_PASS
unset UI_PASS
```
Tự động cấp chứng chỉ TLS self-signed RSA-2048 (`/etc/ipv6proxy/ui.crt`, `/etc/ipv6proxy/ui.key` quyền `0600`) và mở cổng `8443/tcp` trên UFW (`ipv6proxy-ui`). Tắt bằng `sudo ipv6proxy ui disable`.

### 6. Chế độ định tuyến IPv6, Firewall & Khắc phục sự cố

| Chế độ (`--mode`) | Cơ chế | Khi nào sử dụng |
| :--- | :--- | :--- |
| **`local-route-ndppd`** *(mặc định)* | `ip -6 route replace local <subnet> dev lo` + `ip_nonlocal_bind=1` + `proxy_ndp=1` + `ndppd`. | Subnet IPv6 **on-link** (phổ biến nhất trên KVM VPS). |
| **`local-route`** | `ip -6 route replace local <subnet> dev lo` + `ip_nonlocal_bind=1`, tắt `ndppd`. | Subnet IPv6 đã **routed** thẳng về IPv6 chính của VPS. |
| **`interface-addr`** | Gán từng IP `/128` lên card mạng qua `ip -6 -batch -`. | Dự phòng nếu kernel/container từ chối `local` route hoặc `throw` route. |

- **Các tệp tin chính trên VPS**: `/opt/ipv6proxy`, `/usr/local/bin/ipv6proxy`, `/etc/ipv6proxy/{config.json,state.json,ui_auth.json,ui.crt,ui.key}`, `/etc/3proxy/3proxy.cfg`, `/etc/ndppd.conf`, `/etc/sysctl.d/99-ipv6proxy.conf`, `/etc/systemd/system/ipv6proxy-{net,ui}.service`.
- **Xem thêm hướng dẫn build release & self-hosting**: [docs/HOSTING.md](docs/HOSTING.md).

---

<a id="english"></a>
## English

High-performance **IPv6 HTTP / SOCKS5 Proxy Manager** for Ubuntu 22.04 / 24.04 VPS, powered by **3proxy** on the data plane and **Bash + Python 3 stdlib** on the control plane (no Docker, Node.js, external database, or `pip` packages on the VPS).

- **Bilingual Vietnamese (default) / English**: Live language switching inside the interactive menu (`ipv6proxy`), `--lang {vi,en}` CLI flag, `IPV6PROXY_LANG` environment variable, `install.sh`, and Web UI.
- **3 proxy authentication modes**: `shared` (single credential pair), `random` (unique per proxy), and `none` (unauthenticated open proxy).
- **Flexible export formats**: `ip:port:user:pass`, `ipv6` (IPv6 list only), `ipv6:port:user:pass`, `url`, and `json`.
- **Optional Web UI** (**OFF by default = 0 MB RAM**): **VI / EN toggle**, **Copy All IPv6**, **Create IPv6** (custom start port & all 3 auth modes), and **Quick Delete by Port**, secured with PBKDF2-HMAC-SHA256, `HttpOnly; SameSite=Strict` cookies, CSRF protection, login rate limiting, and TLS >= 1.2.
- **Live IPv6 exit verification (`ipv6proxy check`)**: Verifies HTTP CONNECT and SOCKS5 egress against each proxy's assigned IPv6.
- **Fail-closed IPv6 egress**: Blocks IPv4 fallback by default (`-6` + explicit IPv4 deny rules) so the VPS primary IPv4 never leaks.
- **1-line SHA-256 verified installer**: Supports GitHub and self-hosted release servers via `SCRIPT_BASE_URL`.

### 1. System Requirements

| Component | Requirement |
| :--- | :--- |
| **Operating System** | **Ubuntu 22.04 LTS** (Python 3.10+) or **Ubuntu 24.04 LTS** (Python 3.12+). `install.sh` rejects non-Ubuntu distributions. |
| **Minimum Sizing** | **1 vCPU / 2 GB RAM / 40 GB Disk** (`install.sh` warns when RAM < `1800 MB` or free disk < `5120 MB`). |
| **Virtualization & Network** | **KVM VPS** (or bare-metal) with a **routed** or **on-link** IPv6 subnet (`/48` through `/126`; `/127` and `/128` are rejected). |
| **Architecture** | `amd64` (`x86_64`) or `arm64` (`aarch64`). |
| **Privileges** | `root` (or `sudo`). |

### 2. One-Line Installation (`install.sh`)

#### 2.1. Install from GitHub (default language `vi`) or switch to English (`--lang en`)

```bash
# Default Vietnamese:
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | sudo bash

# English:
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | sudo bash -s -- --lang en
# Or via environment variable:
curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | sudo IPV6PROXY_LANG=en bash
```

#### 2.2. Install from a Self-Hosted Server (`SCRIPT_BASE_URL` / `--base-url`)

Note: `https://scripts.example.com` below is an example placeholder — replace it with your own self-hosted server domain.

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- --lang en --base-url https://scripts.example.com
# Or:
curl -fsSL https://scripts.example.com/install.sh | sudo IPV6PROXY_LANG=en SCRIPT_BASE_URL="https://scripts.example.com" bash
```

#### 2.3. Enable Web UI (`--with-ui`) and Pin SHA-256 (`--expected-manifest-sha256`)

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- \
  --lang en \
  --base-url https://scripts.example.com \
  --expected-manifest-sha256 <64-HEX-SHA256> \
  --with-ui
```

#### 2.4. Private Repo / Bearer Token (`--token` / `SCRIPT_AUTH_TOKEN`)

```bash
curl -fsSL -H "Authorization: Bearer <TOKEN>" https://scripts.example.com/install.sh | \
  sudo SCRIPT_AUTH_TOKEN="<TOKEN>" bash -s -- --lang en --base-url https://scripts.example.com
```

#### 2.5. Temporary Dev HTTP Mode (`--allow-insecure-http`)

> [!WARNING]
> **SECURITY WARNING:** `install.sh` and `ipv6proxy update` **reject plain `http://` by default**. Use `--allow-insecure-http` only for temporary dev/staging servers, and always pair it with `--expected-manifest-sha256`.

```bash
curl -fsSL http://scripts.example.com/install.sh | sudo bash -s -- \
  --lang en \
  --base-url http://scripts.example.com \
  --allow-insecure-http \
  --expected-manifest-sha256 <64-HEX-SHA256>
```

#### 2.6. Update, Offline Install, and Uninstall

- **Update (`--update`)** — preserves `/etc/ipv6proxy/{config,state,ui_auth}.json` and automatically restarts `ipv6proxy-ui.service` if active:
  ```bash
  # Option 1: Update directly via CLI (uses saved base URL)
  sudo ipv6proxy update

  # Option 2: Run directly from GitHub Releases
  curl -fsSL https://github.com/Hikaru259/ipv6-proxy-manager/releases/latest/download/install.sh | sudo bash -s -- --lang en --update
  ```
- **Local bundle install (`--local-bundle`)**:
  ```bash
  sudo bash install.sh --lang en --local-bundle ./dist
  ```
- **Uninstall (`--uninstall`)**:
  ```bash
  sudo bash install.sh --lang en --uninstall
  ```

### 3. Quick Start Workflow

```bash
sudo ipv6proxy --lang en status
sudo ipv6proxy --lang en net-setup --auto

# 1) Shared credentials:
export PROXY_PASS="MyStrongProxyPass123"
sudo -E ipv6proxy --lang en create --count 50 --start-port 10000 --protocol http --auth-mode shared --user proxyuser --pass-env PROXY_PASS
unset PROXY_PASS

# 2) Random credentials per proxy:
sudo ipv6proxy --lang en create --count 20 --start-port 10100 --protocol both --auth-mode random

# 3) No authentication (OPEN proxy — restrict access via firewall/IP allowlist):
sudo ipv6proxy --lang en create --count 10 --start-port 10200 --protocol http --auth-mode none

# Check & export:
sudo ipv6proxy --lang en check --workers 25 --timeout 8.0
sudo ipv6proxy --lang en export --format ip:port:user:pass --output /root/proxies.txt
sudo ipv6proxy --lang en export --format ipv6 --output /root/ipv6-only.txt
sudo ipv6proxy --lang en export --format ipv6:port:user:pass --output /root/ipv6-auth.txt
```

> [!WARNING]
> **Security Note on `--auth-mode none`:** Unauthenticated proxies allow **anyone** who can reach the VPS `IP:Port` to route traffic through your IPv6 addresses without credentials. Only enable `none` when client source IPs are restricted by an external firewall or isolated network, or switch back with `ipv6proxy passwd --auth-mode shared` / `--random`.

### 4. Interactive Menu & CLI Reference

Run `sudo ipv6proxy --lang en` (or `sudo ipv6proxy menu --lang en`):
- Options `1..11` cover system status, Web UI management, IPv6 network setup, batch proxy creation (`shared`/`random`/`none`), viewing/exporting, changing credentials/auth mode, IPv6 rotation, liveness checks, deleting proxies, updating, and uninstalling.
- Option **`12`** switches the interactive menu language live between **Tiếng Việt (VI)** and **English (EN)**.
- Global flags: `--lang {vi,en}` (defaults to `IPV6PROXY_LANG` or `vi`), `--version`, `-h/--help`.
- JSON outputs (`--json`) keep stable English schema keys for automation regardless of `--lang`.
- Key subcommands:
  - `create --count N [--start-port 10000] [--protocol {http,socks5,both}] [--auth-mode {shared,random,none}] [--user U] [--pass P | --pass-env VAR] [--replace]`
  - `passwd [--auth-mode {shared,random,none}] [--no-auth] [--random] [--user U] [--pass P | --pass-env VAR] [--ports P1,P2,...]`
  - `export [--output FILE] [--protocol {http,socks5}] [--format {ip:port:user:pass,ipv6,ipv6:port:user:pass,url,json}]`
  - `rotate`, `check`, `delete`, `list`, `status`, `net-setup`, `net-apply`, `net-clear`, `ui {enable,disable,passwd,status,serve}`, `update`, `uninstall`

### 5. Optional Web UI

Disabled by default (`ui_enabled = false`, 0 MB RAM). Features include:
- **VI / EN Toggle** in the UI header.
- **Copy All IPv6** one-click copy button.
- **Create IPv6** with custom start port, protocol, and all **3 auth modes** (`random`, `shared`, `none`).
- **Quick Delete by Port** directly from the proxy table or port input.

Enable locally (recommended, access via `ssh -N -L 8443:127.0.0.1:8443 root@<VPS_IP>`):
```bash
export UI_PASS="StrongAdminPass123"
sudo -E ipv6proxy --lang en ui enable --bind 127.0.0.1 --port 8443 --user admin --pass-env UI_PASS
unset UI_PASS
```

### 6. IPv6 Routing Modes & Hosting Guide

- **`local-route-ndppd`** *(default)*: `ip -6 route replace local <subnet> dev lo` + `ip_nonlocal_bind=1` + `proxy_ndp=1` + `ndppd`.
- **`local-route`**: Same local route without `ndppd` (for routed IPv6 subnets).
- **`interface-addr`**: Assigns `/128` addresses directly onto `<iface>` via `ip -6 -batch -`.
- For release packaging, `SCRIPT_BASE_URL` customization, GitHub/self-hosting setup, and live VPS smoke testing, see [docs/HOSTING.md](docs/HOSTING.md).
