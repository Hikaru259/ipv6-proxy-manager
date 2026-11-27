# IPv6 Proxy Manager (`ipv6proxy`)

Công cụ quản lý **IPv6 HTTP / SOCKS5 Proxy** hiệu năng cao cho Ubuntu VPS, sử dụng **3proxy** ở tầng data-plane và **Bash + Python 3 stdlib** ở tầng control-plane (không cài Docker, Node.js, database hay `pip` lên VPS).

- **Menu tương tác tiếng Việt (`ipv6proxy`)** + **CLI tự động hóa đầy đủ (`--json`, exit code chuẩn)**.
- **Web UI tùy chọn** (mặc định **TẮT = 0 MB RAM**), bảo vệ bằng PBKDF2-HMAC-SHA256, session cookie `HttpOnly; SameSite=Strict`, CSRF token, login rate limit và HTTPS TLS >= 1.2.
- **Kiểm tra sống/chết & Exit IPv6 thực tế (`ipv6proxy check`)** qua HTTP CONNECT và SOCKS5 (RFC 1928/1929), đối chiếu đúng địa chỉ IPv6 egress đã gán.
- **Fail-closed IPv6 egress**: chặn IPv4 fallback mặc định để không rò rỉ IPv4 chính của VPS.
- **Cài đặt 1 dòng có kiểm tra SHA-256**: hỗ trợ cả GitHub Repo lẫn self-hosted server (`SCRIPT_BASE_URL`).

---

## 1. Yêu cầu hệ thống

| Thành phần | Yêu cầu |
| :--- | :--- |
| **Hệ điều hành** | **Ubuntu 22.04 LTS** (Python 3.10+) hoặc **Ubuntu 24.04 LTS** (Python 3.12+). `install.sh` từ chối CentOS/RHEL và các distro khác. |
| **Cấu hình tối thiểu** | **1 vCPU / 2 GB RAM / 40 GB Disk** (`install.sh` cảnh báo nếu RAM < `1800 MB` hoặc disk trống < `5120 MB`). |
| **Ảo hóa & Mạng** | **KVM VPS** (hoặc bare-metal) được cấp IPv6 subnet dạng **routed** hoặc **on-link** (`/48`, `/56`, `/64`, `/80`, `/112`, hỗ trợ tới `/126`; từ chối `/127` và `/128`). OpenVZ/LXC bị hạn chế `sysctl` (`ip_nonlocal_bind` / `proxy_ndp`) có thể không dùng được chế độ `local-route-ndppd`. |
| **Kiến trúc CPU** | `amd64` (`x86_64`) hoặc `arm64` (`aarch64`). |
| **Quyền thực thi** | `root` (hoặc `sudo`). |

> [!NOTE]
> Mặc định `3proxy` giới hạn mềm `proxy_soft_limit = 1000` và giới hạn cứng `proxy_hard_limit = 2000` (tối ưu cho VPS 2 GB RAM, 100–500 proxy chạy nhẹ). Trên `arm64`, `stacksize` tối thiểu được tự động nâng lên `131072` bytes.

---

## 2. Cài đặt nhanh 1 dòng

### 2.1. Cài từ GitHub Repo (hoặc URL mặc định trong `install.sh`)

```bash
curl -fsSL https://raw.githubusercontent.com/<OWNER>/<REPO>/main/dist/install.sh | sudo bash
```

### 2.2. Cài từ Self-Hosted Server (`SCRIPT_BASE_URL` / `--base-url`)

Truyền qua cờ `--base-url`:

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- --base-url https://scripts.example.com
```

Hoặc truyền qua biến môi trường `SCRIPT_BASE_URL`:

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo SCRIPT_BASE_URL="https://scripts.example.com" bash
```

### 2.3. Cài kèm Web UI (`--with-ui`) và ghim SHA-256 (`--expected-manifest-sha256`)

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- \
  --base-url https://scripts.example.com \
  --expected-manifest-sha256 <64-HEX-SHA256> \
  --with-ui
```

### 2.4. Cài từ Private Repo / Server có Bearer Token (`--token` / `SCRIPT_AUTH_TOKEN`)

```bash
curl -fsSL -H "Authorization: Bearer <TOKEN>" https://scripts.example.com/install.sh | \
  sudo SCRIPT_AUTH_TOKEN="<TOKEN>" bash -s -- --base-url https://scripts.example.com
```

> [!TIP]
> `install.sh` truyền header `Authorization: Bearer ...` cho `curl` qua stdin (`curl -K -`), nên token không bị lộ trong danh sách tiến trình (`ps`).

### 2.5. Chế độ HTTP tạm thời cho môi trường dev (`--allow-insecure-http`)

> [!WARNING]
> **CẢNH BÁO BẢO MẬT:** `install.sh` và `ipv6proxy update` **từ chối `http://` theo mặc định**. Chỉ dùng `--allow-insecure-http` khi thử nghiệm trên server dev/LAN tạm thời, và luôn kết hợp `--expected-manifest-sha256` để chống giả mạo gói cài đặt trên đường truyền.

```bash
curl -fsSL http://scripts.example.com/install.sh | sudo bash -s -- \
  --base-url http://scripts.example.com \
  --allow-insecure-http \
  --expected-manifest-sha256 <64-HEX-SHA256>
```

### 2.6. Cập nhật, cài offline và gỡ cài đặt qua `install.sh`

- **Cập nhật (`--update`)** — giữ nguyên `/etc/ipv6proxy/config.json`, `/etc/ipv6proxy/state.json`, `/etc/ipv6proxy/ui_auth.json`:

```bash
curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- --base-url https://scripts.example.com --update
```

- **Cài từ thư mục bundle cục bộ (`--local-bundle`)**:

```bash
sudo bash install.sh --local-bundle ./dist
```

- **Gỡ cài đặt (`--uninstall`)** — gọi `/usr/local/bin/ipv6proxy uninstall --yes`:

```bash
sudo bash install.sh --uninstall
```

### 2.7. Bảng tham số & biến môi trường của `install.sh`

| Cờ / Biến môi trường | Mô tả |
| :--- | :--- |
| `--base-url <url>` / `SCRIPT_BASE_URL` | URL gốc chứa `manifest.sha256` và `ipv6proxy-bundle.tar.gz` (mặc định: `https://raw.githubusercontent.com/<OWNER>/<REPO>/main/dist`). |
| `SCRIPT_RELEASE_TAG` | Nhãn release dùng để ghi log khi tải (mặc định: `latest`). |
| `--token <bearer>` / `SCRIPT_AUTH_TOKEN` | Bearer token khi tải artifact từ server hoặc repo riêng tư. |
| `--expected-manifest-sha256 <hex>` / `EXPECTED_MANIFEST_SHA256` | Chuỗi 64 ký tự hex SHA-256 để ghim toàn vẹn file `manifest.sha256`. |
| `--allow-insecure-http` | Cho phép tải qua `http://` không mã hóa (chỉ dùng cho dev/test, phát cảnh báo bảo mật). |
| `--with-ui` | Kích hoạt Web UI tùy chọn (`ipv6proxy ui enable`) ngay sau khi cài xong. |
| `--local-bundle <dir>` | Cài trực tiếp từ thư mục cục bộ chứa `manifest.sha256` và `ipv6proxy-bundle.tar.gz`. |
| `--update` | Cập nhật mã nguồn/systemd/3proxy mà giữ nguyên `/etc/ipv6proxy/{config,state,ui_auth}.json`. |
| `--uninstall` | Gỡ cài đặt thông qua `/usr/local/bin/ipv6proxy uninstall --yes`. |
| `--version` | In phiên bản installer và thoát. |
| `-h`, `--help` | Hiển thị trợ giúp của `install.sh`. |

---

## 3. Quy trình sử dụng nhanh sau khi cài

1. Kiểm tra trạng thái và phát hiện mạng tự động:
   ```bash
   sudo ipv6proxy status
   sudo ipv6proxy net-setup --auto
   ```
2. Tạo hàng loạt proxy (ví dụ 50 HTTP proxy từ cổng `10000`, dùng `--pass-env` để tránh lưu mật khẩu vào shell history):
   ```bash
   export PROXY_PASS="MyStrongProxyPass123"
   sudo -E ipv6proxy create --count 50 --start-port 10000 --protocol http --auth-mode shared --user proxyuser --pass-env PROXY_PASS
   unset PROXY_PASS
   ```
3. Kiểm tra live IPv6 egress của toàn bộ proxy:
   ```bash
   sudo ipv6proxy check --workers 25 --timeout 8.0
   ```
4. Xuất danh sách proxy sẵn sàng cho client:
   ```bash
   sudo ipv6proxy export --format ip:port:user:pass --output /root/proxies.txt
   ```

---

## 4. Tham chiếu Menu tương tác & CLI (`ipv6proxy`)

### 4.1. Menu tương tác tiếng Việt

Chạy `sudo ipv6proxy` không kèm tham số để mở menu:

```text
 1. Kiểm tra & Bật IPv6 / Trạng thái hệ thống
 2. Cấu hình IPv6 chính / Subnet / Gateway
 3. Tạo hàng loạt IPv6 Proxy
 4. Xem & Xuất danh sách Proxy
 5. Đổi Username / Password Proxy
 6. Xoay (Rotate) IPv6 mới
 7. Kiểm tra sống/chết & Exit IPv6
 8. Xóa Proxy
 9. Quản lý Web UI tùy chọn
10. Cập nhật công cụ
11. Gỡ cài đặt hoàn toàn
 0. Thoát
```

### 4.2. Cờ chung & Lệnh con (Subcommands)

Cờ gốc: `ipv6proxy --version`, `ipv6proxy -h` / `--help`.

#### `ipv6proxy status`
Hiển thị trạng thái hệ thống, RAM/disk, subnet IPv6, số lượng proxy, Web UI và các service (`3proxy`, `ndppd`, `ipv6proxy-net`, `ipv6proxy-ui`).
- `--json`: Xuất định dạng JSON.

#### `ipv6proxy net-setup`
Tự phát hiện hoặc cấu hình mạng IPv6, kernel `sysctl` và chế độ routing.
- `--subnet <CIDR>`: IPv6 subnet CIDR (ví dụ `2001:db8:1::/64`).
- `--gateway <IP>`: Default IPv6 gateway.
- `--iface <IFACE>`: Tên card mạng (ví dụ `ens3`, `eth0`).
- `--mode {interface-addr,local-route,local-route-ndppd}`: Chế độ routing IPv6.
- `--public-ipv4 <IP>`: Địa chỉ IPv4 public hiển thị trong file export (hữu ích cho VPS NAT/Elastic IP).
- `--bind-ipv4 <IP>`: Địa chỉ IPv4 nội bộ để `3proxy` lắng nghe (mặc định `0.0.0.0`).
- `--primary-ipv6 <IP>`: Địa chỉ IPv6 chính của host cần bảo vệ khỏi pool cấp phát.
- `--auto`: Tự động phát hiện thông số mạng còn thiếu và dò `public_ipv4`.
- `--json`: Xuất định dạng JSON.

#### `ipv6proxy net-apply` & `ipv6proxy net-clear`
- `ipv6proxy net-apply`: Áp dụng cấu hình `sysctl` và IPv6 routing từ `/etc/ipv6proxy/config.json` (được `ipv6proxy-net.service` gọi khi boot).
- `ipv6proxy net-clear`: Gỡ các route IPv6 / `ndppd` / `/128` do `ipv6proxy` quản lý (được `ipv6proxy-net.service` gọi khi stop), không chạm tới IPv6 chính hay default gateway.

#### `ipv6proxy create`
Tạo hàng loạt proxy IPv6 có xác thực (`[A-Za-z0-9_-]{3,64}`).
- `--count <N>` *(bắt buộc)*: Số lượng proxy cần tạo.
- `--start-port <PORT>`: Cổng TCP bắt đầu tìm từ `1024..65535` (mặc định `10000`, tự tránh cổng SSH, cổng Web UI và cổng đã dùng).
- `--protocol {http,socks5,both}`: Giao thức proxy (mặc định `http`; `both` tạo cặp cổng HTTP/SOCKS5).
- `--auth-mode {shared,random}`: Dùng chung 1 tài khoản (`shared`, mặc định) hoặc ngẫu nhiên từng proxy (`random`).
- `--user <USER>`: Username dùng chung (chỉ dùng với `--auth-mode shared`).
- `--pass <PASS>`: Password dùng chung (chỉ dùng với `--auth-mode shared`).
- `--pass-env <VAR>`: Tên biến môi trường chứa password dùng chung (khuyên dùng thay cho `--pass`).
- `--replace`: Thay thế toàn bộ danh sách proxy hiện có thay vì nối thêm.
- `--force-ssh-port <PORT>`: Cổng SSH dự phòng nếu tự phát hiện SSH thất bại khi đồng bộ UFW.
- `--json`: Xuất định dạng JSON.

#### `ipv6proxy list`
Liệt kê danh sách proxy đang cấu hình.
- `--protocol {http,socks5}`: Lọc theo giao thức.
- `--json`: Xuất định dạng JSON.

#### `ipv6proxy export`
Xuất danh sách proxy ra stdout hoặc file.
- `--output <FILE>`: Ghi kết quả ra đường dẫn file.
- `--protocol {http,socks5}`: Lọc theo giao thức.
- `--format {ip:port:user:pass,user:pass@ip:port,url,json,csv}`: Định dạng xuất (mặc định `ip:port:user:pass`).

#### `ipv6proxy rotate`
Xoay địa chỉ IPv6 egress mới (giữ nguyên cổng và user/pass).
- `--all` *(hoặc `--ports <P1,P2,...>`, bắt buộc chọn 1)*: Xoay tất cả proxy hoặc chỉ các cổng liệt kê.
- `--json`: Xuất định dạng JSON.

#### `ipv6proxy passwd`
Đổi username/password cho toàn bộ hoặc một số cổng proxy.
- `--random`: Sinh user/pass ngẫu nhiên riêng cho từng proxy (không kết hợp với `--user`/`--pass`/`--pass-env`).
- `--user <USER>`: Username mới.
- `--pass <PASS>`: Password mới.
- `--pass-env <VAR>`: Biến môi trường chứa password mới.
- `--ports <P1,P2,...>`: Danh sách cổng cần đổi (bỏ qua = tất cả).
- `--json`: Xuất định dạng JSON.

#### `ipv6proxy check`
Kiểm tra kết nối thực tế và đối chiếu IPv6 egress của từng proxy qua `3proxy`.
- `--ports <P1,P2,...>`: Chỉ kiểm tra các cổng chỉ định.
- `--workers <N>`: Số luồng song song (mặc định `25`).
- `--timeout <SEC>`: Timeout mỗi proxy tính bằng giây (mặc định `8.0`).
- `--allow-partial`: Trả về exit code `0` ngay cả khi có proxy lỗi (mặc định trả về `1` nếu có lỗi hoặc tổng bằng `0`).
- `--json`: Xuất định dạng JSON.

#### `ipv6proxy delete`
Xóa proxy, tái tạo `3proxy.cfg` và đồng bộ lại rule UFW.
- `--all` *(hoặc `--ports <P1,P2,...>`, bắt buộc chọn 1)*: Xóa tất cả hoặc các cổng chỉ định.
- `--force-ssh-port <PORT>`: Cổng SSH dự phòng cho UFW guard.
- `--json`: Xuất định dạng JSON.

#### `ipv6proxy ui`
Quản lý Web UI tùy chọn (`ipv6proxy-ui.service`):
- `ipv6proxy ui enable [--bind 127.0.0.1] [--port 8443] [--user admin] [--pass-env VAR] [--no-tls] [--force-ssh-port PORT] [--json]`
  - Nếu không truyền `--pass-env`, lệnh sẽ hỏi mật khẩu qua prompt ẩn (`>= 10` ký tự).
- `ipv6proxy ui disable [--force-ssh-port PORT] [--json]`
  - Tắt `ipv6proxy-ui.service` và đóng rule UFW của cổng UI (nếu từng mở public).
- `ipv6proxy ui passwd [--user admin] [--pass-env VAR] [--json]`
  - Đổi mật khẩu admin Web UI và vô hiệu hóa toàn bộ session cũ.
- `ipv6proxy ui status [--json]`
  - Xem trạng thái cấu hình và service `ipv6proxy-ui`.
- `ipv6proxy ui serve [--host HOST] [--port PORT] [--no-tls]`
  - Chạy trực tiếp tiến trình Web UI server (được `ipv6proxy-ui.service` gọi).

#### `ipv6proxy update`
Tải, kiểm tra SHA-256 (`manifest.sha256` & `install.sh`) và cập nhật gói cài đặt mà giữ nguyên cấu hình/proxy.
- `--base-url <URL>`: Ghi đè `script_base_url` đã lưu trong `config.json`.
- `--token-env <VAR>`: Tên biến môi trường chứa Bearer token (mặc định đọc `SCRIPT_AUTH_TOKEN` nếu có).
- `--allow-insecure-http`: Cho phép URL `http://` (không khuyến nghị).
- `--expected-manifest-sha256 <HEX>`: Ghim SHA-256 của `manifest.sha256`.

#### `ipv6proxy uninstall`
Dừng toàn bộ service (`ipv6proxy-ui`, `3proxy`, `ndppd`, `ipv6proxy-net`), dọn routing/UFW rule do công cụ quản lý và xóa file cấu hình hệ thống.
- `--yes`: Xác nhận gỡ cài đặt không cần hỏi lại.
- `--keep-config`: Giữ lại các file JSON/chứng chỉ trong `/etc/ipv6proxy`.
- `--json`: Xuất định dạng JSON.

---

## 5. Hướng dẫn Web UI tùy chọn

Mặc định Web UI **tắt hoàn toàn (`ui_enabled = false`)** để tiết kiệm RAM (`0 MB`) và thu hẹp bề mặt tấn công.

### Cách 1: Khuyên dùng — Bind `127.0.0.1` + SSH Tunnel

1. Bật Web UI trên loopback:
   ```bash
   export UI_PASS="MatKhauAdminRatManh123"
   sudo -E ipv6proxy ui enable --bind 127.0.0.1 --port 8443 --user admin --pass-env UI_PASS
   unset UI_PASS
   ```
   Cổng `8443` **không mở trên UFW** ra Internet.
2. Mở SSH tunnel từ máy cá nhân tới VPS:
   ```bash
   ssh -N -L 8443:127.0.0.1:8443 root@<VPS_IP>
   ```
3. Truy cập trình duyệt tại `https://127.0.0.1:8443` (chấp nhận cảnh báo self-signed cert).

### Cách 2: Mở Public HTTPS (`0.0.0.0`)

```bash
export UI_PASS="MatKhauAdminRatManh123"
sudo -E ipv6proxy ui enable --bind 0.0.0.0 --port 8443 --user admin --pass-env UI_PASS
unset UI_PASS
```

- Tự động tạo chứng chỉ TLS self-signed RSA-2048 SHA-256 tại `/etc/ipv6proxy/ui.crt` và `/etc/ipv6proxy/ui.key` (chmod `600`) với SAN `IP:127.0.0.1`, `DNS:localhost` và `IP:<public_ipv4>` (nếu có).
- Tự động mở cổng `8443/tcp` trên UFW với comment `ipv6proxy-ui`.
- Để tắt và đóng cổng lại:
  ```bash
  sudo ipv6proxy ui disable
  ```

### Cơ chế bảo mật Web UI

- **Mật khẩu & Lưu trữ**: tối thiểu 10 ký tự, băm bằng PBKDF2-HMAC-SHA256 (`260,000` vòng lặp, salt 16 byte) trong `/etc/ipv6proxy/ui_auth.json` (`0600`). Không có mật khẩu mặc định; server từ chối khởi động nếu chưa cấu hình auth.
- **Session & CSRF**: cookie `ipv6proxy_session` ký HMAC-SHA256, gắn cờ `HttpOnly; SameSite=Strict` (thêm `Secure` khi bật TLS), hết hạn sau 12 giờ. Mọi request thay đổi dữ liệu (`POST`/`DELETE`) bắt buộc gửi header `X-CSRF-Token`.
- **Chống brute-force (Rate Limit)**: tối đa `5` lần đăng nhập sai trong `60` giây theo IP; vượt ngưỡng sẽ khóa `300` giây (5 phút) với HTTP `429` và header `Retry-After`.
- **Header bảo mật**: `Content-Security-Policy: default-src 'self' 'unsafe-inline'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` trên API.

---

## 6. Chế độ định tuyến IPv6, Firewall & Khắc phục sự cố

### 6.1. So sánh 3 chế độ IPv6 routing

| Chế độ (`--mode`) | Cơ chế kernel / daemon | Khi nào sử dụng |
| :--- | :--- | :--- |
| **`local-route-ndppd`** *(mặc định)* | `ip -6 route replace local <subnet> dev lo` + `net.ipv6.ip_nonlocal_bind = 1` + `net.ipv6.conf.<iface>.proxy_ndp = 1` + `ndppd` (`static` rule trong `/etc/ndppd.conf`). | Phù hợp hầu hết KVM VPS có subnet IPv6 **on-link** (router nhà cung cấp gửi NDP Neighbor Solicitation cho từng IP). |
| **`local-route`** | `ip -6 route replace local <subnet> dev lo` + `net.ipv6.ip_nonlocal_bind = 1`, **tắt `ndppd`**. | Dùng khi nhà cung cấp đã **routed** cả subnet IPv6 thẳng về IPv6 chính của VPS (không cần trả lời NDP). |
| **`interface-addr`** | Gán từng IP proxy lên card mạng bằng `ip -6 -batch -` (`addr replace <ip>/128 dev <iface> nodad`). | Chế độ dự phòng nếu kernel/container từ chối `ip -6 route replace local` hoặc từ chối `throw` route cho gateway nằm trong subnet. |

### 6.2. Các bảo vệ cốt lõi & lưu ý kỹ thuật

- **Giữ nguyên SLAAC / Default Gateway (`accept_ra = 2`)**: `ipv6proxy` cấu hình `net.ipv6.conf.<iface>.accept_ra = 2` trong `/etc/sysctl.d/99-ipv6proxy.conf` và **không** bật `net.ipv6.conf.all.forwarding = 1`, tránh tình trạng VPS bị mất default route IPv6 sau khi áp dụng sysctl hoặc reboot.
- **Gateway nằm trong subnet (`throw` route)**: Nếu `gateway_ipv6` là địa chỉ global unicast nằm ngay bên trong `subnet_cidr`, `ipv6proxy` tự động thêm `ip -6 route replace throw <gw>/128 table local` để traffic tới gateway không bị route `local <subnet> dev lo` chặn lại. Nếu kernel báo lỗi ở bước này, hãy chuyển sang `--mode interface-addr`:
  ```bash
  sudo ipv6proxy net-setup --mode interface-addr
  ```
- **Fail-closed IPv6 egress**: Trong `/etc/3proxy/3proxy.cfg`, mọi proxy chạy với cờ `-6` (trừ khi bạn chủ động sửa cấu hình `allow_ipv4_fallback`), đặt `deny * * 0.0.0.0/0` và `deny * * ::ffff:0:0/96` trước `allow <user>`, cùng cấu hình `nserver` mặc định (`8.8.8.8`, `1.1.1.1`) để `3proxy` phân giải bản ghi `AAAA` ổn định. Kết nối tới đích chỉ có IPv4 sẽ bị từ chối thay vì rò IPv4 VPS.
- **An toàn SSH với UFW**: Trước khi kích hoạt `ufw`, `ipv6proxy` luôn quét các cổng SSH đang lắng nghe (`ss`, `sshd -T`, `ssh.socket`) để mở rule `ipv6proxy-ssh`, bật `IPV6=yes` trong `/etc/default/ufw`, gom dải cổng proxy thành rule `ipv6proxy-port`, và không bao giờ xóa rule UFW do người dùng tự tạo. Nếu hệ thống dùng cơ chế SSH đặc biệt không phát hiện được, hãy truyền `--force-ssh-port <PORT>`.

### 6.3. Đường dẫn tệp tin chính trên VPS

| Đường dẫn | Mục đích |
| :--- | :--- |
| `/opt/ipv6proxy` | Mã nguồn, `bin/ipv6proxy`, `scripts/`, `systemd/`. |
| `/usr/local/bin/ipv6proxy` | Symlink tới `/opt/ipv6proxy/bin/ipv6proxy`. |
| `/etc/ipv6proxy/config.json` | Cấu hình mạng, `3proxy`, Web UI và `script_base_url`. |
| `/etc/ipv6proxy/state.json` | Trạng thái danh sách proxy (quyền `0600`). |
| `/etc/ipv6proxy/ui_auth.json` | Hash PBKDF2 admin & session secret Web UI (`0600`). |
| `/etc/ipv6proxy/ui.crt`, `ui.key` | Chứng chỉ TLS self-signed cho Web UI (`ui.key` quyền `0600`). |
| `/etc/3proxy/3proxy.cfg` | Cấu hình `3proxy` được sinh tự động. |
| `/etc/ndppd.conf` | Cấu hình `ndppd` cho chế độ `local-route-ndppd`. |
| `/etc/sysctl.d/99-ipv6proxy.conf` | Tham số kernel IPv6 & `nf_conntrack_max`. |
| `/etc/logrotate.d/ipv6proxy-3proxy` | Chính sách xoay vòng log nếu bật `log_to_file`. |
| `/etc/systemd/system/ipv6proxy-net.service` | Service áp dụng routing khi khởi động (`After=network-online.target`). |
| `/etc/systemd/system/ipv6proxy-ui.service` | Service Web UI tùy chọn (`MemoryMax=256M`). |
| `/etc/systemd/system/3proxy.service.d/override.conf` | Override systemd cho `3proxy` (`LimitNOFILE=65535`, `MemoryMax=1200M`). |

### 6.4. Xử lý sự cố thường gặp

- **`ipv6proxy check` báo timeout hoặc exit về primary IPv6**:
  1. Kiểm tra `ndppd` có chạy không khi dùng `local-route-ndppd`: `systemctl status ndppd`.
  2. Thử chuyển sang `local-route` (nếu VPS là routed subnet) hoặc `interface-addr`:
     ```bash
     sudo ipv6proxy net-setup --mode interface-addr
     sudo ipv6proxy check
     ```
  3. Kiểm tra bảng route và địa chỉ IPv6: `ip -6 addr show`, `ip -6 route show table local`.
- **`3proxy` không khởi động hoặc lỗi bind port**:
  - Xem log: `journalctl -u 3proxy -n 50 --no-pager`.
  - Kiểm tra cổng đã bị dịch vụ khác chiếm chưa: `ss -tlnp`.
- **Nghi ngờ thiếu file hoặc muốn đồng bộ lại sau khi sửa mạng**:
  ```bash
  sudo ipv6proxy net-apply
  sudo systemctl restart 3proxy
  ```
