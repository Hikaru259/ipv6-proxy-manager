"""Command-line interface and interactive bilingual menu for ipv6proxy."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import contextlib
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, TextIO

from . import __version__
from .engine_3proxy import ProxyApplyError
from .firewall import FirewallSafetyError
from .models import VALID_PROXY_PROTOCOLS, VALID_ROUTING_MODES, validate_port
from .network import NetworkCapabilityError, NetworkRoutingError, detect_network_info
from .runner import CommandExecutionError, SubprocessRunner
from .service import ProxyManager, ProxyServiceError
from .store import JsonStore, StoreError
from .ui_auth import UiAuthError, UiAuthManager

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}\Z", re.ASCII)
_MANIFEST_INSTALLER_RE = re.compile(r"^([0-9a-fA-F]{64})  install\.sh$", re.ASCII)
_VALID_LANGS = ("vi", "en")
_AUTH_MODES = ("shared", "random", "none")
_EXPORT_FORMATS = ("ip:port:user:pass", "ipv6", "ipv6:port:user:pass", "url", "json")

_MESSAGES: dict[str, dict[str, str]] = {
    "vi": {
        "cli_desc": "Trình quản lý IPv6 HTTP/SOCKS5 proxy dùng 3proxy.",
        "help_lang": "Ngôn ngữ hiển thị CLI (vi hoặc en; mặc định theo IPV6PROXY_LANG hoặc 'vi').",
        "cmd_status_help": "Xem trạng thái hệ thống, dịch vụ, subnet và proxy.",
        "cmd_net_setup_help": "Phát hiện hoặc cấu hình mạng IPv6 và định tuyến.",
        "cmd_net_apply_help": "Áp dụng sysctl và định tuyến IPv6 đã lưu (systemd).",
        "cmd_net_clear_help": "Gỡ định tuyến IPv6 được quản lý (systemd).",
        "cmd_create_help": "Tạo hàng loạt IPv6 proxy.",
        "cmd_list_help": "Liệt kê danh sách proxy đang cấu hình.",
        "cmd_export_help": "Xuất danh sách proxy theo định dạng cho client.",
        "cmd_rotate_help": "Xoay địa chỉ IPv6 egress cho toàn bộ hoặc cổng chỉ định.",
        "cmd_passwd_help": "Cập nhật thông tin xác thực hoặc chuyển chế độ không xác thực.",
        "cmd_check_help": "Kiểm tra kết nối IPv6 egress thực tế của các proxy.",
        "cmd_delete_help": "Xóa toàn bộ hoặc cổng proxy chỉ định.",
        "cmd_ui_help": "Quản lý Web UI tùy chọn.",
        "cmd_ui_enable_help": "Bật dịch vụ Web UI và cấu hình tài khoản admin.",
        "cmd_ui_disable_help": "Tắt dịch vụ Web UI và đóng rule tường lửa UI.",
        "cmd_ui_passwd_help": "Đổi mật khẩu admin Web UI.",
        "cmd_ui_status_help": "Xem cấu hình và trạng thái dịch vụ Web UI.",
        "cmd_ui_serve_help": "Chạy trực tiếp máy chủ HTTP/HTTPS Web UI.",
        "cmd_update_help": "Tải, kiểm tra SHA-256 và áp dụng bản cập nhật.",
        "cmd_uninstall_help": "Dừng dịch vụ, gỡ routing/firewall và gỡ cài đặt.",
        "cmd_menu_help": "Mở menu tương tác.",
        "status_iface": "Giao diện:    ",
        "status_mode": "Chế độ route: ",
        "status_bind_v4": "Bind IPv4:    ",
        "status_pub_v4": "Public IPv4:  ",
        "status_prim_v6": "Primary IPv6: ",
        "status_gw_v6": "Gateway IPv6: ",
        "status_subnet_cfg": "Subnet:       {cidr} (khả dụng={usable}, đã dùng={used}, còn={avail})",
        "status_subnet_uncfg": "Subnet:       (chưa cấu hình)",
        "status_proxies": "Proxy:        tổng={total} (http={http}, socks5={socks5})",
        "status_ram": "RAM (MB):     tổng={total} khả dụng={avail} đã dùng={used}",
        "status_disk": "Ổ đĩa (MB):   tổng={total} trống={free} đã dùng={used}",
        "status_ui": "Web UI:       bật={enabled} bind={bind}:{port} tls={tls}",
        "status_services": "Dịch vụ:",
        "unconfigured": "(chưa cấu hình)",
        "none_val": "(không có)",
        "no_proxies": "Chưa có proxy nào được cấu hình.",
        "ui_pw_prompt": "Mật khẩu admin Web UI (tối thiểu 10 ký tự): ",
        "net_configured": (
            "Đã cấu hình mạng (Network configured): iface={iface} mode={mode} "
            "subnet={subnet} gateway={gw} public_ipv4={pub_v4} bind_ipv4={bind_v4}"
        ),
        "created_proxies": "Đã tạo {count} proxy (tổng: {total}).",
        "warn_no_auth": "[CẢNH BÁO] Chế độ xác thực 'none' tạo proxy MỞ không cần mật khẩu — bất kỳ ai kết nối IP:Port đều dùng được.",
        "exported_to": "Đã xuất danh sách proxy ra {path}",
        "rotated_proxies": "Đã xoay IPv6 mới cho {count} proxy (tổng: {total}).",
        "updated_creds": "Đã cập nhật xác thực cho {count} proxy.",
        "checked_summary": "Đã kiểm tra {total} proxy: đạt={passed} lỗi={failed} độ_trễ_tb={avg}",
        "deleted_proxies": "Đã xóa {count} proxy (còn lại: {remaining}).",
        "ui_enabled_success": "Đã bật Web UI thành công! (tài khoản: {user})",
        "ui_open_url_prefix": "  -> Truy cập: ",
        "ui_open_url_hint": "  (Giữ Ctrl + Click để mở trình duyệt)",
        "ui_disabled": "Đã tắt Web UI.",
        "ui_pw_updated": "Đã cập nhật thông tin đăng nhập Web UI cho {user}.",
        "ui_status_line": "Web UI: bật={enabled} bind={bind}:{port} tls={tls} auth={auth} service={state}",
        "update_done": "Cập nhật hoàn tất từ {url}",
        "update_http_warn": "[update][CẢNH BÁO] Đang bật --allow-insecure-http; tải bản cập nhật qua HTTP không mã hóa.",
        "uninstall_confirm": "Xác nhận gỡ cài đặt hoàn toàn ipv6proxy? [y/N]: ",
        "uninstall_cancelled": "Đã hủy gỡ cài đặt.",
        "uninstall_done": "Đã gỡ cài đặt ipv6proxy (files={files}, ufw_rules={rules}, purged_config={purged}).",
        "unknown_cmd": "Lệnh không hợp lệ: {cmd!r}",
        "err_prefix": "Lỗi",
        "menu_title": "        IPv6 Proxy Manager (ipv6proxy)    ",
        "menu_1": " 1. Kiểm tra & Bật IPv6 / Trạng thái hệ thống",
        "menu_2": " 2. Quản lý Web UI (khuyên dùng: bật Web UI để khai báo IPv6 & tạo Proxy dễ dàng)",
        "menu_3": " 3. Cấu hình IPv6 chính / Netmask / Gateway (dòng lệnh)",
        "menu_4": " 4. Tạo hàng loạt IPv6 Proxy",
        "menu_5": " 5. Xem & Xuất danh sách Proxy",
        "menu_6": " 6. Đổi User/Pass hoặc chế độ xác thực Proxy",
        "menu_7": " 7. Xoay (Rotate) IPv6 mới",
        "menu_8": " 8. Kiểm tra sống/chết & Exit IPv6",
        "menu_9": " 9. Xóa Proxy",
        "menu_10": "10. Cập nhật công cụ",
        "menu_11": "11. Gỡ cài đặt hoàn toàn",
        "menu_12": "12. Chuyển ngôn ngữ -> English (EN)",
        "menu_0": " 0. Thoát",
        "menu_prompt_choice": "Chọn chức năng (0-12)",
        "menu_exited": "Đã thoát.",
        "menu_lang_switched": "Đã chuyển ngôn ngữ sang Tiếng Việt (VI).",
        "menu_invalid_choice": "Lựa chọn không hợp lệ: {choice!r}",
        "menu_default_suffix": " (Enter = mặc định: {default})",
        "menu_subnet": "Subnet CIDR (Enter = tự động)",
        "menu_net_provider_note": "Nhập 3 thông tin IPv6 bên dưới (bắt buộc — lấy thông tin từ nhà cung cấp IP / VPS):",
        "menu_gateway": "Gateway IPv6 (vd: 2604:6280:105:6c::1 — lấy thông tin từ nhà cung cấp IP)",
        "menu_iface": "Network interface (Enter = tự động)",
        "menu_mode_hint": "  Ghi chú Routing mode: local-route-ndppd = tự phản hồi NDP, khuyên dùng cho nhiều IPv6 | local-route = nhà mạng đã route thẳng subnet | interface-addr = gắn từng IP /128 lên card mạng",
        "menu_mode": "Routing mode (local-route-ndppd/local-route/interface-addr, Enter = mặc định)",
        "menu_pub_v4": "Public IPv4 (Enter = tự động)",
        "menu_bind_v4": "Bind IPv4 (Enter = tự động)",
        "menu_prim_v6": "IPv6 chính (vd: 2604:6280:105:6c:218::1 — lấy thông tin từ nhà cung cấp IP)",
        "menu_netmask": "Netmask / Prefix IPv6 (vd: 80 hoặc 64 — lấy thông tin từ nhà cung cấp IP)",
        "menu_prim_v6_required": "Vui lòng nhập IPv6 chính (lấy thông tin từ nhà cung cấp IP).",
        "menu_netmask_required": "Vui lòng nhập Netmask / Prefix IPv6 (vd: 80 hoặc 64 — lấy thông tin từ nhà cung cấp IP).",
        "menu_gateway_required": "Vui lòng nhập Gateway IPv6 (lấy thông tin từ nhà cung cấp IP).",
        "menu_net_advanced_hint": "  (y = chỉnh tay card mạng/routing/IPv4 | N = tự động phát hiện)",
        "menu_net_advanced": "Cấu hình nâng cao (Card mạng / Routing mode / IPv4)? (y/N)",
        "menu_subnet_computed": "-> Tự động tính Subnet CIDR: {subnet}",
        "menu_net_saved": "Đã lưu cấu hình mạng: {iface} | {subnet} | mode={mode}",
        "menu_create_need_ipv6": "Chưa cấu hình mạng IPv6. Vui lòng chọn mục 3 (Cấu hình IPv6) hoặc bật Web UI (mục 2) để khai báo IPv6 trước khi tạo proxy.",
        "menu_count": "Số lượng proxy cần tạo (vd: 10, 50, 100)",
        "menu_invalid_count": "Số lượng không hợp lệ: {raw!r}",
        "menu_start_port": "Cổng bắt đầu (TCP port 1024-65535)",
        "menu_invalid_port": "Cổng không hợp lệ: {raw!r}",
        "menu_protocol_hint": "  Ghi chú giao thức: http = trình duyệt/web phổ biến | socks5 = app/TCP tổng quát | both = chia đôi 50% HTTP + 50% SOCKS5",
        "menu_protocol": "Giao thức (http/socks5/both)",
        "menu_auth_mode_hint": "  Ghi chú xác thực: shared = dùng chung 1 user/pass | random = mỗi proxy 1 user/pass riêng | none = không cần mật khẩu",
        "menu_auth_mode": "Xác thực (shared/random/none)",
        "menu_invalid_auth_mode": "Chế độ xác thực không hợp lệ: {mode!r} (chọn shared, random, hoặc none)",
        "menu_user_opt": "Username (Enter = tự sinh ngẫu nhiên)",
        "menu_pass_opt": "Mật khẩu dùng chung (mật khẩu khi gõ mặc định ẩn để bảo mật, Enter = tự sinh ngẫu nhiên)",
        "menu_replace_hint": "  Ghi chú: N = giữ nguyên proxy cũ và thêm mới | y = xóa hết proxy cũ rồi tạo lại từ đầu",
        "menu_replace": "Thay thế proxy hiện có? (y/N)",
        "menu_export_header": "\n--- Danh sách xuất (ip:port:user:pass) ---",
        "menu_export_hint": "Mẹo CLI: ipv6proxy export --format ipv6 | ipv6:port:user:pass | url | json",
        "menu_ports_passwd": "Danh sách cổng (vd: 10000,10001 hoặc Enter = áp dụng cho TẤT CẢ proxy)",
        "menu_passwd_mode": "Chế độ xác thực mới (shared/random/none)",
        "menu_new_user": "Username mới (Enter = giữ nguyên)",
        "menu_new_pass": "Mật khẩu mới (mật khẩu khi gõ mặc định ẩn để bảo mật, Enter = giữ nguyên)",
        "menu_creds_done": "Đã cập nhật thông tin đăng nhập cho {count} proxy.",
        "menu_rotate_hint": "  Ghi chú: Giữ nguyên IPv4, port & user/pass — chỉ đổi sang địa chỉ IPv6 đi ra mới.",
        "menu_ports_rotate": "Danh sách cổng xoay IPv6 (vd: 10000,10001 hoặc Enter = xoay TẤT CẢ)",
        "menu_rotated_done": "Đã xoay IPv6 mới cho {count} proxy.",
        "menu_ports_check": "Danh sách cổng kiểm tra (vd: 10000,10001 hoặc Enter = kiểm tra TẤT CẢ)",
        "menu_check_done": "Kết quả kiểm tra: {passed}/{total} đạt (lỗi: {failed}).",
        "menu_ports_delete": "Cổng cần xóa (vd: 10000,10001 hoặc gõ 'all' để xóa tất cả)",
        "menu_delete_confirm_all": "Xác nhận xóa TẤT CẢ proxy? (y/N)",
        "menu_delete_cancelled": "Đã hủy thao tác xóa.",
        "menu_deleted_done": "Đã xóa {count} proxy (còn lại: {remaining}).",
        "menu_ui_bar": "1. Bật Web UI  |  2. Tắt Web UI  |  3. Đổi mật khẩu Web UI  |  0. Quay lại",
        "menu_ui_choice": "Chọn mục Web UI (1 = Bật Web UI | 2 = Tắt | 3 = Đổi mật khẩu | 0 = Quay lại — nhập 1 để bật)",
        "menu_ui_bind_hint": (
            "Ghi chú địa chỉ bind (nơi Web UI lắng nghe):\n"
            "  - IPv4 VPS ({default_bind}) hoặc 0.0.0.0: truy cập Web UI từ trình duyệt bên ngoài và tự mở cổng UFW.\n"
            "  - 127.0.0.1: chỉ truy cập nội bộ trên VPS (dùng qua SSH tunnel hoặc reverse proxy)."
        ),
        "menu_ui_bind": "Địa chỉ bind Web UI",
        "menu_ui_port": "Cổng Web UI",
        "menu_ui_user": "Tên đăng nhập admin",
        "menu_ui_pw": "Mật khẩu admin (>= 10 ký tự, mật khẩu khi gõ mặc định ẩn để bảo mật, vui lòng gõ mật khẩu bình thường)",
        "menu_ui_pw_new": "Mật khẩu mới (>= 10 ký tự, mật khẩu khi gõ mặc định ẩn để bảo mật, vui lòng gõ mật khẩu bình thường)",
        "menu_ui_pw_confirm": "Nhập lại mật khẩu để xác nhận (mật khẩu mặc định ẩn khi gõ)",
        "menu_ui_pw_mismatch": "Mật khẩu xác nhận không khớp. Vui lòng thử lại.",
        "menu_ui_pw_empty": "Mật khẩu Web UI không được để trống",
        "menu_ui_tls_hint": "  (Y = mã hóa HTTPS an toàn, khuyên dùng | n = HTTP không mã hóa)",
        "menu_ui_tls": "Bật HTTPS (TLS)? (Y/n)",
        "menu_ui_disabled": "Đã tắt Web UI.",
        "menu_ui_pw_done": "Đã cập nhật mật khẩu Web UI cho {user}.",
        "menu_update_url": "Base URL bản phát hành (Enter = dùng mặc định cấu hình hiện tại)",
        "menu_update_pin": "Expected manifest SHA-256 (Enter = bỏ qua kiểm tra)",
        "menu_uninstall_confirm": "Gõ 'YES' để xác nhận gỡ cài đặt hoàn toàn (Enter để hủy)",
        "menu_uninstall_cancelled": "Đã hủy gỡ cài đặt.",
        "menu_uninstall_purge_hint": "  (Y = xóa sạch file cấu hình | n = giữ lại file cấu hình)",
        "menu_uninstall_purge": "Xóa sạch cấu hình /etc/ipv6proxy? (Y/n)",
        "menu_uninstall_done": "Đã gỡ cài đặt hoàn toàn (removed_files={files}).",
    },
    "en": {
        "cli_desc": "Production IPv6 HTTP/SOCKS5 proxy manager powered by 3proxy.",
        "help_lang": "CLI display language (vi or en; defaults to IPV6PROXY_LANG or 'vi').",
        "cmd_status_help": "Show system, service, subnet, and proxy status.",
        "cmd_net_setup_help": "Detect or configure IPv6 network and routing.",
        "cmd_net_apply_help": "Apply saved sysctl tuning and IPv6 routing (systemd).",
        "cmd_net_clear_help": "Clear managed IPv6 routing (systemd).",
        "cmd_create_help": "Create IPv6 proxies.",
        "cmd_list_help": "List configured proxies.",
        "cmd_export_help": "Export proxy list in client-ready format.",
        "cmd_rotate_help": "Rotate IPv6 exit addresses for all or selected ports.",
        "cmd_passwd_help": "Update proxy credentials or switch authentication mode.",
        "cmd_check_help": "Verify live IPv6 exit connectivity for active proxies.",
        "cmd_delete_help": "Delete all or selected proxies.",
        "cmd_ui_help": "Manage optional Web UI.",
        "cmd_ui_enable_help": "Enable Web UI service and configure admin credentials.",
        "cmd_ui_disable_help": "Disable Web UI service and close public UI firewall rule.",
        "cmd_ui_passwd_help": "Rotate Web UI admin credentials.",
        "cmd_ui_status_help": "Show Web UI configuration and service status.",
        "cmd_ui_serve_help": "Run the Web UI HTTP/HTTPS server.",
        "cmd_update_help": "Download, verify, and apply release update.",
        "cmd_uninstall_help": "Stop services, clear routing/firewall, and uninstall.",
        "cmd_menu_help": "Launch interactive menu.",
        "status_iface": "Interface:    ",
        "status_mode": "Routing mode: ",
        "status_bind_v4": "Bind IPv4:    ",
        "status_pub_v4": "Public IPv4:  ",
        "status_prim_v6": "Primary IPv6: ",
        "status_gw_v6": "Gateway IPv6: ",
        "status_subnet_cfg": "Subnet:       {cidr} (usable={usable}, used={used}, avail={avail})",
        "status_subnet_uncfg": "Subnet:       (unconfigured)",
        "status_proxies": "Proxies:      total={total} (http={http}, socks5={socks5})",
        "status_ram": "RAM (MB):     total={total} avail={avail} used={used}",
        "status_disk": "Disk (MB):    total={total} free={free} used={used}",
        "status_ui": "Web UI:       enabled={enabled} bind={bind}:{port} tls={tls}",
        "status_services": "Services:",
        "unconfigured": "(unconfigured)",
        "none_val": "(none)",
        "no_proxies": "No proxies configured.",
        "ui_pw_prompt": "Web UI admin password (min 10 chars): ",
        "net_configured": (
            "Network configured: iface={iface} mode={mode} "
            "subnet={subnet} gateway={gw} public_ipv4={pub_v4} bind_ipv4={bind_v4}"
        ),
        "created_proxies": "Created {count} proxies (total: {total}).",
        "warn_no_auth": "[WARN] 'none' auth mode creates OPEN proxies without credentials — anyone reaching IP:Port can use them.",
        "exported_to": "Exported proxies to {path}",
        "rotated_proxies": "Rotated {count} proxies (total: {total}).",
        "updated_creds": "Updated credentials for {count} proxies.",
        "checked_summary": "Checked {total} proxies: passed={passed} failed={failed} avg_latency_ms={avg}",
        "deleted_proxies": "Deleted {count} proxies (remaining: {remaining}).",
        "ui_enabled_success": "Web UI enabled successfully! (account: {user})",
        "ui_open_url_prefix": "  -> Open URL: ",
        "ui_open_url_hint": "  (Hold Ctrl + Click to open in browser)",
        "ui_disabled": "Web UI disabled.",
        "ui_pw_updated": "Updated Web UI credentials for {user}.",
        "ui_status_line": "Web UI: enabled={enabled} bind={bind}:{port} tls={tls} auth_configured={auth} service={state}",
        "update_done": "Update completed from {url}",
        "update_http_warn": "[update][WARN] --allow-insecure-http is active; downloading over unencrypted HTTP.",
        "uninstall_confirm": "Confirm complete uninstallation of ipv6proxy? [y/N]: ",
        "uninstall_cancelled": "Uninstall cancelled.",
        "uninstall_done": "Uninstalled ipv6proxy (removed_files={files}, removed_ufw_rules={rules}, purged_config={purged}).",
        "unknown_cmd": "Unknown command: {cmd!r}",
        "err_prefix": "Error",
        "menu_title": "        IPv6 Proxy Manager (ipv6proxy)    ",
        "menu_1": " 1. Check & Enable IPv6 / System Status",
        "menu_2": " 2. Manage Web UI (recommended: configure IPv6 & create proxies via browser)",
        "menu_3": " 3. Configure Primary IPv6 / Netmask / Gateway (CLI)",
        "menu_4": " 4. Create IPv6 Proxies (Batch)",
        "menu_5": " 5. View & Export Proxy List",
        "menu_6": " 6. Change Proxy Auth / Credentials",
        "menu_7": " 7. Rotate IPv6 Addresses",
        "menu_8": " 8. Check Live Status & Exit IPv6",
        "menu_9": " 9. Delete Proxies",
        "menu_10": "10. Update ipv6proxy",
        "menu_11": "11. Uninstall Completely",
        "menu_12": "12. Switch language -> Tiếng Việt (VI)",
        "menu_0": " 0. Exit",
        "menu_prompt_choice": "Select option (0-12)",
        "menu_exited": "Exited.",
        "menu_lang_switched": "Language switched to English (EN).",
        "menu_invalid_choice": "Invalid choice: {choice!r}",
        "menu_default_suffix": " (Enter = default: {default})",
        "menu_subnet": "Subnet CIDR (Enter = auto)",
        "menu_net_provider_note": "Enter the 3 IPv6 fields below (required — obtain from your IP / VPS provider):",
        "menu_gateway": "IPv6 Gateway (e.g. 2604:6280:105:6c::1 — from your IP provider)",
        "menu_iface": "Network interface (Enter = auto)",
        "menu_mode_hint": "  Routing mode guide: local-route-ndppd = auto NDP responder, recommended for many IPv6 | local-route = ISP routes subnet directly | interface-addr = bind each /128 IP to NIC",
        "menu_mode": "Routing mode (local-route-ndppd/local-route/interface-addr, Enter = default)",
        "menu_pub_v4": "Public IPv4 (Enter = auto)",
        "menu_bind_v4": "Bind IPv4 (Enter = auto)",
        "menu_prim_v6": "Primary IPv6 (e.g. 2604:6280:105:6c:218::1 — from your IP provider)",
        "menu_netmask": "IPv6 Netmask / Prefix (e.g. 80 or 64 — from your IP provider)",
        "menu_prim_v6_required": "Primary IPv6 is required (obtain from your IP provider).",
        "menu_netmask_required": "IPv6 Netmask / Prefix is required (e.g. 80 or 64 — from your IP provider).",
        "menu_gateway_required": "IPv6 Gateway is required (obtain from your IP provider).",
        "menu_net_advanced_hint": "  (y = manually configure interface/routing/IPv4 | N = auto-detect)",
        "menu_net_advanced": "Advanced options (Interface / Routing mode / IPv4)? (y/N)",
        "menu_subnet_computed": "-> Computed Subnet CIDR: {subnet}",
        "menu_net_saved": "Saved network config: {iface} | {subnet} | mode={mode}",
        "menu_create_need_ipv6": "IPv6 network is not configured yet. Please select option 3 (Configure IPv6) or enable Web UI (option 2) before creating proxies.",
        "menu_count": "Number of proxies to create (e.g. 10, 50, 100)",
        "menu_invalid_count": "Invalid proxy count: {raw!r}",
        "menu_start_port": "Starting TCP port (1024-65535)",
        "menu_invalid_port": "Invalid port: {raw!r}",
        "menu_protocol_hint": "  Protocol guide: http = standard web/browser | socks5 = general apps/TCP | both = 50/50 split HTTP & SOCKS5",
        "menu_protocol": "Protocol (http/socks5/both)",
        "menu_auth_mode_hint": "  Auth guide: shared = one shared user/pass | random = unique user/pass per proxy | none = no password",
        "menu_auth_mode": "Auth mode (shared/random/none)",
        "menu_invalid_auth_mode": "Invalid auth mode: {mode!r} (choose shared, random, or none)",
        "menu_user_opt": "Username (Enter = auto-generate random)",
        "menu_pass_opt": "Password (input hidden, Enter = auto-generate random)",
        "menu_replace_hint": "  Note: N = keep existing proxies and append | y = delete all existing proxies and recreate",
        "menu_replace": "Replace existing proxies? (y/N)",
        "menu_export_header": "\n--- Exported List (ip:port:user:pass) ---",
        "menu_export_hint": "CLI tip: ipv6proxy export --format ipv6 | ipv6:port:user:pass | url | json",
        "menu_ports_passwd": "Port list (e.g. 10000,10001 or Enter = apply to ALL proxies)",
        "menu_passwd_mode": "New auth mode (shared/random/none)",
        "menu_new_user": "New username (Enter = keep current)",
        "menu_new_pass": "New password (input hidden, Enter = keep current)",
        "menu_creds_done": "Updated credentials for {count} proxies.",
        "menu_rotate_hint": "  Note: Keeps IPv4, port & credentials unchanged — only assigns a fresh exit IPv6.",
        "menu_ports_rotate": "Ports to rotate IPv6 (e.g. 10000,10001 or Enter = rotate ALL)",
        "menu_rotated_done": "Rotated IPv6 for {count} proxies.",
        "menu_ports_check": "Ports to check (e.g. 10000,10001 or Enter = check ALL)",
        "menu_check_done": "Check result: {passed}/{total} passed (failed: {failed}).",
        "menu_ports_delete": "Ports to delete (e.g. 10000,10001 or type 'all' to delete all)",
        "menu_delete_confirm_all": "Confirm deleting ALL proxies? (y/N)",
        "menu_delete_cancelled": "Delete cancelled.",
        "menu_deleted_done": "Deleted {count} proxies (remaining: {remaining}).",
        "menu_ui_bar": "1. Enable Web UI  |  2. Disable Web UI  |  3. Change Web UI Password  |  0. Back",
        "menu_ui_choice": "Select Web UI action (1 = Enable Web UI | 2 = Disable | 3 = Change password | 0 = Back — enter 1 to enable)",
        "menu_ui_bind_hint": (
            "Note on bind address (where Web UI listens):\n"
            "  - VPS IPv4 ({default_bind}) or 0.0.0.0: access Web UI from an external browser and auto-open UFW port.\n"
            "  - 127.0.0.1: local VPS access only (use via SSH tunnel or reverse proxy)."
        ),
        "menu_ui_bind": "Web UI bind address",
        "menu_ui_port": "Web UI port",
        "menu_ui_user": "Admin username",
        "menu_ui_pw": "Admin password (>= 10 chars, input hidden for security)",
        "menu_ui_pw_new": "New password (>= 10 chars, input hidden for security)",
        "menu_ui_pw_confirm": "Confirm password (input hidden)",
        "menu_ui_pw_mismatch": "Confirmation password does not match. Please try again.",
        "menu_ui_pw_empty": "Web UI password cannot be empty",
        "menu_ui_tls_hint": "  (Y = encrypted HTTPS, recommended | n = plain HTTP)",
        "menu_ui_tls": "Enable HTTPS (TLS)? (Y/n)",
        "menu_ui_disabled": "Web UI disabled.",
        "menu_ui_pw_done": "Updated Web UI password for {user}.",
        "menu_update_url": "Release Base URL (Enter = use saved default config)",
        "menu_update_pin": "Expected manifest SHA-256 (Enter = skip check)",
        "menu_uninstall_confirm": "Type 'YES' to confirm complete uninstallation (Enter to cancel)",
        "menu_uninstall_cancelled": "Uninstall cancelled.",
        "menu_uninstall_purge_hint": "  (Y = delete all config files | n = keep config files)",
        "menu_uninstall_purge": "Delete /etc/ipv6proxy config files? (Y/n)",
        "menu_uninstall_done": "Uninstalled completely (removed_files={files}).",
    },
}


def _normalize_lang(value: str | None) -> str:
    if not value:
        return "vi"
    cleaned = value.strip().lower()
    return cleaned if cleaned in _VALID_LANGS else "vi"


def _resolve_default_lang() -> str:
    return _normalize_lang(os.environ.get("IPV6PROXY_LANG"))


def _peek_lang_from_argv(argv: Sequence[str]) -> str:
    lang = _resolve_default_lang()
    it = iter(argv)
    for token in it:
        if token == "--lang":
            nxt = next(it, None)
            if nxt is not None and nxt.strip().lower() in _VALID_LANGS:
                lang = nxt.strip().lower()
        elif token.startswith("--lang="):
            val = token.split("=", 1)[1].strip().lower()
            if val in _VALID_LANGS:
                lang = val
    return lang


def _t(lang: str, key: str, **kwargs: Any) -> str:
    catalog = _MESSAGES.get(_normalize_lang(lang), _MESSAGES["vi"])
    template = catalog[key]
    return template.format(**kwargs) if kwargs else template


class _MenuEOF(Exception):
    """Internal sentinel raised when interactive stdin reaches EOF."""


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return obj.to_dict()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _dump_json(payload: Any) -> str:
    return json.dumps(payload, indent=2, default=_json_default) + "\n"


def _write_line(stream: TextIO, text: str = "") -> None:
    stream.write(f"{text}\n")
    stream.flush()


def _should_use_color(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _write_error(stream: TextIO, text: str) -> None:
    formatted = f"\033[1;31m{text}\033[0m" if _should_use_color(stream) else text
    _write_line(stream, formatted)


def _write_warn(stream: TextIO, text: str) -> None:
    formatted = f"\033[1;33m{text}\033[0m" if _should_use_color(stream) else text
    _write_line(stream, formatted)


def _write_success(stream: TextIO, text: str) -> None:
    formatted = f"\033[1;32m{text}\033[0m" if _should_use_color(stream) else text
    _write_line(stream, formatted)


def _format_hyperlink(stream: TextIO, url: str) -> str:
    if _should_use_color(stream):
        return f"\033]8;;{url}\033\\\033[1;4;36m{url}\033[0m\033]8;;\033\\"
    return url


def _write_ui_enabled_summary(
    stream: TextIO,
    manager: ProxyManager,
    res: dict[str, Any],
    *,
    user: str,
    lang: str,
) -> None:
    scheme = "https" if res["ui_tls"] else "http"
    bind_host = str(res["ui_bind"])
    if bind_host == "0.0.0.0":
        try:
            pub_ipv4 = manager.store.load_config().public_ipv4.strip()
        except Exception:
            pub_ipv4 = ""
        display_host = pub_ipv4 or "0.0.0.0"
    else:
        display_host = bind_host
    url = f"{scheme}://{display_host}:{res['ui_port']}"
    _write_success(stream, _t(lang, "ui_enabled_success", user=user))
    prefix = _t(lang, "ui_open_url_prefix")
    hint = _t(lang, "ui_open_url_hint")
    link = _format_hyperlink(stream, url)
    if _should_use_color(stream):
        _write_line(stream, f"\033[1;32m{prefix}\033[0m{link}{hint}")
    else:
        _write_line(stream, f"{prefix}{link}{hint}")


def _redact_secrets(text: str, secrets_list: Sequence[str]) -> str:
    redacted = text
    unique = sorted({s for s in secrets_list if s}, key=len, reverse=True)
    for secret in unique:
        redacted = redacted.replace(secret, "***")
    return redacted


def _resolve_ipv6_and_subnet(
    primary_ipv6: str | None,
    netmask: str | None,
    subnet_cidr: str | None,
) -> tuple[str | None, str | None]:
    """Resolve primary IPv6 and subnet CIDR from primary IPv6, netmask/prefix, and explicit subnet."""
    raw_primary = primary_ipv6.strip() if primary_ipv6 is not None else ""
    clean_primary_in = raw_primary or None

    raw_netmask = netmask.strip() if netmask is not None else ""
    clean_netmask_in = raw_netmask or None

    raw_subnet = subnet_cidr.strip() if subnet_cidr is not None else ""
    clean_subnet_in = raw_subnet or None

    prefix: int | None = None
    if clean_netmask_in is not None:
        stripped = clean_netmask_in[1:] if clean_netmask_in.startswith("/") else clean_netmask_in
        if not stripped or not stripped.isascii() or not stripped.isdigit():
            raise ProxyServiceError(
                f"Invalid IPv6 netmask {netmask!r}: expected an integer prefix length 1..126"
            )
        prefix = int(stripped)
        if not (1 <= prefix <= 126):
            raise ProxyServiceError(
                f"Invalid IPv6 netmask {netmask!r}: prefix length must be between 1 and 126"
            )

    clean_primary: str | None = None
    derived_subnet: str | None = None

    if clean_primary_in is not None:
        if "/" in clean_primary_in:
            try:
                iface = ipaddress.IPv6Interface(clean_primary_in)
            except ValueError as exc:
                raise ProxyServiceError(f"Invalid primary IPv6 {primary_ipv6!r}: {exc}") from exc
            derived_subnet = str(iface.network)
            clean_primary = str(iface.ip) if iface.ip != iface.network.network_address else None
        else:
            try:
                addr = ipaddress.IPv6Address(clean_primary_in)
            except ValueError as exc:
                raise ProxyServiceError(f"Invalid primary IPv6 {primary_ipv6!r}: {exc}") from exc
            clean_primary = str(addr)
            if prefix is not None:
                derived_subnet = str(ipaddress.IPv6Interface(f"{clean_primary}/{prefix}").network)

    if clean_subnet_in is not None:
        if "/" not in clean_subnet_in and prefix is not None:
            final_subnet: str | None = f"{clean_subnet_in}/{prefix}"
        else:
            final_subnet = clean_subnet_in
    else:
        final_subnet = derived_subnet

    return (clean_primary, final_subnet)


def _parse_ports_csv(raw: str) -> list[int]:
    if not raw or not raw.strip():
        raise ProxyServiceError("Port list cannot be empty")
    ports: list[int] = []
    seen: set[int] = set()
    for token in raw.split(","):
        cleaned = token.strip()
        if not cleaned:
            raise ProxyServiceError(f"Invalid port list {raw!r}: empty entry")
        if not cleaned.isdigit():
            raise ProxyServiceError(f"Invalid port {cleaned!r}: must be an integer 1024..65535")
        port = validate_port(int(cleaned))
        if port not in seen:
            seen.add(port)
            ports.append(port)
    return ports


def _resolve_env_secret(env_var: str, label: str, secrets_list: list[str]) -> str:
    value = os.environ.get(env_var)
    if value is None or not value:
        raise ProxyServiceError(f"Environment variable {env_var!r} for {label} is unset or empty")
    secrets_list.append(value)
    return value


def _read_ui_password(
    stdin: TextIO | None,
    stdout: TextIO,
    secrets_list: list[str],
    prompt: str = "Web UI admin password (min 10 chars): ",
) -> str:
    if stdin is None:
        secret = getpass.getpass(prompt)
    else:
        stdout.write(prompt)
        stdout.flush()
        line = stdin.readline()
        if line == "":
            raise ProxyServiceError("No password provided on stdin")
        secret = line.rstrip("\r\n")
    if secret:
        secrets_list.append(secret)
    if not secret:
        raise ProxyServiceError("Web UI admin password cannot be empty")
    return secret


def _build_default_manager() -> ProxyManager:
    runner = SubprocessRunner()
    store = JsonStore()
    ui_auth = UiAuthManager(store)
    return ProxyManager(runner, store, ui_auth)


def build_parser(lang: str | None = None) -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser with all subcommands."""
    resolved_lang = _resolve_default_lang() if lang is None else _normalize_lang(lang)

    lang_parent = argparse.ArgumentParser(add_help=False)
    lang_parent.add_argument(
        "--lang",
        choices=_VALID_LANGS,
        default=argparse.SUPPRESS,
        help=argparse.SUPPRESS,
    )

    parser = argparse.ArgumentParser(
        prog="ipv6proxy",
        description=_t(resolved_lang, "cli_desc"),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--lang",
        choices=_VALID_LANGS,
        default=resolved_lang,
        help=_t(resolved_lang, "help_lang"),
    )

    subparsers = parser.add_subparsers(dest="command")

    # menu
    subparsers.add_parser("menu", parents=[lang_parent], help=_t(resolved_lang, "cmd_menu_help"))

    # status
    p_status = subparsers.add_parser("status", parents=[lang_parent], help=_t(resolved_lang, "cmd_status_help"))
    p_status.add_argument("--json", action="store_true", help="Output JSON.")

    # net-setup
    p_net_setup = subparsers.add_parser("net-setup", parents=[lang_parent], help=_t(resolved_lang, "cmd_net_setup_help"))
    p_net_setup.add_argument("--subnet", dest="subnet_cidr", default=None, help="IPv6 subnet CIDR (e.g. 2001:db8:1::/64).")
    p_net_setup.add_argument("--gateway", dest="gateway_ipv6", default=None, help="IPv6 default gateway.")
    p_net_setup.add_argument("--iface", dest="interface", default=None, help="Network interface name.")
    p_net_setup.add_argument(
        "--mode",
        dest="routing_mode",
        choices=sorted(VALID_ROUTING_MODES),
        default=None,
        help="IPv6 routing mode.",
    )
    p_net_setup.add_argument("--public-ipv4", dest="public_ipv4", default=None, help="Public IPv4 shown in exports.")
    p_net_setup.add_argument("--bind-ipv4", dest="bind_ipv4", default=None, help="Local IPv4 bind address for 3proxy.")
    p_net_setup.add_argument("--primary-ipv6", dest="primary_ipv6", default=None, help="Primary host IPv6 to protect.")
    p_net_setup.add_argument(
        "--netmask",
        dest="netmask",
        default=None,
        help="IPv6 netmask/prefix length (e.g. 80 or /80), combined with --primary-ipv6 to compute subnet CIDR.",
    )
    p_net_setup.add_argument("--auto", action="store_true", help="Auto-detect missing network settings and probe public IPv4.")
    p_net_setup.add_argument("--json", action="store_true", help="Output JSON.")

    # net-apply / net-clear
    subparsers.add_parser("net-apply", parents=[lang_parent], help=_t(resolved_lang, "cmd_net_apply_help"))
    subparsers.add_parser("net-clear", parents=[lang_parent], help=_t(resolved_lang, "cmd_net_clear_help"))

    # create
    p_create = subparsers.add_parser("create", parents=[lang_parent], help=_t(resolved_lang, "cmd_create_help"))
    p_create.add_argument("--count", type=int, required=True, help="Number of proxies to create.")
    p_create.add_argument("--start-port", type=int, default=10000, help="First candidate TCP port (default: 10000).")
    p_create.add_argument(
        "--protocol",
        choices=("http", "socks5", "both"),
        default="http",
        help="Proxy protocol (default: http).",
    )
    p_create.add_argument(
        "--auth-mode",
        choices=_AUTH_MODES,
        default="shared",
        help="Credential mode: shared, random, or none (default: shared).",
    )
    p_create.add_argument("--user", dest="user", default=None, help="Shared proxy username.")
    p_create.add_argument("--pass", dest="password", default=None, help="Shared proxy password.")
    p_create.add_argument("--pass-env", dest="pass_env", default=None, help="Env var holding shared proxy password.")
    p_create.add_argument("--replace", action="store_true", help="Replace existing proxies instead of appending.")
    p_create.add_argument("--force-ssh-port", type=int, default=None, help="Fallback SSH port if SSH detection fails.")
    p_create.add_argument("--json", action="store_true", help="Output JSON.")

    # list
    p_list = subparsers.add_parser("list", parents=[lang_parent], help=_t(resolved_lang, "cmd_list_help"))
    p_list.add_argument(
        "--protocol",
        choices=sorted(VALID_PROXY_PROTOCOLS),
        default=None,
        help="Filter by protocol.",
    )
    p_list.add_argument("--json", action="store_true", help="Output JSON.")

    # export
    p_export = subparsers.add_parser("export", parents=[lang_parent], help=_t(resolved_lang, "cmd_export_help"))
    p_export.add_argument("--output", default=None, help="Write exported proxies to FILE.")
    p_export.add_argument(
        "--protocol",
        choices=sorted(VALID_PROXY_PROTOCOLS),
        default=None,
        help="Filter by protocol.",
    )
    p_export.add_argument(
        "--format",
        dest="fmt",
        choices=_EXPORT_FORMATS,
        default="ip:port:user:pass",
        help="Export format (default: ip:port:user:pass).",
    )

    # rotate
    p_rotate = subparsers.add_parser("rotate", parents=[lang_parent], help=_t(resolved_lang, "cmd_rotate_help"))
    rot_group = p_rotate.add_mutually_exclusive_group(required=True)
    rot_group.add_argument("--all", action="store_true", help="Rotate all existing proxies.")
    rot_group.add_argument("--ports", default=None, help="Comma-separated proxy ports to rotate.")
    p_rotate.add_argument("--json", action="store_true", help="Output JSON.")

    # passwd
    p_passwd = subparsers.add_parser("passwd", parents=[lang_parent], help=_t(resolved_lang, "cmd_passwd_help"))
    p_passwd.add_argument(
        "--auth-mode",
        choices=_AUTH_MODES,
        default=None,
        help="Switch authentication mode (shared, random, or none).",
    )
    p_passwd.add_argument(
        "--no-auth",
        action="store_true",
        help="Disable authentication on selected proxies (equivalent to --auth-mode none).",
    )
    p_passwd.add_argument("--random", action="store_true", help="Generate unique random credentials per proxy.")
    p_passwd.add_argument("--user", dest="user", default=None, help="New username.")
    p_passwd.add_argument("--pass", dest="password", default=None, help="New password.")
    p_passwd.add_argument("--pass-env", dest="pass_env", default=None, help="Env var holding new password.")
    p_passwd.add_argument("--ports", default=None, help="Comma-separated proxy ports to update.")
    p_passwd.add_argument("--json", action="store_true", help="Output JSON.")

    # check
    p_check = subparsers.add_parser("check", parents=[lang_parent], help=_t(resolved_lang, "cmd_check_help"))
    p_check.add_argument("--ports", default=None, help="Comma-separated proxy ports to check.")
    p_check.add_argument("--workers", type=int, default=25, help="Concurrent worker count (default: 25).")
    p_check.add_argument("--timeout", type=float, default=8.0, help="Per-proxy check timeout in seconds (default: 8.0).")
    p_check.add_argument("--allow-partial", action="store_true", help="Exit 0 even if some or all checks fail.")
    p_check.add_argument("--json", action="store_true", help="Output JSON.")

    # delete
    p_delete = subparsers.add_parser("delete", parents=[lang_parent], help=_t(resolved_lang, "cmd_delete_help"))
    del_group = p_delete.add_mutually_exclusive_group(required=True)
    del_group.add_argument("--all", action="store_true", help="Delete all proxies.")
    del_group.add_argument("--ports", default=None, help="Comma-separated proxy ports to delete.")
    p_delete.add_argument("--force-ssh-port", type=int, default=None, help="Fallback SSH port if SSH detection fails.")
    p_delete.add_argument("--json", action="store_true", help="Output JSON.")

    # ui
    p_ui = subparsers.add_parser("ui", parents=[lang_parent], help=_t(resolved_lang, "cmd_ui_help"))
    ui_sub = p_ui.add_subparsers(dest="ui_command")

    p_ui_enable = ui_sub.add_parser("enable", parents=[lang_parent], help=_t(resolved_lang, "cmd_ui_enable_help"))
    p_ui_enable.add_argument("--bind", default="127.0.0.1", help="Bind IP (e.g. 127.0.0.1 or 0.0.0.0).")
    p_ui_enable.add_argument("--port", type=int, default=8443, help="TCP port for Web UI (default: 8443).")
    p_ui_enable.add_argument("--user", default="admin", help="Admin username (default: admin).")
    p_ui_enable.add_argument("--pass-env", dest="pass_env", default=None, help="Env var holding admin password.")
    p_ui_enable.add_argument("--no-tls", action="store_true", help="Serve plain HTTP instead of HTTPS.")
    p_ui_enable.add_argument("--force-ssh-port", type=int, default=None, help="Fallback SSH port if SSH detection fails.")
    p_ui_enable.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui_disable = ui_sub.add_parser("disable", parents=[lang_parent], help=_t(resolved_lang, "cmd_ui_disable_help"))
    p_ui_disable.add_argument("--force-ssh-port", type=int, default=None, help="Fallback SSH port if SSH detection fails.")
    p_ui_disable.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui_passwd = ui_sub.add_parser("passwd", parents=[lang_parent], help=_t(resolved_lang, "cmd_ui_passwd_help"))
    p_ui_passwd.add_argument("--user", default="admin", help="Admin username (default: admin).")
    p_ui_passwd.add_argument("--pass-env", dest="pass_env", default=None, help="Env var holding admin password.")
    p_ui_passwd.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui_status = ui_sub.add_parser("status", parents=[lang_parent], help=_t(resolved_lang, "cmd_ui_status_help"))
    p_ui_status.add_argument("--json", action="store_true", help="Output JSON.")

    p_ui_serve = ui_sub.add_parser("serve", parents=[lang_parent], help=_t(resolved_lang, "cmd_ui_serve_help"))
    p_ui_serve.add_argument("--host", default=None, help="Override configured bind address.")
    p_ui_serve.add_argument("--port", type=int, default=None, help="Override configured port.")
    p_ui_serve.add_argument("--no-tls", action="store_true", help="Disable TLS regardless of config.")

    # update
    p_update = subparsers.add_parser("update", parents=[lang_parent], help=_t(resolved_lang, "cmd_update_help"))
    p_update.add_argument("--base-url", default=None, help="Release base URL (overrides saved script_base_url).")
    p_update.add_argument("--token-env", default=None, help="Env var holding optional Bearer download token.")
    p_update.add_argument("--allow-insecure-http", action="store_true", help="Allow plain http:// release URL.")
    p_update.add_argument(
        "--expected-manifest-sha256",
        default=None,
        help="Expected 64-char hex SHA-256 of manifest.sha256.",
    )

    # uninstall
    p_uninstall = subparsers.add_parser("uninstall", parents=[lang_parent], help=_t(resolved_lang, "cmd_uninstall_help"))
    p_uninstall.add_argument("--yes", action="store_true", help="Confirm uninstallation without prompting.")
    p_uninstall.add_argument("--keep-config", action="store_true", help="Preserve /etc/ipv6proxy JSON config/state.")
    p_uninstall.add_argument("--json", action="store_true", help="Output JSON.")

    return parser


def _format_status(status: dict[str, Any], *, lang: str = "vi") -> str:
    ram = status.get("ram", {})
    disk = status.get("disk", {})
    subnet = status.get("subnet", {})
    proxies = status.get("proxies", {})
    cfg = status.get("config", {})
    services = status.get("services", {})
    uncfg = _t(lang, "unconfigured")
    none_val = _t(lang, "none_val")

    lines = [
        "=== ipv6proxy Status ===",
        f"{_t(lang, 'status_iface')}{cfg.get('interface') or uncfg}",
        f"{_t(lang, 'status_mode')}{cfg.get('routing_mode', '')}",
        f"{_t(lang, 'status_bind_v4')}{cfg.get('bind_ipv4', '')}",
        f"{_t(lang, 'status_pub_v4')}{cfg.get('public_ipv4') or none_val}",
        f"{_t(lang, 'status_prim_v6')}{cfg.get('primary_ipv6') or none_val}",
        f"{_t(lang, 'status_gw_v6')}{cfg.get('gateway_ipv6') or none_val}",
        (
            _t(
                lang,
                "status_subnet_cfg",
                cidr=subnet.get("cidr"),
                usable=subnet.get("total_usable"),
                used=subnet.get("used"),
                avail=subnet.get("available"),
            )
            if subnet.get("configured")
            else _t(lang, "status_subnet_uncfg")
        ),
        _t(
            lang,
            "status_proxies",
            total=proxies.get("total", 0),
            http=proxies.get("http", 0),
            socks5=proxies.get("socks5", 0),
        ),
        _t(
            lang,
            "status_ram",
            total=ram.get("total_mb"),
            avail=ram.get("available_mb"),
            used=ram.get("used_mb"),
        ),
        _t(
            lang,
            "status_disk",
            total=disk.get("total_mb"),
            free=disk.get("free_mb"),
            used=disk.get("used_mb"),
        ),
        _t(
            lang,
            "status_ui",
            enabled=cfg.get("ui_enabled"),
            bind=cfg.get("ui_bind"),
            port=cfg.get("ui_port"),
            tls=cfg.get("ui_tls"),
        ),
        _t(lang, "status_services"),
    ]
    for unit, info in services.items():
        rss = f" rss={info['rss_mb']}MB" if info.get("rss_mb") is not None else ""
        lines.append(f"  - {unit}: {info.get('state', 'unknown')}{rss}")
    return "\n".join(lines)


def _format_proxy_table(proxies: list[Any], host: str, *, lang: str = "vi") -> str:
    if not proxies:
        return _t(lang, "no_proxies")
    lines = [f"{'PORT':<7} {'PROTO':<7} {'USERNAME':<16} {'IPV6':<40} {'HOST'}"]
    for entry in proxies:
        uname = entry.username if getattr(entry, "username", "") else "(no-auth)"
        lines.append(
            f"{entry.port:<7} {entry.protocol:<7} {uname:<16} {entry.ipv6:<40} {host}"
        )
    return "\n".join(lines)


def _display_host_from_manager(manager: ProxyManager) -> str:
    cfg = manager.store.load_config()
    if cfg.public_ipv4.strip():
        return cfg.public_ipv4.strip()
    if cfg.bind_ipv4.strip() and cfg.bind_ipv4.strip() != "0.0.0.0":
        return cfg.bind_ipv4.strip()
    return "127.0.0.1"


def _usable_nonloopback_ipv4(raw: str | None) -> str | None:
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    try:
        addr = ipaddress.IPv4Address(cleaned)
    except ValueError:
        return None
    if addr.is_unspecified or addr.is_loopback:
        return None
    return str(addr)


def _default_ui_bind_from_manager(manager: ProxyManager) -> str:
    try:
        cfg = manager.store.load_config()
    except Exception:
        cfg = None
    if cfg is not None:
        for candidate in (cfg.bind_ipv4, cfg.public_ipv4):
            valid = _usable_nonloopback_ipv4(candidate)
            if valid is not None:
                return valid
    try:
        detected = detect_network_info(manager.runner, probe_public_ipv4=False)
    except Exception:
        detected = None
    if detected is not None:
        valid = _usable_nonloopback_ipv4(detected.bind_ipv4)
        if valid is not None:
            return valid
    return "0.0.0.0"


def _run_update(
    manager: ProxyManager,
    *,
    base_url: str | None,
    token_env: str | None,
    allow_insecure_http: bool,
    expected_manifest_sha256: str | None,
    secrets_list: list[str],
    stdout: TextIO,
    stderr: TextIO,
    lang: str = "vi",
) -> None:
    config = manager.store.load_config()
    resolved_url = (
        base_url
        if base_url is not None
        else (config.script_base_url or os.environ.get("SCRIPT_BASE_URL", ""))
    ).strip().rstrip("/")

    if not resolved_url or "<OWNER>/<REPO>" in resolved_url:
        raise ProxyServiceError(
            "Release base URL is not configured; pass --base-url or set script_base_url in config.json"
        )
    if any(ch.isspace() for ch in resolved_url):
        raise ProxyServiceError("Invalid release base URL: must not contain whitespace")

    lower_url = resolved_url.lower()
    if lower_url.startswith("http://"):
        if not allow_insecure_http:
            raise ProxyServiceError(
                f"Insecure http:// URL rejected ({resolved_url!r}). Use https:// or pass --allow-insecure-http"
            )
        _write_warn(stderr, _t(lang, "update_http_warn"))
    elif not lower_url.startswith("https://"):
        raise ProxyServiceError(
            f"Unsupported URL scheme in {resolved_url!r}; only https:// (or http:// with --allow-insecure-http) is allowed"
        )

    pin_hex = (
        expected_manifest_sha256
        if expected_manifest_sha256 is not None
        else os.environ.get("EXPECTED_MANIFEST_SHA256", "")
    ).strip()
    if pin_hex and not _SHA256_RE.match(pin_hex):
        raise ProxyServiceError("Invalid --expected-manifest-sha256: must be 64 hexadecimal characters")

    token = ""
    if token_env is not None:
        token = _resolve_env_secret(token_env, "update bearer token", secrets_list)
    else:
        env_token = os.environ.get("SCRIPT_AUTH_TOKEN", "")
        if env_token:
            secrets_list.append(env_token)
            token = env_token
    if "\n" in token or "\r" in token:
        raise ProxyServiceError("Invalid bearer token: must not contain newline characters")

    proto_spec = "=https,http" if allow_insecure_http else "=https"

    def _download(url: str, dest: Path) -> None:
        if token:
            escaped = token.replace("\\", "\\\\").replace('"', '\\"')
            curl_cfg = f'header = "Authorization: Bearer {escaped}"\n'
            cmd = [
                "curl",
                "-K",
                "-",
                "--fail",
                "--show-error",
                "--silent",
                "--location",
                "--proto",
                proto_spec,
                "-o",
                str(dest),
                url,
            ]
            manager.runner.run(cmd, input_text=curl_cfg, timeout=60.0, check=True)
        else:
            cmd = [
                "curl",
                "--fail",
                "--show-error",
                "--silent",
                "--location",
                "--proto",
                proto_spec,
                "-o",
                str(dest),
                url,
            ]
            manager.runner.run(cmd, timeout=60.0, check=True)

    with tempfile.TemporaryDirectory(prefix="ipv6proxy-update-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        manifest_path = tmp_path / "manifest.sha256"
        install_sh_path = tmp_path / "install.sh"

        _download(f"{resolved_url}/manifest.sha256", manifest_path)
        _download(f"{resolved_url}/install.sh", install_sh_path)

        if pin_hex:
            manager.runner.run(
                ["sha256sum", "-c", "-"],
                input_text=f"{pin_hex.lower()}  {manifest_path}\n",
                check=True,
            )

        manifest_text = (
            manager.runner.read_text(manifest_path)
            if manager.runner.path_exists(manifest_path)
            else manifest_path.read_text(encoding="utf-8")
        )
        install_sha: str | None = None
        for line in manifest_text.splitlines():
            match = _MANIFEST_INSTALLER_RE.match(line.strip("\r"))
            if match:
                install_sha = match.group(1).lower()
                break
        if install_sha is None:
            raise ProxyServiceError("manifest.sha256 missing a valid SHA-256 entry for install.sh")

        manager.runner.run(
            ["sha256sum", "-c", "-"],
            input_text=f"{install_sha}  {install_sh_path}\n",
            check=True,
        )

        bash_cmd = [
            "bash",
            str(install_sh_path),
            "--update",
            "--base-url",
            resolved_url,
        ]
        if allow_insecure_http:
            bash_cmd.append("--allow-insecure-http")
        if pin_hex:
            bash_cmd.extend(["--expected-manifest-sha256", pin_hex.lower()])

        env = {**os.environ, "SCRIPT_AUTH_TOKEN": token} if token else None
        result = manager.runner.run(bash_cmd, timeout=300.0, check=True, env=env)
        if result.stdout.strip():
            _write_line(stdout, result.stdout.rstrip())
        else:
            _write_line(stdout, _t(lang, "update_done", url=resolved_url))


def _handle_status(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO, *, lang: str) -> int:
    status = manager.get_status()
    if args.json:
        stdout.write(_dump_json(status))
        stdout.flush()
    else:
        _write_line(stdout, _format_status(status, lang=lang))
    return 0


def _handle_net_setup(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO, *, lang: str) -> int:
    primary_ipv6, subnet_cidr = _resolve_ipv6_and_subnet(
        args.primary_ipv6,
        args.netmask,
        args.subnet_cidr,
    )
    cfg = manager.setup_network(
        subnet_cidr=subnet_cidr,
        gateway_ipv6=args.gateway_ipv6,
        interface=args.interface,
        routing_mode=args.routing_mode,
        public_ipv4=args.public_ipv4,
        bind_ipv4=args.bind_ipv4,
        primary_ipv6=primary_ipv6,
        enable_ipv6_flag=True,
        probe_public_ipv4=bool(args.auto),
    )
    if args.json:
        stdout.write(_dump_json(cfg.to_dict()))
        stdout.flush()
    else:
        none_val = _t(lang, "none_val")
        _write_line(
            stdout,
            _t(
                lang,
                "net_configured",
                iface=cfg.interface,
                mode=cfg.routing_mode,
                subnet=cfg.subnet_cidr,
                gw=cfg.gateway_ipv6 or none_val,
                pub_v4=cfg.public_ipv4 or none_val,
                bind_v4=cfg.bind_ipv4,
            ),
        )
    return 0


def _handle_create(
    args: argparse.Namespace,
    manager: ProxyManager,
    secrets_list: list[str],
    stdout: TextIO,
    *,
    lang: str,
) -> int:
    if args.password is not None and args.pass_env is not None:
        raise ProxyServiceError("Cannot specify both --pass and --pass-env")

    shared_pass: str | None
    if args.pass_env is not None:
        shared_pass = _resolve_env_secret(args.pass_env, "proxy password", secrets_list)
    else:
        shared_pass = args.password
        if shared_pass:
            secrets_list.append(shared_pass)

    if args.auth_mode in ("random", "none") and (args.user is not None or shared_pass is not None):
        raise ProxyServiceError(
            f"--user, --pass, and --pass-env cannot be used with --auth-mode {args.auth_mode}"
        )

    res = manager.create_proxies(
        count=args.count,
        start_port=args.start_port,
        protocol=args.protocol,
        auth_mode=args.auth_mode,
        shared_user=args.user,
        shared_pass=shared_pass,
        replace_existing=bool(args.replace),
        force_ssh_port=args.force_ssh_port,
    )
    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(
            stdout,
            _t(lang, "created_proxies", count=len(res["created"]), total=res["total"]),
        )
        if args.auth_mode == "none":
            _write_warn(stdout, _t(lang, "warn_no_auth"))
        for warn in res.get("warnings", []):
            _write_warn(stdout, f"[WARN] {warn}")
    return 0


def _handle_list(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO, *, lang: str) -> int:
    proxies = manager.list_proxies(protocol_filter=args.protocol)
    if args.json:
        stdout.write(_dump_json([entry.to_dict() for entry in proxies]))
        stdout.flush()
    else:
        host = _display_host_from_manager(manager)
        _write_line(stdout, _format_proxy_table(proxies, host, lang=lang))
    return 0


def _handle_export(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO, *, lang: str) -> int:
    exported = manager.export_proxies(fmt=args.fmt, protocol_filter=args.protocol)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(exported)
        _write_line(stdout, _t(lang, "exported_to", path=out_path))
    else:
        stdout.write(exported)
        stdout.flush()
    return 0


def _handle_rotate(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO, *, lang: str) -> int:
    ports = None if args.all else _parse_ports_csv(args.ports)
    res = manager.rotate_proxies(ports=ports)
    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(
            stdout,
            _t(lang, "rotated_proxies", count=len(res["rotated"]), total=res["total"]),
        )
    return 0


def _handle_passwd(
    args: argparse.Namespace,
    manager: ProxyManager,
    secrets_list: list[str],
    stdout: TextIO,
    *,
    lang: str,
) -> int:
    effective_auth_mode: str | None = args.auth_mode
    if args.no_auth:
        if effective_auth_mode is not None and effective_auth_mode != "none":
            raise ProxyServiceError("--no-auth cannot be combined with --auth-mode other than 'none'")
        effective_auth_mode = "none"

    if args.random:
        if effective_auth_mode is not None and effective_auth_mode != "random":
            raise ProxyServiceError(f"--random cannot be combined with --auth-mode {effective_auth_mode}")
        effective_auth_mode = "random"

    if args.password is not None and args.pass_env is not None:
        raise ProxyServiceError("Cannot specify both --pass and --pass-env")

    password: str | None
    if args.pass_env is not None:
        password = _resolve_env_secret(args.pass_env, "proxy password", secrets_list)
    else:
        password = args.password
        if password:
            secrets_list.append(password)

    if effective_auth_mode in ("random", "none") and (args.user is not None or password is not None):
        raise ProxyServiceError(
            f"--user, --pass, and --pass-env cannot be used with auth mode {effective_auth_mode!r}"
        )

    ports = _parse_ports_csv(args.ports) if args.ports is not None else None
    if effective_auth_mode == "random":
        if args.auth_mode == "random":
            res = manager.update_credentials(ports=ports, random_per_proxy=True, auth_mode="random")
        else:
            res = manager.update_credentials(ports=ports, random_per_proxy=True)
    elif effective_auth_mode == "none":
        res = manager.update_credentials(ports=ports, auth_mode="none")
    else:
        if args.user is None and password is None:
            raise ProxyServiceError(
                "Provide --random, --no-auth / --auth-mode none, or --user / --pass / --pass-env"
            )
        kwargs: dict[str, Any] = {
            "username": args.user,
            "password": password,
            "ports": ports,
            "random_per_proxy": False,
        }
        if effective_auth_mode == "shared":
            kwargs["auth_mode"] = "shared"
        res = manager.update_credentials(**kwargs)

    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(stdout, _t(lang, "updated_creds", count=len(res["updated"])))
        if effective_auth_mode == "none":
            _write_warn(stdout, _t(lang, "warn_no_auth"))
    return 0


def _handle_check(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO, *, lang: str) -> int:
    ports = _parse_ports_csv(args.ports) if args.ports is not None else None
    summary = manager.check_proxies(
        ports=ports,
        max_workers=args.workers,
        timeout=args.timeout,
    )
    if args.json:
        stdout.write(_dump_json(summary))
        stdout.flush()
    else:
        _write_line(
            stdout,
            _t(
                lang,
                "checked_summary",
                total=summary["total"],
                passed=summary["passed"],
                failed=summary["failed"],
                avg=summary["avg_latency_ms"],
            ),
        )
        for item in summary.get("results", []):
            state = "OK" if item.get("ok") else f"FAIL ({item.get('error')})"
            _write_line(
                stdout,
                f"  - port={item.get('port')} proto={item.get('protocol')} "
                f"expected={item.get('expected_ipv6')} observed={item.get('observed_ipv6')} -> {state}",
            )

    if (summary["failed"] > 0 or summary["total"] == 0) and not args.allow_partial:
        return 1
    return 0


def _handle_delete(args: argparse.Namespace, manager: ProxyManager, stdout: TextIO, *, lang: str) -> int:
    ports = None if args.all else _parse_ports_csv(args.ports)
    res = manager.delete_proxies(ports=ports, force_ssh_port=args.force_ssh_port)
    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(
            stdout,
            _t(lang, "deleted_proxies", count=len(res["deleted"]), remaining=res["remaining"]),
        )
    return 0


def _handle_ui(
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
    manager: ProxyManager,
    secrets_list: list[str],
    stdin: TextIO | None,
    stdout: TextIO,
    *,
    lang: str,
) -> int:
    ui_cmd = getattr(args, "ui_command", None)
    if not ui_cmd:
        parser.parse_args(["ui", "--help"])
        return 2

    if ui_cmd == "enable":
        if args.pass_env is not None:
            password = _resolve_env_secret(args.pass_env, "Web UI admin password", secrets_list)
        else:
            password = _read_ui_password(
                stdin,
                stdout,
                secrets_list,
                prompt=_t(lang, "ui_pw_prompt"),
            )
        res = manager.enable_ui(
            bind=args.bind,
            port=args.port,
            username=args.user,
            password=password,
            tls=not args.no_tls,
            force_ssh_port=args.force_ssh_port,
        )
        if args.json:
            stdout.write(_dump_json(res))
            stdout.flush()
        else:
            _write_ui_enabled_summary(stdout, manager, res, user=args.user, lang=lang)
        return 0

    if ui_cmd == "disable":
        res = manager.disable_ui(force_ssh_port=args.force_ssh_port)
        if args.json:
            stdout.write(_dump_json(res))
            stdout.flush()
        else:
            _write_line(stdout, _t(lang, "ui_disabled"))
        return 0

    if ui_cmd == "passwd":
        if args.pass_env is not None:
            password = _resolve_env_secret(args.pass_env, "Web UI admin password", secrets_list)
        else:
            password = _read_ui_password(
                stdin,
                stdout,
                secrets_list,
                prompt=_t(lang, "ui_pw_prompt"),
            )
        manager.set_ui_password(args.user, password)
        if args.json:
            stdout.write(_dump_json({"updated": True, "username": args.user}))
            stdout.flush()
        else:
            _write_line(stdout, _t(lang, "ui_pw_updated", user=args.user))
        return 0

    if ui_cmd == "status":
        status = manager.get_status()
        cfg = status.get("config", {})
        svc = status.get("services", {}).get("ipv6proxy-ui", {})
        payload = {
            "ui_enabled": cfg.get("ui_enabled", False),
            "ui_bind": cfg.get("ui_bind", "127.0.0.1"),
            "ui_port": cfg.get("ui_port", 8443),
            "ui_tls": cfg.get("ui_tls", True),
            "auth_configured": manager.ui_auth.is_configured(),
            "service": svc,
        }
        if args.json:
            stdout.write(_dump_json(payload))
            stdout.flush()
        else:
            _write_line(
                stdout,
                _t(
                    lang,
                    "ui_status_line",
                    enabled=payload["ui_enabled"],
                    bind=payload["ui_bind"],
                    port=payload["ui_port"],
                    tls=payload["ui_tls"],
                    auth=payload["auth_configured"],
                    state=svc.get("state", "unknown"),
                ),
            )
        return 0

    if ui_cmd == "serve":
        from .ui_server import run_ui_server

        run_ui_server(
            manager,
            host=args.host,
            port=args.port,
            tls=False if args.no_tls else None,
        )
        return 0

    raise ProxyServiceError(f"Unknown ui subcommand: {ui_cmd}")


def _handle_uninstall(
    args: argparse.Namespace,
    manager: ProxyManager,
    stdin: TextIO | None,
    stdout: TextIO,
    *,
    lang: str,
) -> int:
    if not args.yes:
        inp = stdin if stdin is not None else sys.stdin
        stdout.write(_t(lang, "uninstall_confirm"))
        stdout.flush()
        reply = inp.readline()
        if reply.strip().lower() not in {"y", "yes"}:
            _write_line(stdout, _t(lang, "uninstall_cancelled"))
            return 1

    res = manager.uninstall(purge_config=not args.keep_config)
    if args.json:
        stdout.write(_dump_json(res))
        stdout.flush()
    else:
        _write_line(
            stdout,
            _t(
                lang,
                "uninstall_done",
                files=len(res["removed_files"]),
                rules=res["removed_ufw_rules"],
                purged=res["purged_config"],
            ),
        )
    return 0


def _menu_prompt(
    inp: TextIO,
    out: TextIO,
    label: str,
    *,
    default: str | None = None,
    lang: str = "vi",
) -> str:
    suffix = _t(lang, "menu_default_suffix", default=default) if default is not None else ""
    out.write(f"{label}{suffix}: ")
    out.flush()
    line = inp.readline()
    if line == "":
        raise _MenuEOF()
    cleaned = line.rstrip("\r\n").strip()
    if not cleaned and default is not None:
        return default
    return cleaned


def _menu_prompt_optional(
    inp: TextIO,
    out: TextIO,
    label: str,
    *,
    lang: str = "vi",
) -> str | None:
    val = _menu_prompt(inp, out, label, lang=lang)
    return val if val else None


def _menu_prompt_secret(inp: TextIO, out: TextIO, label: str, secrets_list: list[str]) -> str:
    if inp is sys.stdin and getattr(inp, "isatty", lambda: False)():
        secret = getpass.getpass(f"{label}: ")
    else:
        out.write(f"{label}: ")
        out.flush()
        line = inp.readline()
        if line == "":
            raise _MenuEOF()
        secret = line.rstrip("\r\n")
    if secret:
        secrets_list.append(secret)
    return secret


def _menu_render(out: TextIO, *, lang: str = "vi") -> None:
    menu_lines = [
        "",
        "==========================================",
        _t(lang, "menu_title"),
        "==========================================",
        _t(lang, "menu_1"),
        _t(lang, "menu_2"),
        _t(lang, "menu_3"),
        _t(lang, "menu_4"),
        _t(lang, "menu_5"),
        _t(lang, "menu_6"),
        _t(lang, "menu_7"),
        _t(lang, "menu_8"),
        _t(lang, "menu_9"),
        _t(lang, "menu_10"),
        _t(lang, "menu_11"),
        _t(lang, "menu_12"),
        _t(lang, "menu_0"),
        "------------------------------------------",
    ]
    for line in menu_lines:
        _write_line(out, line)


def run_interactive_menu(
    manager: ProxyManager,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    lang: str | None = None,
) -> int:
    """Run the interactive bilingual numbered menu delegating all logic to ProxyManager."""
    inp = stdin if stdin is not None else sys.stdin
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    current_lang = _resolve_default_lang() if lang is None else _normalize_lang(lang)
    secrets_list: list[str] = []

    while True:
        _menu_render(out, lang=current_lang)
        try:
            choice = _menu_prompt(inp, out, _t(current_lang, "menu_prompt_choice"), lang=current_lang)
        except _MenuEOF:
            return 0

        if choice == "0":
            _write_line(out, _t(current_lang, "menu_exited"))
            return 0

        if choice == "12":
            current_lang = "en" if current_lang == "vi" else "vi"
            _write_line(out, _t(current_lang, "menu_lang_switched"))
            continue

        try:
            if choice == "1":
                status = manager.get_status()
                _write_line(out, _format_status(status, lang=current_lang))
            elif choice == "2":
                _write_line(out, _t(current_lang, "menu_ui_bar"))
                sub = _menu_prompt(inp, out, _t(current_lang, "menu_ui_choice"), default="0", lang=current_lang)
                if sub == "1":
                    default_bind = _default_ui_bind_from_manager(manager)
                    _write_line(out, _t(current_lang, "menu_ui_bind_hint", default_bind=default_bind))
                    bind = _menu_prompt(
                        inp,
                        out,
                        _t(current_lang, "menu_ui_bind"),
                        default=default_bind,
                        lang=current_lang,
                    )
                    raw_port = _menu_prompt(
                        inp,
                        out,
                        _t(current_lang, "menu_ui_port"),
                        default="8443",
                        lang=current_lang,
                    )
                    if not raw_port.isdigit():
                        raise ProxyServiceError(_t(current_lang, "menu_invalid_port", raw=raw_port))
                    user = _menu_prompt(
                        inp,
                        out,
                        _t(current_lang, "menu_ui_user"),
                        default="admin",
                        lang=current_lang,
                    )
                    password = _menu_prompt_secret(inp, out, _t(current_lang, "menu_ui_pw"), secrets_list)
                    if not password:
                        raise ProxyServiceError(_t(current_lang, "menu_ui_pw_empty"))
                    confirm_password = _menu_prompt_secret(
                        inp,
                        out,
                        _t(current_lang, "menu_ui_pw_confirm"),
                        secrets_list,
                    )
                    if password != confirm_password:
                        raise ProxyServiceError(_t(current_lang, "menu_ui_pw_mismatch"))
                    _write_line(out, _t(current_lang, "menu_ui_tls_hint"))
                    tls_ans = _menu_prompt(
                        inp,
                        out,
                        _t(current_lang, "menu_ui_tls"),
                        default="Y",
                        lang=current_lang,
                    )
                    res = manager.enable_ui(
                        bind=bind,
                        port=int(raw_port),
                        username=user,
                        password=password,
                        tls=tls_ans.lower() not in {"n", "no"},
                    )
                    _write_ui_enabled_summary(out, manager, res, user=user, lang=current_lang)
                elif sub == "2":
                    manager.disable_ui()
                    _write_success(out, _t(current_lang, "menu_ui_disabled"))
                elif sub == "3":
                    user = _menu_prompt(
                        inp,
                        out,
                        _t(current_lang, "menu_ui_user"),
                        default="admin",
                        lang=current_lang,
                    )
                    password = _menu_prompt_secret(inp, out, _t(current_lang, "menu_ui_pw_new"), secrets_list)
                    if not password:
                        raise ProxyServiceError(_t(current_lang, "menu_ui_pw_empty"))
                    confirm_password = _menu_prompt_secret(
                        inp,
                        out,
                        _t(current_lang, "menu_ui_pw_confirm"),
                        secrets_list,
                    )
                    if password != confirm_password:
                        raise ProxyServiceError(_t(current_lang, "menu_ui_pw_mismatch"))
                    manager.set_ui_password(user, password)
                    _write_success(out, _t(current_lang, "menu_ui_pw_done", user=user))
            elif choice == "3":
                _write_line(out, _t(current_lang, "menu_net_provider_note"))
                raw_primary = _menu_prompt(inp, out, _t(current_lang, "menu_prim_v6"), lang=current_lang)
                if not raw_primary:
                    raise ProxyServiceError(_t(current_lang, "menu_prim_v6_required"))
                raw_netmask: str | None = None
                if "/" not in raw_primary:
                    raw_netmask = _menu_prompt(inp, out, _t(current_lang, "menu_netmask"), lang=current_lang)
                    if not raw_netmask:
                        raise ProxyServiceError(_t(current_lang, "menu_netmask_required"))
                gateway = _menu_prompt(inp, out, _t(current_lang, "menu_gateway"), lang=current_lang)
                if not gateway:
                    raise ProxyServiceError(_t(current_lang, "menu_gateway_required"))
                _write_line(out, _t(current_lang, "menu_net_advanced_hint"))
                adv = _menu_prompt(
                    inp,
                    out,
                    _t(current_lang, "menu_net_advanced"),
                    default="N",
                    lang=current_lang,
                )
                prim_v6, computed_subnet = _resolve_ipv6_and_subnet(raw_primary, raw_netmask, None)
                adv_subnet: str | None = None
                iface: str | None = None
                mode: str | None = None
                pub_v4: str | None = None
                bind_v4: str | None = None
                if adv.strip().lower() in {"y", "yes"}:
                    if computed_subnet is None:
                        adv_subnet = _menu_prompt_optional(inp, out, _t(current_lang, "menu_subnet"), lang=current_lang)
                    iface = _menu_prompt_optional(inp, out, _t(current_lang, "menu_iface"), lang=current_lang)
                    _write_line(out, _t(current_lang, "menu_mode_hint"))
                    mode = _menu_prompt_optional(inp, out, _t(current_lang, "menu_mode"), lang=current_lang)
                    pub_v4 = _menu_prompt_optional(inp, out, _t(current_lang, "menu_pub_v4"), lang=current_lang)
                    bind_v4 = _menu_prompt_optional(inp, out, _t(current_lang, "menu_bind_v4"), lang=current_lang)
                prim_v6, subnet = _resolve_ipv6_and_subnet(raw_primary, raw_netmask, adv_subnet)
                if subnet is not None and adv_subnet is None:
                    _write_line(out, _t(current_lang, "menu_subnet_computed", subnet=subnet))
                cfg = manager.setup_network(
                    subnet_cidr=subnet,
                    gateway_ipv6=gateway,
                    interface=iface,
                    routing_mode=mode,
                    public_ipv4=pub_v4,
                    bind_ipv4=bind_v4,
                    primary_ipv6=prim_v6,
                    enable_ipv6_flag=True,
                    probe_public_ipv4=True,
                )
                _write_success(
                    out,
                    _t(
                        current_lang,
                        "menu_net_saved",
                        iface=cfg.interface,
                        subnet=cfg.subnet_cidr,
                        mode=cfg.routing_mode,
                    ),
                )
            elif choice == "4":
                cfg = manager.store.load_config()
                if not (cfg.subnet_cidr or "").strip():
                    raise ProxyServiceError(_t(current_lang, "menu_create_need_ipv6"))
                raw_count = _menu_prompt(inp, out, _t(current_lang, "menu_count"), lang=current_lang)
                if not raw_count.isdigit():
                    raise ProxyServiceError(_t(current_lang, "menu_invalid_count", raw=raw_count))
                count = int(raw_count)
                raw_start = _menu_prompt(
                    inp,
                    out,
                    _t(current_lang, "menu_start_port"),
                    default="10000",
                    lang=current_lang,
                )
                if not raw_start.isdigit():
                    raise ProxyServiceError(_t(current_lang, "menu_invalid_port", raw=raw_start))
                start_port = int(raw_start)
                _write_line(out, _t(current_lang, "menu_protocol_hint"))
                protocol = _menu_prompt(
                    inp,
                    out,
                    _t(current_lang, "menu_protocol"),
                    default="http",
                    lang=current_lang,
                )
                _write_line(out, _t(current_lang, "menu_auth_mode_hint"))
                auth_mode = _menu_prompt(
                    inp,
                    out,
                    _t(current_lang, "menu_auth_mode"),
                    default="shared",
                    lang=current_lang,
                ).strip().lower()
                if auth_mode not in _AUTH_MODES:
                    raise ProxyServiceError(_t(current_lang, "menu_invalid_auth_mode", mode=auth_mode))
                shared_user = None
                shared_pass = None
                if auth_mode == "shared":
                    shared_user = _menu_prompt_optional(inp, out, _t(current_lang, "menu_user_opt"), lang=current_lang)
                    raw_pw = _menu_prompt_secret(inp, out, _t(current_lang, "menu_pass_opt"), secrets_list)
                    shared_pass = raw_pw if raw_pw else None
                elif auth_mode == "none":
                    _write_warn(out, _t(current_lang, "warn_no_auth"))
                _write_line(out, _t(current_lang, "menu_replace_hint"))
                replace_ans = _menu_prompt(
                    inp,
                    out,
                    _t(current_lang, "menu_replace"),
                    default="N",
                    lang=current_lang,
                )
                res = manager.create_proxies(
                    count=count,
                    start_port=start_port,
                    protocol=protocol,
                    auth_mode=auth_mode,
                    shared_user=shared_user,
                    shared_pass=shared_pass,
                    replace_existing=replace_ans.lower() in {"y", "yes"},
                )
                _write_success(
                    out,
                    _t(current_lang, "created_proxies", count=len(res["created"]), total=res["total"]),
                )
            elif choice == "5":
                proxies = manager.list_proxies()
                host = _display_host_from_manager(manager)
                _write_line(out, _format_proxy_table(proxies, host, lang=current_lang))
                if proxies:
                    _write_line(out, _t(current_lang, "menu_export_header"))
                    out.write(manager.export_proxies(fmt="ip:port:user:pass"))
                    out.flush()
                    _write_line(out, _t(current_lang, "menu_export_hint"))
            elif choice == "6":
                raw_ports = _menu_prompt_optional(inp, out, _t(current_lang, "menu_ports_passwd"), lang=current_lang)
                ports = _parse_ports_csv(raw_ports) if raw_ports is not None else None
                _write_line(out, _t(current_lang, "menu_auth_mode_hint"))
                auth_mode = _menu_prompt(
                    inp,
                    out,
                    _t(current_lang, "menu_passwd_mode"),
                    default="shared",
                    lang=current_lang,
                ).strip().lower()
                if auth_mode not in _AUTH_MODES:
                    raise ProxyServiceError(_t(current_lang, "menu_invalid_auth_mode", mode=auth_mode))
                if auth_mode == "random":
                    res = manager.update_credentials(ports=ports, random_per_proxy=True, auth_mode="random")
                elif auth_mode == "none":
                    res = manager.update_credentials(ports=ports, auth_mode="none")
                    _write_warn(out, _t(current_lang, "warn_no_auth"))
                else:
                    new_user = _menu_prompt_optional(inp, out, _t(current_lang, "menu_new_user"), lang=current_lang)
                    raw_pw = _menu_prompt_secret(inp, out, _t(current_lang, "menu_new_pass"), secrets_list)
                    new_pass = raw_pw if raw_pw else None
                    res = manager.update_credentials(
                        username=new_user,
                        password=new_pass,
                        ports=ports,
                        random_per_proxy=False,
                        auth_mode="shared",
                    )
                _write_line(out, _t(current_lang, "menu_creds_done", count=len(res["updated"])))
            elif choice == "7":
                _write_line(out, _t(current_lang, "menu_rotate_hint"))
                raw_ports = _menu_prompt_optional(inp, out, _t(current_lang, "menu_ports_rotate"), lang=current_lang)
                ports = _parse_ports_csv(raw_ports) if raw_ports is not None else None
                res = manager.rotate_proxies(ports=ports)
                _write_line(out, _t(current_lang, "menu_rotated_done", count=len(res["rotated"])))
            elif choice == "8":
                raw_ports = _menu_prompt_optional(inp, out, _t(current_lang, "menu_ports_check"), lang=current_lang)
                ports = _parse_ports_csv(raw_ports) if raw_ports is not None else None
                summary = manager.check_proxies(ports=ports)
                _write_line(
                    out,
                    _t(
                        current_lang,
                        "menu_check_done",
                        passed=summary["passed"],
                        total=summary["total"],
                        failed=summary["failed"],
                    ),
                )
            elif choice == "9":
                raw_ports = _menu_prompt(inp, out, _t(current_lang, "menu_ports_delete"), lang=current_lang)
                if raw_ports.lower() == "all":
                    confirm = _menu_prompt(
                        inp,
                        out,
                        _t(current_lang, "menu_delete_confirm_all"),
                        default="N",
                        lang=current_lang,
                    )
                    if confirm.lower() not in {"y", "yes"}:
                        _write_line(out, _t(current_lang, "menu_delete_cancelled"))
                        continue
                    ports = None
                else:
                    ports = _parse_ports_csv(raw_ports)
                res = manager.delete_proxies(ports=ports)
                _write_line(
                    out,
                    _t(
                        current_lang,
                        "menu_deleted_done",
                        count=len(res["deleted"]),
                        remaining=res["remaining"],
                    ),
                )
            elif choice == "10":
                url = _menu_prompt_optional(inp, out, _t(current_lang, "menu_update_url"), lang=current_lang)
                pin = _menu_prompt_optional(inp, out, _t(current_lang, "menu_update_pin"), lang=current_lang)
                _run_update(
                    manager,
                    base_url=url,
                    token_env=None,
                    allow_insecure_http=False,
                    expected_manifest_sha256=pin,
                    secrets_list=secrets_list,
                    stdout=out,
                    stderr=err,
                    lang=current_lang,
                )
            elif choice == "11":
                confirm = _menu_prompt(inp, out, _t(current_lang, "menu_uninstall_confirm"), lang=current_lang)
                if confirm != "YES":
                    _write_line(out, _t(current_lang, "menu_uninstall_cancelled"))
                    continue
                _write_line(out, _t(current_lang, "menu_uninstall_purge_hint"))
                purge_ans = _menu_prompt(
                    inp,
                    out,
                    _t(current_lang, "menu_uninstall_purge"),
                    default="Y",
                    lang=current_lang,
                )
                res = manager.uninstall(purge_config=purge_ans.lower() not in {"n", "no"})
                _write_line(
                    out,
                    _t(current_lang, "menu_uninstall_done", files=len(res["removed_files"])),
                )
                return 0
            else:
                _write_error(err, _t(current_lang, "menu_invalid_choice", choice=choice))
        except _MenuEOF:
            return 0
        except (
            ProxyServiceError,
            ProxyApplyError,
            FirewallSafetyError,
            NetworkCapabilityError,
            NetworkRoutingError,
            CommandExecutionError,
            StoreError,
            UiAuthError,
            ValueError,
            OSError,
        ) as exc:
            _write_error(err, f"[ERROR] {_redact_secrets(str(exc), secrets_list)}")


def main(
    argv: Sequence[str] | None = None,
    *,
    manager: ProxyManager | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entrypoint returning an integer exit code."""
    argv_list = list(sys.argv[1:] if argv is None else argv)
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    secrets_list: list[str] = []

    if not argv_list:
        mgr = manager if manager is not None else _build_default_manager()
        return run_interactive_menu(
            mgr,
            stdin=stdin,
            stdout=out,
            stderr=err,
            lang=_resolve_default_lang(),
        )

    peek_lang = _peek_lang_from_argv(argv_list)
    parser = build_parser(lang=peek_lang)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = parser.parse_args(argv_list)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return code if isinstance(code, int) else 2

    lang = _normalize_lang(getattr(args, "lang", peek_lang))

    if getattr(args, "password", None):
        secrets_list.append(args.password)

    mgr = manager if manager is not None else _build_default_manager()

    try:
        cmd = args.command
        if cmd is None or cmd == "menu":
            return run_interactive_menu(mgr, stdin=stdin, stdout=out, stderr=err, lang=lang)
        if cmd == "status":
            return _handle_status(args, mgr, out, lang=lang)
        if cmd == "net-setup":
            return _handle_net_setup(args, mgr, out, lang=lang)
        if cmd == "net-apply":
            mgr.apply_network()
            return 0
        if cmd == "net-clear":
            mgr.clear_network()
            return 0
        if cmd == "create":
            return _handle_create(args, mgr, secrets_list, out, lang=lang)
        if cmd == "list":
            return _handle_list(args, mgr, out, lang=lang)
        if cmd == "export":
            return _handle_export(args, mgr, out, lang=lang)
        if cmd == "rotate":
            return _handle_rotate(args, mgr, out, lang=lang)
        if cmd == "passwd":
            return _handle_passwd(args, mgr, secrets_list, out, lang=lang)
        if cmd == "check":
            return _handle_check(args, mgr, out, lang=lang)
        if cmd == "delete":
            return _handle_delete(args, mgr, out, lang=lang)
        if cmd == "ui":
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    return _handle_ui(args, parser, mgr, secrets_list, stdin, out, lang=lang)
                except SystemExit as exc:
                    code = exc.code
                    return 0 if code is None else (code if isinstance(code, int) else 2)
        if cmd == "update":
            _run_update(
                mgr,
                base_url=args.base_url,
                token_env=args.token_env,
                allow_insecure_http=bool(args.allow_insecure_http),
                expected_manifest_sha256=args.expected_manifest_sha256,
                secrets_list=secrets_list,
                stdout=out,
                stderr=err,
                lang=lang,
            )
            return 0
        if cmd == "uninstall":
            return _handle_uninstall(args, mgr, stdin, out, lang=lang)
        _write_error(err, _t(lang, "unknown_cmd", cmd=cmd))
        return 2
    except (
        ProxyServiceError,
        ProxyApplyError,
        FirewallSafetyError,
        NetworkCapabilityError,
        NetworkRoutingError,
        CommandExecutionError,
        StoreError,
        UiAuthError,
        ValueError,
        OSError,
    ) as exc:
        _write_error(err, f"{_t(lang, 'err_prefix')}: {_redact_secrets(str(exc), secrets_list)}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
