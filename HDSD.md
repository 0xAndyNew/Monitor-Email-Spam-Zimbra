# Hướng Dẫn Sử Dụng & Vận Hành Zimbra Outbound Spam Monitor (`v1.3.3`)

Tài liệu này cung cấp cẩm nang chi tiết từ cài đặt, cấu hình, vận hành hằng ngày đến quy trình xử lý sự cố (SOP) dành cho Quản trị viên hệ thống (Sysadmin) vận hành máy chủ mail **Zimbra Collaboration Suite (ZCS 8 / 9 / 10)** trên Linux (RHEL, CentOS, Rocky Linux, AlmaLinux, Ubuntu, Debian).

---

## Mục Lục

1. [Tổng Quan & Cam Kết An Toàn Tuyệt Đối](#1-tổng-quan--cam-kết-an-toàn-tuyệt-đối)
2. [Cài Đặt & Triển Khai Nhanh](#2-cài-đặt--triển-khai-nhanh)
3. [Cấu Trúc Thư Mục & File Cấu Hình](#3-cấu-trúc-thư-mục--file-cấu-hình)
4. [Bảng Điều Khiển TUI & Lệnh CLI](#4-bảng-điều-khiển-tui--lệnh-cli)
5. [11 Cơ Chế Phát Hiện Spam & Chống Khóa Nhầm](#5-11-cơ-chế-phát-hiện-spam--chống-khóa-nhầm)
6. [Cơ Chế Điểm Rủi Ro Tổng Hợp (Composite Risk Score)](#6-cơ-chế-điểm-rủi-ro-tổng-hợp-composite-risk-score)
7. [Checklist Triển Khai Production An Toàn](#7-checklist-triển-khai-production-an-toàn)
8. [Quy Trình Chuẩn Xử Lý Sự Cố (SOP)](#8-quy-trình-chuẩn-xử-lý-sự-cố-sop)
9. [Gỡ Cài Đặt (Uninstall)](#9-gỡ-cài-đặt-uninstall)

---

## 1. Tổng Quan & Cam Kết An Toàn Tuyệt Đối

`zimbra-spam-monitor` là giải pháp giám sát thư rác chiều đi (outbound spam), cảnh báo đa kênh (Telegram, Email, Webhook, JSONL) và tự động cô lập tài khoản bị lộ lọt thông tin đăng nhập dành riêng cho Zimbra.

### Cam kết an toàn cốt lõi:
- **Zero Mail Server / OS Mutation (Tuyệt đối không can thiệp cấu hình hệ thống)**:
  - Ứng dụng **chỉ đọc (read-only)** log và trạng thái queue của mail server.
  - Tuyệt đối **không bao giờ** chạy các lệnh thay đổi cấu hình Postfix (`postconf -e`), Zimbra (`zmlocalconfig -e`, `zmprov mcf/ms/mc/md`), không tự khởi động lại dịch vụ (`zmcontrol`, `postfix reload`, `systemctl`), không tác động tới tường lửa (`iptables`, `nftables`, `firewalld`, `fail2ban`) hay kernel (`sysctl`).
- **Phạm vi xử lý sự cố duy nhất (Single-JVM tối ưu)**:
  - Khi phát hiện một tài khoản đạt ngưỡng **CRITICAL** (chắc chắn bị botnet spam/compromised), công cụ gộp các thao tác vào **duy nhất 1 phiên JVM `zmprov`** (giảm ~50% xung CPU/RAM, hoàn tất ~10 giây):
    1. Khóa tài khoản duy nhất đó: `zmprov ma <account> zimbraAccountStatus locked` (kèm xác minh trạng thái `ga`).
    2. Yêu cầu xóa cache của riêng tài khoản bằng `zmprov fc account <account>`. Lệnh này không xác nhận trạng thái từng phiên Webmail, SOAP hay ActiveSync. Khi xử lý sự cố, quản trị viên cần kiểm tra riêng các phiên đang hoạt động.
- **Tiêu thụ tài nguyên siêu thấp**:
  - Không chạy daemon chạy nền tốn RAM, có khóa `flock` chống chồng chéo chu kỳ cron, tự hạ mức ưu tiên xử lý (`nice -n 19`, `ionice -c 3`).
  - Lọc log thời gian thực với bộ đệm `mktime()` cache theo từng giây, pre-filter bằng C-grep và cache domain qua `ldapsearch` (24 giờ, không gọi `zmprov` định kỳ), chiếm dưới **25MB RAM** và hoàn tất chu kỳ quét trong **1-2 giây**.

---

## 2. Cài Đặt & Triển Khai Nhanh

Dùng gói cài đặt trong thư mục dự án hoặc tải bản đã phát hành từ [GitHub Releases](https://github.com/0xAndyNew/Monitor-Email-Spam-Zimbra/releases). Bản cài mới chạy ở chế độ cảnh báo.

**Khi nâng cấp từ v1.3.2**, máy có thể giữ cấu hình cũ với `AUTO_LOCK_ON_CRITICAL="true"`. Menu cũ cũng có thể đã đổi `LOOKBACK_MINUTES` thành 10, 15 hoặc 30 theo lịch cron. Kiểm tra bằng `zimbra-spam-monitor --status`. Nếu dùng ngưỡng mặc định, đặt `LOOKBACK_MINUTES=5` và tắt tự khóa trong thời gian quan sát.

### A. Dành cho RHEL / CentOS / Rocky Linux / AlmaLinux (`.rpm`)
Chạy với quyền `root` trên máy chủ Zimbra:
```bash
rpm -Uvh zimbra-spam-monitor-1.3.3-1.noarch.rpm
```
*(Hoặc dùng `dnf localinstall -y zimbra-spam-monitor-1.3.3-1.noarch.rpm`)*

### B. Dành cho Ubuntu / Debian (`.deb`)
Chạy với quyền `root` trên máy chủ Zimbra:
```bash
apt install -y ./zimbra-spam-monitor_1.3.3-1_all.deb
```
*(Hoặc dùng `dpkg -i zimbra-spam-monitor_1.3.3-1_all.deb && apt-get install -f -y` để cài các gói phụ thuộc)*

### Cơ chế tự động kích hoạt sau khi cài đặt:
- File nhị phân điều khiển chính: `/usr/bin/zimbra-spam-monitor`
- File lịch quét định kỳ tự động tạo tại: `/etc/cron.d/zimbra-spam-monitor` (mặc định quét mỗi 5 phút một lần).
- File xoay vòng nhật ký tự động tạo tại: `/etc/logrotate.d/zimbra-spam-monitor`.

---

## 3. Cấu Trúc Thư Mục & File Cấu Hình

Toàn bộ dữ liệu của ứng dụng được đặt gọn gàng trong các đường dẫn chuẩn Linux:

| Đường dẫn | Mục đích |
| :--- | :--- |
| `/usr/bin/zimbra-spam-monitor` | File thực thi chính (Bash script độc lập). |
| `/etc/zimbra-spam-monitor/config.conf` | File cấu hình tham số hoạt động, ngưỡng cảnh báo, thông tin bot. |
| `/etc/zimbra-spam-monitor/whitelist.conf` | Danh sách tài khoản miễn trừ (Bypass) hoặc hạn mức riêng. |
| `/var/lib/zimbra-spam-monitor/` | Thư mục trạng thái (cache LDAP domain, IP cache, outbox retry, locked accounts). |
| `/var/log/zimbra-spam-monitor.log` | Nhật ký hoạt động chi tiết dạng text thông thường. |
| `/var/log/zimbra-spam-monitor-events.jsonl` | Nhật ký sự kiện dạng JSON Lines có cấu trúc (dành cho SIEM / Wazuh / ELK). |

### Các tham số an toàn quan trọng trong `config.conf`:
| Tham số | Mặc định | Tác dụng |
| :--- | :--- | :--- |
| `AUTO_LOCK_ON_CRITICAL` | `"false"` | Bật tự khóa sau khi đã đối chiếu cảnh báo với lưu lượng hợp lệ. |
| `FLUSH_CACHE_ON_LOCK` | `"true"` | Xóa cache xác thực của riêng tài khoản bị khóa ngay trong cùng 1 phiên JVM `zmprov`. |
| `AUTO_HOLD_QUEUE_ON_CRITICAL` | `"false"` | Giữ thư có Queue-ID đã đối chiếu sau khi xác nhận khóa tài khoản. |
| `MAX_LOCKS_PER_CYCLE` | `5` | Giới hạn lượt thử khóa hoặc xóa cache tự động mỗi chu kỳ, gồm cả lần thất bại. Giá trị `0` bỏ giới hạn. |
| `PROTECTED_ACCOUNTS` | `""` | Danh sách email hoặc `@domain` (phân cách bằng dấu cách/phẩy) không bao giờ bị tự khóa (chỉ cảnh báo). Các tài khoản hệ thống Zimbra (`spam.*`, `ham.*`, `virus-quarantine.*`, `galsync.*`) luôn được bảo vệ mặc định. |
| `TRUSTED_SUBMISSION_IPS` | `""` | Khai báo IP máy Mailbox nếu triển khai mô hình Zimbra Multi-Server (tách node MTA và Mailbox). |

Mỗi dòng cấu hình dùng dạng `TÊN=giá_trị`, không để khoảng trắng quanh dấu `=`. Đặt giá trị có khoảng trắng trong dấu nháy. Mỗi ngưỡng `WARN` phải thấp hơn ngưỡng `CRIT` tương ứng. Nếu cấu hình sai, chương trình dừng lượt quét và báo lỗi. Thay đổi ngưỡng phát hiện hoặc hạn mức riêng của tài khoản sẽ hủy yêu cầu thử khóa cũ của tài khoản đó.

Với Webmail trên cùng máy chủ, mỗi dòng gửi trong `mailbox.log` chỉ được dùng để đối chiếu một Queue-ID gốc của cùng tài khoản trong tối đa 5 giây. Các người nhận và lần gửi lại của cùng thư dùng chung kết quả. Thư nội bộ chuyển qua localhost thiếu bằng chứng vẫn được thống kê để cảnh báo.

Khi tắt một kênh thông báo, chương trình tạm ngừng thử gửi qua kênh đó. Cảnh báo chờ gửi vẫn hết hạn sau 60 phút tính từ lần lưu đầu tiên.

### Hướng dẫn cấu hình `whitelist.conf`:
File `/etc/zimbra-spam-monitor/whitelist.conf` hỗ trợ 2 cơ chế linh hoạt:
1. **Miễn trừ hoàn toàn (Full Bypass)**: Bỏ qua kiểm tra hạn mức cho tài khoản nội bộ đặc biệt hoặc toàn bộ domain:
   ```text
   marketing-newsletter@company.com
   @trusted-partner.com
   ```
2. **Hạn mức riêng cho từng tài khoản (Per-Account Custom Limits)**:
   Cú pháp: `<email> <ngưỡng_cảnh_báo> <ngưỡng_khóa>`
   Ví dụ phòng kế toán hoặc phòng nhân sự gửi bảng lương, thông báo định kỳ:
   ```text
   ketoan@company.com 500 1000
   hr-notify@company.com 300 600
   ```
   *Lưu ý: Kể cả khi có hạn mức riêng, nếu tài khoản bị kẻ xấu chèn mã độc giả mạo người gửi (Sender Spoofing) hoặc phát hiện mã độc Amavis, hệ thống vẫn sẽ kích hoạt bảo vệ!*

---

## 4. Bảng Điều Khiển TUI & Lệnh CLI

### 4.1 Bảng Điều Khiển Trực Quan (TUI)
Chạy lệnh sau trên terminal (SSH):
```bash
zimbra-spam-monitor
```
Hệ thống tự động mở giao diện điều khiển bằng phím mũi tên (hỗ trợ `whiptail` hoặc `dialog`). Nếu chạy trong môi trường không có terminal giả lập, có thể dùng cờ `--text-menu` để dùng menu số đơn giản (`1..6`).

```text
==============================================================================
 ZIMBRA SPAM MONITOR v1.3.3
------------------------------------------------------------------------------
 Service: ON | Check: Every 5 mins | Auto-Lock: OFF | TG: OFF | Mail: ON
------------------------------------------------------------------------------
  [1 ] Live Status & Queue    (Xem trạng thái trực tiếp & danh sách tài khoản bị khóa)
  [2 ] Alerts & Test          (Cấu hình Telegram / Email / Webhook / Gửi mail test)
  [3 ] Spam Limits & Schedule (Cấu hình ngưỡng 5m, 1h, chu kỳ cron, Risk Score)
  [4 ] Unlock & Auto-Lock     (Mở khóa tài khoản, bật/tắt Auto-Lock, Auto-Hold Queue)
  [5 ] Whitelist & Limits     (Quản lý tài khoản Whitelist & hạn mức riêng)
  [6 ] Logs, RBL & Audit      (Bật/tắt giám sát, xem log, check RBL & Zimbra Audit)
  [0 ] Exit                   (Thoát)
==============================================================================
```

### Các mục tinh chỉnh trong Menu `[3]` (`Spam Limits & Schedule`):
- `[1] Quick Preset`: Chọn nhanh bộ ngưỡng theo quy mô máy chủ (`Strict 50/100` | `Normal 100/200` | `High-Volume 200/400`).
- `[2] Check Schedule` đổi lịch cron hoặc tạm dừng lịch quét. Lịch chạy và cửa sổ phát hiện độc lập. Lịch dài hơn được xét theo từng cửa sổ ngắn.
- `[3] Repeat Cooldown`: Thời gian chờ giữa các lần lặp lại cùng mức cảnh báo cho 1 tài khoản (mặc định `30` phút).
- `[4] Email Limit (5m)`: Cấu hình số lượng thư và người nhận trong khung 5 phút (`WARN_RECIPIENTS`, `CRIT_RECIPIENTS`).
- `[5] Failed Rate (%)` & `[6] Queue Limit / User`: Ngưỡng tỷ lệ lỗi gửi và số thư tồn trong queue theo từng tài khoản.
- `[7] Hourly Limit (1h)`: Cấu hình nhanh ngưỡng tích lũy theo giờ (`WARN_HOURLY_MESSAGES`, `CRIT_HOURLY_MESSAGES`).
- `[8] Risk Score Engine`: Bật/Tắt chế độ chấm điểm rủi ro tổng hợp thông minh (`ON`/`OFF`).

---

### 4.2 Các Lệnh Dòng Lệnh Trực Tiếp (CLI)

Sysadmin có thể thực hiện mọi thao tác nhanh bằng một dòng lệnh CLI mà không cần mở menu:

| Lệnh CLI | Công dụng |
| :--- | :--- |
| `zimbra-spam-monitor --status` | Xem bảng thống kê lưu lượng 5 phút vừa qua, trạng thái kênh cảnh báo (`true` / `unconfigured` / `false`), hàng đợi Postfix và danh sách tài khoản đang bị khóa. |
| `zimbra-spam-monitor --test` | Gửi cảnh báo kiểm tra thử nghiệm tới các kênh đã bật (Telegram, Email, Webhook). |
| `zimbra-spam-monitor --unlock <user>` | Mở khóa tài khoản, hủy cooldown và **xóa sạch lịch sử 1h/24h** để người dùng gửi thư bình thường ngay lập tức. |
| `zimbra-spam-monitor --whitelist-add <user>` | Thêm tài khoản/domain vào danh sách miễn trừ (tự động xóa trùng lặp). |
| `zimbra-spam-monitor --whitelist-add <user> 500 1000` | Gán hạn mức gửi riêng (Cảnh báo: 500 / Khóa: 1000) cho tài khoản. |
| `zimbra-spam-monitor --check-rbl` | Kiểm tra IP public của mail server trên 5 DNSBL phổ biến (`zen.spamhaus.org`, `bl.spamcop.net`, `bl.mailspike.net`, `dnsbl-1.uceprotect.net`, `psbl.surriel.com`), tự lọc mã lỗi truy vấn `127.255.255.x` của Spamhaus. |
| `zimbra-spam-monitor --audit` | Khảo sát an ninh Postfix & Zimbra (100% read-only): kiểm tra SPF, DMARC, `smtpd_sender_login_maps`, `smtpd_reject_unlisted_sender`, rate limit, trạng thái cấu hình cảnh báo và quyền đọc `mailbox.log`/`audit.log`. |

---

## 5. 11 Cơ Chế Phát Hiện Spam & Chống Khóa Nhầm

`zimbra-spam-monitor` tổng hợp 11 tín hiệu nhận diện hành vi gửi thư bất thường:

| # | Tín hiệu | Cách tính toán | Ngưỡng `WARNING` | Ngưỡng `CRITICAL` (Khóa) |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Messages Sent** | Số Queue-ID gốc gửi đi trong 5 phút | `>= 60` thư | `>= 150` thư |
| **2** | **Total Recipients** | Tổng số người nhận (deduped theo thư) | `>= 100` người nhận | `>= 200` người nhận *(yêu cầu `Thư >= 10`)* |
| **3** | **Unique Recipients** | Số người nhận duy nhất sang `>= 5` domain khác | `>= 80` người nhận | `>= 160` người nhận *(yêu cầu `Thư >= 10`)* |
| **4** | **Failed Rate (%)** | Tỷ lệ thư bị từ chối / hoãn lại (`Deferred + Bounced + Expired`) | `>= 30%` *(tối thiểu 20 người nhận)* | `>= 50%` *(tối thiểu 40 người nhận & `Thư >= 10`)* |
| **5** | **Distinct Source /24s** | Số dải mạng IP /24 gửi thư (kể cả Webmail từ `mailbox.log`) | `>= 3` dải mạng | `>= 5` dải mạng *(tối thiểu 20 thư)* |
| **6** | **Sender Spoofing** | Xác thực tài khoản A nhưng Header From là domain ngoài | `>= 3` thư | `>= 10` thư |
| **7** | **Amavis SPAM / RBL** | Amavis gắn cờ `SPAMMY/INFECTED` (`Hits >= 6.0`) | `>= 3` tín hiệu | `>= 10` tín hiệu |
| **8** | **Account Live Queue** | Số thư đang tồn đọng trong Active/Deferred queue | `>= 40` thư | `>= 100` thư |
| **9** | **Low-and-Slow (1h/24h)** | Thống kê tích lũy dàn trải theo giờ | `300/1h` hoặc `1500/24h` | `600/1h` thư *(24h chỉ cảnh báo WARN)* |
| **10** | **Brute-Force / Auth** | Dò quét mật khẩu trong `audit.log` và Postfix SASL | Cảnh báo gom dải IP | Không bao giờ khóa nhầm nạn nhân |
| **11** | **Composite Risk Score** | Điểm rủi ro đa tiêu chí kết hợp (0 - 100) | `>= 60` điểm | `>= 85` điểm |

### Kiểm tra trước khi tự động khóa

- **Thư BCC.** Công cụ đếm tín hiệu từ chối spam theo thư gốc. Quyết định tự khóa cần bằng chứng từ nhiều thư.
- **Xác minh người gửi.** Công cụ đối chiếu SASL hoặc nguồn gửi nội bộ tin cậy qua các bước chuyển thư. Số thư tồn hoặc lỗi giao thư có thể tạo cảnh báo. Tự động khóa cần thêm dấu hiệu gửi thư đã xác minh.
- **Cầu chì giới hạn khóa (`MAX_LOCKS_PER_CYCLE=5`) & Bảo vệ tài khoản hệ thống**: Nếu có sự cố mạng/DNS diện rộng làm nhiều tài khoản vượt ngưỡng cùng lúc, hệ thống chỉ khóa tối đa 5 tài khoản/chu kỳ rồi chuyển sang chế độ cảnh báo; đồng thời luôn bảo vệ các tài khoản hệ thống Zimbra (`spam.*`, `ham.*`, `virus-quarantine.*`, `galsync.*`) và danh sách `PROTECTED_ACCOUNTS` tùy chọn.
- **Chuyển tiếp thư tự động.** Mã từ chối chung như `5.7.1` được tính vào tỷ lệ giao thư thất bại. Tự khóa cần thêm bằng chứng gửi thư đã xác minh.
- **Mạng 4G/5G xoay IP liên tục**: Khi người dùng dùng 4G đổi IP liên tục trong cùng dải `/24` của nhà mạng, hệ thống gom chung thành 1 dải mạng duy nhất.
- **Thư gửi lại (Deferred Retries)**: Postfix thử gửi lại thư cũ từ 30 phút trước sẽ không bị cộng dồn thành spam mới của chu kỳ 5 phút hiện tại.
- **An toàn với IP NAT văn phòng (`AUTH_AFTER_FAIL`)**: Chỉ ghép lỗi đăng nhập và đăng nhập thành công trên cùng **1 tài khoản cụ thể** (không ghép nhầm theo IP dùng chung của văn phòng), tránh cảnh báo giả khi đồng nghiệp gõ sai mật khẩu trên cùng đường truyền công ty.
- **Giao thư nội bộ sau Amavis.** Công cụ kiểm tra luồng LMTP để phát hiện mã độc và xác minh nguồn trước khi gán cho tài khoản.

---

## 6. Cơ Chế Điểm Rủi Ro Tổng Hợp (Composite Risk Score)

Kẻ tấn công tinh vi thường cố tình gửi thư ngay dưới ngưỡng cảnh báo đơn lẻ (ví dụ: mỗi chỉ số chỉ đạt 50–90% ngưỡng `WARNING`). Để ngăn chặn hành vi này, `zimbra-spam-monitor` áp dụng thuật toán chấm điểm rủi ro theo tỷ lệ phần trăm từng tín hiệu (chỉ cộng điểm cho các tín hiệu đạt tối thiểu **50%** ngưỡng `WARNING`):

- **Thang điểm**: `0` đến `100` (tối đa `100`).
- **Ngưỡng hành động**:
  - `Risk Score >= 60`: Gửi cảnh báo **WARNING** (yêu cầu ít nhất **2 tín hiệu** bất thường).
  - `Risk Score >= 85`: Kích hoạt **CRITICAL & Tự Động Khóa** (yêu cầu ít nhất **3 tín hiệu** bất thường và có ít nhất **1 tín hiệu chất lượng cao**).

### Bảng trọng số tính điểm tối đa theo từng tín hiệu:
- **Nhóm tín hiệu lưu lượng** (tối đa `+15` điểm mỗi tín hiệu):
  - Số thư gửi (`Messages Sent`): tối đa `+15` điểm.
  - Tổng người nhận (`Total Recipients`): tối đa `+15` điểm.
  - Người nhận duy nhất sang `>= 5` domain ngoài (`Unique Recipients`): tối đa `+15` điểm.
  - Hàng đợi tồn đọng (`Account Queue`): tối đa `+15` điểm.
- **Nhóm tín hiệu chất lượng cao** *(tính vào điều kiện `>= 1` tín hiệu chất lượng cao cho `CRITICAL`)*:
  - Tỷ lệ gửi thất bại (`Failed Rate`): tối đa `+20` điểm.
  - Phân tán dải mạng (`Distinct /24 Source IPs`): tối đa `+20` điểm.
  - Đăng nhập thành công sau nhiều lần sai mật khẩu (`Auth-After-Fail` từ `audit.log`): `+20` điểm.
  - Giả mạo người gửi (`Sender Spoofing`): tối đa `+25` điểm.
  - Tín hiệu spam/mã độc (`Amavis SPAM/INFECTED/BANNED` & RBL rejects): tối đa `+25` điểm.

---

## 7. Checklist Triển Khai Production An Toàn

Để đưa công cụ vào vận hành thực tế không gây gián đoạn người dùng hợp lệ, Sysadmin nên thực hiện theo 4 bước sau:

1. **Chạy chế độ theo dõi (Shadow Mode) trong 24–72 giờ đầu**:
   - Đặt `AUTO_LOCK_ON_CRITICAL="false"` trong `/etc/zimbra-spam-monitor/config.conf` (hoặc tắt nhanh trong Menu `[4] Unlock & Auto-Lock`) để chỉ nhận cảnh báo và quan sát hành vi gửi mail thực tế (giờ cao điểm, gửi bảng lương, hóa đơn điện tử, hệ thống ERP/newsletter).
2. **Khai báo sẵn tài khoản gửi bulk & tài khoản nhạy cảm**:
   - Thêm các tài khoản gửi hợp lệ số lượng lớn vào `/etc/zimbra-spam-monitor/whitelist.conf` theo dạng **Custom Limits** (`marketing@domain.com 500 1000`, `noreply@domain.com 500 1000`) thay vì bỏ qua hoàn toàn.
   - Thêm tài khoản lãnh đạo/vận hành đặc biệt vào `PROTECTED_ACCOUNTS` trong `config.conf` nếu chỉ muốn cảnh báo mà không tự động khóa.
3. **Cấu hình và kiểm tra toàn bộ kênh cảnh báo**:
   - Thiết lập **Telegram** (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) và/hoặc **Webhook** làm kênh chính để vẫn nhận được cảnh báo ngay cả khi hàng đợi Postfix bị nghẽn.
   - Nếu bật Email cảnh báo, nên điền thêm SMTP ngoài dự phòng (`SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`) với `EMAIL_DELIVERY_MODE="auto"`.
   - Chạy kiểm tra lần lượt: `zimbra-spam-monitor --test`, `--status`, `--check-rbl`, `--audit` và đảm bảo kênh Telegram không báo `unconfigured`.
4. **Bật chế độ tự động bảo vệ**:
   - Sau 2–3 ngày không ghi nhận cảnh báo giả, bật `AUTO_LOCK_ON_CRITICAL="true"` (giữ mặc định `AUTO_HOLD_QUEUE_ON_CRITICAL="false"` và `MAX_LOCKS_PER_CYCLE=5`).
   - *Lưu ý mô hình Multi-Server Zimbra*: Nếu máy MTA và máy Mailbox tách riêng, cài gói trên máy **MTA** và điền IP máy Mailbox vào `TRUSTED_SUBMISSION_IPS`. Công cụ sẽ tự động chạy ở chế độ MTA-log-only (không cần `mailbox.log`/`audit.log` trên node MTA).

---

## 8. Quy Trình Chuẩn Xử Lý Sự Cố (SOP)

### Kịch bản 1: Nhận được thông báo Telegram/Email có tài khoản bị KHÓA (`CRITICAL`)

Khi nhận cảnh báo mức `CRITICAL` (ví dụ `[ZIMBRA SPAM CRITICAL]` kèm `Action: LOCKED` cho tài khoản `user@domain.com`):

1. **Kiểm tra trạng thái hệ thống**:
   ```bash
   zimbra-spam-monitor --status
   ```
   Xem chi tiết số lượng thư, dải IP kết nối và lý do tài khoản bị khóa trong bảng hiển thị.
2. **Xử lý tài khoản người dùng**:
   - Yêu cầu người dùng quét virus/malware trên thiết bị cá nhân.
   - Quản trị viên đổi mật khẩu mới cho tài khoản (có thể thực hiện trên Zimbra Admin Console hoặc lệnh `zmprov sp user@domain.com 'MatKhauMoi#123'`).
3. **Mở khóa tài khoản an toàn**:
   ```bash
   zimbra-spam-monitor --unlock user@domain.com
   ```
   Lệnh chuyển tài khoản về `active`, hủy lần thử lại đang chờ, xóa cooldown và lịch sử 1h/24h, đồng thời ghi mốc bỏ qua thư cũ. Nếu có lượt quét đang chạy, lệnh báo bận để quản trị viên thử lại khi lượt quét kết thúc.

---

### Kịch bản 2: Phòng ban cần gửi thông báo hoặc chiến dịch hợp lệ số lượng lớn

Nếu phòng Marketing hoặc Nhân sự cần gửi 800 thư thông báo cho khách hàng:
1. Chạy lệnh cấp hạn mức riêng tạm thời:
   ```bash
   zimbra-spam-monitor --whitelist-add marketing@company.com 500 1000
   ```
2. Sau khi chiến dịch hoàn tất, có thể xóa hoặc hạ hạn mức qua giao diện menu:
   ```bash
   zimbra-spam-monitor -> Chọn [5] Whitelist & Limits -> [3] Remove Whitelist Entry
   ```

---

### Kịch bản 3: Tích hợp cảnh báo Telegram & Webhook (Slack / Discord / Generic JSON)

1. Mở menu cấu hình:
   ```bash
   zimbra-spam-monitor -> Chọn [2] Alerts & Test
   ```
2. Chọn `[1] Telegram Settings` để bật Telegram và điền `Telegram Bot Token` + `Telegram Chat ID`.
3. Chọn `[4] Webhook Settings` để bật Webhook, chọn định dạng (`generic` / `slack` / `discord`) và nhập HTTPS Webhook URL (phù hợp Slack, Discord hoặc gateway nội bộ/SIEM).
4. Chọn `[3] Send Test Alert Now` để kiểm tra kết nối ngay trên màn hình (hoặc chạy `zimbra-spam-monitor --status` để xác nhận kênh hiển thị `true` thay vì `unconfigured`).

---

## 9. Gỡ Cài Đặt (Uninstall)

Khi cần gỡ cài đặt hoàn toàn khỏi máy chủ:

- **Trên RHEL / CentOS / Rocky Linux / AlmaLinux**:
  ```bash
  rpm -e zimbra-spam-monitor
  ```
- **Trên Ubuntu / Debian**:
  ```bash
  apt purge -y zimbra-spam-monitor
  ```

Quá trình gỡ cài đặt sẽ tự động dọn sạch file cronjob tại `/etc/cron.d/` và logrotate, đảm bảo không để lại bất kỳ tiến trình nào chạy trên máy chủ.
