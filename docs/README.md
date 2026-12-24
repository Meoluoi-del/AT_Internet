# HỆ THỐNG QUẢN LÝ TRUY CẬP MẠNG VÀ XÁC THỰC TRUNG TÂM (CENTRALIZED NAC, AAA & IAM/SSO)

> **Môn học**: An toàn mạng — Học viện Công nghệ Bưu chính Viễn thông (PTITHCM)  
> **Kiến trúc**: 5 Microservices Docker (`OpenLDAP LDAPS` + `MariaDB` + `FreeRADIUS` + `Flask NAC/IAM Console` + `Nginx TLS 1.3 Proxy`)  
> **Tiêu chuẩn áp dụng**: RFC 2865 / 2866 / 2868 / 3580 (RADIUS AAA & Dynamic 802.1Q VLAN), RFC 6238 (TOTP MFA), OAuth 2.0 + PKCE (RFC 7636), OpenID Connect 1.0, JWT RS256 / JWKS (RFC 7515, 7517), OWASP Security Headers & CSRF (CWE-352)

---

## 📌 I. GIỚI THIỆU TỔNG QUAN & TÍNH NĂNG CHÍNH

Dự án xây dựng giải pháp hoàn chỉnh về **Kiểm soát truy cập mạng (Network Access Control — NAC)**, **Xác thực tập trung theo mô hình AAA** và **Quản lý danh tính & Đăng nhập một lần (Central IAM / SSO)** với kiến trúc phòng vệ nhiều lớp (*Defense-in-Depth*):

### 1. Xác thực tập trung & Cấp quyền mạng động (AAA / Dynamic NAC)
- **Authentication**: Đưa toàn bộ danh tính người dùng và mật khẩu băm `{SSHA}` về thư mục duy nhất **OpenLDAP** (*Single Source of Truth*) kết nối qua **LDAPS (cổng 636)** xác minh chứng chỉ CA.
- **Authorization (Dynamic VLAN Assignment)**: Máy chủ **FreeRADIUS** tự động gán phân đoạn mạng 802.1Q VLAN và tham số phiên (`Session-Timeout`, `Idle-Timeout`) dựa theo nhóm LDAP:
  - Nhóm `quantri` → **VLAN 10** (`10.10.10.0/24` — Quản trị mạng nội bộ, timeout 2 giờ)
  - Nhóm `giangvien` → **VLAN 30** (`10.10.30.0/24` — Cán bộ giảng viên, LMS, timeout 8 giờ)
  - Nhóm `sinhvien` → **VLAN 20** (`10.10.20.0/24` — Sinh viên học tập, timeout 4 giờ)
  - Nhóm `quarantine` → **VLAN 99** (`10.10.99.0/24` — Phân đoạn cách ly vi phạm/nghi ngờ, timeout 30 phút)
- **Accounting**: Ghi nhận toàn bộ nhật ký phiên mạng (`radacct`) và nhật ký xác thực (`radpostauth`) vào **MariaDB**.

### 2. Phòng vệ chủ động & Toàn vẹn chứng cứ số (Active Defense & Tamper Defense)
- **Auto-Quarantine Brute-Force**: Worker ngầm (`dashboard/detector.py`) giám sát liên tục mỗi 2 giây; khi phát hiện tài khoản có `≥ 6` lần `Access-Reject` trong cửa sổ `180` giây (cấu hình được qua `.env`, chỉ tính các lỗi phát sinh sau lần giải phóng gần nhất) → tự động chuyển tài khoản sang nhóm `quarantine` (**VLAN 99**), ghi nhận sự kiện vào `quarantine_events` và phát cảnh báo trên Dashboard.
- **Bảo vệ chống chỉnh sửa log (Append-Only Integrity)**:
  - Trigger CSDL chặn tuyệt đối `UPDATE` và `DELETE` trên các bảng điều tra số: `audit_logs`, `radpostauth`, `quarantine_events`.
  - Chuỗi băm mật mã **SHA-256 Hash-Chain** (`prev_hash` → `record_hash`) trên bảng `audit_logs` cho phép kiểm chứng toàn vẹn nhật ký trực tiếp trên giao diện Audit.
- **Khóa kép chống dò mật khẩu trên Web Dashboard**: Theo dõi và tạm khóa theo cả tài khoản (`dashboard_account_lockouts`) lẫn địa chỉ IP (`dashboard_ip_lockouts`), hỗ trợ whitelist IP quản trị (`ADMIN_IP_WHITELIST`) và mở khóa cứu hộ qua CLI.

### 3. Xác thực đa nhân tố (MFA / TOTP — RFC 6238)
- Hỗ trợ kích hoạt bảo mật 2 lớp bằng mã QR (`qrcode.min.js`) tương thích Google Authenticator / Authy tại `/mfa/setup`.
- Khóa bí mật TOTP (`user_mfa.secret_key`) được mã hóa lưu trữ bằng **Fernet** (AES-128-CBC + HMAC-SHA256) với khóa `MFA_ENCRYPTION_KEY` (hoặc dẫn xuất HKDF-SHA256 từ `SECRET_KEY`).
- Tích hợp khóa chống brute-force OTP và chống phát lại mã OTP đã dùng (`last_verified_step`).

### 4. Đăng nhập một lần (SSO / OAuth 2.0 + OpenID Connect 1.0 + Single Logout)
- Cấp phát **JWT ký bằng khóa bất đối xứng RSA 2048-bit (`RS256`)**, công khai đầy đủ endpoint chuẩn:
  - `/.well-known/openid-configuration` (OIDC Discovery)
  - `/oauth/jwks` (Public JSON Web Key Set)
  - `/oauth/authorize` (hỗ trợ **PKCE** `code_challenge` / `S256` & `nonce`), `/oauth/token`, `/oauth/userinfo`, `/oauth/logout`
- **Single Logout (SLO)** qua `/sso/single-logout` và `/sso/logout-all`: thu hồi tập trung toàn bộ phiên đăng nhập SSO (`sso_sessions`, `sso_client_sessions`) chống *Session Replay Attack*.
- Tích hợp sẵn **Cổng ứng dụng SSO** (`/sso/portal`) với 4 ứng dụng nội bộ mô phỏng (`/apps/qldt`, `/apps/elibrary`, `/apps/vpn`, `/apps/webmail`) và hỗ trợ kết nối ứng dụng bên ngoài (`nac_admin`, `toolnest`, `room_rental`).

### 5. Tự phục vụ danh tính & Gửi Email SMTP (Self-Service IAM)
- **Tự đăng ký tài khoản** (`/register`): Sinh viên/Giảng viên tự đăng ký vào OpenLDAP kèm kiểm tra chính sách mật khẩu mạnh.
- **Quên & Đặt lại mật khẩu** (`/forgot-password`, `/reset-password`): Sinh token ngẫu nhiên lưu dạng băm SHA-256 (`password_reset_tokens`), hỗ trợ gửi email thật qua Gmail/SMTP (`dashboard/mailer.py`), chống *Host Header Poisoning* bằng `PUBLIC_BASE_URL` / `OIDC_ISSUER`.

### 6. Tăng cường bảo mật hạ tầng & ứng dụng (Security Hardening)
- **HTTPS / TLS 1.3 bắt buộc** qua Nginx Reverse Proxy (`nac_proxy`): tự động chuyển hướng HTTP (80) → HTTPS (443), cấu hình HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`.
- **Cô lập mạng nội bộ**: Các cổng nhạy cảm (`636` LDAPS, `3306` MariaDB, `5000` Flask) chỉ hoạt động nội bộ trong mạng Docker `nac-net`; FreeRADIUS chỉ bind `127.0.0.1` mặc định (`RADIUS_BIND_IP`) và giới hạn subnet NAS (`RADIUS_CLIENT_SUBNET`).
- **Bảo vệ ứng dụng web**: Chống **CSRF (CWE-352)** (Synchronizer Token + Signed Pre-Login Cookie + kiểm tra `Origin`/`Referer`), chống **LDAP Injection**, bảo mật **Session Cookie** (`HttpOnly`, `SameSite=Lax`, `Secure`, Idle Timeout 30 phút, Absolute Timeout 8 giờ), lưu mật khẩu quản trị bằng **bcrypt** trong `dashboard_users` kèm công cụ cứu hộ `dashboard/cli.py`.
- **Giao diện NAC Console mới**: Hỗ trợ chuyển đổi **ngôn ngữ Tiếng Việt / English (`i18n`)** và **giao diện Sáng / Tối (`theme.js`)**.

---

## 🏗️ II. KIẾN TRÚC CONTAINER & MA TRẬN CỔNG DỊCH VỤ

| Container | Dịch vụ | Cổng truy cập từ Host | Cổng nội bộ (`nac-net`) | Vai trò |
| :--- | :--- | :---: | :---: | :--- |
| **`nac_proxy`** | Nginx `1.30.7-alpine` | `80/tcp`, `443/tcp` | `80`, `443` | Reverse Proxy HTTPS TLS 1.3, Security Headers, chuyển hướng HTTP → HTTPS |
| **`nac_dashboard`** | Flask NAC & IAM Console | *(đóng — qua `nac_proxy`)* | `5000/tcp` | Web Quản trị, SSO/OIDC IdP, MFA, Self-Service, Active Defense Worker |
| **`nac_radius`** | FreeRADIUS | `127.0.0.1:1812/udp`, `1813/udp` | `1812/udp`, `1813/udp` | Máy chủ xác thực & tính cước AAA, cấp Dynamic VLAN 802.1Q |
| **`nac_ldap`** | OpenLDAP (LDAPS) | *(đóng mặc định)* | `636/tcp` | Thư mục danh tính tập trung (chỉ LDAPS + xác minh CA) |
| **`nac_mariadb`** | MariaDB `10.11.19` | *(đóng mặc định)* | `3306/tcp` | Lưu chính sách VLAN, log AAA, audit hash-chain, MFA, SSO, tài khoản quản trị |

> **Chế độ Debug cục bộ**: Nếu cần kết nối trực tiếp từ máy host tới LDAPS (`127.0.0.1:636`) hoặc MariaDB (`127.0.0.1:3306`) để kiểm thử, sử dụng file override `docker-compose.debug.yml`.

---

## 📂 III. CẤU TRÚC THƯ MỤC DỰ ÁN

```text
AT_Internet/
├── docker-compose.yml              # Khởi chạy 5 container dịch vụ chuẩn bảo mật
├── docker-compose.debug.yml        # Override mở cổng 127.0.0.1:636 & 3306 khi debug cục bộ
├── .env.example                    # File mẫu cấu hình biến môi trường (copy sang .env)
├── .gitignore                      # Loại trừ .env, certs/, dashboard/keys/, *.pem, *.key, cache
├── README.md                       # Tài liệu hướng dẫn triển khai & kiểm thử
├── Phan_Cong_Cong_Viec_Do_An_NAC_AAA.xlsx
│
├── nginx/                          # REVERSE PROXY HTTPS (TLS 1.3)
│   └── default.conf                # Cấu hình TLS 1.3, HSTS, CSP và proxy về nac_dashboard
│
├── ldap/                           # THƯ MỤC DANH TÍNH TẬP TRUNG (OPENLDAP LDAPS)
│   ├── Dockerfile                  # Image OpenLDAP cấu hình LDAPS + CA
│   ├── entrypoint.sh               # Khởi tạo TLS 636 và nạp dữ liệu DIT ban đầu
│   └── init-ldap.ldif              # OUs, Service Accounts, Users mẫu & Groups VLAN
│
├── sql/                            # CƠ SỞ DỮ LIỆU CHÍNH SÁCH, IAM & LOG (MARIADB)
│   └── init-policy.sql             # Schema RADIUS, policy_matrix, audit_logs + triggers, MFA, SSO, lockouts, dashboard_users
│
├── radius/                         # MÁY CHỦ AAA & DYNAMIC NAC (FREERADIUS)
│   ├── Dockerfile                  # Build image FreeRADIUS nạp module LDAP (LDAPS) & MySQL
│   ├── entrypoint.sh               # Render cấu hình từ biến môi trường trước khi chạy radiusd
│   ├── clients.conf                # Khai báo subnet NAS & RADIUS Shared Secret
│   ├── mods-available/
│   │   ├── ldap                    # Kết nối OpenLDAP qua LDAPS 636 xác minh CA
│   │   └── sql                     # Kết nối MariaDB 3306
│   ├── mods-config/sql/main/mysql/
│   │   └── queries.conf            # Truy vấn SQL tùy biến cho FreeRADIUS
│   └── sites-available/
│       └── default                 # Luồng xử lý AAA & gán Dynamic VLAN bằng Unlang
│
├── dashboard/                      # WEB CONSOLE, SSO/OIDC IdP & ACTIVE DEFENSE (FLASK)
│   ├── Dockerfile & requirements.txt
│   ├── app.py                      # Toàn bộ routes Web, SSO/OIDC, MFA, Self-Service, CSRF, RBAC
│   ├── config.py                   # Nạp cấu hình từ môi trường / .env
│   ├── models.py                   # Lớp DBManager (MariaDB, Hash-Chain, Lockout, SSO, bcrypt)
│   ├── ldap_client.py              # Kết nối LDAPS, CRUD user, hash {SSHA}, chống LDAP Injection
│   ├── detector.py                 # Worker ngầm phát hiện Brute-force & Auto-Quarantine
│   ├── mfa.py                      # TOTP RFC 6238 & mã hóa Fernet/HKDF
│   ├── sso.py                      # JWT RS256, JWKS (RSA 2048-bit), PKCE & OIDC helpers
│   ├── mailer.py                   # Gửi email đặt lại mật khẩu qua SMTP SSL/TLS
│   ├── i18n.py                     # Đa ngôn ngữ Backend (VI ↔ EN)
│   ├── cli.py                      # Break-Glass Admin CLI (quản lý user, reset pass, unlock IP/account)
│   ├── test_tamper_defense.py      # Kiểm thử trigger bất biến & Hash-Chain audit
│   ├── test_nonexistent_user_fix.py
│   ├── static/
│   │   ├── css/app.css             # Bộ style NAC Console hoàn chỉnh (Light/Dark)
│   │   └── js/                     # ui.js, i18n.js, theme.js, qrcode.min.js
│   └── templates/                  # Giao diện Console, Auth, MFA, SSO Portal & 4 SSO Apps
│       ├── _icons.html, base.html, index.html, login.html, logout_confirm.html
│       ├── users.html, policies.html, logs.html, sessions.html, audit.html
│       ├── register.html, forgot_password.html, reset_password.html
│       ├── mfa_setup.html, mfa_verify.html, sso_portal.html, sso_app_demo.html
│       └── apps/                   # base_app.html, qldt.html, elibrary.html, vpn.html, webmail.html
│
├── scripts/                        # CÔNG CỤ HỖ TRỢ TRIỂN KHAI & QUẢN TRỊ
│   ├── generate_certs.py           # Sinh Internal Root CA + chứng chỉ Web TLS & LDAPS vào certs/
│   ├── migrate_sso_secrets.py      # Cập nhật & băm mật khẩu client SSO
│   └── export_project_excel.py     # Xuất bảng phân công công việc Excel
│
├── tests/                          # BỘ MÔ PHỎNG & KIỂM THỬ BẢO MẬT TỰ ĐỘNG
│   ├── radius_client.py            # Thư viện Python gửi gói RADIUS Auth (2865) & Acct (2866)
│   ├── env_helper.py & csrf_helper.py
│   ├── verify_all.py               # Kiểm thử tổng thể End-to-End (Proxy + RADIUS + VLAN)
│   ├── simulate_auth.py            # Giả lập xác thực RADIUS từng tài khoản
│   ├── simulate_accounting.py      # Giả lập phiên Accounting (demo/start/update/stop/clear/status)
│   ├── simulate_bruteforce.py      # Giả lập tấn công Brute-force & kiểm tra cô lập VLAN 99
│   └── test_*.py                   # 11 bộ kiểm thử chuyên sâu (TLS/LDAPS, CSRF, Session, MFA, SSO, LDAP Injection...)
│
├── docs/                           # TÀI LIỆU THIẾT KẾ, BÁO CÁO & SLIDE (.md & .docx)
└── Tai_lieu/                       # Tài liệu tham khảo môn An toàn mạng (.pdf)
```

---

## 🚀 IV. HƯỚNG DẪN CÀI ĐẶT VÀ KHỞI CHẠY HỆ THỐNG

### Bước 1: Tạo và cấu hình file `.env`
File `.env` **không được lưu trên Git** vì chứa thông tin mật. Sao chép file mẫu `.env.example` thành `.env`:

```powershell
Copy-Item .env.example .env
```

Mở file `.env` và điền các mật khẩu/khóa mạnh thay cho các giá trị `CHANGE_ME_*`:
- **LDAP & MariaDB**: `LDAP_ADMIN_PASSWORD`, `LDAP_CONFIG_PASSWORD`, `RADIUS_LDAP_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `MYSQL_PASSWORD`
- **RADIUS**: `RADIUS_SECRET` (khuyến nghị sinh ngẫu nhiên: `python -c "import secrets; print(secrets.token_hex(24))"`)
- **Dashboard & MFA**: `SECRET_KEY` (64 ký tự hex), `DASHBOARD_ADMIN_PASSWORD`, `DASHBOARD_AUDITOR_PASSWORD` (tối thiểu 12 ký tự, gồm chữ hoa, chữ thường, số, ký tự đặc biệt), tùy chọn `MFA_ENCRYPTION_KEY`
- **Email SMTP (tùy chọn)**: đặt `SMTP_ENABLED=true` và cấu hình `SMTP_USER` / `SMTP_PASSWORD` (App Password Gmail) nếu muốn gửi email đặt lại mật khẩu thật.
- **Lưu ý**: `DEMO_MODE` mặc định là `false` (chỉ bật tạm khi demo lab nội bộ nếu chưa cấu hình SMTP).

### Bước 2: Sinh chứng chỉ TLS/X.509 nội bộ (`certs/`)
Chạy script sinh Internal Root CA cùng chứng chỉ cho Nginx HTTPS và OpenLDAP LDAPS:

```powershell
python scripts\generate_certs.py
```

Lệnh sẽ tạo ra `certs/ca.crt`, `certs/ca.key`, `certs/web.crt`, `certs/web.key`, `certs/ldap.crt`, `certs/ldap.key` (chạy lại an toàn không ghi đè; dùng `--force` nếu muốn sinh mới).

### Bước 3: Khởi động toàn bộ 5 container Docker
```powershell
docker compose up -d --build
```

*(Nếu cần mở thêm cổng `127.0.0.1:636` và `127.0.0.1:3306` để debug cục bộ từ máy host)*:
```powershell
docker compose -f docker-compose.yml -f docker-compose.debug.yml up -d --build
```

### Bước 4: Kiểm tra trạng thái các container
```powershell
docker compose ps
```
Cả 5 container (`nac_ldap`, `nac_mariadb`, `nac_radius`, `nac_dashboard`, `nac_proxy`) phải hiển thị trạng thái `Up`.

---

## 🔑 V. DANH SÁCH TÀI KHOẢN & ỨNG DỤNG SSO

### 1. Tài khoản Web Dashboard (`https://localhost`)
Tài khoản quản trị được seed tự động **một lần duy nhất** vào bảng `dashboard_users` (mật khẩu băm **bcrypt**) từ giá trị trong file `.env`:

| Username | Mật khẩu | Vai trò (Role) | Quyền hạn |
| :--- | :--- | :---: | :--- |
| **`admin`** | `DASHBOARD_ADMIN_PASSWORD` (trong `.env`) | **Admin** | Toàn quyền quản trị LDAP, VLAN, cách ly/mở khóa, xem Audit & SSO |
| **`auditor`** | `DASHBOARD_AUDITOR_PASSWORD` (trong `.env`) | **Auditor** | Chỉ đọc (xem tổng quan, log RADIUS, phiên mạng, kiểm chứng Audit logs) |

### 2. Tài khoản người dùng mạng trên OpenLDAP (`ldap/init-ldap.ldif`)

| Username (`uid`) | Mật khẩu mặc định | Nhóm LDAP | VLAN cấp phát | Mục đích |
| :--- | :--- | :--- | :---: | :--- |
| `admin01` | `P@ssword123!` | `quantri` | **VLAN 10** | Quản trị viên hệ thống mạng (timeout 2h) |
| `gv_nguyen` | `P@ssword123!` | `giangvien` | **VLAN 30** | Cán bộ giảng viên (timeout 8h) |
| `sv_an` | `P@ssword123!` | `sinhvien` | **VLAN 20** | Sinh viên học tập thông thường (timeout 4h) |
| `sv_binh` | `P@ssword123!` | `sinhvien` | **VLAN 20** | Sinh viên học tập thông thường |
| `sv_test` | `P@ssword123!` | `sinhvien` → `quarantine` | **VLAN 20 → 99** | Tài khoản kiểm thử tấn công Brute-force & Auto-Quarantine |

*(Ngoài ra `init-ldap.ldif` còn có tài khoản mẫu `sv_vinh`, `meoluoi` thuộc nhóm `sinhvien` và 2 service account `cn=radius-svc`, `cn=dashboard-svc` trong `ou=services`.)*

### 3. Các ứng dụng SSO Clients đã khai báo (`sql/init-policy.sql`)
- **Ứng dụng nội bộ có sẵn giao diện demo**: `qldt_lms` (`/apps/qldt`), `elibrary` (`/apps/elibrary`), `vpn_portal` (`/apps/vpn`), `webmail` (`/apps/webmail`).
- **Ứng dụng quản trị & tích hợp ngoài**: `nac_admin`, `toolnest`, `room_rental`.

---

## 🌐 VI. TRUY CẬP WEB CONSOLE & CÔNG CỤ CLI CỨU HỘ

### 1. Truy cập giao diện Web
Mở trình duyệt và truy cập:
- **URL chính (HTTPS TLS 1.3)**: [https://localhost](https://localhost) *(truy cập `http://localhost` sẽ tự động chuyển hướng 301 sang HTTPS)*.
- Do sử dụng chứng chỉ nội bộ từ `certs/ca.crt`, bạn có thể chấp nhận cảnh báo chứng chỉ tự ký trên trình duyệt hoặc import `certs/ca.crt` vào Trusted Root CA của máy để trình duyệt hiển thị ổ khóa xanh.

**Các phân hệ trên giao diện**:
- **Tổng quan (`/`)**: Thống kê tài khoản, phân đoạn VLAN, lượt Reject, cảnh báo cô lập trực tiếp (`/api/live-status`).
- **Tài khoản LDAP (`/users`)**: Thêm/xóa user (băm `{SSHA}`), cách ly lập tức (VLAN 99) hoặc mở khóa.
- **Chính sách VLAN (`/policies`)**: Cập nhật động VLAN ID, `Session-Timeout`, `Idle-Timeout` áp dụng ngay không cần restart FreeRADIUS.
- **Log Xác thực (`/logs`) & Phiên trực tuyến (`/sessions`)**: Tra cứu lịch sử RADIUS và các phiên Accounting đang hoạt động.
- **Nhật ký Audit (`/audit`)**: Xem log quản trị bất biến và kiểm tra tính toàn vẹn chuỗi **SHA-256 Hash-Chain**.
- **Cổng SSO (`/sso/portal`) & MFA (`/mfa/setup`)**: Đăng nhập một lần vào các ứng dụng, thiết lập TOTP QR và thực hiện Single Logout.
- **Tự đăng ký (`/register`) & Quên mật khẩu (`/forgot-password`)**: Dành cho người dùng cuối.
- **Tùy chỉnh UI**: Hỗ trợ nút chuyển ngôn ngữ **VI / EN** và chế độ **Sáng / Tối** ngay trên thanh công cụ.

### 2. Công cụ Break-Glass Admin CLI (`dashboard/cli.py`)
Dùng để quản trị tài khoản Dashboard hoặc mở khóa cứu hộ khi IP/tài khoản quản trị bị khóa:

```powershell
# Liệt kê tài khoản quản trị trong dashboard_users
docker exec nac_dashboard python cli.py list-users

# Tạo tài khoản quản trị/kiểm toán mới (mật khẩu băm bcrypt)
docker exec nac_dashboard python cli.py create-user --username sec_ops --password "StrongPass!2026" --role auditor --name "Can Bo Giam Sat"

# Đặt lại mật khẩu quản trị (đồng thời thu hồi toàn bộ phiên SSO cũ)
docker exec nac_dashboard python cli.py reset-password --username admin --password "NewStrongPass!2026"

# Mở khóa IP bị chặn trên Dashboard
docker exec nac_dashboard python cli.py unlock-ip 192.168.1.50
docker exec nac_dashboard python cli.py unlock-ip --all

# Mở khóa tài khoản Dashboard bị tạm khóa
docker exec nac_dashboard python cli.py unlock-account admin
```

---

## 🧪 VII. HƯỚNG DẪN CHẠY KỊCH BẢN MÔ PHỎNG & KIỂM THỬ

### 1. Kiểm thử nhanh chức năng lõi (AAA, Accounting, Brute-force)
```powershell
# 1. Kiểm thử toàn diện End-to-End (Proxy 443/80 + Xác thực RADIUS + Dynamic VLAN)
python tests\verify_all.py

# 2. Kiểm thử xác thực từng tài khoản cụ thể
python tests\simulate_auth.py sv_an P@ssword123!

# 3. Mô phỏng các phiên mạng RADIUS Accounting (RFC 2866) hiển thị lên trang Phiên trực tuyến
python tests\simulate_accounting.py demo
# Các lệnh khác: start / update / stop / status / clear

# 4. Giả lập tấn công Brute-force & kiểm chứng Active Defense tự động ép sang VLAN 99
python tests\simulate_bruteforce.py sv_test
```

### 2. Bộ kiểm thử bảo mật chuyên sâu
| Kịch bản kiểm thử | File chạy | Nội dung kiểm chứng |
| :--- | :--- | :--- |
| **TLS, LDAPS & RADIUS Hardening** | `python tests\test_tls_ldaps_radius_security.py` | Kiểm tra TLS 1.3, Security Headers, đóng cổng nội bộ, LDAPS 636, RADIUS secret/subnet |
| **CSRF Protection** | `python tests\test_csrf_protection.py` | Kiểm tra chặn request POST thiếu/sai CSRF token và kiểm tra Origin/Referer |
| **Session Security** | `python tests\test_session_security.py` | Kiểm tra cookie `HttpOnly`/`SameSite`/`Secure`, Idle & Absolute Timeout, thu hồi phiên |
| **Admin Credentials & CLI** | `python tests\test_admin_credentials_security.py` | Kiểm tra băm bcrypt, không hardcode mật khẩu, chính sách mật khẩu mạnh & `cli.py` |
| **LDAP Injection Defense** | `python tests\test_ldap_injection.py` | Kiểm tra lọc/escape ký tự đặc biệt chống tiêm nhiễm truy vấn LDAP |
| **MFA & SSO / OIDC** | `python tests\test_mfa_sso.py` | Kiểm tra luồng TOTP RFC 6238, OAuth 2.0 + PKCE, JWT RS256 & JWKS |
| **SSO Security Fixes** | `python tests\test_sso_security_fixes.py` | Kiểm tra bảo mật RSA key, redirect URI, client secret và token replay |
| **MFA Lockout** | `python tests\test_mfa_lockout.py` | Kiểm tra khóa tài khoản khi nhập sai mã OTP liên tiếp |
| **Dashboard Lockout** | `python tests\test_dashboard_lockout.py` | Kiểm tra khóa kép tài khoản & IP trên trang đăng nhập Dashboard |
| **Single Logout & SSO Apps** | `python tests\test_single_logout_and_apps.py` | Kiểm tra đăng nhập ứng dụng SSO và thu hồi phiên toàn hệ thống (SLO) |
| **Quarantine IP & SSO** | `python tests\test_quarantine_ip_and_sso.py` | Kiểm tra đồng bộ trạng thái cách ly giữa RADIUS, LDAP và phiên SSO |
| **Self-Registration & Forgot Password** | `python tests\test_self_registration.py` / `test_forgot_password.py` | Kiểm tra đăng ký tài khoản mới và luồng đặt lại mật khẩu qua token |
| **Tamper Defense (Audit)** | `docker exec nac_dashboard python test_tamper_defense.py` | Kiểm tra trigger chặn `UPDATE`/`DELETE` và xác minh chuỗi SHA-256 Hash-Chain |

---

## 🛑 VIII. DỪNG VÀ DỌN DẸP MÔI TRƯỜNG

```powershell
# Tạm dừng các container (giữ nguyên dữ liệu)
docker compose stop

# Dừng và xóa container (vẫn giữ volume dữ liệu MariaDB)
docker compose down

# Dừng và xóa toàn bộ container kèm dữ liệu MariaDB để khởi tạo lại từ đầu
docker compose down -v
```
