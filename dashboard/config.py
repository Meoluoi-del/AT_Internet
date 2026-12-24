import os
import secrets
import logging

logger = logging.getLogger(__name__)


def _load_dotenv_if_present():
    """Tải biến môi trường từ file .env gốc dự án nếu tồn tại (không ghi đè env đã có)."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(os.path.dirname(base_dir), '.env'),
        os.path.join(base_dir, '.env'),
    ]
    for env_path in candidates:
        if not os.path.isfile(env_path):
            continue
        try:
            with open(env_path, 'r', encoding='utf-8') as f:
                for raw_line in f:
                    line = raw_line.strip()
                    if not line or line.startswith('#') or '=' not in line:
                        continue
                    key, val = line.split('=', 1)
                    key = key.strip()
                    val = val.strip()
                    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                        val = val[1:-1]
                    if key:
                        os.environ.setdefault(key, val)
        except OSError:
            pass
        break


_load_dotenv_if_present()


def _resolve_secret_key() -> str:
    key = (os.environ.get('SECRET_KEY') or '').strip()
    if key:
        return key
    logger.warning("SECRET_KEY chưa được cấu hình trong môi trường/.env; đang dùng khóa ngẫu nhiên tạm thời cho tiến trình này.")
    return secrets.token_hex(32)


def _parse_ip_whitelist(raw: str) -> tuple:
    if not raw or not isinstance(raw, str):
        return ()
    items = []
    for part in raw.split(','):
        cleaned = part.strip()
        if cleaned:
            items.append(cleaned)
    return tuple(items)


class Config:
    SECRET_KEY = _resolve_secret_key()

    # LDAP Configuration (đọc từ biến môi trường / .env — mặc định LDAPS cổng 636, xác minh chứng chỉ CA)
    LDAP_HOST = os.environ.get('LDAP_HOST', 'nac_ldap')
    LDAP_PORT = int(os.environ.get('LDAP_PORT', 636))
    LDAP_USE_SSL = os.environ.get('LDAP_USE_SSL', 'true').lower() in ('true', '1', 'yes')
    LDAP_CA_CERT = os.environ.get('LDAP_CA_CERT', '')
    LDAP_BASE_DN = os.environ.get('LDAP_BASE_DN', 'dc=attt,dc=ptit,dc=edu,dc=vn')
    LDAP_BIND_DN = os.environ.get('LDAP_BIND_DN', 'cn=admin,dc=attt,dc=ptit,dc=edu,dc=vn')
    LDAP_BIND_PASSWORD = os.environ.get('LDAP_BIND_PASSWORD') or os.environ.get('LDAP_ADMIN_PASSWORD', '')

    # MySQL / MariaDB Configuration (đọc từ biến môi trường / .env — không hardcode mật khẩu plaintext)
    DB_HOST = os.environ.get('DB_HOST', 'nac_mariadb')
    DB_PORT = int(os.environ.get('DB_PORT', 3306))
    DB_USER = os.environ.get('DB_USER') or os.environ.get('MYSQL_USER', 'radius')
    DB_PASSWORD = os.environ.get('DB_PASSWORD') or os.environ.get('MYSQL_PASSWORD', '')
    DB_NAME = os.environ.get('DB_NAME') or os.environ.get('MYSQL_DATABASE', 'radius')

    # Dashboard Admin Initial Seed Passwords (chỉ seed 1 lần nếu tài khoản chưa tồn tại trong dashboard_users)
    DASHBOARD_ADMIN_PASSWORD = os.environ.get('DASHBOARD_ADMIN_PASSWORD', '')
    DASHBOARD_AUDITOR_PASSWORD = os.environ.get('DASHBOARD_AUDITOR_PASSWORD', '')
    BCRYPT_ROUNDS = int(os.environ.get('BCRYPT_ROUNDS', 12))

    # Whitelist IP quản trị được miễn chặn IP (hỗ trợ IP đơn và CIDR, mặc định rỗng)
    ADMIN_IP_WHITELIST = _parse_ip_whitelist(os.environ.get('ADMIN_IP_WHITELIST', ''))

    # Active Defense / Brute-force threshold
    BRUTEFORCE_THRESHOLD = int(os.environ.get('BRUTEFORCE_THRESHOLD', 6))  # 6 failed attempts
    BRUTEFORCE_WINDOW_SECONDS = int(os.environ.get('BRUTEFORCE_WINDOW_SECONDS', 180))  # within 3 minutes

    # Session Security (Cookie HttpOnly only + Idle/Absolute Timeout)
    SESSION_COOKIE_NAME = os.environ.get('SESSION_COOKIE_NAME', 'nac_session_sid')
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.environ.get('SESSION_COOKIE_SAMESITE', 'Lax')
    SESSION_COOKIE_SECURE = os.environ.get('SESSION_COOKIE_SECURE', 'false').lower() in ('true', '1', 'yes')
    SESSION_IDLE_TIMEOUT_SECONDS = int(os.environ.get('SESSION_IDLE_TIMEOUT_SECONDS', 1800))       # 30 phút không hoạt động
    SESSION_ABSOLUTE_TIMEOUT_SECONDS = int(os.environ.get('SESSION_ABSOLUTE_TIMEOUT_SECONDS', 28800))  # 8 giờ tối đa
    SESSION_TOUCH_INTERVAL_SECONDS = int(os.environ.get('SESSION_TOUCH_INTERVAL_SECONDS', 60))     # Cập nhật last_activity tối thiểu mỗi 60s

    # CSRF Protection (CWE-352: Synchronizer Token + HMAC Signed Pre-Login Cookie + Origin/Referer Check)
    CSRF_COOKIE_NAME = os.environ.get('CSRF_COOKIE_NAME', 'nac_csrf_token')
    CSRF_HEADER_NAME = 'X-CSRF-Token'
    CSRF_FIELD_NAME = 'csrf_token'

    # OpenID Connect Public Issuer (đồng bộ claim `iss` khi RP gọi back-channel qua mạng nội bộ Docker)
    OIDC_ISSUER = (os.environ.get('OIDC_ISSUER') or '').strip().rstrip('/')

    # Public Base URL cố định để sinh liên kết đặt lại mật khẩu (chống Host Header / X-Forwarded-Host Poisoning)
    PUBLIC_BASE_URL = (os.environ.get('PUBLIC_BASE_URL') or OIDC_ISSUER or '').strip().rstrip('/')

    # Chế độ Demo Lab (MẶC ĐỊNH TẮT để tránh lộ demo_reset_link và chiếm tài khoản trên môi trường thật)
    DEMO_MODE = os.environ.get('DEMO_MODE', 'false').strip().lower() in ('true', '1', 'yes', 'on')

    # Khóa mã hóa Fernet cho user_mfa.secret_key (nếu để trống sẽ dẫn xuất qua HKDF từ SECRET_KEY)
    MFA_ENCRYPTION_KEY = (os.environ.get('MFA_ENCRYPTION_KEY') or '').strip()

    # SMTP Configuration (Gửi Email xác thực thực tế về Gmail / Mail Server)
    SMTP_ENABLED = os.environ.get('SMTP_ENABLED', 'false').lower() in ('true', '1', 'yes')
    SMTP_SERVER = os.environ.get('SMTP_SERVER', 'smtp.gmail.com')
    SMTP_PORT = int(os.environ.get('SMTP_PORT', 465))
    SMTP_USE_SSL = os.environ.get('SMTP_USE_SSL', 'true').lower() in ('true', '1', 'yes')
    SMTP_USE_TLS = os.environ.get('SMTP_USE_TLS', 'false').lower() in ('true', '1', 'yes')
    SMTP_USER = os.environ.get('SMTP_USER', '')
    SMTP_PASSWORD = os.environ.get('SMTP_PASSWORD', '')
    SMTP_FROM_EMAIL = os.environ.get('SMTP_FROM_EMAIL', '') or os.environ.get('SMTP_USER', '')
    SMTP_FROM_NAME = os.environ.get('SMTP_FROM_NAME', 'Hệ thống Quản lý Mạng PTIT (NAC & IAM)')
