import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'nac-super-secret-key-ptithcm-2026')
    
    # LDAP Configuration
    LDAP_HOST = os.environ.get('LDAP_HOST', 'nac_ldap')
    LDAP_PORT = int(os.environ.get('LDAP_PORT', 389))
    LDAP_BASE_DN = os.environ.get('LDAP_BASE_DN', 'dc=attt,dc=ptit,dc=edu,dc=vn')
    LDAP_BIND_DN = os.environ.get('LDAP_BIND_DN', 'cn=admin,dc=attt,dc=ptit,dc=edu,dc=vn')
    LDAP_BIND_PASSWORD = os.environ.get('LDAP_BIND_PASSWORD', 'AdminPassword123!')
    
    # MySQL / MariaDB Configuration
    DB_HOST = os.environ.get('DB_HOST', 'nac_mariadb')
    DB_PORT = int(os.environ.get('DB_PORT', 3306))
    DB_USER = os.environ.get('DB_USER', 'radius')
    DB_PASSWORD = os.environ.get('DB_PASSWORD', 'RadPassword123!')
    DB_NAME = os.environ.get('DB_NAME', 'radius')
    
    # Active Defense / Brute-force threshold
    BRUTEFORCE_THRESHOLD = int(os.environ.get('BRUTEFORCE_THRESHOLD', 6))  # 6 failed attempts
    BRUTEFORCE_WINDOW_SECONDS = int(os.environ.get('BRUTEFORCE_WINDOW_SECONDS', 180)) # within 3 minutes

    # Session Security (Cookie HttpOnly only + Idle/Absolute Timeout)
    SESSION_COOKIE_NAME = os.environ.get('SESSION_COOKIE_NAME', 'nac_session_sid')
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.environ.get('SESSION_COOKIE_SAMESITE', 'Lax')
    SESSION_COOKIE_SECURE = os.environ.get('SESSION_COOKIE_SECURE', 'false').lower() in ('true', '1', 'yes')
    SESSION_IDLE_TIMEOUT_SECONDS = int(os.environ.get('SESSION_IDLE_TIMEOUT_SECONDS', 1800))       # 30 phút không hoạt động
    SESSION_ABSOLUTE_TIMEOUT_SECONDS = int(os.environ.get('SESSION_ABSOLUTE_TIMEOUT_SECONDS', 28800)) # 8 giờ tối đa
    SESSION_TOUCH_INTERVAL_SECONDS = int(os.environ.get('SESSION_TOUCH_INTERVAL_SECONDS', 60))     # Cập nhật last_activity tối thiểu mỗi 60s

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
