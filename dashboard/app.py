import os
import ipaddress
import secrets
import hashlib
import threading
import urllib.parse
import time
import unicodedata
from collections import deque
from datetime import datetime, timezone, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash as _flask_flash, session, jsonify, abort, g, make_response
from flask.sessions import SessionInterface, SessionMixin
from i18n import get_lang as get_ui_lang, translate_text as translate_ui_text


def flash(message, category='message'):
    """Wrapper flash() tự động dịch thông báo theo cookie nac_lang (mặc định 'vi')."""
    return _flask_flash(translate_ui_text(message, get_ui_lang()), category)
from config import Config
from ldap_client import LDAPClient
from models import DBManager, get_db_connection
from detector import detector_instance
from mfa import generate_secret, get_totp_code, verify_totp, verify_totp_detailed, get_totp_uri
from sso import (
    create_jwt, verify_jwt, get_jwks,
    create_access_token, create_id_token,
    verify_pkce, hash_client_secret, verify_client_secret,
    dispatch_backchannel_logout
)
from mailer import send_password_reset_email, is_smtp_configured
import hmac
import re

from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.config.from_object(Config)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

_VN_TZ = timezone(timedelta(hours=7))


@app.template_filter('format_vn_time')
def format_vn_time(value):
    """Chuyển timestamp UTC lưu trong DB sang giờ Việt Nam (UTC+7) chỉ để hiển thị."""
    if value is None:
        return ''
    dt = None
    if isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).strip()
        for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S'):
            try:
                dt = datetime.strptime(raw[:19], fmt)
                break
            except ValueError:
                continue
        if dt is None:
            return raw
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_VN_TZ).strftime('%Y-%m-%d %H:%M:%S')

if Config.DEMO_MODE:
    app.logger.warning(
        "CẢNH BÁO BẢO MẬT: DEMO_MODE=true đang bật! "
        "Liên kết đặt lại mật khẩu và hộp thư mô phỏng có thể hiển thị trên giao diện. "
        "KHÔNG BAO GIỜ bật DEMO_MODE trên môi trường production."
    )

def is_safe_redirect_url(target):
    """
    Kiểm tra URL chuyển hướng an toàn, ngăn chặn triệt để tấn công Open Redirect (CWE-601).
    Từ chối tuyệt đối protocol-relative URLs (//evil.com), backslash evasion (/\evil.com, \evil.com),
    và các URL có scheme hoặc netloc khác rỗng.
    """
    if not target or not isinstance(target, str):
        return False
    if target.startswith('//') or target.startswith('/\\') or target.startswith('\\'):
        return False
    parsed = urllib.parse.urlparse(target)
    if parsed.netloc != '' or parsed.scheme != '':
        return False
    if not target.startswith('/'):
        return False
    if target.startswith('/login'):
        return False
    return True

def validate_password_policy(password: str) -> tuple:
    """
    Xác thực Chính sách Mật khẩu mạnh:
    1. Độ dài tối thiểu 12 ký tự.
    2. Có ít nhất một chữ cái in hoa (A-Z).
    3. Mật khẩu phải có cả chữ cái thường (a-z) và chữ số (0-9).
    4. Có ít nhất một ký tự đặc biệt (!@#$%^&*()_+-=[]{}|;:,.<>?/~`"'\).
    """
    if not password or not isinstance(password, str):
        return False, "Mật khẩu không được để trống."

    missing = []
    if len(password) < 12:
        missing.append(f"Tối thiểu 12 ký tự (hiện có: {len(password)})")
    if not re.search(r'[A-Z]', password):
        missing.append("Ít nhất 1 chữ cái in hoa (A-Z)")
    if not re.search(r'[a-z]', password):
        missing.append("Ít nhất 1 chữ cái in thường (a-z)")
    if not re.search(r'[0-9]', password):
        missing.append("Ít nhất 1 chữ số (0-9)")
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`"\'\\]', password):
        missing.append("Ít nhất 1 ký tự đặc biệt (!@#$%^&*...)")

    if missing:
        err_msg = "Mật khẩu chưa đạt chuẩn bảo mật: " + "; ".join(missing) + "."
        return False, err_msg

    return True, ""


FULL_NAME_MIN_LEN = 2
FULL_NAME_MAX_LEN = 64  # ub-common-name (RFC 4519 / X.520)
UID_PATTERN = re.compile(r'^[a-z0-9_]{3,30}$')
ALL_USER_GROUPS = {'sinhvien', 'giangvien', 'quantri', 'quarantine'}
UNLOCK_TARGET_GROUPS = {'sinhvien', 'giangvien', 'quantri'}


def validate_uid(uid: str) -> bool:
    """Kiểm tra định dạng UID an toàn (chữ thường, số, gạch dưới, 3-30 ký tự)."""
    return bool(uid and isinstance(uid, str) and UID_PATTERN.match(uid))


def is_safe_ldap_identifier(value: str, max_len: int = 128) -> bool:
    """Chặn sớm định danh chứa ký tự điều khiển (0x00-0x1F, 0x7F) hoặc vượt quá độ dài cho phép."""
    if not value or not isinstance(value, str) or len(value) > max_len:
        return False
    return not any(ord(c) < 32 or ord(c) == 127 for c in value)
# Cc: ký tự điều khiển, Cf: định dạng ẩn (zero-width, bidi override U+202E...),
# Cs/Co/Cn: surrogate / private-use / chưa gán, Zl/Zp: ngắt dòng / ngắt đoạn Unicode
_FORBIDDEN_NAME_CATEGORIES = {'Cc', 'Cf', 'Cs', 'Co', 'Cn', 'Zl', 'Zp'}
_FORBIDDEN_NAME_CHARS = {'<', '>'}


def validate_person_name(value, field_label: str = 'Họ và tên', required: bool = True,
                         min_len: int = FULL_NAME_MIN_LEN, max_len: int = FULL_NAME_MAX_LEN) -> tuple:
    """
    Kiểm tra & chuẩn hóa trường tên người (cn / sn) trước khi ghi vào OpenLDAP (chống Stored XSS):
    - Chuẩn hóa Unicode NFC, cắt khoảng trắng hai đầu, gộp khoảng trắng liên tiếp.
    - Giới hạn độ dài (mặc định 2 - 64 ký tự).
    - Chặn ký tự điều khiển / ký tự ẩn Unicode và ký tự thẻ HTML '<' '>'.
    - Yêu cầu có ít nhất một chữ cái.
    Trả về: (is_valid: bool, cleaned_value: str, error_message: str)
    """
    if value is None:
        value = ''
    if not isinstance(value, str):
        return False, '', f'{field_label} không hợp lệ.'

    normalized = unicodedata.normalize('NFC', value)

    for ch in normalized:
        if unicodedata.category(ch) in _FORBIDDEN_NAME_CATEGORIES:
            return False, '', f'{field_label} chứa ký tự điều khiển hoặc ký tự ẩn không được phép.'
        if ch in _FORBIDDEN_NAME_CHARS:
            return False, '', f'{field_label} không được chứa ký tự thẻ HTML "<" hoặc ">".'

    cleaned = re.sub(r'\s+', ' ', normalized).strip()

    if not cleaned:
        if required:
            return False, '', f'{field_label} không được để trống.'
        return True, '', ''

    if len(cleaned) < min_len or len(cleaned) > max_len:
        return False, '', f'{field_label} phải có độ dài từ {min_len} đến {max_len} ký tự (hiện có: {len(cleaned)}).'

    if not any(ch.isalpha() for ch in cleaned):
        return False, '', f'{field_label} phải chứa ít nhất một chữ cái.'

    return True, cleaned, ''

# ====================================================================
# SECURE COOKIE-ONLY SERVER-SIDE SESSION (HTTPONLY, NO URL SID, TIMEOUT & REVOCATION)
# ====================================================================
class ServerSession(dict, SessionMixin):
    def __init__(self, sid, *args, is_new=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.sid = sid
        self.is_new = is_new
        self.modified = False
        self._clear_cookie = False
        self.created_at = time.time()
        self.last_activity = self.created_at
        self.last_db_touch = 0.0

    def __setitem__(self, key, value):
        self.modified = True
        super().__setitem__(key, value)

    def __delitem__(self, key):
        self.modified = True
        super().__delitem__(key)

    def pop(self, key, default=None):
        if key in self:
            self.modified = True
        return super().pop(key, default)

    def clear(self):
        self.modified = True
        super().clear()


class SecureCookieSessionInterface(SessionInterface):
    """
    Quản lý phiên phía máy chủ CHỈ dùng Cookie HttpOnly (không nhận sid từ URL/form/Referer).
    Hỗ trợ:
    - Sinh mã phiên CSPRNG 256-bit (secrets.token_urlsafe(32))
    - Tái sinh mã phiên khi đăng nhập / xác thực MFA (chống Session Fixation)
    - Idle Timeout & Absolute Timeout + tự động dọn rác RAM/DB
    - Thu hồi phiên tức thì theo session_id hoặc username
    """
    def __init__(self):
        self.store = {}
        self._lock = threading.RLock()
        self._last_cleanup = time.time()

    @staticmethod
    def _new_sid() -> str:
        return secrets.token_urlsafe(32)

    @staticmethod
    def is_expired(s) -> bool:
        now = time.time()
        idle_limit = Config.SESSION_IDLE_TIMEOUT_SECONDS
        abs_limit = Config.SESSION_ABSOLUTE_TIMEOUT_SECONDS
        created_at = getattr(s, 'created_at', now)
        last_activity = getattr(s, 'last_activity', now)
        if idle_limit > 0 and (now - last_activity) > idle_limit:
            return True
        if abs_limit > 0 and (now - created_at) > abs_limit:
            return True
        return False

    def _cleanup_expired_in_memory(self):
        now = time.time()
        if (now - self._last_cleanup) < 60:
            return
        self._last_cleanup = now
        with self._lock:
            expired_sids = [sid for sid, s in self.store.items() if self.is_expired(s)]
            for sid in expired_sids:
                self.store.pop(sid, None)
        try:
            DBManager.cleanup_expired_sso_sessions(
                idle_timeout_seconds=Config.SESSION_IDLE_TIMEOUT_SECONDS,
                absolute_timeout_seconds=Config.SESSION_ABSOLUTE_TIMEOUT_SECONDS
            )
        except Exception:
            pass

    def evict_session(self, sid: str):
        if not sid:
            return
        with self._lock:
            self.store.pop(sid, None)

    def evict_user_sessions(self, username: str) -> int:
        if not username:
            return 0
        removed = 0
        with self._lock:
            to_remove = [
                sid for sid, s in self.store.items()
                if s.get('username') == username or s.get('mfa_username') == username
            ]
            for sid in to_remove:
                s = self.store.pop(sid, None)
                if s is not None:
                    s.clear()
                    s._clear_cookie = True
                    removed += 1
        return removed

    def regenerate(self, s: ServerSession) -> str:
        """Tái sinh mã phiên mới khi nâng mức xác thực (Login / MFA) chống Session Fixation."""
        old_sid = getattr(s, 'sid', None)
        with self._lock:
            if old_sid and old_sid in self.store:
                self.store.pop(old_sid, None)
            new_sid = self._new_sid()
            s.sid = new_sid
            s.is_new = True
            s.modified = True
            s._clear_cookie = False
            now = time.time()
            s.created_at = now
            s.last_activity = now
            s.last_db_touch = now
            self.store[new_sid] = s
        if old_sid and old_sid != new_sid:
            try:
                DBManager.terminate_sso_single_logout(session_id=old_sid)
            except Exception:
                pass
        return new_sid

    def open_session(self, app, request):
        self._cleanup_expired_in_memory()
        cookie_name = Config.SESSION_COOKIE_NAME
        # CHỈ đọc session ID từ Cookie HttpOnly — tuyệt đối KHÔNG đọc từ query string, form hay Referer
        sid = request.cookies.get(cookie_name)
        if not sid or not isinstance(sid, str):
            return ServerSession(self._new_sid(), is_new=True)

        sid = sid.strip()
        if len(sid) < 16 or len(sid) > 128:
            s = ServerSession(self._new_sid(), is_new=True)
            s._clear_cookie = True
            return s

        with self._lock:
            s = self.store.get(sid)

        if s is not None:
            if self.is_expired(s):
                self.evict_session(sid)
                try:
                    DBManager.terminate_sso_single_logout(session_id=sid)
                except Exception:
                    pass
                fresh = ServerSession(self._new_sid(), is_new=True)
                fresh._clear_cookie = True
                return fresh
            s.modified = False
            s._clear_cookie = False
            return s

        # Không có trong RAM -> chỉ khôi phục nếu phiên vẫn hợp lệ & chưa hết hạn trong MariaDB (sau khi restart)
        try:
            master_rec = DBManager.get_sso_master_session(
                sid,
                idle_timeout_seconds=Config.SESSION_IDLE_TIMEOUT_SECONDS,
                absolute_timeout_seconds=Config.SESSION_ABSOLUTE_TIMEOUT_SECONDS
            )
            if master_rec and master_rec.get('username'):
                u = master_rec['username']
                restored = ServerSession(sid, is_new=False)
                restored['logged_in'] = True
                restored['username'] = u
                dash_user = DBManager.get_dashboard_user(u)
                if dash_user:
                    restored['role'] = dash_user['role']
                    restored['display_name'] = dash_user['display_name']
                    restored['group'] = dash_user['group_name']
                    restored['vlan'] = str(DBManager.get_group_vlan(dash_user['group_name'], int(dash_user['vlan_id'])))
                    restored['email'] = dash_user['email']
                else:
                    restored['role'] = 'user'
                    try:
                        u_info = ldap_client.get_user_info(u)
                    except Exception:
                        u_info = None
                    if u_info:
                        restored['display_name'] = u_info.get('cn') or u
                        restored['group'] = u_info.get('group', 'sinhvien')
                        restored['vlan'] = str(DBManager.get_group_vlan(restored['group'], int(u_info.get('vlan', '20'))))
                        restored['email'] = u_info.get('mail', f"{u}@ptit.edu.vn")
                    else:
                        restored['display_name'] = u
                        restored['group'] = 'sinhvien'
                        restored['vlan'] = str(DBManager.get_group_vlan('sinhvien', 20))
                        restored['email'] = f"{u}@ptit.edu.vn"
                now = time.time()
                age_sec = master_rec.get('age_seconds') or 0
                idle_sec = master_rec.get('idle_seconds') or 0
                restored.created_at = now - max(0, age_sec)
                restored.last_activity = now - max(0, idle_sec)
                restored.last_db_touch = restored.last_activity
                restored['csrf_token'] = secrets.token_urlsafe(32)
                restored.modified = False
                with self._lock:
                    self.store[sid] = restored
                return restored
        except Exception:
            pass

        # Cookie cũ không tồn tại / đã bị thu hồi / đã hết hạn -> xóa cookie
        fresh = ServerSession(self._new_sid(), is_new=True)
        fresh._clear_cookie = True
        return fresh

    def save_session(self, app, session, response):
        cookie_name = Config.SESSION_COOKIE_NAME
        is_secure = Config.SESSION_COOKIE_SECURE or request.is_secure
        samesite = Config.SESSION_COOKIE_SAMESITE or 'Lax'

        if not hasattr(session, 'sid'):
            return

        if getattr(session, '_clear_cookie', False):
            self.evict_session(session.sid)
            response.delete_cookie(
                cookie_name,
                path='/',
                httponly=True,
                samesite=samesite,
                secure=is_secure
            )
            return

        # Không tạo bản ghi RAM hoặc set cookie cho khách ẩn danh chưa đăng nhập / chưa có dữ liệu phiên
        if not session:
            if not getattr(session, 'is_new', True):
                self.evict_session(session.sid)
                response.delete_cookie(
                    cookie_name,
                    path='/',
                    httponly=True,
                    samesite=samesite,
                    secure=is_secure
                )
            return

        with self._lock:
            self.store[session.sid] = session

        if session.modified or session.get('logged_in') or session.get('mfa_pending'):
            response.set_cookie(
                cookie_name,
                session.sid,
                path='/',
                httponly=True,
                samesite=samesite,
                secure=is_secure,
                max_age=Config.SESSION_ABSOLUTE_TIMEOUT_SECONDS
            )


app.session_interface = SecureCookieSessionInterface()


def _invalidate_current_session():
    """Hủy phiên hiện tại trong RAM và đánh dấu xóa Cookie HttpOnly."""
    current_sid = getattr(session, 'sid', None)
    if current_sid:
        app.session_interface.evict_session(current_sid)
    session.clear()
    session._clear_cookie = True


def _is_authenticated_session_active(require_db: bool = True) -> bool:
    """
    Xác thực phiên hiện tại còn sống:
    - Có cờ logged_in và username
    - Chưa vượt idle/absolute timeout
    - (Khi require_db=True) vẫn còn hợp lệ trong MariaDB (chưa bị SLO / quarantine / reset password / delete)
    """
    if not session.get('logged_in') or not session.get('username'):
        return False

    if app.session_interface.is_expired(session):
        current_sid = getattr(session, 'sid', None)
        if current_sid:
            try:
                DBManager.terminate_sso_single_logout(session_id=current_sid)
            except Exception:
                pass
        _invalidate_current_session()
        return False

    if require_db:
        current_sid = getattr(session, 'sid', None)
        if not current_sid or not DBManager.is_sso_session_valid(
            session_id=current_sid,
            idle_timeout_seconds=Config.SESSION_IDLE_TIMEOUT_SECONDS,
            absolute_timeout_seconds=Config.SESSION_ABSOLUTE_TIMEOUT_SECONDS
        ):
            _invalidate_current_session()
            return False

    now = time.time()
    session.last_activity = now
    if (now - getattr(session, 'last_db_touch', 0.0)) >= Config.SESSION_TOUCH_INTERVAL_SECONDS:
        try:
            DBManager.touch_sso_master_session(session.sid)
            session.last_db_touch = now
        except Exception:
            pass
    return True


def _session_fingerprint(sid: str) -> str:
    """Sinh mã định danh rút gọn 1 chiều để hiển thị UI (không bao giờ lộ cookie sid thật)."""
    if not sid:
        return ''
    return hashlib.sha256(sid.encode('utf-8')).hexdigest()[:10].upper()


# ====================================================================
# CSRF PROTECTION (CWE-352): SYNCHRONIZER TOKEN + SIGNED DOUBLE-SUBMIT + ORIGIN CHECK
# ====================================================================
CSRF_SAFE_METHODS = {'GET', 'HEAD', 'OPTIONS', 'TRACE'}
# Chỉ miễn CSRF cho endpoint OAuth 2.0 server-to-server xác thực bằng client_secret + code + PKCE
CSRF_EXEMPT_ENDPOINTS = {'oauth_token'}


def _is_valid_csrf_nonce(nonce: str) -> bool:
    return (
        isinstance(nonce, str)
        and 24 <= len(nonce) <= 128
        and bool(re.match(r'^[A-Za-z0-9_\-]+$', nonce))
    )


def _sign_anon_csrf_token(nonce: str) -> str:
    """Ký HMAC-SHA256 cho CSRF nonce ẩn danh (pre-login) bằng SECRET_KEY máy chủ."""
    secret = (app.config.get('SECRET_KEY') or Config.SECRET_KEY).encode('utf-8')
    return hmac.new(secret, f"nac-csrf-anon:{nonce}".encode('utf-8'), hashlib.sha256).hexdigest()


def _rotate_session_csrf_token() -> str:
    """Sinh mới (xoay vòng) Anti-CSRF token gắn vào server-side session."""
    token = secrets.token_urlsafe(32)
    session['csrf_token'] = token
    return token


def get_csrf_token() -> str:
    """
    Trả về Anti-CSRF token cho biểu mẫu/AJAX hiện tại:
    - Phiên đã đăng nhập hoặc đang chờ MFA: Synchronizer Token lưu trong server-side session.
    - Khách ẩn danh (pre-login): HMAC-SHA256 Signed Double-Submit Cookie riêng biệt (không tạo nac_session_sid).
    """
    if session.get('logged_in') or session.get('mfa_pending'):
        token = session.get('csrf_token')
        if not token or not isinstance(token, str) or len(token) < 32:
            token = _rotate_session_csrf_token()
        return token

    cached_token = getattr(g, '_anon_csrf_token', None)
    if cached_token:
        return cached_token

    nonce = (request.cookies.get(Config.CSRF_COOKIE_NAME) or '').strip()
    if not _is_valid_csrf_nonce(nonce):
        nonce = secrets.token_urlsafe(32)
        g._set_anon_csrf_cookie = nonce

    token = _sign_anon_csrf_token(nonce)
    g._anon_csrf_token = token
    return token


def _normalize_origin(url_value: str):
    if not url_value or not isinstance(url_value, str):
        return None
    parsed = urllib.parse.urlparse(url_value.strip())
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        return None
    return (parsed.scheme.lower(), parsed.netloc.lower())


def _validate_request_origin() -> tuple:
    """Kiểm tra Fetch Metadata (Sec-Fetch-Site) và Origin / Referer phải khớp cùng nguồn."""
    sec_fetch_site = (request.headers.get('Sec-Fetch-Site') or '').strip().lower()
    if sec_fetch_site and sec_fetch_site not in ('same-origin', 'none'):
        return False, f"Sec-Fetch-Site không hợp lệ ({sec_fetch_site})"

    expected_origin = _normalize_origin(request.host_url)

    origin_hdr = request.headers.get('Origin')
    if origin_hdr is not None:
        if origin_hdr.strip().lower() == 'null':
            return False, "Origin header là 'null' (nghi vấn cross-origin / sandboxed iframe)"
        req_origin = _normalize_origin(origin_hdr)
        if not req_origin or req_origin != expected_origin:
            return False, f"Origin không khớp ({origin_hdr})"
        return True, ""

    referer_hdr = request.headers.get('Referer')
    if referer_hdr is not None:
        req_ref = _normalize_origin(referer_hdr)
        if not req_ref or req_ref != expected_origin:
            return False, f"Referer không khớp ({referer_hdr})"
        return True, ""

    return True, ""


def _reject_csrf(reason: str):
    actor = session.get('username') or session.get('mfa_username') or 'ANONYMOUS'
    client_ip = request.remote_addr or '127.0.0.1'
    try:
        DBManager.add_audit_log(
            actor=actor,
            action="CSRF_VALIDATION_FAILED",
            target=f"{request.method} {request.path}",
            old_val=f"Origin={request.headers.get('Origin', '-')} | Sec-Fetch-Site={request.headers.get('Sec-Fetch-Site', '-')}",
            new_val=f"Chặn yêu cầu CSRF (CWE-352): {reason}",
            ip=client_ip
        )
    except Exception:
        pass

    accept_hdr = (request.headers.get('Accept') or '').lower()
    if request.path.startswith('/api/') or request.is_json or 'application/json' in accept_hdr:
        return jsonify({
            'status': 'error',
            'error': 'csrf_failed',
            'message': 'Yêu cầu bị từ chối do không vượt qua kiểm tra bảo mật CSRF (CWE-352).'
        }), 403

    return (
        "<!DOCTYPE html><html lang='vi'><head><meta charset='UTF-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1.0'>"
        "<title>403 Forbidden - CSRF Protection</title>"
        f"<link rel='stylesheet' href='{url_for('static', filename='css/app.css')}'>"
        "</head><body><main class='auth-page'><div class='auth-card'>"
        "<h1 class='auth-title' style='color:#dc2626;'>403 - Yêu cầu bị từ chối (CSRF Protection)</h1>"
        "<p class='auth-sub' style='margin:12px 0;'>Phiên biểu mẫu không hợp lệ hoặc thiếu mã xác thực chống giả mạo yêu cầu (Anti-CSRF Token). Hệ thống đã chặn yêu cầu này để bảo vệ tài khoản khỏi tấn công CSRF (CWE-352).</p>"
        f"<a href='{url_for('login')}' class='btn btn-primary btn-block'>Quay lại trang chủ / Đăng nhập</a>"
        "</div></main></body></html>",
        403
    )


@app.before_request
def enforce_csrf_protection():
    """Bảo vệ tập trung chống CSRF (CWE-352) cho toàn bộ state-changing requests."""
    if request.method in CSRF_SAFE_METHODS:
        return None

    if request.endpoint in CSRF_EXEMPT_ENDPOINTS:
        return None

    origin_ok, origin_reason = _validate_request_origin()
    if not origin_ok:
        return _reject_csrf(origin_reason)

    submitted_token = (
        request.form.get(Config.CSRF_FIELD_NAME)
        or request.headers.get(Config.CSRF_HEADER_NAME)
        or request.headers.get('X-CSRFToken')
        or ''
    ).strip()

    if not submitted_token:
        return _reject_csrf("Thiếu Anti-CSRF token")

    if session.get('logged_in') or session.get('mfa_pending'):
        expected_token = session.get('csrf_token')
        if not expected_token or not isinstance(expected_token, str):
            return _reject_csrf("Phiên đăng nhập không có Anti-CSRF token hợp lệ")
        if not hmac.compare_digest(submitted_token, expected_token):
            return _reject_csrf("Anti-CSRF token không khớp với phiên đăng nhập")
    else:
        nonce = (request.cookies.get(Config.CSRF_COOKIE_NAME) or '').strip()
        if not _is_valid_csrf_nonce(nonce):
            return _reject_csrf("Thiếu hoặc sai cookie xác thực CSRF (pre-login)")
        expected_token = _sign_anon_csrf_token(nonce)
        if not hmac.compare_digest(submitted_token, expected_token):
            return _reject_csrf("Anti-CSRF token (pre-login) không hợp lệ")

    return None


@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'self'; "
        "form-action 'self'; base-uri 'self'; object-src 'none'; upgrade-insecure-requests;"
    )
    if session.get('logged_in') and response.mimetype == 'text/html':
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
        response.headers['Pragma'] = 'no-cache'

    is_secure = Config.SESSION_COOKIE_SECURE or request.is_secure
    if is_secure:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    samesite = Config.SESSION_COOKIE_SAMESITE or 'Lax'
    anon_nonce = getattr(g, '_set_anon_csrf_cookie', None)
    if anon_nonce and not session.get('logged_in') and not session.get('mfa_pending'):
        response.set_cookie(
            Config.CSRF_COOKIE_NAME,
            anon_nonce,
            path='/',
            httponly=True,
            samesite=samesite,
            secure=is_secure,
            max_age=3600
        )
    elif (session.get('logged_in') or session.get('mfa_pending')) and request.cookies.get(Config.CSRF_COOKIE_NAME):
        response.delete_cookie(
            Config.CSRF_COOKIE_NAME,
            path='/',
            httponly=True,
            samesite=samesite,
            secure=is_secure
        )
    return response

ldap_client = LDAPClient()

# Start Active Defense Background Detector
detector_instance.start()

# Khởi tạo 1 lần duy nhất bảng dashboard_users & seed admin/auditor từ .env với bcrypt
try:
    DBManager.seed_dashboard_users_once()
except Exception as _seed_err:
    app.logger.error("Không thể khởi tạo bảng dashboard_users lúc khởi động: %s", _seed_err)

# Mã hóa 1 lần các bản ghi user_mfa.secret_key cũ dạng plaintext sang enc:v1:
try:
    DBManager.migrate_plaintext_mfa_secrets()
except Exception as _mfa_mig_err:
    app.logger.error("Không thể migrate mã hóa user_mfa.secret_key lúc khởi động: %s", _mfa_mig_err)

# Pre-warm dummy bcrypt hash để cân bằng thời gian phản hồi trên /login (chống Timing Enumeration)
try:
    DBManager._get_dummy_bcrypt_hash()
except Exception:
    pass

LOGIN_FAILED_MESSAGE = 'Tên đăng nhập hoặc mật khẩu không chính xác.'
LOGIN_LOCKED_MESSAGE = 'Bạn đã nhập sai quá số lần cho phép! Quyền đăng nhập tạm thời bị khóa trong 60 phút.'


def is_ip_whitelisted(client_ip: str) -> bool:
    """Kiểm tra IP có thuộc danh sách ADMIN_IP_WHITELIST cấu hình trong .env (hỗ trợ IP đơn và CIDR)."""
    whitelist = getattr(Config, 'ADMIN_IP_WHITELIST', ()) or ()
    if not client_ip or not whitelist:
        return False
    try:
        addr = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False
    for entry in whitelist:
        try:
            if '/' in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            else:
                if addr == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    return False


def get_effective_ip_lock(client_ip: str) -> dict:
    """Kiểm tra trạng thái chặn IP, miễn chặn nếu IP nằm trong ADMIN_IP_WHITELIST."""
    if is_ip_whitelisted(client_ip):
        return {'is_blocked': False, 'minutes_left': 0, 'last_target_user': None, 'whitelisted': True}
    return DBManager.check_dashboard_ip_lock(client_ip)


def resolve_user_group(username: str) -> str:
    """Xác định nhóm người dùng nhất quán giữa dashboard_users (MariaDB) và OpenLDAP."""
    if not username:
        return "sinhvien"
    dash_user = DBManager.get_dashboard_user(username)
    if dash_user:
        return dash_user.get('group_name', 'quantri')
    return ldap_client.get_user_group(username) or "sinhvien"

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            if request.path.startswith('/api/'):
                return jsonify({'status': 'error', 'message': 'Unauthorized'}), 401
            flash('Vui lòng đăng nhập để tiếp tục truy cập.', 'warning')
            return redirect(url_for('login', next=request.url))
        if not _is_authenticated_session_active(require_db=True):
            if request.path.startswith('/api/'):
                return jsonify({'status': 'error', 'message': 'Session revoked or expired'}), 401
            flash('Phiên làm việc đã hết hạn hoặc bị thu hồi. Vui lòng đăng nhập lại.', 'warning')
            return redirect(url_for('login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        role = session.get('role')
        if role != 'admin':
            if request.is_json or request.method in ['POST', 'PUT', 'DELETE']:
                abort(403)
            if role == 'user':
                flash('Từ chối quyền truy cập! Trang này chỉ dành cho Quản trị viên hệ thống.', 'danger')
                return redirect(url_for('sso_portal'))
            flash('Từ chối quyền truy cập! Vai trò Kiểm toán (Auditor) chỉ được xem, không được chỉnh sửa.', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

def staff_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('role') not in ['admin', 'auditor']:
            flash('Từ chối quyền truy cập! Trang quản trị này chỉ dành cho Quản trị viên và Kiểm toán viên hệ thống.', 'warning')
            return redirect(url_for('sso_portal'))
        return f(*args, **kwargs)
    return decorated_function

@app.context_processor
def inject_global_data():
    return {
        'current_user': session.get('username', ''),
        'current_role': session.get('role', ''),
        'active_alerts': detector_instance.recent_alerts,
        'csrf_token': get_csrf_token,
        'current_lang': get_ui_lang(),
        'vlan_map': DBManager.get_group_vlan_map()
    }

# ==========================================================
# AUTHENTICATION ROUTES
# ==========================================================
@app.route('/register', methods=['GET', 'POST'])
def register():
    """Tự đăng ký tài khoản người dùng mới (Self-Registration) trực tuyến."""
    if session.get('logged_in') and _is_authenticated_session_active(require_db=True):
        if session.get('role') == 'user':
            return redirect(url_for('sso_portal'))
        return redirect(url_for('index'))

    client_ip = request.remote_addr or '127.0.0.1'

    # 1. Kiểm tra xem Địa chỉ IP có đang bị tạm chặn hay không
    ip_lock = get_effective_ip_lock(client_ip)
    if ip_lock['is_blocked']:
        target_user = ip_lock.get('last_target_user') or "tài khoản vi phạm"
        flash(f'Địa chỉ IP của bạn ({client_ip}) đang bị tạm chặn do liên quan đến {target_user}. Không thể đăng ký tài khoản mới.', 'danger')
        return redirect(url_for('login'))

    if request.method == 'POST':
        uid = request.form.get('uid', '').strip().lower()
        cn = request.form.get('cn', '').strip()
        mail = request.form.get('mail', '').strip()
        group = request.form.get('group', 'sinhvien').strip()
        password = request.form.get('password', '').strip()
        confirm_password = request.form.get('confirm_password', '').strip()

        # 1. Kiểm tra trường bắt buộc
        if not uid or not cn or not mail or not password:
            flash('Vui lòng điền đầy đủ tất cả các trường thông tin bắt buộc.', 'warning')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)

        # 1b. Kiểm tra Họ và tên (độ dài, ký tự điều khiển, thẻ HTML < >) chống Stored XSS
        is_valid_cn, cleaned_cn, cn_err = validate_person_name(cn, 'Họ và tên')
        if not is_valid_cn:
            flash(cn_err, 'warning')
            return render_template('register.html', uid=uid, cn='', mail=mail, group=group)
        cn = cleaned_cn

        # 2. Kiểm tra định dạng UID (chữ thường, số, gạch dưới, 3-30 ký tự)
        if not validate_uid(uid):
            flash('Tên đăng nhập không hợp lệ. Chỉ chấp nhận chữ cái thường, số và dấu gạch dưới (3 - 30 ký tự).', 'warning')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)

        # 3. Chặn các định danh đặc quyền / hệ thống
        RESERVED_USERNAMES = {'admin', 'auditor', 'root', 'administrator', 'system', 'radius', 'guest', 'quarantine', 'quantri'}
        if uid in RESERVED_USERNAMES or DBManager.get_dashboard_user(uid, include_inactive=True):
            flash(f'Tên đăng nhập "{uid}" là định danh quản trị/hệ thống dành riêng. Vui lòng chọn tên khác.', 'danger')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)

        # 4. Kiểm tra nhóm được phép tự đăng ký (chỉ sinhvien hoặc giangvien)
        ALLOWED_GROUPS = {'sinhvien', 'giangvien'}
        if group not in ALLOWED_GROUPS:
            flash('Nhóm người dùng không hợp lệ. Chỉ được phép đăng ký nhóm Sinh viên hoặc Giảng viên.', 'danger')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group='sinhvien')

        # 5. Kiểm tra chính sách mật khẩu mạnh (Tối thiểu 12 ký tự, hoa, thường, số, ký tự đặc biệt)
        is_valid_pw, pw_err = validate_password_policy(password)
        if not is_valid_pw:
            flash(pw_err, 'warning')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)

        if password != confirm_password:
            flash('Mật khẩu xác nhận không khớp với mật khẩu đã nhập.', 'warning')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)

        # 6. Kiểm tra email
        if '@' not in mail or '.' not in mail:
            flash('Địa chỉ email không đúng định dạng.', 'warning')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)

        # 7. Kiểm tra trùng lặp tài khoản trên OpenLDAP
        try:
            if ldap_client.user_exists(uid):
                flash(f'Tên đăng nhập "{uid}" đã tồn tại trong hệ thống. Vui lòng chọn tên đăng nhập khác.', 'warning')
                return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)
        except Exception as e:
            flash(f'Lỗi kết nối máy chủ xác thực OpenLDAP: {e}', 'danger')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)

        # 8. Tạo tài khoản trên OpenLDAP & ghi log kiểm toán
        try:
            sn = cn.split()[-1] if cn.split() else 'User'
            vlan_id = str(DBManager.get_group_vlan(group, 20 if group == 'sinhvien' else 30))
            desc = f"Tự đăng ký trực tuyến - Nhóm {group} (VLAN {vlan_id})"
            ldap_client.create_user(uid=uid, cn=cn, sn=sn, mail=mail, password=password, group_name=group, desc=desc)

            DBManager.add_audit_log(
                actor=uid,
                action="SELF_REGISTER",
                target="OPENLDAP",
                old_val="NEW_USER_REGISTRATION",
                new_val=f"Group: {group} (VLAN {vlan_id}), Name: {cn}, Email: {mail}",
                ip=client_ip
            )

            flash(f'Chúc mừng bạn đã đăng ký tài khoản "{uid}" thành công! Vui lòng đăng nhập để bắt đầu sử dụng Cổng SSO.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            flash(f'Lỗi khi tạo tài khoản trên OpenLDAP: {e}', 'danger')
            return render_template('register.html', uid=uid, cn=cn, mail=mail, group=group)

    return render_template('register.html', group='sinhvien')

# Hộp thư gửi ra mô phỏng (chỉ sử dụng khi Config.DEMO_MODE=True, giới hạn 50 bản ghi tránh rò rỉ RAM)
SIMULATED_OUTBOX = deque(maxlen=50)
SIMULATED_OUTBOX_LOCK = threading.Lock()

PASSWORD_RESET_UNIFIED_MESSAGE = (
    'Nếu tài khoản tồn tại trong hệ thống, hướng dẫn khôi phục mật khẩu đã được gửi đến email đăng ký của bạn.'
)


def get_public_base_url() -> str:
    """Trả về URL công khai cố định để sinh liên kết bảo mật (chống Host / X-Forwarded-Host Poisoning)."""
    configured = (getattr(Config, 'PUBLIC_BASE_URL', '') or getattr(Config, 'OIDC_ISSUER', '') or '').strip().rstrip('/')
    if configured:
        return configured
    app.logger.warning(
        "PUBLIC_BASE_URL và OIDC_ISSUER chưa được cấu hình; dùng mặc định http://127.0.0.1:5000 để tránh Host Header Poisoning."
    )
    return 'http://127.0.0.1:5000'


def _remove_from_outbox(reset_token: str = None, username: str = None):
    """Xóa các bản ghi đặt lại mật khẩu tương ứng khỏi hộp thư mô phỏng (thread-safe)."""
    with SIMULATED_OUTBOX_LOCK:
        kept = [
            rec for rec in SIMULATED_OUTBOX
            if not (
                (reset_token and f"token={reset_token}" in rec.get('reset_link', ''))
                or (username and rec.get('username') == username)
            )
        ]
        SIMULATED_OUTBOX.clear()
        SIMULATED_OUTBOX.extend(kept)


def _send_reset_email_async(to_email: str, username: str, reset_link: str, expires_minutes: int):
    """Gửi email đặt lại mật khẩu ở luồng nền để tránh rò rỉ tồn tại tài khoản qua thời gian phản hồi."""
    try:
        sent_ok, mail_msg = send_password_reset_email(
            to_email=to_email,
            username=username,
            reset_link=reset_link,
            expires_minutes=expires_minutes
        )
        if not sent_ok:
            app.logger.warning(f"[MAILER] Gửi email reset nền thất bại cho '{username}': {mail_msg}")
    except Exception as exc:
        app.logger.warning(f"[MAILER] Lỗi ngoại lệ khi gửi email reset nền cho '{username}': {exc}")


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Yêu cầu khôi phục mật khẩu qua Email (Self-Service Password Reset)."""
    client_ip = request.remote_addr or '127.0.0.1'

    # 1. Kiểm tra xem Địa chỉ IP có đang bị tạm chặn hay không
    ip_lock = get_effective_ip_lock(client_ip)
    if ip_lock['is_blocked']:
        target_user = ip_lock.get('last_target_user') or "tài khoản vi phạm"
        flash(f'Địa chỉ IP của bạn ({client_ip}) đang bị tạm chặn do liên quan đến {target_user}. Vui lòng thử lại sau {ip_lock["minutes_left"]} phút!', 'danger')
        return redirect(url_for('login'))

    if request.method == 'POST':
        raw_identifier = request.form.get('identifier', '')
        identifier = raw_identifier.strip()
        if not identifier:
            flash('Vui lòng nhập Tên đăng nhập hoặc Email trường @ptit.edu.vn.', 'warning')
            return render_template('forgot_password.html')

        # 2. Chặn sớm ký tự điều khiển (trên input thô) / quá dài trước khi truy vấn OpenLDAP
        if not is_safe_ldap_identifier(raw_identifier, max_len=128):
            safe_target = ''.join(c for c in identifier[:128] if ord(c) >= 32 and ord(c) != 127) or 'INVALID'
            DBManager.add_audit_log(
                actor=client_ip,
                action="PASSWORD_RESET_REQUESTED_UNKNOWN",
                target=safe_target,
                old_val="",
                new_val="Yêu cầu đặt lại mật khẩu chứa định danh không hợp lệ",
                ip=client_ip
            )
            flash(PASSWORD_RESET_UNIFIED_MESSAGE, 'info')
            return render_template('forgot_password.html', email_sent=True, demo_reset_link=None)

        # 3. Tra cứu người dùng trong OpenLDAP
        user_info = ldap_client.get_user_by_email_or_uid(identifier)

        # Chống User Enumeration: Giữ nguyên phản hồi, flash, và trạng thái giao diện khi không tìm thấy
        if not user_info:
            DBManager.add_audit_log(
                actor=client_ip,
                action="PASSWORD_RESET_REQUESTED_UNKNOWN",
                target=identifier[:128],
                old_val="",
                new_val="Yêu cầu đặt lại mật khẩu cho định danh không tồn tại",
                ip=client_ip
            )
            flash(PASSWORD_RESET_UNIFIED_MESSAGE, 'info')
            return render_template('forgot_password.html', email_sent=True, demo_reset_link=None)

        username = user_info['uid']
        email = user_info.get('mail') or f"{username}@ptit.edu.vn"

        # 3. Sinh mã Token One-Time bảo mật (32 bytes urlsafe)
        raw_token = secrets.token_urlsafe(32)

        # 4. Lưu băm SHA-256 vào MariaDB (thời hạn 15 phút)
        DBManager.create_password_reset_token(
            username=username,
            email=email,
            raw_token=raw_token,
            expires_minutes=15,
            ip_address=client_ip
        )

        # 5. Tạo đường dẫn xác thực từ URL công khai cố định (chống Host Header Poisoning)
        reset_link = f"{get_public_base_url()}{url_for('reset_password', token=raw_token)}"

        # 6. Gửi Email SMTP (nền khi tắt demo để chống timing enumeration) & xử lý Demo Mode
        smtp_ready = is_smtp_configured()
        demo_reset_link = None
        audit_mail_state = "SMTP: disabled"

        if Config.DEMO_MODE:
            if smtp_ready:
                sent_real, _ = send_password_reset_email(
                    to_email=email,
                    username=username,
                    reset_link=reset_link,
                    expires_minutes=15
                )
            else:
                sent_real = False

            if not sent_real:
                email_record = {
                    'to': email,
                    'username': username,
                    'subject': '[PTIT IT Security] Yêu cầu đặt lại mật khẩu tài khoản mạng & SSO',
                    'reset_link': reset_link,
                    'sent_at': time.strftime('%H:%M:%S %d/%m/%Y'),
                    'expires_in': '15 phút',
                    'is_real_smtp': False
                }
                with SIMULATED_OUTBOX_LOCK:
                    SIMULATED_OUTBOX.append(email_record)
                demo_reset_link = reset_link
                audit_mail_state = "Real SMTP: False, Demo Outbox: True"
            else:
                audit_mail_state = "Real SMTP: True, Demo Outbox: False"
        else:
            if smtp_ready:
                threading.Thread(
                    target=_send_reset_email_async,
                    args=(email, username, reset_link, 15),
                    daemon=True
                ).start()
                audit_mail_state = "Real SMTP: queued_async, Demo Outbox: False"
            else:
                audit_mail_state = "Real SMTP: False (disabled), Demo Outbox: False"

        # 7. Ghi nhận vào nhật ký kiểm toán Audit Log (chống chối bỏ)
        DBManager.add_audit_log(
            actor=client_ip,
            action="PASSWORD_RESET_REQUESTED",
            target=username,
            old_val="",
            new_val=f"Tạo liên kết đổi mật khẩu gửi tới {email} ({audit_mail_state}, TTL: 15m)",
            ip=client_ip
        )

        # Thống nhất thông báo flash và giao diện giữa user tồn tại / không tồn tại
        flash(PASSWORD_RESET_UNIFIED_MESSAGE, 'info')
        return render_template('forgot_password.html', email_sent=True, demo_reset_link=demo_reset_link)

    return render_template('forgot_password.html', email_sent=False)


@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    """Xác thực token nhận từ Email và cho phép đặt lại mật khẩu mới trên OpenLDAP."""
    client_ip = request.remote_addr or '127.0.0.1'

    raw_token = request.args.get('token') or request.form.get('token', '').strip()
    if not raw_token:
        flash('Mã xác thực token không hợp lệ hoặc bị thiếu.', 'danger')
        return redirect(url_for('forgot_password'))

    # 1. Xác thực tính hợp lệ của Token
    token_status = DBManager.verify_password_reset_token(raw_token)
    if not token_status or not token_status.get('valid'):
        reason = token_status.get('reason') if token_status else 'invalid'
        if reason == 'used':
            flash('Liên kết khôi phục này đã được sử dụng trước đó (Anti-Replay Protection). Vui lòng gửi yêu cầu mới.', 'warning')
        elif reason == 'expired':
            flash('Liên kết khôi phục đã hết hạn (quá 15 phút). Vui lòng gửi yêu cầu mới.', 'warning')
        else:
            flash('Mã xác thực token không hợp lệ hoặc không tồn tại trong hệ thống.', 'danger')
        return redirect(url_for('forgot_password'))

    username = token_status['username']
    email = token_status['email']
    token_id = token_status['token_id']

    if request.method == 'POST':
        new_password = request.form.get('new_password', '').strip()
        confirm_password = request.form.get('confirm_password', '').strip()

        if not new_password or not confirm_password:
            flash('Vui lòng nhập đầy đủ mật khẩu mới và xác nhận mật khẩu.', 'warning')
            return render_template('reset_password.html', token=raw_token, username=username, email=email)

        if new_password != confirm_password:
            flash('Mật khẩu xác nhận không khớp với mật khẩu mới.', 'danger')
            return render_template('reset_password.html', token=raw_token, username=username, email=email)

        # 2. Kiểm tra Chính sách mật khẩu mạnh
        is_strong, err_msg = validate_password_policy(new_password)
        if not is_strong:
            flash(err_msg, 'danger')
            return render_template('reset_password.html', token=raw_token, username=username, email=email)

        # 3. Tiêu thụ Token nguyên tử TRƯỚC khi đổi mật khẩu (chống Race Condition / Replay Attack)
        if not DBManager.consume_password_reset_token(token_id):
            flash('Liên kết khôi phục này đã được sử dụng hoặc đã hết hạn (Anti-Replay Protection). Vui lòng gửi yêu cầu mới.', 'warning')
            return redirect(url_for('forgot_password'))

        # 4. Cập nhật mật khẩu mới trên OpenLDAP (mã hóa Salted SSHA)
        success = ldap_client.reset_user_password(username, new_password)
        if not success:
            DBManager.release_password_reset_token(token_id)
            flash('Không thể cập nhật mật khẩu mới trên OpenLDAP. Vui lòng liên hệ Quản trị viên.', 'danger')
            return render_template('reset_password.html', token=raw_token, username=username, email=email)

        _remove_from_outbox(reset_token=raw_token, username=username)

        # 5. Thu hồi toàn bộ phiên SSO & ứng dụng vệ tinh đang hoạt động của user này
        revoked_count = DBManager.terminate_sso_single_logout(username=username, revoke_all=True)
        app.session_interface.evict_user_sessions(username)
        _notify_external_rps_logout(username=username, email=email)

        # 6. Ghi nhận sự kiện đổi mật khẩu thành công vào Audit Log
        DBManager.add_audit_log(
            actor=username,
            action="PASSWORD_RESET_SUCCESS",
            target=username,
            old_val="",
            new_val=f"Đặt lại mật khẩu thành công qua email xác thực {email}. Đã thu hồi {revoked_count} phiên cũ.",
            ip=client_ip
        )

        flash(f'Chúc mừng! Bạn đã đặt lại mật khẩu thành công. Đã thu hồi toàn bộ phiên đăng nhập cũ ({revoked_count} phiên ứng dụng). Vui lòng đăng nhập lại bằng mật khẩu mới.', 'success')
        resp = make_response(redirect(url_for('login')))
        if session.get('username') == username:
            _invalidate_current_session()
        return resp

    return render_template('reset_password.html', token=raw_token, username=username, email=email)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET' and session.get('logged_in'):
        if _is_authenticated_session_active(require_db=True):
            if session.get('role') == 'user':
                return redirect(url_for('sso_portal'))
            return redirect(url_for('index'))

    client_ip = request.remote_addr or '127.0.0.1'

    # 1. Kiểm tra xem Địa chỉ IP có đang bị tạm chặn hay không (chỉ miễn cho ADMIN_IP_WHITELIST, KHÔNG bypass bằng mật khẩu)
    ip_lock = get_effective_ip_lock(client_ip)
    if ip_lock['is_blocked']:
        target_user = ip_lock.get('last_target_user') or "tài khoản vi phạm"
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            DBManager.add_audit_log(
                actor=client_ip,
                action="DASHBOARD_IP_BLOCKED",
                target="DASHBOARD",
                old_val=f"Attempted username: {username}",
                new_val=f"IP đang bị chặn liên quan đến {target_user}. Còn {ip_lock['minutes_left']} phút.",
                ip=client_ip
            )
            flash(f'Địa chỉ IP của bạn ({client_ip}) đang bị chặn do liên quan đến tài khoản vi phạm bị cách ly ({target_user}). Vui lòng thử lại sau {ip_lock["minutes_left"]} phút!', 'danger')
            return render_template('login.html', is_ip_blocked=True, lock_minutes=ip_lock['minutes_left'], blocked_target_user=target_user)
        else:
            flash(f'Địa chỉ IP của bạn ({client_ip}) đang bị tạm chặn do liên quan đến {target_user}.', 'danger')
            return render_template('login.html', is_ip_blocked=True, lock_minutes=ip_lock['minutes_left'], blocked_target_user=target_user)

    if request.method == 'POST':
        raw_username = request.form.get('username', '')
        username = raw_username.strip()
        password = request.form.get('password', '').strip()

        # Chặn sớm định danh chứa ký tự điều khiển (trên input thô) hoặc quá dài (vẫn cân bằng thời gian bcrypt)
        if not is_safe_ldap_identifier(raw_username, max_len=128):
            DBManager.verify_dummy_dashboard_password(password)
            safe_u = ''.join(c for c in username[:64] if ord(c) >= 32 and ord(c) != 127) or 'INVALID'
            ip_fail_info = DBManager.record_dashboard_ip_failure(client_ip, target_user=safe_u, max_attempts=5, lock_minutes=60)
            DBManager.add_audit_log(
                actor="UNKNOWN",
                action="DASHBOARD_LOGIN_FAILED",
                target="DASHBOARD",
                old_value=f"Định danh không hợp lệ: {safe_u}",
                new_value=f"IP {client_ip} thử sai {ip_fail_info['failed_attempts']}/5",
                ip=client_ip
            )
            flash(LOGIN_LOCKED_MESSAGE if ip_fail_info['is_blocked'] else LOGIN_FAILED_MESSAGE, 'danger')
            return render_template('login.html')

        # Kiểm tra xem Tài khoản username có tồn tại trong hệ thống (dashboard_users hoặc OpenLDAP) hay không
        dash_user = DBManager.get_dashboard_user(username)
        is_admin_user = dash_user is not None
        is_ldap_user = False
        ldap_info = None

        if is_admin_user:
            username = dash_user['username']
        else:
            try:
                ldap_info = ldap_client.get_user_info(username)
                if ldap_info:
                    is_ldap_user = True
                    # Chuẩn hóa về uid gốc trong OpenLDAP (tránh lệch hoa-thường như SV_AN vs sv_an)
                    username = ldap_info['uid']
            except Exception:
                is_ldap_user = False

        user_exists = is_admin_user or is_ldap_user

        # 2. Kiểm tra xem Tài khoản username có đang bị tạm khóa hay không (chỉ kiểm tra nếu tài khoản tồn tại)
        if user_exists:
            acc_lock = DBManager.check_dashboard_account_lock(username)
            if acc_lock['is_locked']:
                DBManager.add_audit_log(
                    actor=username,
                    action="DASHBOARD_ACCOUNT_BLOCKED",
                    target="DASHBOARD",
                    old_val=f"IP: {client_ip}",
                    new_val=f"Tài khoản đang bị khóa. Còn {acc_lock['minutes_left']} phút.",
                    ip=client_ip
                )
                flash(f'Tài khoản hoặc địa chỉ IP đang bị tạm khóa. Vui lòng thử lại sau {acc_lock["minutes_left"]} phút.', 'danger')
                return render_template('login.html', is_account_locked=True, lock_minutes=acc_lock['minutes_left'])

        # 3. Kiểm tra thông tin xác thực
        auth_success = False
        user_role = 'user'
        user_display_name = username
        user_group = 'sinhvien'
        user_vlan = '20'
        user_email = f"{username}@ptit.edu.vn"

        if is_admin_user:
            verified_user = DBManager.verify_dashboard_user_credentials(username, password)
            if verified_user:
                auth_success = True
                user_role = verified_user['role']
                user_display_name = verified_user['display_name']
                user_group = verified_user['group_name']
                user_vlan = str(DBManager.get_group_vlan(user_group, int(verified_user['vlan_id'])))
                user_email = verified_user['email']
        elif is_ldap_user:
            if ldap_client.authenticate(username, password):
                auth_success = True
                user_role = 'user'
                if ldap_info:
                    user_display_name = ldap_info.get('cn') or username
                    user_group = ldap_info.get('group', 'sinhvien')
                    user_vlan = str(DBManager.get_group_vlan(user_group, int(ldap_info.get('vlan', '20'))))
                    user_email = ldap_info.get('mail', f"{username}@ptit.edu.vn")
            else:
                # Cân bằng thời gian phản hồi với nhánh bcrypt của tài khoản quản trị
                DBManager.verify_dummy_dashboard_password(password)
        else:
            # Dummy bcrypt.checkpw khi user không tồn tại để chống Timing Enumeration
            DBManager.verify_dummy_dashboard_password(password)

        if auth_success:
            # Đăng nhập hợp lệ -> Giải phóng số lần sai của IP và tài khoản
            DBManager.record_dashboard_login_success(username, client_ip)

            # Kiểm tra trạng thái Xác thực đa nhân tố (MFA / 2FA)
            mfa_record = DBManager.get_user_mfa(username)
            if mfa_record and mfa_record.get('is_enabled') == 1:
                lock_info = DBManager.check_mfa_lock(username)
                if lock_info['is_locked']:
                    flash(f'Tài khoản {username} đang bị tạm khóa xác thực MFA do nhập sai quá 3 lần. Vui lòng thử lại sau {lock_info["minutes_left"]} phút!', 'danger')
                    return redirect(url_for('login'))

                app.session_interface.regenerate(session)
                session.clear()
                session['mfa_pending'] = True
                session['mfa_username'] = username
                session['mfa_role'] = user_role
                session['mfa_name'] = user_display_name
                session['mfa_group'] = user_group
                session['mfa_vlan'] = user_vlan
                session['mfa_email'] = user_email
                session['mfa_next'] = request.args.get('next', '')
                _rotate_session_csrf_token()
                flash('Mật khẩu hợp lệ! Vui lòng nhập mã xác thực OTP 6 số từ ứng dụng Authenticator (MFA Step 2).', 'info')
                return redirect(url_for('mfa_verify'))

            # Đăng nhập trực tiếp nếu chưa bật MFA -> tái sinh session ID chống Session Fixation
            app.session_interface.regenerate(session)
            session.clear()
            session['logged_in'] = True
            session['username'] = username
            session['role'] = user_role
            session['display_name'] = user_display_name
            session['group'] = user_group
            session['vlan'] = user_vlan
            session['email'] = user_email
            _rotate_session_csrf_token()
            
            # Ghi nhận Master Session cho SSO & Single Logout (SLO)
            DBManager.record_sso_master_session(session.sid, username, client_ip, request.user_agent.string)
            
            DBManager.add_audit_log(
                actor=username,
                action="DASHBOARD_LOGIN",
                target="SYSTEM",
                new_value=f"Login success as {session['role']} ({user_group})",
                ip=client_ip
            )
            flash(f'Chào mừng {session["display_name"]} đăng nhập thành công!', 'success')
            next_url = request.args.get('next')
            if next_url and is_safe_redirect_url(next_url):
                return redirect(next_url)
            if session['role'] == 'user':
                return redirect(url_for('sso_portal'))
            return redirect(url_for('index'))
        else:
            # Nhập sai: Phân biệt tài khoản có tồn tại và tài khoản không tồn tại
            if user_exists:
                # Tài khoản TỒN TẠI: Ghi nhận số lần sai cho tài khoản và IP kèm cảnh báo đếm ngược
                fail_info = DBManager.record_dashboard_login_failure(username, client_ip, max_attempts=5, lock_minutes=60)
                if fail_info['is_locked']:
                    # Lần thứ 5: Khóa cả Tài khoản và Địa chỉ IP trong 1 tiếng (60 phút)
                    DBManager.add_audit_log(
                        actor=username,
                        action="DASHBOARD_ACCOUNT_LOCKED",
                        target="DASHBOARD",
                        old_value=f"Nhập sai {fail_info['failed_attempts']} lần liên tiếp từ IP {client_ip}",
                        new_value=f"Khóa tài khoản {username} trong 60 phút",
                        ip=client_ip
                    )
                    DBManager.add_audit_log(
                        actor=client_ip,
                        action="DASHBOARD_IP_BLOCKED",
                        target="DASHBOARD",
                        old_value=f"Thử dò tài khoản: {username}",
                        new_value=f"Chặn địa chỉ IP {client_ip} trong 60 phút",
                        ip=client_ip
                    )
                    flash(LOGIN_LOCKED_MESSAGE, 'danger')
                else:
                    rem = fail_info['remaining_attempts']
                    DBManager.add_audit_log(
                        actor=username,
                        action="DASHBOARD_LOGIN_FAILED",
                        target="DASHBOARD",
                        old_value=f"Lần sai thứ {fail_info['failed_attempts']}/5",
                        new_value=f"Còn {rem} lần thử trước khi bị khóa",
                        ip=client_ip
                    )
                    flash(LOGIN_FAILED_MESSAGE, 'danger')
            else:
                # Tài khoản KHÔNG TỒN TẠI:
                # Tuyệt đối không tạo bản ghi khóa cho tài khoản ảo, chỉ ghi nhận thất bại cho IP
                ip_fail_info = DBManager.record_dashboard_ip_failure(client_ip, target_user=username or "UNKNOWN", max_attempts=5, lock_minutes=60)
                if ip_fail_info['is_blocked']:
                    DBManager.add_audit_log(
                        actor=client_ip,
                        action="DASHBOARD_IP_BLOCKED",
                        target="DASHBOARD",
                        old_value=f"Dò quét username không tồn tại ({username}) 5 lần liên tiếp",
                        new_value=f"Chặn địa chỉ IP {client_ip} trong 60 phút",
                        ip=client_ip
                    )
                    flash(LOGIN_LOCKED_MESSAGE, 'danger')
                else:
                    DBManager.add_audit_log(
                        actor="UNKNOWN",
                        action="DASHBOARD_LOGIN_FAILED",
                        target="DASHBOARD",
                        old_value=f"Username không tồn tại: {username}",
                        new_value=f"IP {client_ip} thử sai {ip_fail_info['failed_attempts']}/5",
                        ip=client_ip
                    )
                    flash(LOGIN_FAILED_MESSAGE, 'danger')

    return render_template('login.html')

@app.route('/mfa/verify', methods=['GET', 'POST'])
def mfa_verify():
    """Xác thực Bước 2 bằng mã TOTP 6 số từ Authenticator."""
    if not session.get('mfa_pending') or not session.get('mfa_username'):
        flash('Không có phiên xác thực MFA đang chờ. Vui lòng đăng nhập.', 'warning')
        return redirect(url_for('login'))
    
    username = session.get('mfa_username')
    mfa_record = DBManager.get_user_mfa(username)
    if not mfa_record or not mfa_record.get('is_enabled'):
        session.pop('mfa_pending', None)
        return redirect(url_for('login'))

    lock_info = DBManager.check_mfa_lock(username)

    if request.method == 'POST':
        if lock_info['is_locked']:
            flash(f"Tài khoản đang bị tạm khóa xác thực MFA do nhập sai quá 3 lần! Vui lòng thử lại sau {lock_info['minutes_left']} phút.", 'danger')
            return render_template('mfa_verify.html', username=username, lock_info=lock_info)

        code = request.form.get('code', '').strip()
        last_step = mfa_record.get('last_verified_step')
        is_valid, reason, matched_step = verify_totp_detailed(
            mfa_record['secret_key'], code, last_verified_step=last_step
        )

        if reason == 'REPLAY':
            # Chống dùng lại mã (Replay Protection theo RFC 6238)
            DBManager.add_audit_log(
                actor=username,
                action="MFA_REPLAY_ATTEMPT",
                target="SYSTEM",
                old_val="Phát hiện dùng lại mã OTP trong cùng chu kỳ 30 giây",
                ip=request.remote_addr
            )
            flash('Mã xác thực này đã được sử dụng trước đó! Vui lòng đợi mã mới (chu kỳ 30 giây tiếp theo) trên ứng dụng Authenticator.', 'warning')
            return render_template('mfa_verify.html', username=username, lock_info=lock_info)

        elif is_valid:
            # Chiếm time-step OTP nguyên tử TRƯỚC khi cấp phiên (chống replay song song)
            if not DBManager.claim_mfa_step(username, matched_step):
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_REPLAY_ATTEMPT",
                    target="SYSTEM",
                    old_val="Phát hiện dùng lại mã OTP trong cùng chu kỳ 30 giây (concurrent)",
                    ip=request.remote_addr
                )
                flash('Mã xác thực này đã được sử dụng trước đó! Vui lòng đợi mã mới (chu kỳ 30 giây tiếp theo) trên ứng dụng Authenticator.', 'warning')
                return render_template('mfa_verify.html', username=username, lock_info=lock_info)

            # Xác thực 2 lớp thành công!
            role = session.get('mfa_role', 'user')
            display_name = session.get('mfa_name', username)
            group = session.get('mfa_group', 'sinhvien')
            vlan = str(DBManager.get_group_vlan(group, int(session.get('mfa_vlan', '20'))))
            email = session.get('mfa_email', f"{username}@ptit.edu.vn")
            next_url = session.get('mfa_next')

            # Tái sinh session ID mới khi hoàn tất MFA (chống Session Fixation)
            app.session_interface.regenerate(session)
            session.clear()

            session['logged_in'] = True
            session['username'] = username
            session['role'] = role
            session['display_name'] = display_name
            session['group'] = group
            session['vlan'] = vlan
            session['email'] = email
            _rotate_session_csrf_token()
            
            # Ghi nhận Master Session cho SSO & Single Logout (SLO)
            DBManager.record_sso_master_session(session.sid, username, request.remote_addr, request.user_agent.string)
            
            DBManager.add_audit_log(
                actor=username,
                action="MFA_LOGIN_SUCCESS",
                target="SYSTEM",
                new_value=f"Xác thực MFA thành công qua mã TOTP 6 số cho {username} (TimeStep: {matched_step})",
                ip=request.remote_addr
            )
            flash(f'Xác thực 2 lớp (MFA) thành công! Chào mừng {display_name}.', 'success')
            if next_url and is_safe_redirect_url(next_url):
                return redirect(next_url)
            if role == 'user':
                return redirect(url_for('sso_portal'))
            return redirect(url_for('index'))
        else:
            # Mã không hợp lệ -> Ghi nhận lần nhập sai
            fail_info = DBManager.record_mfa_failed_attempt(username, max_attempts=3, lock_minutes=10)
            if fail_info['is_locked']:
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_LOCKED",
                    target="SYSTEM",
                    old_val=f"Nhập sai {fail_info['failed_attempts']} lần liên tiếp",
                    new_value=f"Khóa MFA trong {fail_info['lock_minutes']} phút",
                    ip=request.remote_addr
                )
                flash(f"Bạn đã nhập sai mã OTP quá 3 lần! Tài khoản bị tạm khóa xác thực MFA trong {fail_info['lock_minutes']} phút.", 'danger')
            else:
                rem = fail_info['remaining_attempts']
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_LOGIN_FAILED",
                    target="SYSTEM",
                    old_val="Invalid TOTP",
                    new_value=f"Lần sai thứ {fail_info['failed_attempts']}/3. Còn {rem} lần thử.",
                    ip=request.remote_addr
                )
                flash(f"Mã xác thực 6 chữ số không đúng! Bạn còn {rem} lần thử trước khi tài khoản bị khóa 10 phút.", 'danger')

            lock_info = DBManager.check_mfa_lock(username)
            return render_template('mfa_verify.html', username=username, lock_info=lock_info)

    return render_template('mfa_verify.html', username=username, lock_info=lock_info)

@app.route('/mfa/setup', methods=['GET', 'POST'])
@login_required
def mfa_setup():
    """Cài đặt và Quản lý Xác thực Đa nhân tố (MFA TOTP) cho tài khoản đang đăng nhập."""
    username = session.get('username')
    mfa_record = DBManager.get_user_mfa(username)
    lock_info = DBManager.check_mfa_lock(username)

    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'enable':
            # Chỉ cho phép bật MFA dựa trên secret_key sinh phía server trong DB (is_enabled=0)
            if not mfa_record or mfa_record.get('is_enabled'):
                flash('Không thể kích hoạt MFA: trạng thái MFA hiện tại không hợp lệ hoặc đã được bật trước đó.', 'warning')
                return redirect(url_for('mfa_setup'))
            if lock_info['is_locked']:
                flash(f"Tài khoản đang bị tạm khóa xác thực MFA! Vui lòng thử lại sau {lock_info['minutes_left']} phút.", 'danger')
                return redirect(url_for('mfa_setup'))

            code = request.form.get('code', '').strip()
            secret = mfa_record.get('secret_key') or ''
            is_valid, reason, matched_step = verify_totp_detailed(
                secret, code, last_verified_step=mfa_record.get('last_verified_step')
            )
            if reason == 'REPLAY':
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_REPLAY_ATTEMPT",
                    target=username,
                    old_val="Phát hiện dùng lại mã OTP khi kích hoạt MFA",
                    ip=request.remote_addr
                )
                flash('Mã xác thực này đã được sử dụng trước đó! Vui lòng đợi mã mới (chu kỳ 30 giây tiếp theo).', 'warning')
                return redirect(url_for('mfa_setup'))
            if is_valid:
                DBManager.enable_user_mfa(username)
                DBManager.record_mfa_success(username, matched_step)
                DBManager.add_audit_log(
                    actor=username,
                    action="ENABLE_MFA",
                    target=username,
                    new_value="Kích hoạt thành công xác thực 2 lớp TOTP (RFC 6238)",
                    ip=request.remote_addr
                )
                flash('Chúc mừng! Bạn đã kích hoạt thành công Xác thực đa nhân tố (MFA). Mọi lần đăng nhập sau sẽ yêu cầu mã OTP.', 'success')
                return redirect(url_for('mfa_setup'))

            fail_info = DBManager.record_mfa_failed_attempt(username, max_attempts=3, lock_minutes=10)
            if fail_info['is_locked']:
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_LOCKED",
                    target=username,
                    old_val=f"Nhập sai OTP kích hoạt MFA {fail_info['failed_attempts']} lần liên tiếp",
                    new_value=f"Khóa MFA trong {fail_info['lock_minutes']} phút",
                    ip=request.remote_addr
                )
                flash(f"Bạn đã nhập sai mã OTP quá 3 lần! Chức năng MFA bị tạm khóa trong {fail_info['lock_minutes']} phút.", 'danger')
            else:
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_ENABLE_FAILED",
                    target=username,
                    old_val="Invalid TOTP during MFA enable",
                    new_value=f"Lần sai thứ {fail_info['failed_attempts']}/3",
                    ip=request.remote_addr
                )
                flash(f"Mã OTP 6 chữ số không khớp! Bạn còn {fail_info['remaining_attempts']} lần thử trước khi bị khóa 10 phút.", 'danger')
            return redirect(url_for('mfa_setup'))

        elif action == 'disable':
            if not mfa_record or not mfa_record.get('is_enabled'):
                flash('MFA hiện chưa được kích hoạt cho tài khoản của bạn.', 'warning')
                return redirect(url_for('mfa_setup'))
            if lock_info['is_locked']:
                flash(f"Tài khoản đang bị tạm khóa xác thực MFA! Vui lòng thử lại sau {lock_info['minutes_left']} phút.", 'danger')
                return redirect(url_for('mfa_setup'))

            code = request.form.get('code', '').strip()
            secret = mfa_record.get('secret_key') or ''
            is_valid, reason, matched_step = verify_totp_detailed(
                secret, code, last_verified_step=mfa_record.get('last_verified_step')
            )
            if reason == 'REPLAY':
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_REPLAY_ATTEMPT",
                    target=username,
                    old_val="Phát hiện dùng lại mã OTP khi tắt MFA",
                    ip=request.remote_addr
                )
                flash('Mã xác thực này đã được sử dụng trước đó! Vui lòng đợi mã OTP mới (chu kỳ 30 giây tiếp theo) để tắt MFA.', 'warning')
                return redirect(url_for('mfa_setup'))
            if is_valid:
                if not DBManager.claim_mfa_step(username, matched_step):
                    DBManager.add_audit_log(
                        actor=username,
                        action="MFA_REPLAY_ATTEMPT",
                        target=username,
                        old_val="Phát hiện dùng lại mã OTP khi tắt MFA (concurrent)",
                        ip=request.remote_addr
                    )
                    flash('Mã xác thực này đã được sử dụng trước đó! Vui lòng đợi mã OTP mới (chu kỳ 30 giây tiếp theo) để tắt MFA.', 'warning')
                    return redirect(url_for('mfa_setup'))
                DBManager.disable_user_mfa(username)
                DBManager.add_audit_log(
                    actor=username,
                    action="DISABLE_MFA",
                    target=username,
                    old_val="Đã tắt MFA sau khi xác thực OTP và xóa khóa cũ",
                    ip=request.remote_addr
                )
                flash('Đã tắt Xác thực đa nhân tố (MFA) và hủy khóa cũ cho tài khoản của bạn.', 'warning')
                return redirect(url_for('mfa_setup'))

            fail_info = DBManager.record_mfa_failed_attempt(username, max_attempts=3, lock_minutes=10)
            if fail_info['is_locked']:
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_LOCKED",
                    target=username,
                    old_val=f"Nhập sai OTP tắt MFA {fail_info['failed_attempts']} lần liên tiếp",
                    new_value=f"Khóa MFA trong {fail_info['lock_minutes']} phút",
                    ip=request.remote_addr
                )
                flash(f"Bạn đã nhập sai mã OTP quá 3 lần! Chức năng MFA bị tạm khóa trong {fail_info['lock_minutes']} phút.", 'danger')
            else:
                DBManager.add_audit_log(
                    actor=username,
                    action="MFA_DISABLE_FAILED",
                    target=username,
                    old_val="Invalid TOTP during MFA disable",
                    new_value=f"Lần sai thứ {fail_info['failed_attempts']}/3",
                    ip=request.remote_addr
                )
                flash(f"Mã OTP 6 chữ số không đúng! Không thể tắt MFA. Bạn còn {fail_info['remaining_attempts']} lần thử.", 'danger')
            return redirect(url_for('mfa_setup'))

    # Chuẩn bị Secret Key (chỉ hiển thị secret và QR khi MFA chưa kích hoạt)
    if not mfa_record:
        fresh_secret = generate_secret()
        DBManager.save_user_mfa(username, fresh_secret, is_enabled=0)
        secret_key = fresh_secret
        is_enabled = False
        totp_uri = get_totp_uri(secret_key, username)
    elif not mfa_record.get('is_enabled'):
        secret_key = mfa_record['secret_key']
        is_enabled = False
        totp_uri = get_totp_uri(secret_key, username)
    else:
        secret_key = None
        is_enabled = True
        totp_uri = None

    return render_template(
        'mfa_setup.html',
        secret_key=secret_key,
        is_enabled=is_enabled,
        totp_uri=totp_uri,
        lock_info=lock_info,
    )

# ==========================================================
# SINGLE SIGN-ON (SSO) & OPENID CONNECT (OIDC) ENDPOINTS
# ==========================================================
@app.route('/sso')
@app.route('/sso/portal')
def sso_portal():
    """Cổng khởi động SSO tập trung (Unified SSO Launchpad)."""
    clients = DBManager.get_sso_clients()
    is_authenticated = False
    if session.get('logged_in'):
        is_authenticated = _is_authenticated_session_active(require_db=True)
        if not is_authenticated:
            flash('Phiên làm việc đã hết hạn hoặc bị thu hồi. Vui lòng đăng nhập lại.', 'warning')
    current_username = session.get('username', '') if is_authenticated else ''
    current_role = session.get('role', '') if is_authenticated else ''
    display_name = session.get('display_name', current_username) if is_authenticated else ''
    
    if current_role == 'user':
        clients = [c for c in clients if c['client_id'] != 'nac_admin']
    
    vlan_map = DBManager.get_group_vlan_map()
    user_vlan = str(vlan_map.get('quarantine', 99))
    user_group = "Chưa gán"
    if is_authenticated and current_username:
        try:
            group = ldap_client.get_user_group(current_username)
            if group:
                user_group = group
                user_vlan = str(vlan_map.get(group, vlan_map.get('quarantine', 99)))
            elif current_role == 'admin':
                user_group = 'quantri'
                user_vlan = str(vlan_map.get('quantri', 10))
            elif current_role == 'auditor':
                user_group = 'giangvien'
                user_vlan = str(vlan_map.get('giangvien', 30))
        except Exception:
            pass

    is_quarantined = (user_group == 'quarantine' or user_vlan == '99')
    active_apps = []
    if is_authenticated and hasattr(session, 'sid') and not is_quarantined:
        active_apps = DBManager.get_active_sso_client_apps(session.sid)

    return render_template('sso_portal.html', 
                           clients=clients, 
                           active_apps=active_apps,
                           is_authenticated=is_authenticated,
                           username=current_username,
                           display_name=display_name,
                           role=current_role,
                           user_group=user_group,
                           user_vlan=user_vlan,
                           is_quarantined=is_quarantined)

def get_oidc_issuer() -> str:
    """Trả về OIDC Issuer công khai (ưu tiên biến OIDC_ISSUER để khớp cả khi gọi back-channel nội bộ)."""
    configured = (getattr(Config, 'OIDC_ISSUER', '') or '').strip().rstrip('/')
    return configured or request.host_url.rstrip('/')


@app.route('/.well-known/openid-configuration')
def oidc_discovery():
    """OpenID Connect Discovery Document (RFC 8414 / OIDC Core 1.0)."""
    base_url = get_oidc_issuer()
    return jsonify({
        "issuer": f"{base_url}",
        "authorization_endpoint": f"{base_url}/oauth/authorize",
        "token_endpoint": f"{base_url}/oauth/token",
        "userinfo_endpoint": f"{base_url}/oauth/userinfo",
        "jwks_uri": f"{base_url}/oauth/jwks",
        "end_session_endpoint": f"{base_url}/oauth/logout",
        "backchannel_logout_supported": True,
        "backchannel_logout_session_supported": False,
        "response_types_supported": ["code", "token", "id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256", "plain"],
        "scopes_supported": ["openid", "profile", "email", "groups", "vlan"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "name", "email", "group", "vlan", "at_hash"]
    })

@app.route('/oauth/jwks')
def oauth_jwks():
    """JSON Web Key Set (RFC 7517). Cho phép client tải khóa công khai RSA để tự xác minh chữ ký RS256."""
    return jsonify(get_jwks())

@app.route('/oauth/authorize', methods=['GET', 'POST'])
def oauth_authorize():
    """OAuth 2.0 Authorization Endpoint (Authorization Code Flow kèm PKCE & Nonce)."""
    client_id = request.args.get('client_id')
    redirect_uri = request.args.get('redirect_uri')
    state = request.args.get('state', '')
    nonce = request.args.get('nonce')
    code_challenge = request.args.get('code_challenge')
    code_challenge_method = request.args.get('code_challenge_method')
    
    client = DBManager.get_sso_client(client_id)
    if not client:
        return jsonify({"error": "invalid_client", "error_description": "Client ID not registered in SSO directory"}), 400

    # Khắc phục lỗ hổng redirect_uri:
    # Nếu client truyền redirect_uri, PHẢI so khớp chính xác với URI đã đăng ký của client
    registered_uris = [u.strip() for u in client['redirect_uri'].split(',') if u.strip()]
    if redirect_uri:
        if redirect_uri not in registered_uris:
            return jsonify({
                "error": "invalid_request",
                "error_description": "redirect_uri mismatch with client registered URI"
            }), 400
        effective_redirect_uri = redirect_uri
    else:
        effective_redirect_uri = registered_uris[0] if registered_uris else client['redirect_uri']

    if code_challenge and not code_challenge_method:
        code_challenge_method = 'S256'
    if code_challenge_method:
        code_challenge_method = code_challenge_method.upper()
        if code_challenge_method not in ['S256', 'PLAIN']:
            return jsonify({"error": "invalid_request", "error_description": "Unsupported code_challenge_method"}), 400

    if not session.get('logged_in') or not _is_authenticated_session_active(require_db=True):
        return redirect(url_for('login', next=request.url))

    username = session.get('username')
    group = resolve_user_group(username)
    if group == 'quarantine':
        return jsonify({
            "error": "access_denied",
            "error_description": "User account is in quarantine (VLAN 99). Network access prohibited."
        }), 403

    code = DBManager.create_auth_code(
        client_id=client_id,
        username=username,
        redirect_uri=effective_redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        nonce=nonce
    )
    
    DBManager.add_audit_log(
        actor=username,
        action="SSO_AUTHORIZE_SUCCESS",
        target=client_id,
        new_value=f"Single Sign-On access granted for client: {client['client_name']}",
        ip=request.remote_addr
    )

    delim = '&' if '?' in effective_redirect_uri else '?'
    return redirect(f"{effective_redirect_uri}{delim}code={code}&state={state}")

@app.route('/oauth/token', methods=['POST'])
def oauth_token():
    """OAuth 2.0 Token Endpoint (Đổi Authorization Code lấy JWT Access Token & ID Token RS256)."""
    grant_type = request.form.get('grant_type')
    code = request.form.get('code')
    client_id = request.form.get('client_id')
    client_secret = request.form.get('client_secret')

    # Hỗ trợ HTTP Basic Authentication cho Client Credentials
    if not client_id and request.authorization:
        client_id = request.authorization.username
        client_secret = request.authorization.password

    if grant_type != 'authorization_code':
        return jsonify({"error": "unsupported_grant_type"}), 400

    if not client_id:
        return jsonify({"error": "invalid_client", "error_description": "Missing client_id"}), 400

    client = DBManager.get_sso_client(client_id)
    # Xác minh client_secret bằng hash an toàn và hmac.compare_digest chống Timing Attack
    if not client or not verify_client_secret(client['client_secret'], client_secret):
        return jsonify({"error": "invalid_client", "error_description": "Bad client credentials"}), 401

    auth_record = DBManager.consume_auth_code(code, client_id)
    if not auth_record:
        return jsonify({"error": "invalid_grant", "error_description": "Authorization code expired or already consumed"}), 400

    # Khắc phục lỗ hổng redirect_uri: Bắt buộc truyền redirect_uri và phải khớp chính xác với lần authorize
    req_redirect_uri = request.form.get('redirect_uri')
    if not req_redirect_uri or not hmac.compare_digest(req_redirect_uri, auth_record['redirect_uri']):
        return jsonify({"error": "invalid_grant", "error_description": "redirect_uri mismatch or missing"}), 400

    # Xác thực PKCE (RFC 7636) nếu code_challenge đã được đăng ký lúc authorize
    if auth_record.get('code_challenge'):
        code_verifier = request.form.get('code_verifier')
        if not code_verifier:
            return jsonify({"error": "invalid_grant", "error_description": "code_verifier required for PKCE-protected code"}), 400
        if not verify_pkce(code_verifier, auth_record['code_challenge'], auth_record.get('code_challenge_method')):
            return jsonify({"error": "invalid_grant", "error_description": "PKCE code_verifier validation failed"}), 400

    username = auth_record['username']
    group = resolve_user_group(username)
    if group == 'quarantine':
        return jsonify({
            "error": "access_denied",
            "error_description": "User account is in quarantine (VLAN 99). Token issuance denied."
        }), 403

    vlan = DBManager.get_group_vlan(group, 99)

    u_info = ldap_client.get_user_info(username)
    dash_user = None if u_info else DBManager.get_dashboard_user(username)
    name = (u_info['cn'] if u_info else None) or (dash_user['display_name'] if dash_user else None) or username
    email = (u_info['mail'] if u_info else None) or (dash_user['email'] if dash_user else None) or f"{username}@ptit.edu.vn"

    jti = secrets.token_hex(16)
    user_info = {
        "username": username,
        "name": name,
        "email": email,
        "group": group,
        "vlan": vlan,
        "auth_time": int(time.time()),
        "jti": jti
    }

    base_url = get_oidc_issuer()
    scope = request.form.get('scope', 'openid profile email groups vlan')

    # Phân tách rõ ràng Payload Access Token và ID Token theo chuẩn RFC 6749 & OpenID Connect Core 1.0
    access_token = create_access_token(
        user_info=user_info,
        client_id=client_id,
        scope=scope,
        expires_in=3600,
        issuer=base_url
    )
    id_token = create_id_token(
        user_info=user_info,
        client_id=client_id,
        nonce=auth_record.get('nonce'),
        access_token=access_token,
        expires_in=3600,
        issuer=base_url
    )

    # Ghi nhận phiên ứng dụng vệ tinh vào DB để quản lý Single Logout (SLO) & Anti-Replay
    if session.get('logged_in') and _is_authenticated_session_active(require_db=True):
        current_sid = session.sid
    else:
        current_sid = secrets.token_urlsafe(32)
    DBManager.record_sso_client_session(session_id=current_sid, client_id=client_id, username=username, access_token_jti=jti)

    return jsonify({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token,
        "scope": scope
    })

@app.route('/oauth/userinfo')
def oauth_userinfo():
    """OpenID Connect UserInfo Endpoint (Xác thực Access Token RS256 & kiểm tra Issuer/Audience)."""
    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return jsonify({"error": "unauthorized", "error_description": "Bearer token required in Authorization header"}), 401
    
    token = auth_header.split(' ', 1)[1].strip()
    try:
        base_url = get_oidc_issuer()
        claims = verify_jwt(token, expected_iss=base_url)
        
        # Chống Session Replay Attack: Kiểm tra xem token jti có bị thu hồi bởi SLO / hết hạn timeout không
        jti = claims.get('jti')
        if jti and not DBManager.is_sso_session_valid(
            session_id=None,
            jti=jti,
            idle_timeout_seconds=Config.SESSION_IDLE_TIMEOUT_SECONDS,
            absolute_timeout_seconds=Config.SESSION_ABSOLUTE_TIMEOUT_SECONDS
        ):
            return jsonify({
                "error": "invalid_token",
                "error_description": "Token has been revoked or expired. Session Replay Attack blocked."
            }), 401
        
        username = claims.get('sub')
        group = resolve_user_group(username)
        vlan = DBManager.get_group_vlan(group, 99)

        return jsonify({
            "sub": username,
            "name": username,
            "email": f"{username}@ptit.edu.vn",
            "group": group,
            "vlan": vlan
        })
    except Exception as e:
        return jsonify({"error": "invalid_token", "error_description": str(e)}), 401

# ====================================================================
# CÁC WEBSITE MÔ PHỎNG RIÊNG BIỆT & SINGLE SIGN-ON (SSO) FLOW
# ====================================================================
def get_or_create_app_session(client_id: str):
    """
    Kiểm tra và thiết lập phiên cho từng ứng dụng mô phỏng qua SSO IdP.
    Chống tấn công chiếm phiên (Session Replay Attack) bằng cách kiểm tra hiệu lực phiên với IdP.
    """
    if not session.get('logged_in') or not _is_authenticated_session_active(require_db=True):
        flash('Phiên làm việc đã hết hạn hoặc bị thu hồi do Single Logout (SLO). Vui lòng đăng nhập lại.', 'warning')
        return None, redirect(url_for('login', next=request.url))
    
    current_sid = getattr(session, 'sid', None)
    username = session.get('username')
    client_ip = request.remote_addr or '127.0.0.1'

    # 1. Kiểm tra nếu IP đang bị cách ly / chặn trong hệ thống
    ip_lock = get_effective_ip_lock(client_ip)
    if ip_lock['is_blocked']:
        session.pop(f'app_{client_id}_active', None)
        flash(f'ĐỊA CHỈ IP BỊ CHẶN: IP của bạn ({client_ip}) đang bị cách ly. Không được phép truy cập ứng dụng!', 'danger')
        return None, redirect(url_for('sso_portal'))

    # 2. Kiểm tra nếu tài khoản đang bị cách ly trong LDAP (VLAN 99)
    group = resolve_user_group(username)
    vlan = DBManager.get_group_vlan(group, 99)

    if group == 'quarantine' or vlan == 99:
        session.pop(f'app_{client_id}_active', None)
        flash('TÀI KHOẢN ĐANG BỊ CÁCH LY (VLAN 99)! Toàn bộ quyền truy cập vào các ứng dụng nội bộ đã bị khóa. Vui lòng liên hệ Quản trị viên để được mở khóa.', 'danger')
        return None, redirect(url_for('sso_portal'))

    # 3. Chống Session Replay Attack: Kiểm tra phiên client tương ứng chưa bị thu hồi
    if not DBManager.is_sso_session_valid(
        session_id=current_sid,
        client_id=client_id,
        idle_timeout_seconds=Config.SESSION_IDLE_TIMEOUT_SECONDS,
        absolute_timeout_seconds=Config.SESSION_ABSOLUTE_TIMEOUT_SECONDS
    ):
        _invalidate_current_session()
        flash('Phiên làm việc đã bị thu hồi do Single Logout (SLO). Đã ngăn chặn tấn công chiếm phiên (Session Replay Attack) thành công! Vui lòng đăng nhập lại.', 'warning')
        return None, redirect(url_for('login'))

    # Ghi nhận client session vào DB
    jti = secrets.token_hex(16)
    DBManager.record_sso_client_session(session_id=current_sid, client_id=client_id, username=username, access_token_jti=jti)
    session[f'app_{client_id}_active'] = True

    user_info = {
        'username': username,
        'name': session.get('display_name', username),
        'email': f"{username}@ptit.edu.vn",
        'group': group,
        'vlan': vlan,
        'role': session.get('role', 'user')
    }
    return user_info, None

@app.route('/sso/simulate-app/<client_id>')
def sso_simulate_app(client_id):
    """Điều hướng tới Website mô phỏng riêng biệt tương ứng theo client_id."""
    if not session.get('logged_in') or not _is_authenticated_session_active(require_db=True):
        flash('Vui lòng đăng nhập để truy cập ứng dụng.', 'warning')
        return redirect(url_for('login', next=request.url))

    username = session.get('username')
    client_ip = request.remote_addr or '127.0.0.1'
    ip_lock = get_effective_ip_lock(client_ip)
    if ip_lock['is_blocked']:
        flash(f'ĐỊA CHỈ IP BỊ CHẶN: IP của bạn ({client_ip}) đang bị cách ly. Không thể truy cập ứng dụng.', 'danger')
        return redirect(url_for('sso_portal'))

    group = resolve_user_group(username)
    if group == 'quarantine':
        flash('TÀI KHOẢN ĐANG BỊ CÁCH LY (VLAN 99)! Toàn bộ quyền truy cập ứng dụng đã bị khóa.', 'danger')
        return redirect(url_for('sso_portal'))

    app_map = {
        'qldt_lms': 'app_qldt',
        'elibrary': 'app_elibrary',
        'vpn_portal': 'app_vpn',
        'webmail': 'app_webmail',
        'nac_admin': 'index'
    }
    endpoint = app_map.get(client_id)
    if endpoint:
        return redirect(url_for(endpoint))

    external_app_map = {
        'toolnest': os.getenv('SSO_APP_TOOLNEST_LAUNCH_URL', 'http://localhost:5001/api/auth/sso/login'),
        'room_rental': os.getenv('SSO_APP_ROOMRENTAL_LAUNCH_URL', 'https://localhost:8443/api/auth/sso/login'),
    }
    external_url = external_app_map.get(client_id)
    if external_url:
        current_sid = getattr(session, 'sid', None)
        if current_sid:
            DBManager.record_sso_client_session(
                session_id=current_sid,
                client_id=client_id,
                username=username,
                access_token_jti=secrets.token_hex(16)
            )
        return redirect(external_url)

    flash("Ứng dụng không tồn tại", "danger")
    return redirect(url_for('sso_portal'))

@app.route('/apps/qldt')
def app_qldt():
    """Website mô phỏng: Cổng Đào tạo & Quản lý Học tập LMS."""
    user_info, err = get_or_create_app_session('qldt_lms')
    if err:
        return err
    return render_template('apps/qldt.html', user=user_info, session_id=_session_fingerprint(session.sid), client_id='qldt_lms')

@app.route('/apps/elibrary')
def app_elibrary():
    """Website mô phỏng: Thư viện Số & Học liệu PTIT."""
    user_info, err = get_or_create_app_session('elibrary')
    if err:
        return err
    return render_template('apps/elibrary.html', user=user_info, session_id=_session_fingerprint(session.sid), client_id='elibrary')

@app.route('/apps/vpn')
def app_vpn():
    """Website mô phỏng: Cổng Truy cập Từ xa Zero-Trust VPN Gateway."""
    user_info, err = get_or_create_app_session('vpn_portal')
    if err:
        return err
    return render_template('apps/vpn.html', user=user_info, session_id=_session_fingerprint(session.sid), client_id='vpn_portal')

@app.route('/apps/webmail')
def app_webmail():
    """Website mô phỏng: Hệ thống Thư điện tử PTIT Webmail."""
    user_info, err = get_or_create_app_session('webmail')
    if err:
        return err
    username = user_info.get('username') if user_info else ''
    user_email = user_info.get('email') if user_info else ''
    user_reset_emails = []
    if Config.DEMO_MODE:
        with SIMULATED_OUTBOX_LOCK:
            snapshot = list(SIMULATED_OUTBOX)
        user_reset_emails = [
            e for e in snapshot
            if e.get('username') == username or e.get('to') == user_email
        ]
    return render_template('apps/webmail.html', user=user_info, session_id=_session_fingerprint(session.sid), client_id='webmail', reset_emails=user_reset_emails)

# ====================================================================
# SINGLE LOGOUT (SLO) & SESSION REVOCATION ENDPOINTS
# ====================================================================
def _resolve_user_email_for_logout(username: str, fallback_email: str = None) -> str:
    """Tìm email thực của tài khoản (LDAP hoặc dashboard_users) để gửi kèm Back-Channel Logout Token."""
    if fallback_email:
        return fallback_email
    if not username or username == 'UNKNOWN':
        return ''
    try:
        u_info = ldap_client.get_user_info(username)
        if u_info and u_info.get('mail'):
            return u_info['mail']
    except Exception:
        pass
    try:
        dash_u = DBManager.get_dashboard_user(username, include_inactive=True)
        if dash_u and dash_u.get('email'):
            return dash_u['email']
    except Exception:
        pass
    return f"{username}@ptit.edu.vn"


def _notify_external_rps_logout(username: str, email: str = None) -> tuple:
    """Gửi OIDC Back-Channel Logout tới ToolNest & Chợ Khá và đánh dấu thu hồi trên sso_client_sessions."""
    if not username or username == 'UNKNOWN':
        return {}, 0
    resolved_email = _resolve_user_email_for_logout(username, fallback_email=email)
    issuer = get_oidc_issuer()
    bcl_results = dispatch_backchannel_logout(
        username=username,
        email=resolved_email,
        issuer=issuer,
    )
    ext_revoked = DBManager.revoke_external_sso_client_sessions(
        username,
        list(bcl_results.keys()) or ['toolnest', 'room_rental'],
    )
    return bcl_results, ext_revoked


def _perform_logout_cleanup(revoke_all: bool = False):
    """Thu hồi phiên trong DB, xóa khỏi RAM + Cookie HttpOnly và gửi OIDC Back-Channel Logout tới RP ngoài."""
    username = session.get('username')
    user_email = session.get('email')
    current_sid = getattr(session, 'sid', None) if session.get('logged_in') else request.cookies.get(Config.SESSION_COOKIE_NAME)
    if revoke_all and username:
        revoked_count = DBManager.terminate_sso_single_logout(username=username, revoke_all=True)
        app.session_interface.evict_user_sessions(username)
    elif current_sid:
        revoked_count = DBManager.terminate_sso_single_logout(session_id=current_sid)
        app.session_interface.evict_session(current_sid)
    elif username:
        revoked_count = DBManager.terminate_sso_single_logout(username=username, revoke_all=True)
        app.session_interface.evict_user_sessions(username)
    else:
        revoked_count = 0

    if username:
        _, ext_revoked = _notify_external_rps_logout(username=username, email=user_email)
        revoked_count += ext_revoked

    _invalidate_current_session()
    return username or 'UNKNOWN', revoked_count

@app.route('/sso/single-logout', methods=['POST'])
def sso_single_logout():
    """
    Kích hoạt Single Logout (SLO):
    Hủy phiên Master tại Cổng SSO và tất cả các phiên làm việc trên các Website liên kết.
    Chỉ chấp nhận POST kèm Anti-CSRF token (chống Logout CSRF / CWE-352).
    """
    revoke_all = (request.form.get('all') == '1') or (request.args.get('all') == '1')
    username, revoked_count = _perform_logout_cleanup(revoke_all=revoke_all)

    DBManager.add_audit_log(
        actor=username,
        action="SSO_LOGOUT_ALL" if revoke_all else "SSO_SINGLE_LOGOUT",
        target="ALL_CONNECTED_APPS",
        new_value=f"Kích hoạt Single Logout ({'tất cả thiết bị' if revoke_all else 'phiên hiện tại'}). Thu hồi thành công {revoked_count} phiên ứng dụng vệ tinh.",
        ip=request.remote_addr
    )

    if revoke_all:
        flash('Bạn đã đăng xuất khỏi TẤT CẢ các thiết bị và thu hồi toàn bộ phiên SSO liên kết!', 'success')
    else:
        flash('Bạn đã thực hiện Đăng xuất tập trung (Single Logout - SLO). Toàn bộ phiên làm việc trên các Website liên kết đã tự động hết hạn an toàn (Chống Session Replay Attack)!', 'success')
    return redirect(url_for('login'))

@app.route('/sso/logout-all', methods=['POST'])
@login_required
def sso_logout_all():
    """Đăng xuất khỏi toàn bộ phiên & thiết bị của tài khoản hiện tại (chỉ POST + CSRF token)."""
    username, revoked_count = _perform_logout_cleanup(revoke_all=True)
    DBManager.add_audit_log(
        actor=username,
        action="SSO_LOGOUT_ALL",
        target="ALL_USER_SESSIONS",
        new_value=f"Thu hồi toàn bộ phiên đăng nhập trên mọi thiết bị. Số phiên ứng dụng bị thu hồi: {revoked_count}.",
        ip=request.remote_addr
    )
    flash(f'Đã đăng xuất khỏi tất cả các thiết bị và thu hồi {revoked_count} phiên ứng dụng liên kết.', 'success')
    return redirect(url_for('login'))

@app.route('/oauth/logout', methods=['GET', 'POST'])
def oauth_logout():
    """
    OpenID Connect RP-Initiated Logout Endpoint (RFC 8414 / OIDC Core).
    - GET: Hiển thị trang xác nhận đăng xuất kèm Anti-CSRF token (chống Logout CSRF qua chuyển hướng GET).
    - POST: Thực thi Single Logout sau khi vượt qua kiểm tra CSRF.
    """
    post_logout_redirect_uri = request.form.get('post_logout_redirect_uri') or request.args.get('post_logout_redirect_uri')
    client_id = request.form.get('client_id') or request.args.get('client_id')
    revoke_all = (request.form.get('all') == '1') or (request.args.get('all') == '1')

    if request.method == 'GET':
        if not session.get('logged_in') or not _is_authenticated_session_active(require_db=True):
            if post_logout_redirect_uri and is_safe_redirect_url(post_logout_redirect_uri):
                return redirect(post_logout_redirect_uri)
            return redirect(url_for('login'))
        return render_template(
            'logout_confirm.html',
            username=session.get('username', ''),
            client_id=client_id or '',
            post_logout_redirect_uri=post_logout_redirect_uri or '',
            revoke_all=revoke_all
        )

    username, revoked_count = _perform_logout_cleanup(revoke_all=revoke_all)
    DBManager.add_audit_log(
        actor=username if username != 'UNKNOWN' else 'CLIENT_APP',
        action="OIDC_RP_LOGOUT",
        target=client_id or 'ALL_APPS',
        new_value=f"SLO triggered via RP-Initiated Logout (all={revoke_all}). Revoked {revoked_count} app sessions.",
        ip=request.remote_addr
    )
    if post_logout_redirect_uri and is_safe_redirect_url(post_logout_redirect_uri):
        return redirect(post_logout_redirect_uri)
    flash('Đăng xuất thành công qua OIDC Single Logout.', 'info')
    return redirect(url_for('login'))

@app.route('/logout', methods=['POST'])
def logout():
    """Đăng xuất khỏi Dashboard và kích hoạt Single Logout (SLO) cho các ứng dụng vệ tinh (chỉ POST + CSRF token)."""
    revoke_all = (request.form.get('all') == '1') or (request.args.get('all') == '1')
    actor, revoked_count = _perform_logout_cleanup(revoke_all=revoke_all)

    DBManager.add_audit_log(
        actor=actor,
        action="DASHBOARD_LOGOUT_ALL" if revoke_all else "DASHBOARD_LOGOUT",
        target="SYSTEM",
        new_value=f"Đăng xuất và kích hoạt SLO (all={revoke_all}). Thu hồi {revoked_count} phiên ứng dụng.",
        ip=request.remote_addr
    )
    flash('Bạn đã đăng xuất an toàn khỏi Cổng SSO và các Website liên kết.', 'info')
    return redirect(url_for('login'))

# ==========================================================
# DASHBOARD VIEWS
# ==========================================================
@app.route('/')
@login_required
def index():
    if session.get('role') == 'user':
        return redirect(url_for('sso_portal'))

    try:
        users = ldap_client.get_all_users()
        total_users = len(users)
        quarantined_count = sum(1 for u in users if u['group'] == 'quarantine')
    except Exception as e:
        users = []
        total_users = 0
        quarantined_count = 0

    stats = DBManager.get_stats()
    stats['total_users'] = total_users
    stats['quarantined_count'] = quarantined_count
    
    recent_logs = DBManager.get_auth_logs(limit=8)
    policies = DBManager.get_policies()

    return render_template('index.html', stats=stats, recent_logs=recent_logs, policies=policies)

@app.route('/users')
@login_required
@staff_required
def users_list():
    policies = DBManager.get_policies()
    policy_vlan_map = {
        p['group_name']: str(p['vlan_id'])
        for p in policies
        if p.get('group_name') and p.get('vlan_id') is not None
    }
    try:
        users = ldap_client.get_all_users(vlan_map=policy_vlan_map)
    except Exception as e:
        users = []
        flash(f'Lỗi kết nối LDAP: {e}', 'danger')
    initial_filter = request.args.get('filter', '').strip()
    search_query = request.args.get('search', '').strip()
    quarantined_count = sum(1 for u in users if u.get('group') == 'quarantine' or u.get('status') == 'quarantined')
    active_count = len(users) - quarantined_count
    return render_template(
        'users.html',
        users=users,
        policies=policies,
        initial_filter=initial_filter,
        search_query=search_query,
        quarantined_count=quarantined_count,
        active_count=active_count
    )

@app.route('/users/create', methods=['POST'])
@login_required
@admin_required
def user_create():
    uid = request.form.get('uid', '').strip().lower()
    cn = request.form.get('cn', '').strip()
    sn = request.form.get('sn', '').strip()
    mail = request.form.get('mail', '').strip()
    password = request.form.get('password', '').strip()
    group_name = request.form.get('group', 'sinhvien').strip()

    if not uid or not cn or not password:
        flash('Vui lòng nhập đầy đủ Username, Họ tên và Mật khẩu.', 'warning')
        return redirect(url_for('users_list'))

    # Kiểm tra định dạng UID (chống LDAP DN Injection & XSS)
    if not validate_uid(uid):
        flash('Tên đăng nhập (UID) không hợp lệ. Chỉ chấp nhận chữ cái thường, số và dấu gạch dưới (3 - 30 ký tự).', 'warning')
        return redirect(url_for('users_list'))

    # Kiểm tra nhóm phân quyền hợp lệ
    if group_name not in ALL_USER_GROUPS:
        flash('Nhóm phân quyền không hợp lệ.', 'danger')
        return redirect(url_for('users_list'))

    if mail and ('@' not in mail or '.' not in mail):
        flash('Địa chỉ email không đúng định dạng.', 'warning')
        return redirect(url_for('users_list'))

    # Kiểm tra Họ và tên / Họ (SN) chống Stored XSS (độ dài, ký tự điều khiển, thẻ HTML < >)
    is_valid_cn, cleaned_cn, cn_err = validate_person_name(cn, 'Họ và tên')
    if not is_valid_cn:
        flash(cn_err, 'warning')
        return redirect(url_for('users_list'))
    cn = cleaned_cn

    is_valid_sn, cleaned_sn, sn_err = validate_person_name(sn, 'Họ (SN)', required=False, min_len=1)
    if not is_valid_sn:
        flash(sn_err, 'warning')
        return redirect(url_for('users_list'))
    sn = cleaned_sn

    # Kiểm tra chính sách mật khẩu mạnh (Tối thiểu 12 ký tự, hoa, thường, số, ký tự đặc biệt)
    is_valid_pw, pw_err = validate_password_policy(password)
    if not is_valid_pw:
        flash(f'Không thể tạo tài khoản "{uid}": {pw_err}', 'warning')
        return redirect(url_for('users_list'))

    try:
        ldap_client.create_user(uid, cn, sn, mail, password, group_name)
        DBManager.add_audit_log(
            actor=session.get('username'),
            action="CREATE_USER",
            target=uid,
            new_value=f"Group: {group_name}, Name: {cn}",
            ip=request.remote_addr
        )
        flash(f'Đã thêm thành công người dùng {uid} vào nhóm {group_name}.', 'success')
    except Exception as e:
        flash(f'Lỗi khi thêm người dùng: {e}', 'danger')

    return redirect(url_for('users_list'))

@app.route('/users/delete/<uid>', methods=['POST'])
@login_required
@admin_required
def user_delete(uid):
    if not validate_uid(uid):
        flash('Tên đăng nhập (UID) không hợp lệ.', 'danger')
        return redirect(url_for('users_list'))
    try:
        user_email = _resolve_user_email_for_logout(uid)
        ldap_client.delete_user(uid)
        revoked_count = DBManager.terminate_sso_single_logout(username=uid, revoke_all=True)
        app.session_interface.evict_user_sessions(uid)
        _notify_external_rps_logout(username=uid, email=user_email)
        DBManager.add_audit_log(
            actor=session.get('username'),
            action="DELETE_USER",
            target=uid,
            new_value=f"Đã xóa tài khoản khỏi LDAP và thu hồi {revoked_count} phiên SSO.",
            ip=request.remote_addr
        )
        flash(f'Đã xóa tài khoản {uid} khỏi LDAP và thu hồi {revoked_count} phiên đăng nhập liên quan.', 'success')
    except Exception as e:
        flash(f'Lỗi khi xóa người dùng: {e}', 'danger')
    return redirect(url_for('users_list'))

@app.route('/users/quarantine/<uid>', methods=['POST'])
@login_required
@admin_required
def user_quarantine(uid):
    if not validate_uid(uid):
        flash('Tên đăng nhập (UID) không hợp lệ.', 'danger')
        return redirect(url_for('users_list'))
    try:
        old_group = ldap_client.get_user_group(uid)
        ldap_client.quarantine_user(uid)
        
        # 1. Thu hồi tức thì toàn bộ phiên SSO Master và các phiên Client của user (Instant SLO + Back-Channel Logout)
        revoked_count = DBManager.terminate_sso_single_logout(username=uid, revoke_all=True)
        app.session_interface.evict_user_sessions(uid)
        _notify_external_rps_logout(username=uid)

        # Ghi nhận sự kiện cách ly vào bảng quarantine_events (Append-only)
        DBManager.record_quarantine_event(
            username=uid,
            event_type='QUARANTINE',
            reason=f'Cách ly thủ công bởi quản trị viên. Thu hồi {revoked_count} phiên SSO.',
            failed_count=0,
            source=session.get('username') or 'admin',
            previous_group=old_group
        )

        DBManager.add_audit_log(
            actor=session.get('username'),
            action="MANUAL_QUARANTINE",
            target=uid,
            old_val=f"Group: {old_group}",
            new_val=f"Group: quarantine (VLAN 99) | Revoked SSO: {revoked_count}",
            ip=request.remote_addr
        )
        flash(f'Đã đưa người dùng {uid} vào diện cách ly (VLAN 99) và thu hồi toàn bộ {revoked_count} phiên SSO.', 'warning')
    except Exception as e:
        flash(f'Lỗi khi cách ly người dùng: {e}', 'danger')
    return redirect(url_for('users_list'))

@app.route('/users/unlock/<uid>', methods=['POST'])
@login_required
@admin_required
def user_unlock(uid):
    target_group = request.form.get('target_group', 'sinhvien').strip()
    if not validate_uid(uid):
        flash('Tên đăng nhập (UID) không hợp lệ.', 'danger')
        return redirect(url_for('users_list'))
    if target_group not in UNLOCK_TARGET_GROUPS:
        flash('Nhóm quyền khôi phục không hợp lệ.', 'danger')
        return redirect(url_for('users_list'))
    try:
        ldap_client.unquarantine_user(uid, target_group)
        # 1. Xóa alert của tài khoản này khỏi recent_alerts
        detector_instance.recent_alerts = [a for a in detector_instance.recent_alerts if a.get('username') != uid]
        
        # 2. Dọn dẹp dự phòng nếu trước đó còn bản ghi khóa IP gắn với tài khoản này
        unblocked_ips = DBManager.unblock_user_ip(username=uid)
        unblocked_suffix = f" | Unblocked IPs: {', '.join(unblocked_ips)}" if unblocked_ips else ""

        # 3. Ghi nhận sự kiện giải phóng vào bảng quarantine_events (Append-only)
        DBManager.record_quarantine_event(
            username=uid,
            event_type='RELEASE',
            reason=f'Mở khóa bởi quản trị viên và khôi phục về nhóm {target_group}.' + (f' Giải phóng IP: {", ".join(unblocked_ips)}.' if unblocked_ips else ''),
            failed_count=0,
            source=session.get('username') or 'admin',
            previous_group='quarantine'
        )

        # 4. Ghi log kiểm toán (Hash-Chain chống chối bỏ)
        DBManager.add_audit_log(
            actor=session.get('username'),
            action="UNLOCK_USER",
            target=uid,
            old_val="Group: quarantine",
            new_val=f"Group: {target_group}{unblocked_suffix}",
            ip=request.remote_addr
        )
        if unblocked_ips:
            flash(f'Đã mở khóa tài khoản {uid}, khôi phục về nhóm {target_group} và giải phóng IP: {", ".join(unblocked_ips)}.', 'success')
        else:
            flash(f'Đã mở khóa tài khoản {uid} và khôi phục về nhóm {target_group}.', 'success')
    except Exception as e:
        flash(f'Lỗi khi mở khóa: {e}', 'danger')
    return redirect(url_for('users_list'))

@app.route('/api/live-status')
@login_required
@staff_required
def api_live_status():
    """API giám sát các cuộc tấn công Brute-force và cập nhật trạng thái hệ thống theo thời gian thực."""
    try:
        attacks = detector_instance.get_live_attacks()
        alerts = detector_instance.recent_alerts
        
        # Đếm số lượng Access-Reject hôm nay
        today_rejects = 0
        conn = get_db_connection()
        try:
            with conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) as count FROM radpostauth WHERE (reply = 'Access-Reject' OR reply = 'Access-Reject-Resolved') AND DATE(authdate) = CURDATE()")
                row = cursor.fetchone()
                if row:
                    today_rejects = row['count']
        except Exception:
            pass
        finally:
            conn.close()

        # Lấy danh sách người dùng và nhóm hiện tại từ LDAP
        users = ldap_client.get_all_users()
        quarantined_count = sum(1 for u in users if u.get('group') == 'quarantine' or u.get('status') == 'quarantined')
        active_count = len(users) - quarantined_count

        return jsonify({
            'status': 'success',
            'attacks': attacks,
            'alerts': alerts,
            'today_rejects': today_rejects,
            'quarantined_count': quarantined_count,
            'active_count': active_count,
            'total_users': len(users),
            'users': [{'uid': u['uid'], 'group': u['group'], 'vlan': u['vlan'], 'status': u['status']} for u in users]
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/policies')
@login_required
@staff_required
def policies_list():
    policies = DBManager.get_policies()
    return render_template('policies.html', policies=policies)

@app.route('/policies/update', methods=['POST'])
@login_required
@admin_required
def policy_update():
    group_name = request.form.get('group_name')
    vlan_id = int(request.form.get('vlan_id'))
    vlan_name = request.form.get('vlan_name')
    session_timeout = int(request.form.get('session_timeout', 14400))
    idle_timeout = int(request.form.get('idle_timeout', 600))

    try:
        DBManager.update_policy(group_name, vlan_id, vlan_name, session_timeout, idle_timeout)
        DBManager.add_audit_log(
            actor=session.get('username'),
            action="UPDATE_POLICY",
            target=group_name,
            new_value=f"VLAN {vlan_id} ({vlan_name}), Timeout: {session_timeout}s",
            ip=request.remote_addr
        )
        flash(f'Đã cập nhật chính sách cho nhóm {group_name} thành VLAN {vlan_id}. Có hiệu lực ngay lập tức!', 'success')
    except Exception as e:
        flash(f'Lỗi khi cập nhật chính sách: {e}', 'danger')

    return redirect(url_for('policies_list'))

@app.route('/logs')
@login_required
@staff_required
def logs_view():
    search_user = request.args.get('user', '').strip()
    logs = DBManager.get_auth_logs(limit=150, username=search_user if search_user else None)
    return render_template('logs.html', logs=logs, search_user=search_user)

@app.route('/sessions')
@login_required
@staff_required
def sessions_view():
    sessions = DBManager.get_active_sessions()
    return render_template('sessions.html', sessions=sessions)

@app.route('/audit')
@login_required
@staff_required
def audit_view():
    audit_logs = DBManager.get_audit_logs(limit=150)
    audit_integrity = DBManager.verify_audit_chain()
    if isinstance(audit_integrity, dict) and audit_integrity.get('message'):
        audit_integrity = dict(audit_integrity)
        audit_integrity['message'] = translate_ui_text(audit_integrity['message'], get_ui_lang())
    return render_template('audit.html', audit_logs=audit_logs, audit_integrity=audit_integrity)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
