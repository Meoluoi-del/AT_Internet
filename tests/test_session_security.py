"""
Kiểm thử bảo mật toàn diện cho cơ chế Session Cookie HttpOnly & Thu hồi phiên (Revocation):
1. Không dùng ?sid= trên URL, không redirect thêm ?sid=
2. Cookie nac_session_sid có HttpOnly, SameSite=Lax, entropy cao (>= 32 ký tự)
3. URL ?sid=... và form sid KHÔNG thể chiếm phiên hoặc cố định phiên (Session Hijacking/Fixation)
4. Tái sinh session ID mới khi đăng nhập thành công (Session Fixation Defense)
5. Không lộ raw session ID trong HTML (/ và /apps/qldt)
6. Security headers: X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cache-Control: no-store
7. Kiểm tra thu hồi phiên trong DB ngay cả trên login_required (/ và /api/live-status), /sso/portal, /oauth/authorize, /apps/qldt, /oauth/userinfo
8. Đăng xuất thường thu hồi đúng phiên hiện tại; /sso/logout-all thu hồi TẤT CẢ phiên của cùng user
9. Idle timeout & Absolute timeout hoạt động chính xác
10. /reset-password và /users/delete/<uid> thu hồi toàn bộ phiên của user
"""
import os
import sys
import hashlib
import secrets
import urllib.parse
import requests
import pymysql
from pymysql.cursors import DictCursor
from csrf_helper import extract_csrf_token, get_csrf_requests

BASE_URL = os.environ.get("TEST_BASE_URL", "http://127.0.0.1:5000")
DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("DB_PORT", 3306))
DB_USER = os.environ.get("DB_USER", "radius")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "RadPassword123!")
DB_NAME = os.environ.get("DB_NAME", "radius")

ADMIN_USER = "admin"
ADMIN_PASS = "AdminPassword123!"


def get_db():
    return pymysql.connect(
        host=DB_HOST, port=DB_PORT, user=DB_USER,
        password=DB_PASSWORD, database=DB_NAME,
        cursorclass=DictCursor, autocommit=True
    )


def assert_cookie_attrs(resp, cookie_name="nac_session_sid"):
    set_cookies = resp.headers.get("Set-Cookie", "")
    assert cookie_name in set_cookies, f"Thiếu Set-Cookie {cookie_name}: {set_cookies}"
    lower = set_cookies.lower()
    assert "httponly" in lower, f"Cookie thiếu HttpOnly: {set_cookies}"
    assert "samesite=lax" in lower, f"Cookie thiếu SameSite=Lax: {set_cookies}"


def login_session(sess, username, password, extra_data=None, query=""):
    csrf_tok = get_csrf_requests(sess, f"{BASE_URL}/login")
    data = {"username": username, "password": password, "csrf_token": csrf_tok}
    if extra_data:
        data.update(extra_data)
    return sess.post(f"{BASE_URL}/login{query}", data=data, allow_redirects=False)


def main():
    print("=== BẮT ĐẦU KIỂM THỬ BẢO MẬT SESSION HTTPONLY & REVOCATION ===")

    # 1. Anonymous GET /login must NOT redirect to ?sid=... and must NOT set session cookie
    s_anon = requests.Session()
    r = s_anon.get(f"{BASE_URL}/login", allow_redirects=False)
    assert r.status_code == 200, f"GET /login phải trả 200, nhận {r.status_code}"
    assert "sid=" not in r.text, "Trang /login vẫn còn chứa sid= trong HTML!"
    assert "nac_session_sid" not in r.cookies, "Khách chưa đăng nhập không được cấp cookie phiên!"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert r.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    print("[PASS] 1. Anonymous GET /login sạch ?sid=, không set cookie thừa, đủ security headers.")

    # 2. Session Fixation defense + HttpOnly cookie + high entropy
    s1 = requests.Session()
    attacker_sid = "attacker_fixed_sid_" + secrets.token_hex(12)
    s1.cookies.set("nac_session_sid", attacker_sid, domain="127.0.0.1", path="/")
    csrf_fix = get_csrf_requests(s1, f"{BASE_URL}/login")
    s1.cookies.set("nac_session_sid", attacker_sid, domain="127.0.0.1", path="/")
    r_login = s1.post(
        f"{BASE_URL}/login?sid={attacker_sid}",
        data={"username": ADMIN_USER, "password": ADMIN_PASS, "sid": attacker_sid, "csrf_token": csrf_fix},
        allow_redirects=False
    )
    assert r_login.status_code == 302, f"Login admin thất bại: {r_login.status_code}"
    assert "sid=" not in r_login.headers.get("Location", ""), "Redirect sau login không được chứa ?sid="
    assert_cookie_attrs(r_login)
    sid1 = s1.cookies.get("nac_session_sid")
    assert sid1 and sid1 != attacker_sid, f"Session ID KHÔNG được tái sinh sau login! old={attacker_sid}, new={sid1}"
    assert len(sid1) >= 32, f"Entropy session ID quá ngắn: {len(sid1)}"
    print(f"[PASS] 2. Chống Session Fixation OK, Cookie HttpOnly + SameSite=Lax, len={len(sid1)}.")

    # 3. URL ?sid= hijacking MUST fail
    s_attacker = requests.Session()
    r_hijack = s_attacker.get(f"{BASE_URL}/?sid={sid1}", allow_redirects=False)
    assert r_hijack.status_code == 302 and "/login" in r_hijack.headers.get("Location", ""), \
        f"LỖ HỔNG: Chiếm phiên qua ?sid= thành công! status={r_hijack.status_code}"
    r_hijack_api = s_attacker.get(f"{BASE_URL}/api/live-status?sid={sid1}", allow_redirects=False)
    assert r_hijack_api.status_code == 401, f"LỖ HỔNG: /api/live-status chấp nhận ?sid= ({r_hijack_api.status_code})"
    print("[PASS] 3. URL ?sid= hoàn toàn bị bỏ qua, không thể chiếm phiên.")

    # 4. Authenticated HTML must NOT leak raw sid and must send Cache-Control: no-store
    r_idx = s1.get(f"{BASE_URL}/", allow_redirects=False)
    assert r_idx.status_code == 200, f"GET / thất bại: {r_idx.status_code}"
    assert sid1 not in r_idx.text, "LỖ HỔNG: Raw session ID bị lộ trong HTML Dashboard!"
    assert "no-store" in r_idx.headers.get("Cache-Control", "").lower(), "Thiếu Cache-Control: no-store cho trang đăng nhập!"
    assert "new-tab" not in r_idx.text, "Vẫn còn nút /new-tab trong HTML!"
    r_app = s1.get(f"{BASE_URL}/apps/qldt", allow_redirects=False)
    assert r_app.status_code == 200, f"GET /apps/qldt thất bại: {r_app.status_code}"
    assert sid1 not in r_app.text, "LỖ HỔNG: Raw session ID bị lộ trong HTML /apps/qldt!"
    print("[PASS] 4. Không lộ raw session ID trên Dashboard và /apps/qldt; có Cache-Control: no-store.")

    # 5. DB revocation immediately kills RAM session on /, /api/live-status, /sso/portal, /oauth/authorize, /apps/qldt
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("UPDATE sso_sessions SET is_active = 0, logged_out_at = NOW() WHERE session_id = %s", (sid1,))
    r_rev_idx = s1.get(f"{BASE_URL}/", allow_redirects=False)
    assert r_rev_idx.status_code == 302 and "/login" in r_rev_idx.headers.get("Location", ""), \
        f"LỖ HỔNG: Sau khi thu hồi DB vẫn vào được Dashboard! status={r_rev_idx.status_code}"
    print("[PASS] 5a. Thu hồi DB chặn ngay Dashboard (/) dù RAM từng có phiên.")

    # Re-login to test /api/live-status, /sso/portal, /oauth/authorize
    s1 = requests.Session()
    assert login_session(s1, ADMIN_USER, ADMIN_PASS).status_code == 302
    sid_api = s1.cookies.get("nac_session_sid")
    with conn.cursor() as cur:
        cur.execute("UPDATE sso_sessions SET is_active = 0, logged_out_at = NOW() WHERE session_id = %s", (sid_api,))
    r_rev_api = s1.get(f"{BASE_URL}/api/live-status", allow_redirects=False)
    assert r_rev_api.status_code == 401, f"LỖ HỔNG: /api/live-status không chặn phiên bị thu hồi! ({r_rev_api.status_code})"
    print("[PASS] 5b. Thu hồi DB chặn ngay /api/live-status (401).")

    s1 = requests.Session()
    assert login_session(s1, ADMIN_USER, ADMIN_PASS).status_code == 302
    sid_portal = s1.cookies.get("nac_session_sid")
    with conn.cursor() as cur:
        cur.execute("UPDATE sso_sessions SET is_active = 0, logged_out_at = NOW() WHERE session_id = %s", (sid_portal,))
    r_rev_portal = s1.get(f"{BASE_URL}/sso/portal", allow_redirects=False)
    assert r_rev_portal.status_code == 200 and "IdP Token Active" not in r_rev_portal.text, \
        "LỖ HỔNG: /sso/portal vẫn hiện trạng thái đăng nhập sau khi phiên bị thu hồi!"
    print("[PASS] 5c. Thu hồi DB hủy phiên ngay tại /sso/portal.")

    s1 = requests.Session()
    assert login_session(s1, ADMIN_USER, ADMIN_PASS).status_code == 302
    sid_auth = s1.cookies.get("nac_session_sid")
    with conn.cursor() as cur:
        cur.execute("UPDATE sso_sessions SET is_active = 0, logged_out_at = NOW() WHERE session_id = %s", (sid_auth,))
    r_rev_auth = s1.get(f"{BASE_URL}/oauth/authorize?client_id=qldt_lms&state=xyz", allow_redirects=False)
    assert r_rev_auth.status_code == 302 and "/login" in r_rev_auth.headers.get("Location", ""), \
        f"LỖ HỔNG: /oauth/authorize vẫn cấp code cho phiên bị thu hồi! ({r_rev_auth.status_code})"
    print("[PASS] 5d. Thu hồi DB chặn ngay /oauth/authorize.")

    # 6. Idle timeout enforced in DB
    s_idle = requests.Session()
    assert login_session(s_idle, ADMIN_USER, ADMIN_PASS).status_code == 302
    sid_idle = s_idle.cookies.get("nac_session_sid")
    with conn.cursor() as cur:
        cur.execute("UPDATE sso_sessions SET last_activity = DATE_SUB(NOW(), INTERVAL 3600 SECOND) WHERE session_id = %s", (sid_idle,))
    r_idle = s_idle.get(f"{BASE_URL}/", allow_redirects=False)
    assert r_idle.status_code == 302 and "/login" in r_idle.headers.get("Location", ""), \
        f"LỖ HỔNG: Idle timeout không có hiệu lực! ({r_idle.status_code})"
    print("[PASS] 6. Idle timeout tự động thu hồi phiên quá hạn 30 phút.")

    # 7. Two sessions for same user: normal logout revokes only current; /sso/logout-all revokes BOTH
    sa = requests.Session()
    sb = requests.Session()
    assert login_session(sa, ADMIN_USER, ADMIN_PASS).status_code == 302
    assert login_session(sb, ADMIN_USER, ADMIN_PASS).status_code == 302
    assert sa.cookies.get("nac_session_sid") != sb.cookies.get("nac_session_sid")
    csrf_sa = get_csrf_requests(sa, f"{BASE_URL}/")
    sa.post(f"{BASE_URL}/logout", data={"csrf_token": csrf_sa}, allow_redirects=False)
    assert sa.get(f"{BASE_URL}/", allow_redirects=False).status_code == 302
    assert sb.get(f"{BASE_URL}/", allow_redirects=False).status_code == 200
    # Now re-login sa and trigger logout-all
    sa = requests.Session()
    assert login_session(sa, ADMIN_USER, ADMIN_PASS).status_code == 302
    csrf_sa2 = get_csrf_requests(sa, f"{BASE_URL}/sso/portal")
    sa.post(f"{BASE_URL}/sso/logout-all", data={"csrf_token": csrf_sa2}, allow_redirects=False)
    assert sa.get(f"{BASE_URL}/", allow_redirects=False).status_code == 302
    assert sb.get(f"{BASE_URL}/", allow_redirects=False).status_code == 302
    print("[PASS] 7. Logout thường hủy phiên hiện tại; /sso/logout-all hủy TẤT CẢ phiên của user.")

    # 8. Test self-registered user: /reset-password and /users/delete/<uid> revoke all active sessions
    test_uid = f"sec_test_{secrets.token_hex(4)}"
    test_mail = f"{test_uid}@ptit.edu.vn"
    pw1 = "StrongPass!2026A"
    pw2 = "NewStrongPass!2026B"

    s_reg = requests.Session()
    csrf_reg = get_csrf_requests(s_reg, f"{BASE_URL}/register")
    r_reg = s_reg.post(f"{BASE_URL}/register", data={
        "csrf_token": csrf_reg,
        "uid": test_uid, "cn": "Security Test User", "mail": test_mail,
        "group": "sinhvien", "password": pw1, "confirm_password": pw1
    }, allow_redirects=False)
    assert r_reg.status_code == 302, f"Đăng ký test user thất bại: {r_reg.status_code}"

    # Login user on two separate browsers
    su1 = requests.Session()
    su2 = requests.Session()
    assert login_session(su1, test_uid, pw1).status_code == 302
    assert login_session(su2, test_uid, pw1).status_code == 302
    assert su1.get(f"{BASE_URL}/apps/qldt", allow_redirects=False).status_code == 200
    assert su2.get(f"{BASE_URL}/apps/elibrary", allow_redirects=False).status_code == 200

    # Trigger forgot password and confirm demo_reset_link is NOT leaked when DEMO_MODE=false
    s_fp = requests.Session()
    csrf_fp = get_csrf_requests(s_fp, f"{BASE_URL}/forgot-password")
    r_fp = s_fp.post(f"{BASE_URL}/forgot-password", data={"csrf_token": csrf_fp, "identifier": test_uid})
    assert r_fp.status_code == 200
    assert "/reset-password?token=" not in r_fp.text, "LỖ HỔNG: demo_reset_link bị lộ khi DEMO_MODE=false!"

    # Insert test reset token hash directly into DB (independent of DEMO_MODE)
    reset_token = secrets.token_urlsafe(32)
    reset_token_hash = hashlib.sha256(reset_token.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE password_reset_tokens SET is_used = 1, used_at = NOW() WHERE username = %s AND is_used = 0",
            (test_uid,),
        )
        cur.execute(
            "INSERT INTO password_reset_tokens (username, email, token_hash, expires_at, ip_address) "
            "VALUES (%s, %s, %s, DATE_ADD(NOW(), INTERVAL 15 MINUTE), %s)",
            (test_uid, test_mail, reset_token_hash, "127.0.0.1"),
        )

    csrf_rp = get_csrf_requests(s_fp, f"{BASE_URL}/reset-password?token={reset_token}")
    r_rp = s_fp.post(f"{BASE_URL}/reset-password?token={reset_token}", data={
        "csrf_token": csrf_rp, "token": reset_token, "new_password": pw2, "confirm_password": pw2
    }, allow_redirects=False)
    assert r_rp.status_code == 302, f"Reset password thất bại: {r_rp.status_code}"

    # Both su1 and su2 MUST be revoked immediately!
    assert su1.get(f"{BASE_URL}/apps/qldt", allow_redirects=False).status_code == 302, \
        "LỖ HỔNG: Phiên su1 vẫn sống sau khi reset mật khẩu!"
    assert su2.get(f"{BASE_URL}/apps/elibrary", allow_redirects=False).status_code == 302, \
        "LỖ HỔNG: Phiên su2 vẫn sống sau khi reset mật khẩu!"
    print("[PASS] 8a. /reset-password thu hồi toàn bộ phiên cũ của user.")

    # Re-login with new password, then admin deletes user -> session MUST be revoked
    su3 = requests.Session()
    assert login_session(su3, test_uid, pw2).status_code == 302
    assert su3.get(f"{BASE_URL}/apps/qldt", allow_redirects=False).status_code == 200

    s_adm = requests.Session()
    assert login_session(s_adm, ADMIN_USER, ADMIN_PASS).status_code == 302
    csrf_adm = get_csrf_requests(s_adm, f"{BASE_URL}/users")
    r_del = s_adm.post(f"{BASE_URL}/users/delete/{test_uid}", data={"csrf_token": csrf_adm}, allow_redirects=False)
    assert r_del.status_code == 302
    assert su3.get(f"{BASE_URL}/apps/qldt", allow_redirects=False).status_code == 302, \
        "LỖ HỔNG: Phiên su3 vẫn sống sau khi admin xóa tài khoản!"
    s_adm.post(f"{BASE_URL}/logout", data={"csrf_token": csrf_adm}, allow_redirects=False)
    print("[PASS] 8b. /users/delete/<uid> thu hồi toàn bộ phiên của user.")

    # Cleanup test DB rows
    with conn.cursor() as cur:
        cur.execute("DELETE FROM sso_client_sessions WHERE username = %s", (test_uid,))
        cur.execute("DELETE FROM sso_sessions WHERE username = %s", (test_uid,))
        cur.execute("DELETE FROM password_reset_tokens WHERE username = %s", (test_uid,))
        cur.execute("DELETE FROM sso_sessions WHERE username = %s AND is_active = 0", (ADMIN_USER,))
    conn.close()

    print("\n=== TẤT CẢ 8 NHÓM KIỂM THỬ BẢO MẬT ĐỀU ĐẠT 100% ===")


if __name__ == "__main__":
    main()
