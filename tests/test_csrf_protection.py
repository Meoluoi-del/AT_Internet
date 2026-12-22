"""
Kiểm thử toàn diện cơ chế phòng chống tấn công CSRF (CWE-352):
1. Pre-login CSRF (HMAC-SHA256 Signed Double-Submit Cookie) trên /login, /register, /forgot-password
2. Xoay vòng (Rotate) CSRF token sau khi đăng nhập (không tái sử dụng token pre-login)
3. Synchronizer Token Pattern gắn server-side session cho mọi thao tác quản trị & bảo mật
   (/users/create, /users/delete, /users/quarantine, /users/unlock, /policies/update, /mfa/setup)
4. Cách ly token giữa 2 phiên khác nhau (Cross-Session CSRF token bị chặn)
5. Hỗ trợ header X-CSRF-Token cho AJAX/fetch
6. Phòng thủ nhiều lớp: chặn Origin lạ, Origin: null, Referer lạ, Sec-Fetch-Site: cross-site
7. Chống Logout CSRF: chặn GET /logout, GET /sso/single-logout, GET /sso/logout-all (405);
   GET /oauth/logout chỉ hiển thị trang xác nhận không tự đăng xuất; POST thiếu token bị chặn (403)
8. Ngoại lệ OAuth 2.0 server-to-server (/oauth/token) không bị chặn nhầm bởi CSRF
9. Audit Log ghi nhận CSRF_VALIDATION_FAILED và giữ nguyên tính toàn vẹn chuỗi Hash-Chain
"""
import os
import sys
import secrets
import requests
import pymysql
from pymysql.cursors import DictCursor

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "dashboard")))
from csrf_helper import extract_csrf_token, get_csrf_requests

BASE_URL = os.environ.get("TEST_BASE_URL", "http://127.0.0.1:5000")
DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("DB_PORT", 3306))
DB_USER = os.environ.get("DB_USER", "radius")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "RadPassword123!")
DB_NAME = os.environ.get("DB_NAME", "radius")

ADMIN_USER = "admin"
ADMIN_PASS = "AdminPassword123!"


def login_with_csrf(sess, username, password):
    r_get = sess.get(f"{BASE_URL}/login", allow_redirects=False)
    assert r_get.status_code == 200
    pre_token = extract_csrf_token(r_get.text)
    assert pre_token, "Trang /login thiếu csrf_token!"
    r_post = sess.post(
        f"{BASE_URL}/login",
        data={"csrf_token": pre_token, "username": username, "password": password},
        allow_redirects=False,
    )
    assert r_post.status_code == 302, f"Đăng nhập hợp lệ thất bại: HTTP {r_post.status_code}"
    return pre_token, r_post


def main():
    print("=" * 74)
    print(" KIỂM THỬ TOÀN DIỆN PHÒNG CHỐNG TẤN CÔNG CSRF (CWE-352)")
    print("=" * 74)

    # ------------------------------------------------------------------
    # 1. PRE-LOGIN CSRF PROTECTION
    # ------------------------------------------------------------------
    s_anon = requests.Session()
    r_get_login = s_anon.get(f"{BASE_URL}/login", allow_redirects=False)
    assert r_get_login.status_code == 200
    assert "nac_session_sid" not in r_get_login.cookies, "Khách ẩn danh không được cấp nac_session_sid!"
    assert "nac_csrf_token" in r_get_login.cookies, "Thiếu cookie nac_csrf_token cho form pre-login!"
    set_cookie_hdr = r_get_login.headers.get("Set-Cookie", "").lower()
    assert "httponly" in set_cookie_hdr and "samesite=lax" in set_cookie_hdr

    # 1a. POST /login thiếu csrf_token -> 403
    r_no_tok = s_anon.post(
        f"{BASE_URL}/login",
        data={"username": ADMIN_USER, "password": ADMIN_PASS},
        allow_redirects=False,
    )
    assert r_no_tok.status_code == 403, f"POST /login thiếu token phải trả 403, nhận {r_no_tok.status_code}"

    # 1b. POST /login với token giả -> 403
    r_bad_tok = s_anon.post(
        f"{BASE_URL}/login",
        data={"csrf_token": "forged_csrf_token_1234567890", "username": ADMIN_USER, "password": ADMIN_PASS},
        allow_redirects=False,
    )
    assert r_bad_tok.status_code == 403, f"POST /login sai token phải trả 403, nhận {r_bad_tok.status_code}"

    # 1c. POST /login với cookie tự chế + token trùng cookie (không có chữ ký HMAC SECRET_KEY) -> 403
    s_forged = requests.Session()
    fake_nonce = secrets.token_urlsafe(32)
    s_forged.cookies.set("nac_csrf_token", fake_nonce, domain="127.0.0.1", path="/")
    r_forged_cookie = s_forged.post(
        f"{BASE_URL}/login",
        data={"csrf_token": fake_nonce, "username": ADMIN_USER, "password": ADMIN_PASS},
        allow_redirects=False,
    )
    assert r_forged_cookie.status_code == 403, f"Cookie CSRF tự chế phải bị chặn 403, nhận {r_forged_cookie.status_code}"

    # 1d. POST /register và /forgot-password thiếu token -> 403
    assert s_anon.post(f"{BASE_URL}/register", data={"uid": "csrf_test_u"}, allow_redirects=False).status_code == 403
    assert s_anon.post(f"{BASE_URL}/forgot-password", data={"identifier": "sv_an"}, allow_redirects=False).status_code == 403
    print("[PASS] 1. Chặn hoàn toàn Pre-login CSRF (/login, /register, /forgot-password) & chống giả mạo cookie CSRF.")

    # ------------------------------------------------------------------
    # 2. LOGIN THÀNH CÔNG & XOAY VÒNG (ROTATE) CSRF TOKEN
    # ------------------------------------------------------------------
    s_adm = requests.Session()
    pre_login_token, _ = login_with_csrf(s_adm, ADMIN_USER, ADMIN_PASS)
    auth_csrf = get_csrf_requests(s_adm, f"{BASE_URL}/users")
    assert auth_csrf != pre_login_token, "CSRF token PHẢI được xoay vòng sau khi đăng nhập!"
    assert "nac_csrf_token" not in s_adm.cookies, "Cookie pre-login nac_csrf_token nên được xóa sau khi đăng nhập!"

    # Gửi lại pre-login token sau khi đã đăng nhập -> 403
    r_old_tok = s_adm.post(
        f"{BASE_URL}/policies/update",
        data={
            "csrf_token": pre_login_token,
            "group_name": "sinhvien",
            "vlan_id": "20",
            "vlan_name": "Student",
        },
        allow_redirects=False,
    )
    assert r_old_tok.status_code == 403, f"Pre-login token cũ phải bị từ chối sau login, nhận {r_old_tok.status_code}"
    print("[PASS] 2. CSRF token tự động xoay vòng sau đăng nhập; token pre-login cũ không thể tái sử dụng.")

    # ------------------------------------------------------------------
    # 3. CHẶN CSRF TRÊN CÁC ENDPOINT QUẢN TRỊ & BẢO MẬT QUAN TRỌNG
    # ------------------------------------------------------------------
    admin_attack_cases = [
        ("POST /users/create", f"{BASE_URL}/users/create", {"uid": "hacker_csrf", "cn": "Hacker", "password": "StrongPass!2026"}),
        ("POST /users/delete/sv_an", f"{BASE_URL}/users/delete/sv_an", {}),
        ("POST /users/quarantine/sv_an", f"{BASE_URL}/users/quarantine/sv_an", {}),
        ("POST /users/unlock/sv_an", f"{BASE_URL}/users/unlock/sv_an", {"target_group": "sinhvien"}),
        ("POST /policies/update", f"{BASE_URL}/policies/update", {"group_name": "sinhvien", "vlan_id": "99", "vlan_name": "Hacked"}),
        ("POST /mfa/setup (disable)", f"{BASE_URL}/mfa/setup", {"action": "disable"}),
    ]
    for label, url, payload in admin_attack_cases:
        r_missing = s_adm.post(url, data=payload, allow_redirects=False)
        assert r_missing.status_code == 403, f"{label} thiếu token phải trả 403, nhận {r_missing.status_code}"
        bad_payload = dict(payload, csrf_token="invalid_" + secrets.token_hex(16))
        r_wrong = s_adm.post(url, data=bad_payload, allow_redirects=False)
        assert r_wrong.status_code == 403, f"{label} sai token phải trả 403, nhận {r_wrong.status_code}"
    print("[PASS] 3. Chặn 100% CSRF trên toàn bộ endpoint quản trị (/users/*, /policies/update) và tắt MFA (/mfa/setup).")

    # ------------------------------------------------------------------
    # 4. CÁCH LY CSRF TOKEN GIỮA 2 PHIÊN KHÁC NHAU (CROSS-SESSION TOKEN)
    # ------------------------------------------------------------------
    s_adm2 = requests.Session()
    login_with_csrf(s_adm2, ADMIN_USER, ADMIN_PASS)
    other_session_csrf = get_csrf_requests(s_adm2, f"{BASE_URL}/users")
    assert other_session_csrf != auth_csrf, "Hai phiên khác nhau phải có CSRF token khác nhau!"

    r_cross_sess = s_adm.post(
        f"{BASE_URL}/users/quarantine/sv_an",
        data={"csrf_token": other_session_csrf},
        allow_redirects=False,
    )
    assert r_cross_sess.status_code == 403, f"Token của phiên khác phải bị từ chối 403, nhận {r_cross_sess.status_code}"
    print("[PASS] 4. Token CSRF gắn chặt theo phiên máy chủ; token của phiên khác bị từ chối (403).")

    # ------------------------------------------------------------------
    # 5. PHÒNG THỦ NHIỀU LỚP: ORIGIN / REFERER / SEC-FETCH-SITE
    # ------------------------------------------------------------------
    origin_attack_headers = [
        ("Origin lạ", {"Origin": "https://evil-attacker.com"}),
        ("Origin null", {"Origin": "null"}),
        ("Referer lạ", {"Referer": "https://evil-attacker.com/csrf.html"}),
        ("Sec-Fetch-Site: cross-site", {"Sec-Fetch-Site": "cross-site"}),
        ("Sec-Fetch-Site: same-site", {"Sec-Fetch-Site": "same-site"}),
    ]
    for name, hdrs in origin_attack_headers:
        r_ori = s_adm.post(
            f"{BASE_URL}/users/quarantine/sv_an",
            data={"csrf_token": auth_csrf},
            headers=hdrs,
            allow_redirects=False,
        )
        assert r_ori.status_code == 403, f"{name} phải bị chặn 403 dù gửi kèm token, nhận {r_ori.status_code}"

    # Kiểm tra JSON error response khi Accept: application/json
    r_json_csrf = s_adm.post(
        f"{BASE_URL}/users/quarantine/sv_an",
        headers={"Accept": "application/json"},
        allow_redirects=False,
    )
    assert r_json_csrf.status_code == 403 and r_json_csrf.json().get("error") == "csrf_failed"
    print("[PASS] 5. Defense-in-Depth chặn triệt để Origin lạ, Origin: null, Referer lạ và Sec-Fetch-Site: cross-site.")

    # ------------------------------------------------------------------
    # 6. CHỐNG LOGOUT CSRF + XÁC NHẬN OIDC GET /oauth/logout + X-CSRF-Token HEADER
    # ------------------------------------------------------------------
    # GET tới các endpoint logout nội bộ phải bị chặn (405) và KHÔNG đăng xuất phiên!
    assert s_adm.get(f"{BASE_URL}/logout", allow_redirects=False).status_code == 405
    assert s_adm.get(f"{BASE_URL}/sso/single-logout", allow_redirects=False).status_code == 405
    assert s_adm.get(f"{BASE_URL}/sso/logout-all", allow_redirects=False).status_code == 405
    assert s_adm.get(f"{BASE_URL}/", allow_redirects=False).status_code == 200, "GET logout không được phép hủy phiên!"

    # GET /oauth/logout chỉ hiển thị trang xác nhận (200), không tự hủy phiên
    r_oidc_get = s_adm.get(f"{BASE_URL}/oauth/logout", allow_redirects=False)
    assert r_oidc_get.status_code == 200 and "csrf_token" in r_oidc_get.text
    assert s_adm.get(f"{BASE_URL}/", allow_redirects=False).status_code == 200, "GET /oauth/logout không được tự hủy phiên!"

    # POST /logout và /sso/single-logout thiếu token -> 403, phiên vẫn sống
    assert s_adm.post(f"{BASE_URL}/logout", allow_redirects=False).status_code == 403
    assert s_adm.post(f"{BASE_URL}/sso/single-logout", allow_redirects=False).status_code == 403
    assert s_adm.get(f"{BASE_URL}/", allow_redirects=False).status_code == 200

    # POST /logout bằng header X-CSRF-Token hợp lệ + Same-Origin -> 302 và hủy phiên thành công!
    r_logout_ok = s_adm.post(
        f"{BASE_URL}/logout",
        headers={
            "X-CSRF-Token": auth_csrf,
            "Origin": BASE_URL,
            "Sec-Fetch-Site": "same-origin",
        },
        allow_redirects=False,
    )
    assert r_logout_ok.status_code == 302, f"POST /logout với X-CSRF-Token hợp lệ thất bại: {r_logout_ok.status_code}"
    assert s_adm.get(f"{BASE_URL}/", allow_redirects=False).status_code == 302, "Phiên phải bị hủy sau khi logout hợp lệ!"

    # Dọn phiên s_adm2
    s_adm2.post(f"{BASE_URL}/logout", data={"csrf_token": other_session_csrf}, allow_redirects=False)
    print("[PASS] 6. Chống Logout CSRF (405 cho GET, 403 khi thiếu token, trang xác nhận cho OIDC GET /oauth/logout) & hỗ trợ header X-CSRF-Token.")

    # ------------------------------------------------------------------
    # 7. NGOẠI LỆ OAUTH 2.0 SERVER-TO-SERVER (/oauth/token)
    # ------------------------------------------------------------------
    r_oauth_tok = requests.post(
        f"{BASE_URL}/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": "nonexistent_code",
            "client_id": "qldt_lms",
            "client_secret": "wrong_secret",
        },
        allow_redirects=False,
    )
    assert r_oauth_tok.status_code == 401, f"/oauth/token phải được miễn CSRF (trả 401 từ OAuth2), nhận {r_oauth_tok.status_code}"
    print("[PASS] 7. Endpoint server-to-server POST /oauth/token được miễn CSRF đúng chuẩn OAuth 2.0.")

    # ------------------------------------------------------------------
    # 8. KIỂM TRA AUDIT LOG & HASH-CHAIN INTEGRITY
    # ------------------------------------------------------------------
    conn = pymysql.connect(
        host=DB_HOST, port=DB_PORT, user=DB_USER,
        password=DB_PASSWORD, database=DB_NAME,
        cursorclass=DictCursor, autocommit=True
    )
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS cnt FROM audit_logs WHERE action = 'CSRF_VALIDATION_FAILED'")
        csrf_log_cnt = cur.fetchone()["cnt"]
        assert csrf_log_cnt >= 5, f"Audit logs phải ghi nhận các lần chặn CSRF, chỉ thấy {csrf_log_cnt}"
    conn.close()

    os.environ.setdefault("DB_HOST", DB_HOST)
    from models import DBManager
    chain_res = DBManager.verify_audit_chain()
    assert chain_res["is_valid"], f"Chuỗi Hash-Chain Audit Log bị hỏng: {chain_res}"
    print(f"[PASS] 8. Audit Log đã ghi nhận {csrf_log_cnt} sự kiện CSRF_VALIDATION_FAILED; Hash-Chain toàn vẹn 100%.")

    print("\n" + "=" * 74)
    print(" >>> TẤT CẢ 8 NHÓM KIỂM THỬ PHÒNG CHỐNG CSRF (CWE-352) ĐỀU ĐẠT 100%! <<<")
    print("=" * 74)


if __name__ == "__main__":
    main()
