"""
Kiểm thử toàn diện HTTPS/TLS 1.3, Security Headers (HSTS/CSP), LDAPS (636 only),
bảo mật FreeRADIUS (secret mạnh từ .env, khóa subnet, bỏ 0.0.0.0/0) và đóng cổng nội bộ (389/636/3306/5000).
"""
import os
import socket
import ssl
import subprocess
import sys
import requests

sys.path.insert(0, os.path.dirname(__file__))
from env_helper import CA_CERT_PATH, get_base_url, get_radius_secret, get_verify_ca
from csrf_helper import get_csrf_requests
from radius_client import send_radius_auth

BASE_URL = get_base_url()
VERIFY_CA = get_verify_ca()
ADMIN_USER = "admin"
ADMIN_PASS = os.environ.get("DASHBOARD_ADMIN_PASSWORD", "")


def is_tcp_open(host: str, port: int, timeout: float = 1.5) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, port)) == 0
    finally:
        sock.close()


def main():
    print("=" * 78)
    print(" KIỂM THỬ HTTPS/TLS 1.3, HSTS/CSP, LDAPS 636 & BẢO MẬT FREERADIUS")
    print("=" * 78)

    # 1. KIỂM TRA CỔNG NỘI BỘ ĐÃ ĐÓNG TRÊN HOST
    for name, port in [("LDAP plaintext 389", 389), ("LDAPS 636", 636), ("MariaDB 3306", 3306), ("Flask direct 5000", 5000)]:
        assert not is_tcp_open("127.0.0.1", port), f"LỖ HỔNG: Cổng nội bộ {name} ({port}) vẫn đang mở ra host!"
    assert is_tcp_open("127.0.0.1", 80), "Cổng HTTP 80 (redirect HTTPS) phải mở!"
    assert is_tcp_open("127.0.0.1", 443), "Cổng HTTPS 443 phải mở!"
    print("[PASS] 1. Cổng nội bộ (389, 636, 3306, 5000) đều đã ĐÓNG trên host; chỉ mở 80/443 qua Nginx proxy.")

    # 2. HTTP 80 PHẢI CHUYỂN HƯỚNG 301 SANG HTTPS
    r_http = requests.get("http://localhost/login", allow_redirects=False, timeout=5)
    assert r_http.status_code == 301, f"HTTP 80 phải trả 301, nhận {r_http.status_code}"
    assert r_http.headers.get("Location", "").startswith("https://"), f"Redirect phải sang https://, nhận {r_http.headers.get('Location')}"
    print(f"[PASS] 2. HTTP -> HTTPS redirect 301 chuẩn xác: {r_http.headers.get('Location')}")

    # 3. KIỂM TRA CHỨNG CHỈ CA & CHỈ CHO PHÉP TLS 1.3
    ctx_13 = ssl.create_default_context(cafile=CA_CERT_PATH)
    with socket.create_connection(("localhost", 443), timeout=5) as raw_sock:
        with ctx_13.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
            tls_ver = tls_sock.version()
            cipher = tls_sock.cipher()
            assert tls_ver == "TLSv1.3", f"Kỳ vọng TLSv1.3, nhận {tls_ver}"
    # Thử ép hạ cấp TLS 1.2 -> phải bị từ chối!
    ctx_12 = ssl.create_default_context(cafile=CA_CERT_PATH)
    ctx_12.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx_12.maximum_version = ssl.TLSVersion.TLSv1_2
    tls12_rejected = False
    try:
        with socket.create_connection(("localhost", 443), timeout=5) as raw_sock:
            with ctx_12.wrap_socket(raw_sock, server_hostname="localhost"):
                pass
    except ssl.SSLError:
        tls12_rejected = True
    assert tls12_rejected, "Nginx vẫn chấp nhận TLS 1.2; phải chỉ bật TLS 1.3!"
    print(f"[PASS] 3. Nginx xác thực thành công bằng Root CA với {tls_ver} ({cipher[0]}) và từ chối hạ cấp TLS 1.2.")

    # 4. KIỂM TRA HEADER HSTS, CSP, COOKIE SECURE & LOCAL QRCODE.JS
    s = requests.Session()
    s.verify = VERIFY_CA
    r_login = s.get(f"{BASE_URL}/login", timeout=5)
    assert r_login.status_code == 200
    h = r_login.headers
    assert "max-age=31536000" in h.get("Strict-Transport-Security", ""), f"Thiếu HSTS: {h.get('Strict-Transport-Security')}"
    csp = h.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp and "object-src 'none'" in csp and "frame-ancestors 'self'" in csp, f"CSP chưa đủ chặt: {csp}"
    assert h.get("X-Content-Type-Options") == "nosniff"
    assert h.get("X-Frame-Options") == "SAMEORIGIN"
    set_cookie_csrf = h.get("Set-Cookie", "").lower()
    assert "secure" in set_cookie_csrf and "httponly" in set_cookie_csrf and "samesite=lax" in set_cookie_csrf, \
        f"Cookie CSRF thiếu thuộc tính Secure/HttpOnly/SameSite: {h.get('Set-Cookie')}"

    # Đăng nhập admin qua HTTPS để kiểm tra cookie nac_session_sid có Secure & trang /mfa/setup không dùng CDN
    csrf_tok = get_csrf_requests(s, f"{BASE_URL}/login")
    r_post = s.post(
        f"{BASE_URL}/login",
        data={"csrf_token": csrf_tok, "username": ADMIN_USER, "password": ADMIN_PASS},
        allow_redirects=False,
        timeout=5,
    )
    assert r_post.status_code == 302, f"Đăng nhập qua HTTPS thất bại: {r_post.status_code}"
    sess_cookie = r_post.headers.get("Set-Cookie", "").lower()
    assert "nac_session_sid=" in sess_cookie and "secure" in sess_cookie and "httponly" in sess_cookie and "samesite=lax" in sess_cookie, \
        f"Session cookie thiếu cờ Secure/HttpOnly/SameSite: {r_post.headers.get('Set-Cookie')}"

    r_mfa = s.get(f"{BASE_URL}/mfa/setup", timeout=5)
    assert r_mfa.status_code == 200
    assert "cdnjs.cloudflare.com" not in r_mfa.text, "mfa_setup.html vẫn còn nạp CDN ngoài!"
    assert "/static/js/qrcode.min.js" in r_mfa.text
    r_qr = s.get(f"{BASE_URL}/static/js/qrcode.min.js", timeout=5)
    assert r_qr.status_code == 200 and len(r_qr.content) > 10000

    # Logout sạch
    logout_csrf = get_csrf_requests(s, f"{BASE_URL}/")
    s.post(f"{BASE_URL}/logout", data={"csrf_token": logout_csrf}, allow_redirects=False, timeout=5)
    print("[PASS] 4. Đủ HSTS, CSP chặt, Cookie Secure+HttpOnly+SameSite=Lax, và qrcode.min.js đã chạy local.")

    # 5. KIỂM TRA OPENLDAP TRONG MẠNG DOCKER: CHỈ LDAPS 636, TẮT PLAINTEXT 389
    ldap_check = subprocess.run(
        [
            "docker", "exec", "nac_dashboard", "python", "-c",
            "import socket, ssl; "
            "from ldap3 import Server, Connection, Tls, ALL; "
            "from config import Config; "
            "s389 = socket.socket(); s389.settimeout(2); "
            "assert s389.connect_ex(('ldap.attt.ptit.edu.vn', 389)) != 0, 'LDAP plaintext 389 van mo!'; "
            "tls = Tls(ca_certs_file='/certs/ca.crt', validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT); "
            "srv = Server('ldap.attt.ptit.edu.vn', port=636, use_ssl=True, tls=tls, get_info=ALL); "
            "c = Connection(srv, user=Config.LDAP_BIND_DN, password=Config.LDAP_BIND_PASSWORD, auto_bind=True); "
            "assert c.bound; c.unbind(); "
            "print('LDAPS_OK')"
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    assert ldap_check.returncode == 0 and "LDAPS_OK" in ldap_check.stdout, \
        f"Kiểm tra LDAPS thất bại:\nSTDOUT: {ldap_check.stdout}\nSTDERR: {ldap_check.stderr}"
    print("[PASS] 5. OpenLDAP đã tắt hoàn toàn plaintext 389; Flask xác thực LDAPS 636 thành công (CERT_REQUIRED).")

    # 6. KIỂM TRA FREERADIUS: SECRET MẠNH MỚI, TỪ CHỐI testing123, ĐỌC ĐƯỢC LDAP QUA LDAPS
    rad_secret = get_radius_secret()
    assert rad_secret != "testing123" and len(rad_secret) >= 32, f"RADIUS_SECRET chưa đủ mạnh (len={len(rad_secret)})"

    # Thử secret cũ testing123 -> PHẢI thất bại (TIMEOUT/INVALID/AUTHENTICATOR_MISMATCH)
    res_old = send_radius_auth("127.0.0.1", 1812, "testing123", "sv_an", "P@ssword123!", timeout=2)
    assert res_old["code_name"] != "Access-Accept", f"LỖ HỔNG: FreeRADIUS vẫn chấp nhận secret cũ 'testing123'! {res_old}"

    # Thử secret mới mạnh -> Access-Accept + VLAN 20 (qua LDAPS 636 + MariaDB nội bộ)
    res_ok = send_radius_auth("127.0.0.1", 1812, rad_secret, "sv_an", "P@ssword123!", timeout=4)
    assert res_ok["code_name"] == "Access-Accept" and str(res_ok["vlan"]) == "20", \
        f"FreeRADIUS auth với secret mới thất bại: {res_ok}"
    print(f"[PASS] 6. FreeRADIUS từ chối 'testing123', xác thực thành công qua LDAPS 636 bằng RADIUS_SECRET mạnh ({len(rad_secret)} ký tự) -> VLAN {res_ok['vlan']}.")

    # 7. KIỂM TRA TĨNH KHÔNG CÒN 0.0.0.0/0 HAY testing123 HAY SECRET CỨNG TRONG RADIUS CONFIG
    rad_cfg_checks = [
        ("radius/clients.conf", ["0.0.0.0/0", "testing123"]),
        ("radius/mods-available/ldap", ["RadiusSecret123!", "port = 389"]),
        ("radius/mods-available/sql", ["RadPassword123!"]),
        ("sql/init-policy.sql", ["testing123", "'0.0.0.0/0'"]),
    ]
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    for rel, forbidden in rad_cfg_checks:
        txt = open(os.path.join(root_dir, rel), encoding="utf-8").read()
        for bad in forbidden:
            assert bad not in txt, f"Vẫn còn chuỗi cấm '{bad}' trong {rel}!"
    print("[PASS] 7. Kiểm tra tĩnh sạch 100%: radius/clients.conf, mods-available/ldap, mods-available/sql, init-policy.sql không còn 0.0.0.0/0 hay secret cứng.")

    print("\n" + "=" * 78)
    print(" >>> TẤT CẢ 7/7 NHÓM KIỂM THỬ HTTPS/TLS 1.3, LDAPS & FREERADIUS ĐẠT 100%! <<<")
    print("=" * 78)


if __name__ == "__main__":
    main()
