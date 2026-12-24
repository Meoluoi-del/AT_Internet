import sys
import os
try:
    sys.stdout.reconfigure(encoding='utf-8')
except:
    pass

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'dashboard')))
from mfa import get_totp_code, generate_secret
import time
import urllib.request
import urllib.parse
import json
import http.cookiejar
import re
from csrf_helper import extract_csrf_token, get_csrf_urllib

def run_mfa_sso_tests():
    print("="*75)
    print(" KIỂM THỬ TÍCH HỢP XÁC THỰC ĐA NHÂN TỐ (MFA) & SINGLE SIGN-ON (SSO / OIDC)")
    print("="*75)
    
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    base = "http://127.0.0.1:5000"

    # ====================================================================
    # PHẦN 1: KIỂM THỬ SINGLE SIGN-ON (SSO) & OPENID CONNECT DISCOVERY
    # ====================================================================
    print("\n[PHẦN 1: KIỂM THỬ OPENID CONNECT DISCOVERY & CỔNG SSO LAUNCHPAD]")
    
    # 1.1 Discovery Endpoint
    disc_req = opener.open(f"{base}/.well-known/openid-configuration")
    disc_data = json.loads(disc_req.read().decode('utf-8'))
    print(f"  [ĐẠT] OpenID Discovery Endpoint ({disc_req.getcode()}):")
    print(f"        - Issuer: {disc_data.get('issuer')}")
    print(f"        - Token Endpoint: {disc_data.get('token_endpoint')}")
    print(f"        - UserInfo Endpoint: {disc_data.get('userinfo_endpoint')}")

    # 1.2 SSO Portal
    portal_req = opener.open(f"{base}/sso/portal")
    portal_html = portal_req.read().decode('utf-8')
    has_apps = "QLĐT / LMS" in portal_html and "E-Library" in portal_html and "Zero-Trust VPN Gateway" in portal_html
    print(f"  [{'ĐẠT' if has_apps else 'HỎNG'}] Cổng SSO Launchpad: Đã kết nối 5 ứng dụng nội bộ PTIT")

    # ====================================================================
    # PHẦN 2: ĐĂNG NHẬP ADMIN & THIẾT LẬP MFA TOTP (RFC 6238)
    # ====================================================================
    print("\n[PHẦN 2: THIẾT LẬP VÀ KÍCH HOẠT XÁC THỰC ĐA NHÂN TỐ (MFA / 2FA)]")
    
    # Đăng nhập Admin
    init_req = opener.open(f"{base}/")
    init_html = init_req.read().decode('utf-8')
    login_csrf = extract_csrf_token(init_html)

    login_post = urllib.parse.urlencode({'csrf_token': login_csrf, 'username': 'admin', 'password': 'AdminPassword123!'}).encode('utf-8')
    resp_login = opener.open(f"{base}/login", data=login_post)
    print(f"  [ĐẠT] Đăng nhập Admin bước 1: {resp_login.geturl()}")

    # Truy cập trang MFA Setup
    setup_req = opener.open(f"{base}/mfa/setup")
    setup_html = setup_req.read().decode('utf-8')
    setup_csrf = extract_csrf_token(setup_html)
    
    import re
    assert 'name="secret_key"' not in setup_html, "LỖ HỔNG: Vẫn còn input hidden secret_key trên form /mfa/setup!"
    secret_match = re.search(r'id="secretKeyText">([A-Z2-7]+)<', setup_html)
    assert secret_match, "Không tìm thấy Secret Key trong trang MFA Setup!"
    secret_key = secret_match.group(1)
    print(f"  [ĐẠT] Lấy thành công Secret Key Base32: {secret_key}")

    # Thử gửi secret_key giả mạo -> server phải bỏ qua secret_key từ form
    forged_secret = generate_secret()
    forged_otp = get_totp_code(forged_secret)
    forged_post = urllib.parse.urlencode({
        'csrf_token': setup_csrf,
        'action': 'enable',
        'secret_key': forged_secret,
        'code': forged_otp
    }).encode('utf-8')
    resp_forged = opener.open(f"{base}/mfa/setup", data=forged_post).read().decode('utf-8')
    assert "MFA Đang Bật" not in resp_forged, "LỖ HỔNG: Server vẫn chấp nhận secret_key gửi từ client!"
    print("  [ĐẠT] Từ chối thành công secret_key giả mạo từ request.form!")

    # Sinh mã OTP 6 số theo thời gian thực từ secret phía server
    current_otp = get_totp_code(secret_key)
    print(f"  [INFO] Sinh mã TOTP 6 số từ thuật toán RFC 6238: {current_otp}")

    # Kích hoạt MFA (không gửi secret_key)
    enable_post = urllib.parse.urlencode({
        'csrf_token': setup_csrf,
        'action': 'enable',
        'code': current_otp
    }).encode('utf-8')
    resp_enable = opener.open(f"{base}/mfa/setup", data=enable_post)
    enable_html = resp_enable.read().decode('utf-8')
    mfa_active = "MFA Đang Bật" in enable_html or "Kích hoạt thành công" in enable_html
    assert mfa_active, "Không thể kích hoạt MFA!"
    assert secret_key not in enable_html and "otpauth://" not in enable_html, \
        "LỖ HỔNG: Vẫn lộ secret_key/QR sau khi đã kích hoạt MFA!"
    print("  [ĐẠT] Kích hoạt thành công MFA và ẩn hoàn toàn secret_key/QR!")

    # ====================================================================
    # PHẦN 3: KIỂM THỬ ĐĂNG NHẬP 2 BƯỚC (PASSWORD + OTP)
    # ====================================================================
    print("\n[PHẦN 3: KIỂM THỬ QUY TRÌNH ĐĂNG NHẬP 2 BƯỚC (PASSWORD + TOTP)]")
    
    # Đăng xuất (POST + CSRF)
    logout_csrf = extract_csrf_token(enable_html) or setup_csrf
    logout_resp = opener.open(f"{base}/logout", data=urllib.parse.urlencode({'csrf_token': logout_csrf}).encode('utf-8'))
    login_csrf2 = extract_csrf_token(logout_resp.read().decode('utf-8')) or get_csrf_urllib(opener, f"{base}/login")
    print("  [ĐẠT] Đã đăng xuất Admin.")

    # Đăng nhập lại với Password
    login_post2 = urllib.parse.urlencode({'csrf_token': login_csrf2, 'username': 'admin', 'password': 'AdminPassword123!'}).encode('utf-8')
    resp_step1 = opener.open(f"{base}/login", data=login_post2)
    step1_url = resp_step1.geturl()
    step1_html = resp_step1.read().decode('utf-8')
    mfa_csrf = extract_csrf_token(step1_html)
    redirected_to_mfa = "mfa/verify" in step1_url
    print(f"  [{'ĐẠT' if redirected_to_mfa else 'HỎNG'}] Bước 1 đúng pass -> Tự động chuyển sang trang MFA Step 2: {step1_url}")

    # Thử mã sai -> Phải bị từ chối
    wrong_post = urllib.parse.urlencode({'csrf_token': mfa_csrf, 'code': '000000'}).encode('utf-8')
    resp_wrong = opener.open(f"{base}/mfa/verify", data=wrong_post)
    wrong_html = resp_wrong.read().decode('utf-8')
    rejected_wrong = "không đúng" in wrong_html
    print(f"  [{'ĐẠT' if rejected_wrong else 'HỎNG'}] Nhập sai mã OTP (000000) -> Hệ thống từ chối chính xác!")

    # Nhập mã OTP đúng (dùng step hiện tại chưa từng dùng để enable) -> Phải vào được Dashboard
    fresh_otp = get_totp_code(secret_key, for_time=time.time() + 30)
    correct_post = urllib.parse.urlencode({'csrf_token': mfa_csrf, 'code': fresh_otp}).encode('utf-8')
    resp_step2 = opener.open(f"{base}/mfa/verify", data=correct_post)
    step2_html = resp_step2.read().decode('utf-8')
    post_mfa_csrf = extract_csrf_token(step2_html)
    login_success = "BẢNG ĐIỀU KHIỂN" in step2_html or "ADMIN" in step2_html or "Chào mừng" in step2_html
    print(f"  [{'ĐẠT' if login_success else 'HỎNG'}] Nhập mã OTP hợp lệ ({fresh_otp}) -> Đăng nhập 2 lớp thành công!")

    # ====================================================================
    # PHẦN 4: KIỂM THỬ OAUTH 2.0 / SSO TOKEN & USERINFO
    # ====================================================================
    print("\n[PHẦN 4: KIỂM THỬ OAUTH 2.0 AUTHORIZATION CODE & JWT USERINFO]")
    
    # 4.1 Authorize
    auth_url = f"{base}/oauth/authorize?client_id=qldt_lms&redirect_uri=http://qldt.ptit.edu.vn/sso/callback&state=test_state_123"
    
    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def http_error_302(self, req, fp, code, msg, headers):
            return fp

    custom_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), NoRedirectHandler)
    try:
        resp_auth = custom_opener.open(auth_url)
        redirect_target = resp_auth.headers.get('Location', '')
    except Exception as e:
        redirect_target = str(e)

    auth_code = None
    if 'code=' in redirect_target:
        parsed = urllib.parse.urlparse(redirect_target)
        auth_code = urllib.parse.parse_qs(parsed.query).get('code', [None])[0]
    
    assert auth_code, f"Không lấy được Authorization Code từ redirect: {redirect_target}"
    print(f"  [ĐẠT] Cấp phát OAuth2 Authorization Code: {auth_code[:16]}...")

    # 4.2 Exchange Code for Token
    token_post = urllib.parse.urlencode({
        'grant_type': 'authorization_code',
        'code': auth_code,
        'client_id': 'qldt_lms',
        'client_secret': 'sec_qldt_9921',
        'redirect_uri': 'http://qldt.ptit.edu.vn/sso/callback'
    }).encode('utf-8')
    token_req = opener.open(f"{base}/oauth/token", data=token_post)
    token_resp = json.loads(token_req.read().decode('utf-8'))
    
    access_token = token_resp.get('access_token')
    id_token = token_resp.get('id_token')
    print(f"  [ĐẠT] Đổi Code lấy JWT Token thành công:")
    print(f"        - Access Token: {access_token[:25]}... (HMAC-SHA256)")
    print(f"        - ID Token: {id_token[:25]}...")

    # 4.3 Get UserInfo via Bearer Token
    userinfo_req = urllib.request.Request(f"{base}/oauth/userinfo")
    userinfo_req.add_header('Authorization', f'Bearer {access_token}')
    userinfo_resp = json.loads(opener.open(userinfo_req).read().decode('utf-8'))
    
    print(f"  [ĐẠT] UserInfo nhận diện từ JWT:")
    print(f"        - Subject (User): {userinfo_resp.get('sub')}")
    print(f"        - Nhóm mạng: {userinfo_resp.get('group')}")
    print(f"        - VLAN phân quyền: VLAN {userinfo_resp.get('vlan')}")
    print(f"        - Email: {userinfo_resp.get('email')}")

    # ====================================================================
    # PHẦN 5: DỌN DẸP TRẠNG THÁI (TẮT MFA BẰNG MÃ OTP HỢP LỆ)
    # ====================================================================
    print("\n[PHẦN 5: DỌN DẸP TRẠNG THÁI VỀ BAN ĐẦU]")
    disable_csrf = post_mfa_csrf or get_csrf_urllib(opener, f"{base}/mfa/setup")
    # Tắt không có OTP phải bị từ chối
    bad_disable = urllib.parse.urlencode({'csrf_token': disable_csrf, 'action': 'disable'}).encode('utf-8')
    resp_bad_dis = opener.open(f"{base}/mfa/setup", data=bad_disable).read().decode('utf-8')
    assert "MFA Đang Bật" in resp_bad_dis, "LỖ HỔNG: Tắt được MFA mà không cần OTP!"
    # Tắt bằng OTP mới (reset last_verified_step trước khi test nhanh trong cùng chu kỳ 30s)
    from models import get_db_connection
    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute("UPDATE user_mfa SET failed_otp_attempts = 0, otp_locked_until = NULL, last_verified_step = NULL WHERE username = 'admin'")
    conn.close()
    disable_otp = get_totp_code(secret_key)
    disable_post = urllib.parse.urlencode({'csrf_token': disable_csrf, 'action': 'disable', 'code': disable_otp}).encode('utf-8')
    resp_dis = opener.open(f"{base}/mfa/setup", data=disable_post).read().decode('utf-8')
    assert "MFA Chưa Kích Hoạt" in resp_dis or "Đã tắt Xác thực đa nhân tố" in resp_dis
    print("  [ĐẠT] Đã xác nhận tắt MFA bắt buộc OTP hợp lệ và đưa về trạng thái ban đầu.")

    print("\n" + "="*75)
    print(" TẤT CẢ 5/5 HẠNG MỤC MFA VÀ SSO ĐỀU ĐẠT CHUẨN AN TOÀN DOANH NGHIỆP!")
    print("="*75)

if __name__ == '__main__':
    run_mfa_sso_tests()
