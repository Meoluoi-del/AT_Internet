import sys
import os
try:
    sys.stdout.reconfigure(encoding='utf-8')
except:
    pass

import urllib.request
import urllib.parse
import hashlib
import re
import secrets
import pymysql
import requests
from radius_client import send_radius_auth
from csrf_helper import extract_csrf_token, get_csrf_requests
from env_helper import get_base_url, get_radius_secret, get_verify_ca

BASE_URL = get_base_url()
VERIFY_CA = get_verify_ca()
UNIFIED_RESET_MSG = "Nếu tài khoản tồn tại trong hệ thống, hướng dẫn khôi phục mật khẩu đã được gửi đến email đăng ký của bạn."


def _get_db_connection():
    return pymysql.connect(
        host=os.environ.get("TEST_DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", 3306)),
        user=os.environ.get("DB_USER") or os.environ.get("MYSQL_USER", "radius"),
        password=os.environ.get("DB_PASSWORD") or os.environ.get("MYSQL_PASSWORD", ""),
        database=os.environ.get("DB_NAME") or os.environ.get("MYSQL_DATABASE", "radius"),
        autocommit=True,
    )


def _issue_test_reset_token(username: str, email: str, expires_minutes: int = 15) -> str:
    """Chèn token test (SHA-256 hash) trực tiếp vào DB để không phụ thuộc DEMO_MODE."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    conn = _get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE password_reset_tokens SET is_used = 1, used_at = NOW() "
                "WHERE username = %s AND is_used = 0",
                (username,),
            )
            cur.execute(
                "INSERT INTO password_reset_tokens (username, email, token_hash, expires_at, ip_address) "
                "VALUES (%s, %s, %s, DATE_ADD(NOW(), INTERVAL %s MINUTE), %s)",
                (username, email, token_hash, expires_minutes, "127.0.0.1"),
            )
    finally:
        conn.close()
    return raw_token


def _normalize_html_for_enum_check(html: str) -> str:
    """Loại bỏ giá trị csrf_token động để so sánh hai phản hồi chống User Enumeration."""
    return re.sub(
        r'(<input[^>]*name=["\']csrf_token["\'][^>]*value=["\'])[^"\']+(["\'])',
        r'\1__CSRF__\2',
        html,
        flags=re.IGNORECASE,
    )

def run_tests():
    print("=" * 72)
    print(" KIỂM THỬ TÍNH NĂNG QUÊN MẬT KHẨU & XÁC THỰC QUA EMAIL (PASSWORD RESET)")
    print("=" * 72)

    # -------------------------------------------------------------------------
    # BƯỚC 1: Kiểm tra liên kết "Quên mật khẩu?" trên trang /login
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 1] Kiểm tra liên kết 'Quên mật khẩu?' tại /login...")
    resp = requests.get(f"{BASE_URL}/login")
    assert resp.status_code == 200, f"Expected 200 on /login, got {resp.status_code}"
    assert "forgot-password" in resp.text or "Quên mật khẩu?" in resp.text, \
        "Không tìm thấy liên kết 'Quên mật khẩu?' trên trang /login"
    print("  -> PASSED: Đã tìm thấy liên kết 'Quên mật khẩu?' trên trang /login.")

    # -------------------------------------------------------------------------
    # BƯỚC 2: Kiểm tra form yêu cầu tại /forgot-password (GET)
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 2] Kiểm tra giao diện yêu cầu khôi phục /forgot-password (GET)...")
    resp = requests.get(f"{BASE_URL}/forgot-password")
    assert resp.status_code == 200, f"Expected 200 on /forgot-password, got {resp.status_code}"
    assert "identifier" in resp.text, "Trường identifier không tồn tại trong form"
    assert "KHÔI PHỤC MẬT KHẨU" in resp.text, "Tiêu đề khôi phục không tồn tại"
    print("  -> PASSED: Form /forgot-password hiển thị đầy đủ và chuẩn xác.")

    # -------------------------------------------------------------------------
    # BƯỚC 3: Kiểm tra phòng chống dò quét tài khoản (Anti-User Enumeration)
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 3] Kiểm tra phòng chống dò quét tài khoản (Anti-User Enumeration)...")
    s = requests.Session()
    csrf_tok = get_csrf_requests(s, f"{BASE_URL}/forgot-password")
    resp_fake = s.post(f"{BASE_URL}/forgot-password", data={
        "csrf_token": csrf_tok,
        "identifier": "user_khong_he_ton_tai_xyz999"
    })
    assert resp_fake.status_code == 200
    assert UNIFIED_RESET_MSG in resp_fake.text, \
        "Phải phản hồi thông báo thống nhất an toàn, không tiết lộ sự tồn tại của tài khoản"
    assert "/reset-password?token=" not in resp_fake.text, \
        "Không được lộ reset link cho tài khoản không tồn tại"
    print("  -> PASSED: Phản hồi an toàn cho tài khoản không tồn tại.")

    # -------------------------------------------------------------------------
    # BƯỚC 4: Gửi yêu cầu khôi phục cho tài khoản thật 'sv_an'
    # -------------------------------------------------------------------------
    target_user = 'sv_an'
    target_email = f"{target_user}@ptit.edu.vn"
    print(f"\n[BƯỚC 4] Gửi yêu cầu đặt lại mật khẩu cho tài khoản sinh viên '{target_user}' (DEMO_MODE=false)...")
    csrf_tok = get_csrf_requests(s, f"{BASE_URL}/forgot-password")
    resp_req = s.post(
        f"{BASE_URL}/forgot-password",
        data={"csrf_token": csrf_tok, "identifier": target_user},
        headers={"X-Forwarded-Host": "evil.example.com"},
    )
    assert resp_req.status_code == 200
    assert UNIFIED_RESET_MSG in resp_req.text, \
        "Phải hiển thị đúng thông báo thống nhất như trường hợp tài khoản không tồn tại"
    assert "/reset-password?token=" not in resp_req.text, \
        "LỖ HỔNG: demo_reset_link vẫn bị lộ trên UI khi DEMO_MODE=false!"
    assert target_email not in resp_req.text, \
        "LỖ HỔNG: Email thật của người dùng bị lộ trên phản hồi /forgot-password (User Enumeration)!"
    assert "evil.example.com" not in resp_req.text, \
        "LỖ HỔNG: Phản hồi phản chiếu X-Forwarded-Host!"
    assert _normalize_html_for_enum_check(resp_fake.text) == _normalize_html_for_enum_check(resp_req.text), \
        "LỖ HỔNG: Giao diện phản hồi khác nhau giữa tài khoản tồn tại và không tồn tại (User Enumeration)!"
    print(f"  -> PASSED: Không lộ demo_reset_link, không lộ email, phản hồi giống hệt nhánh tài khoản không tồn tại.")

    # Tạo token trực tiếp vào DB (SHA-256 hash) để kiểm thử luồng /reset-password độc lập với DEMO_MODE
    raw_token = _issue_test_reset_token(target_user, target_email)
    print(f"  -> Đã khởi tạo One-Time Token test qua DB fixture: {raw_token[:12]}... (32 bytes urlsafe)")

    # -------------------------------------------------------------------------
    # BƯỚC 5: Thử nghiệm với Token giả mạo hoặc không hợp lệ
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 5] Kiểm tra bảo vệ khi gửi Token giả mạo hoặc không tồn tại...")
    fake_token = "invalid_fake_token_123456789"
    resp_fake_tok = s.get(f"{BASE_URL}/reset-password?token={fake_token}", allow_redirects=True)
    assert "không hợp lệ" in resp_fake_tok.text or "forgot-password" in resp_fake_tok.url, \
        "Hệ thống phải từ chối token giả mạo"
    print("  -> PASSED: Từ chối tuyệt đối Token giả mạo hoặc không tồn tại.")

    # -------------------------------------------------------------------------
    # BƯỚC 6: Kiểm tra xác thực Token hợp lệ và tải giao diện Đổi Mật Khẩu
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 6] Truy cập liên kết hợp lệ từ email /reset-password?token=...")
    resp_form = s.get(f"{BASE_URL}/reset-password?token={raw_token}")
    assert resp_form.status_code == 200, f"Expected 200, got {resp_form.status_code}"
    assert "ĐẶT LẠI MẬT KHẨU MỚI" in resp_form.text
    assert target_user in resp_form.text
    assert "new_password" in resp_form.text and "confirm_password" in resp_form.text
    print(f"  -> PASSED: Giao diện đặt lại mật khẩu đã mở khóa thành công cho '{target_user}'.")

    # -------------------------------------------------------------------------
    # BƯỚC 7: Kiểm tra vi phạm Chính sách mật khẩu mạnh
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 7] Kiểm tra các ràng buộc Chính sách mật khẩu mạnh...")
    csrf_rp = extract_csrf_token(resp_form.text)
    # 7.1 Mật khẩu xác nhận không khớp
    r_bad1 = s.post(f"{BASE_URL}/reset-password?token={raw_token}", data={
        "csrf_token": csrf_rp,
        "token": raw_token,
        "new_password": "NewPassword123!",
        "confirm_password": "DifferentPassword123!"
    })
    assert "không khớp" in r_bad1.text
    print("  -> PASSED: Chặn khi mật khẩu xác nhận không khớp.")

    # 7.2 Mật khẩu quá ngắn (< 12 ký tự)
    r_bad2 = s.post(f"{BASE_URL}/reset-password?token={raw_token}", data={
        "csrf_token": csrf_rp,
        "token": raw_token,
        "new_password": "Short1!",
        "confirm_password": "Short1!"
    })
    assert "12 ký tự" in r_bad2.text or "chưa đạt chuẩn" in r_bad2.text
    print("  -> PASSED: Chặn khi mật khẩu ngắn hơn 12 ký tự.")

    # 7.3 Mật khẩu thiếu ký tự đặc biệt
    r_bad3 = s.post(f"{BASE_URL}/reset-password?token={raw_token}", data={
        "csrf_token": csrf_rp,
        "token": raw_token,
        "new_password": "PasswordWithoutSpecial123",
        "confirm_password": "PasswordWithoutSpecial123"
    })
    assert "ký tự đặc biệt" in r_bad3.text or "chưa đạt chuẩn" in r_bad3.text
    print("  -> PASSED: Chặn khi mật khẩu thiếu ký tự đặc biệt.")

    # -------------------------------------------------------------------------
    # BƯỚC 8: Đặt lại mật khẩu thành công với Mật khẩu Đạt Chuẩn Bảo Mật
    # -------------------------------------------------------------------------
    new_strong_pwd = "P@ssword2026!Updated"
    print(f"\n[BƯỚC 8] Tiến hành đặt lại mật khẩu mới: '{new_strong_pwd}'...")
    resp_success = s.post(f"{BASE_URL}/reset-password?token={raw_token}", data={
        "csrf_token": csrf_rp,
        "token": raw_token,
        "new_password": new_strong_pwd,
        "confirm_password": new_strong_pwd
    }, allow_redirects=True)
    assert resp_success.status_code == 200
    assert "thành công" in resp_success.text or "Đăng nhập" in resp_success.text
    print(f"  -> PASSED: Mật khẩu của '{target_user}' đã được cập nhật thành công trên OpenLDAP!")

    # -------------------------------------------------------------------------
    # BƯỚC 9: Kiểm tra chống tấn công dùng lại Token cũ (Anti-Replay Attack)
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 9] Kiểm thử Chống Dùng Lại Mã (Anti-Replay Attack)...")
    resp_replay = s.get(f"{BASE_URL}/reset-password?token={raw_token}", allow_redirects=True)
    assert "đã được sử dụng" in resp_replay.text or "forgot-password" in resp_replay.url, \
        "Token đã dùng phải bị từ chối tuyệt đối"
    print("  -> PASSED: Chặn thành công tấn công dùng lại Token (Replay Attack blocked).")

    # -------------------------------------------------------------------------
    # BƯỚC 10: Xác thực thực tế qua RADIUS (AAA Network Access Control)
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 10] Kiểm thử xác thực mạng thực tế bằng FreeRADIUS...")
    # 10.1 Thử mật khẩu cũ -> Phải bị từ chối (Access-Reject)
    res_old = send_radius_auth('127.0.0.1', 1812, get_radius_secret(), target_user, 'P@ssword123!')
    assert res_old['code_name'] == 'Access-Reject', f"Mật khẩu cũ phải bị từ chối, nhận {res_old['code_name']}"
    print(f"  -> PASSED: Mật khẩu CŨ bị FreeRADIUS từ chối chính xác ({res_old['code_name']}).")

    # 10.2 Thử mật khẩu MỚI -> Phải được chấp nhận và gán đúng Dynamic VLAN 20
    res_new = send_radius_auth('127.0.0.1', 1812, get_radius_secret(), target_user, new_strong_pwd)
    assert res_new['code_name'] == 'Access-Accept', f"Mật khẩu mới phải được chấp nhận, nhận {res_new['code_name']}"
    assert str(res_new['vlan']) == '20', f"Kỳ vọng VLAN 20, nhận {res_new['vlan']}"
    print(f"  -> PASSED: Mật khẩu MỚI xác thực thành công ({res_new['code_name']}), nhận đúng VLAN {res_new['vlan']}!")

    # -------------------------------------------------------------------------
    # BƯỚC 11: Khôi phục mật khẩu gốc để đảm bảo tương thích 100% với các test cũ
    # -------------------------------------------------------------------------
    print("\n[BƯỚC 11] Dọn dẹp: Khôi phục lại mật khẩu mặc định (P@ssword123!) cho các kịch bản demo...")
    # Yêu cầu token mới qua DB fixture để đổi lại (không phụ thuộc DEMO_MODE)
    token_clean = _issue_test_reset_token(target_user, target_email)
    csrf_clean_rp = get_csrf_requests(s, f"{BASE_URL}/reset-password?token={token_clean}")
    s.post(f"{BASE_URL}/reset-password?token={token_clean}", data={
        "csrf_token": csrf_clean_rp,
        "token": token_clean,
        "new_password": "P@ssword123!",
        "confirm_password": "P@ssword123!"
    })
    # Kiểm tra lại mật khẩu mặc định
    res_default = send_radius_auth('127.0.0.1', 1812, get_radius_secret(), target_user, 'P@ssword123!')
    assert res_default['code_name'] == 'Access-Accept'
    print("  -> PASSED: Đã khôi phục hoàn hảo trạng thái ban đầu của hệ thống!")

    print("\n" + "=" * 72)
    print(" >>> TẤT CẢ 11 BƯỚC KIỂM THỬ QUÊN MẬT KHẨU QUA EMAIL ĐÃ ĐẠT 100%! <<<")
    print("=" * 72)

if __name__ == '__main__':
    run_tests()
