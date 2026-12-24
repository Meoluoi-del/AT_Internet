# ==========================================================================
# NAC / PTIT IAM — Backend Internationalization (VI <-> EN)
# Mặc định luôn là tiếng Việt ('vi') để giữ tương thích toàn bộ test hiện có.
# Ngôn ngữ được đọc từ cookie 'nac_lang' (giá trị hợp lệ: 'vi' | 'en').
# ==========================================================================
import re
from flask import request, has_request_context

DEFAULT_LANG = 'vi'
SUPPORTED_LANGS = ('vi', 'en')
LANG_COOKIE_NAME = 'nac_lang'


def normalize_lang(value) -> str:
    if isinstance(value, str) and value.strip().lower() == 'en':
        return 'en'
    return DEFAULT_LANG


def get_lang() -> str:
    """Trả về ngôn ngữ hiện tại của request ('vi' mặc định hoặc 'en')."""
    if not has_request_context():
        return DEFAULT_LANG
    return normalize_lang(request.cookies.get(LANG_COOKIE_NAME, DEFAULT_LANG))


# Ánh xạ chính xác các thông báo backend (flash, validation, audit integrity)
EXACT_VI_TO_EN = {
    # Auth / RBAC / Session
    'Vui lòng đăng nhập để tiếp tục truy cập.': 'Please sign in to continue.',
    'Phiên làm việc đã hết hạn hoặc bị thu hồi. Vui lòng đăng nhập lại.': 'Your session has expired or been revoked. Please sign in again.',
    'Từ chối quyền truy cập! Trang này chỉ dành cho Quản trị viên hệ thống.': 'Access denied! This page is restricted to System Administrators.',
    'Từ chối quyền truy cập! Vai trò Kiểm toán (Auditor) chỉ được xem, không được chỉnh sửa.': 'Access denied! The Auditor role is read-only and cannot make changes.',
    'Từ chối quyền truy cập! Trang quản trị này chỉ dành cho Quản trị viên và Kiểm toán viên hệ thống.': 'Access denied! This administration page is for Administrators and Auditors only.',
    'Tên đăng nhập hoặc mật khẩu không chính xác.': 'Incorrect username or password.',
    'Bạn đã nhập sai quá số lần cho phép! Quyền đăng nhập tạm thời bị khóa trong 60 phút.': 'Too many failed attempts! Sign-in is temporarily locked for 60 minutes.',

    # Self-Registration
    'Vui lòng điền đầy đủ tất cả các trường thông tin bắt buộc.': 'Please fill in all required fields.',
    'Tên đăng nhập không hợp lệ. Chỉ chấp nhận chữ cái thường, số và dấu gạch dưới (3 - 30 ký tự).': 'Invalid username. Only lowercase letters, numbers, and underscores are allowed (3 - 30 characters).',
    'Nhóm người dùng không hợp lệ. Chỉ được phép đăng ký nhóm Sinh viên hoặc Giảng viên.': 'Invalid user group. Self-registration is only allowed for Student or Lecturer groups.',
    'Mật khẩu xác nhận không khớp với mật khẩu đã nhập.': 'Confirmation password does not match the entered password.',
    'Địa chỉ email không đúng định dạng.': 'Invalid email address format.',

    # Password Policy & Person Name Validation
    'Mật khẩu không được để trống.': 'Password cannot be empty.',
    'Mật khẩu vượt quá giới hạn 72 byte của thuật toán bcrypt.': 'Password exceeds the 72-byte limit for bcrypt.',

    # Forgot / Reset Password
    'Vui lòng nhập Tên đăng nhập hoặc Email trường @ptit.edu.vn.': 'Please enter your Username or @ptit.edu.vn university email.',
    'Nếu tài khoản tồn tại trong hệ thống, hướng dẫn khôi phục mật khẩu đã được gửi đến email đăng ký của bạn.': 'If the account exists in our system, password reset instructions have been sent to your registered email.',
    'Mã xác thực token không hợp lệ hoặc bị thiếu.': 'Invalid or missing verification token.',
    'Liên kết khôi phục này đã được sử dụng trước đó (Anti-Replay Protection). Vui lòng gửi yêu cầu mới.': 'This recovery link has already been used (Anti-Replay Protection). Please request a new one.',
    'Liên kết khôi phục đã hết hạn (quá 15 phút). Vui lòng gửi yêu cầu mới.': 'This recovery link has expired (over 15 minutes). Please request a new one.',
    'Mã xác thực token không hợp lệ hoặc không tồn tại trong hệ thống.': 'Invalid verification token or it does not exist in the system.',
    'Vui lòng nhập đầy đủ mật khẩu mới và xác nhận mật khẩu.': 'Please enter both the new password and password confirmation.',
    'Mật khẩu xác nhận không khớp với mật khẩu mới.': 'Confirmation password does not match the new password.',
    'Không thể cập nhật mật khẩu mới trên OpenLDAP. Vui lòng liên hệ Quản trị viên.': 'Unable to update the new password on OpenLDAP. Please contact an Administrator.',

    # MFA
    'Mật khẩu hợp lệ! Vui lòng nhập mã xác thực OTP 6 số từ ứng dụng Authenticator (MFA Step 2).': 'Password verified! Please enter the 6-digit OTP code from your Authenticator app (MFA Step 2).',
    'Không có phiên xác thực MFA đang chờ. Vui lòng đăng nhập.': 'No pending MFA verification session. Please sign in.',
    'Mã xác thực này đã được sử dụng trước đó! Vui lòng đợi mã mới (chu kỳ 30 giây tiếp theo) trên ứng dụng Authenticator.': 'This verification code has already been used! Please wait for a new code (next 30-second cycle) in your Authenticator app.',
    'Không thể kích hoạt MFA: trạng thái MFA hiện tại không hợp lệ hoặc đã được bật trước đó.': 'Unable to enable MFA: current MFA state is invalid or it is already enabled.',
    'Mã xác thực này đã được sử dụng trước đó! Vui lòng đợi mã mới (chu kỳ 30 giây tiếp theo).': 'This verification code has already been used! Please wait for a new code (next 30-second cycle).',
    'Chúc mừng! Bạn đã kích hoạt thành công Xác thực đa nhân tố (MFA). Mọi lần đăng nhập sau sẽ yêu cầu mã OTP.': 'Congratulations! You have successfully enabled Multi-Factor Authentication (MFA). Future sign-ins will require an OTP code.',
    'MFA hiện chưa được kích hoạt cho tài khoản của bạn.': 'MFA is not currently enabled for your account.',
    'Mã xác thực này đã được sử dụng trước đó! Vui lòng đợi mã OTP mới (chu kỳ 30 giây tiếp theo) để tắt MFA.': 'This verification code has already been used! Please wait for a new OTP code (next 30-second cycle) to disable MFA.',
    'Đã tắt Xác thực đa nhân tố (MFA) và hủy khóa cũ cho tài khoản của bạn.': 'Multi-Factor Authentication (MFA) has been disabled and the old secret key has been revoked.',

    # SSO / SLO / App Access
    'Phiên làm việc đã hết hạn hoặc bị thu hồi do Single Logout (SLO). Vui lòng đăng nhập lại.': 'Your session has expired or been revoked via Single Logout (SLO). Please sign in again.',
    'TÀI KHOẢN ĐANG BỊ CÁCH LY (VLAN 99)! Toàn bộ quyền truy cập vào các ứng dụng nội bộ đã bị khóa. Vui lòng liên hệ Quản trị viên để được mở khóa.': 'ACCOUNT IS QUARANTINED (VLAN 99)! All access to internal applications has been blocked. Please contact an Administrator to unlock.',
    'Phiên làm việc đã bị thu hồi do Single Logout (SLO). Đã ngăn chặn tấn công chiếm phiên (Session Replay Attack) thành công! Vui lòng đăng nhập lại.': 'Your session was revoked via Single Logout (SLO). Session Replay Attack blocked successfully! Please sign in again.',
    'Vui lòng đăng nhập để truy cập ứng dụng.': 'Please sign in to access this application.',
    'TÀI KHOẢN ĐANG BỊ CÁCH LY (VLAN 99)! Toàn bộ quyền truy cập ứng dụng đã bị khóa.': 'ACCOUNT IS QUARANTINED (VLAN 99)! All application access has been blocked.',
    'Ứng dụng không tồn tại': 'Application does not exist.',
    'Bạn đã đăng xuất khỏi TẤT CẢ các thiết bị và thu hồi toàn bộ phiên SSO liên kết!': 'You have signed out from ALL devices and revoked all linked SSO sessions!',
    'Bạn đã thực hiện Đăng xuất tập trung (Single Logout - SLO). Toàn bộ phiên làm việc trên các Website liên kết đã tự động hết hạn an toàn (Chống Session Replay Attack)!': 'Single Logout (SLO) completed. All sessions across linked websites have been securely terminated (Session Replay Protection)!',
    'Đăng xuất thành công qua OIDC Single Logout.': 'Successfully signed out via OIDC Single Logout.',
    'Bạn đã đăng xuất an toàn khỏi Cổng SSO và các Website liên kết.': 'You have securely signed out from the SSO Portal and all linked websites.',

    # User Management & Policies
    'Vui lòng nhập đầy đủ Username, Họ tên và Mật khẩu.': 'Please fill in Username, Full Name, and Password.',
    'Tên đăng nhập (UID) không hợp lệ. Chỉ chấp nhận chữ cái thường, số và dấu gạch dưới (3 - 30 ký tự).': 'Invalid Username (UID). Only lowercase letters, numbers, and underscores are allowed (3 - 30 characters).',
    'Nhóm phân quyền không hợp lệ.': 'Invalid permission group.',
    'Tên đăng nhập (UID) không hợp lệ.': 'Invalid Username (UID).',
    'Nhóm quyền khôi phục không hợp lệ.': 'Invalid target restore group.',

    # Audit Integrity
    'Chưa có bản ghi audit nào.': 'No audit records yet.',
}

_FIELD_LABELS_EN = {
    'Họ và tên': 'Full name',
    'Họ (SN)': 'Last name (SN)',
}

_PASSWORD_MISSING_EN = {
    'Ít nhất 1 chữ cái in hoa (A-Z)': 'At least 1 uppercase letter (A-Z)',
    'Ít nhất 1 chữ cái in thường (a-z)': 'At least 1 lowercase letter (a-z)',
    'Ít nhất 1 chữ số (0-9)': 'At least 1 number (0-9)',
    'Ít nhất 1 ký tự đặc biệt (!@#$%^&*...)': 'At least 1 special character (!@#$%^&*...)',
}


def _translate_password_policy(match: re.Match) -> str:
    details = match.group(1)
    parts = []
    for raw_part in details.split(';'):
        part = raw_part.strip()
        if part in _PASSWORD_MISSING_EN:
            parts.append(_PASSWORD_MISSING_EN[part])
        else:
            m_len = re.match(r'^Tối thiểu 12 ký tự \(hiện có:\s*(\d+)\)$', part)
            if m_len:
                parts.append(f'Minimum 12 characters (current: {m_len.group(1)})')
            else:
                parts.append(part)
    return 'Password does not meet security policy: ' + '; '.join(parts) + '.'


def _translate_field_prefix(label: str) -> str:
    return _FIELD_LABELS_EN.get(label, label)


REGEX_VI_TO_EN = [
    # Password policy (standalone and prefixed by create-user error)
    (
        re.compile(r'^Không thể tạo tài khoản "([^"]+)": (.+)$'),
        lambda m: f'Unable to create account "{m.group(1)}": {translate_text(m.group(2), "en")}',
    ),
    (
        re.compile(r'^Mật khẩu chưa đạt chuẩn bảo mật: (.+)\.$'),
        _translate_password_policy,
    ),

    # Person name validation
    (
        re.compile(r'^(.+) không hợp lệ\.$'),
        lambda m: f'{_translate_field_prefix(m.group(1))} is invalid.',
    ),
    (
        re.compile(r'^(.+) chứa ký tự điều khiển hoặc ký tự ẩn không được phép\.$'),
        lambda m: f'{_translate_field_prefix(m.group(1))} contains disallowed control or hidden characters.',
    ),
    (
        re.compile(r'^(.+) không được chứa ký tự thẻ HTML "<" hoặc ">"\.$'),
        lambda m: f'{_translate_field_prefix(m.group(1))} cannot contain HTML tag characters "<" or ">".',
    ),
    (
        re.compile(r'^(.+) không được để trống\.$'),
        lambda m: f'{_translate_field_prefix(m.group(1))} cannot be empty.',
    ),
    (
        re.compile(r'^(.+) phải có độ dài từ (\d+) đến (\d+) ký tự \(hiện có: (\d+)\)\.$'),
        lambda m: f'{_translate_field_prefix(m.group(1))} must be between {m.group(2)} and {m.group(3)} characters (current: {m.group(4)}).',
    ),
    (
        re.compile(r'^(.+) phải chứa ít nhất một chữ cái\.$'),
        lambda m: f'{_translate_field_prefix(m.group(1))} must contain at least one letter.',
    ),

    # Registration / IP lock / Login
    (
        re.compile(r'^Địa chỉ IP của bạn \(([^)]+)\) đang bị tạm chặn do liên quan đến (.+)\. Không thể đăng ký tài khoản mới\.$'),
        lambda m: f'Your IP address ({m.group(1)}) is temporarily blocked in connection with {m.group(2)}. New account registration is disabled.',
    ),
    (
        re.compile(r'^Địa chỉ IP của bạn \(([^)]+)\) đang bị tạm chặn do liên quan đến (.+)\. Vui lòng thử lại sau (\d+) phút!$'),
        lambda m: f'Your IP address ({m.group(1)}) is temporarily blocked in connection with {m.group(2)}. Please try again in {m.group(3)} minute(s)!',
    ),
    (
        re.compile(r'^Địa chỉ IP của bạn \(([^)]+)\) đang bị chặn do liên quan đến tài khoản vi phạm bị cách ly \(([^)]+)\)\. Vui lòng thử lại sau (\d+) phút!$'),
        lambda m: f'Your IP address ({m.group(1)}) is blocked due to a quarantined account ({m.group(2)}). Please try again in {m.group(3)} minute(s)!',
    ),
    (
        re.compile(r'^Địa chỉ IP của bạn \(([^)]+)\) đang bị tạm chặn do liên quan đến (.+)\.$'),
        lambda m: f'Your IP address ({m.group(1)}) is temporarily blocked in connection with {m.group(2)}.',
    ),
    (
        re.compile(r'^ĐỊA CHỈ IP BỊ CHẶN: IP của bạn \(([^)]+)\) đang bị cách ly\. Không được phép truy cập ứng dụng!$'),
        lambda m: f'IP ADDRESS BLOCKED: Your IP ({m.group(1)}) is quarantined. Access to this application is denied!',
    ),
    (
        re.compile(r'^ĐỊA CHỈ IP BỊ CHẶN: IP của bạn \(([^)]+)\) đang bị cách ly\. Không thể truy cập ứng dụng\.$'),
        lambda m: f'IP ADDRESS BLOCKED: Your IP ({m.group(1)}) is quarantined. Cannot access this application.',
    ),
    (
        re.compile(r'^Tên đăng nhập "([^"]+)" là định danh quản trị/hệ thống dành riêng\. Vui lòng chọn tên khác\.$'),
        lambda m: f'Username "{m.group(1)}" is a reserved system/admin identifier. Please choose another name.',
    ),
    (
        re.compile(r'^Tên đăng nhập "([^"]+)" đã tồn tại trong hệ thống\. Vui lòng chọn tên đăng nhập khác\.$'),
        lambda m: f'Username "{m.group(1)}" already exists. Please choose a different username.',
    ),
    (
        re.compile(r'^Chúc mừng bạn đã đăng ký tài khoản "([^"]+)" thành công! Vui lòng đăng nhập để bắt đầu sử dụng Cổng SSO\.$'),
        lambda m: f'Account "{m.group(1)}" registered successfully! Please sign in to start using the SSO Portal.',
    ),
    (
        re.compile(r'^Chúc mừng! Bạn đã đặt lại mật khẩu thành công\. Đã thu hồi toàn bộ phiên đăng nhập cũ \((\d+) phiên ứng dụng\)\. Vui lòng đăng nhập lại bằng mật khẩu mới\.$'),
        lambda m: f'Password reset successful! All previous sessions ({m.group(1)} app session(s)) have been revoked. Please sign in with your new password.',
    ),
    (
        re.compile(r'^Tài khoản hoặc địa chỉ IP đang bị tạm khóa\. Vui lòng thử lại sau (\d+) phút\.$'),
        lambda m: f'Account or IP address is temporarily locked. Please try again in {m.group(1)} minute(s).',
    ),
    (
        re.compile(r'^Chào mừng (.+) đăng nhập thành công!$'),
        lambda m: f'Welcome, {m.group(1)}! Signed in successfully.',
    ),

    # MFA dynamic messages
    (
        re.compile(r'^Tài khoản (\S+) đang bị tạm khóa xác thực MFA do nhập sai quá 3 lần\. Vui lòng thử lại sau (\d+) phút!$'),
        lambda m: f'Account {m.group(1)} is temporarily locked from MFA verification after more than 3 failed attempts. Please try again in {m.group(2)} minute(s)!',
    ),
    (
        re.compile(r'^Tài khoản đang bị tạm khóa xác thực MFA do nhập sai quá 3 lần! Vui lòng thử lại sau (\d+) phút\.$'),
        lambda m: f'Account is temporarily locked from MFA verification after more than 3 failed attempts! Please try again in {m.group(1)} minute(s).',
    ),
    (
        re.compile(r'^Tài khoản đang bị tạm khóa xác thực MFA! Vui lòng thử lại sau (\d+) phút\.$'),
        lambda m: f'Account is temporarily locked from MFA verification! Please try again in {m.group(1)} minute(s).',
    ),
    (
        re.compile(r'^Xác thực 2 lớp \(MFA\) thành công! Chào mừng (.+)\.$'),
        lambda m: f'Two-factor authentication (MFA) succeeded! Welcome, {m.group(1)}.',
    ),
    (
        re.compile(r'^Bạn đã nhập sai mã OTP quá 3 lần! Tài khoản bị tạm khóa xác thực MFA trong (\d+) phút\.$'),
        lambda m: f'Too many invalid OTP attempts (over 3)! MFA verification is temporarily locked for {m.group(1)} minute(s).',
    ),
    (
        re.compile(r'^Bạn đã nhập sai mã OTP quá 3 lần! Chức năng MFA bị tạm khóa trong (\d+) phút\.$'),
        lambda m: f'Too many invalid OTP attempts (over 3)! MFA is temporarily locked for {m.group(1)} minute(s).',
    ),
    (
        re.compile(r'^Mã xác thực 6 chữ số không đúng! Bạn còn (\d+) lần thử trước khi tài khoản bị khóa 10 phút\.$'),
        lambda m: f'Incorrect 6-digit verification code! You have {m.group(1)} attempt(s) remaining before a 10-minute lock.',
    ),
    (
        re.compile(r'^Mã OTP 6 chữ số không khớp! Bạn còn (\d+) lần thử trước khi bị khóa 10 phút\.$'),
        lambda m: f'6-digit OTP code does not match! You have {m.group(1)} attempt(s) remaining before a 10-minute lock.',
    ),
    (
        re.compile(r'^Mã OTP 6 chữ số không đúng! Không thể tắt MFA\. Bạn còn (\d+) lần thử\.$'),
        lambda m: f'Incorrect 6-digit OTP code! Cannot disable MFA. You have {m.group(1)} attempt(s) remaining.',
    ),

    # Logout / Users / Policies
    (
        re.compile(r'^Đã đăng xuất khỏi tất cả các thiết bị và thu hồi (\d+) phiên ứng dụng liên kết\.$'),
        lambda m: f'Signed out from all devices and revoked {m.group(1)} linked app session(s).',
    ),
    (
        re.compile(r'^Đã thêm thành công người dùng (\S+) vào nhóm (\S+)\.$'),
        lambda m: f'Successfully added user {m.group(1)} to group {m.group(2)}.',
    ),
    (
        re.compile(r'^Đã xóa tài khoản (\S+) khỏi LDAP và thu hồi (\d+) phiên đăng nhập liên quan\.$'),
        lambda m: f'Deleted account {m.group(1)} from LDAP and revoked {m.group(2)} related session(s).',
    ),
    (
        re.compile(r'^Đã đưa người dùng (\S+) vào diện cách ly \(VLAN 99\), thu hồi toàn bộ (\d+) phiên SSO và đã chặn IP: (.+)\.$'),
        lambda m: f'Quarantined user {m.group(1)} (VLAN 99), revoked all {m.group(2)} SSO session(s), and blocked IP(s): {m.group(3)}.',
    ),
    (
        re.compile(r'^Đã mở khóa tài khoản (\S+), khôi phục về nhóm (\S+) và giải phóng IP: (.+)\.$'),
        lambda m: f'Unlocked account {m.group(1)}, restored to group {m.group(2)}, and unblocked IP(s): {m.group(3)}.',
    ),
    (
        re.compile(r'^Đã cập nhật chính sách cho nhóm (\S+) thành VLAN (\d+)\. Có hiệu lực ngay lập tức!$'),
        lambda m: f'Updated policy for group {m.group(1)} to VLAN {m.group(2)}. Effective immediately!',
    ),

    # Errors
    (
        re.compile(r'^Lỗi kết nối máy chủ xác thực OpenLDAP: (.+)$'),
        lambda m: f'OpenLDAP authentication server connection error: {m.group(1)}',
    ),
    (
        re.compile(r'^Lỗi khi tạo tài khoản trên OpenLDAP: (.+)$'),
        lambda m: f'Error creating account on OpenLDAP: {m.group(1)}',
    ),
    (
        re.compile(r'^Lỗi kết nối LDAP: (.+)$'),
        lambda m: f'LDAP connection error: {m.group(1)}',
    ),
    (
        re.compile(r'^Lỗi khi thêm người dùng: (.+)$'),
        lambda m: f'Error adding user: {m.group(1)}',
    ),
    (
        re.compile(r'^Lỗi khi xóa người dùng: (.+)$'),
        lambda m: f'Error deleting user: {m.group(1)}',
    ),
    (
        re.compile(r'^Lỗi khi cách ly người dùng: (.+)$'),
        lambda m: f'Error quarantining user: {m.group(1)}',
    ),
    (
        re.compile(r'^Lỗi khi mở khóa: (.+)$'),
        lambda m: f'Error unlocking user: {m.group(1)}',
    ),
    (
        re.compile(r'^Lỗi khi cập nhật chính sách: (.+)$'),
        lambda m: f'Error updating policy: {m.group(1)}',
    ),

    # Audit integrity messages
    (
        re.compile(r'^Toàn bộ (\d+) bản ghi audit log hoàn toàn nguyên vẹn, chuỗi hash SHA-256 hợp lệ\.$'),
        lambda m: f'All {m.group(1)} audit log record(s) are intact; the SHA-256 hash chain is valid.',
    ),
    (
        re.compile(r'^Lỗi liên kết chuỗi tại Record #(\d+): prev_hash \(([^)]+)\) không khớp \(([^)]+)\)$'),
        lambda m: f'Chain continuity error at Record #{m.group(1)}: prev_hash ({m.group(2)}) does not match ({m.group(3)}).',
    ),
    (
        re.compile(r'^Bản ghi Record #(\d+) đã bị làm giả hoặc sửa đổi! Recomputed \(([^)]+)\) != stored \(([^)]+)\)$'),
        lambda m: f'Record #{m.group(1)} has been tampered with or modified! Recomputed ({m.group(2)}) != stored ({m.group(3)}).',
    ),
]


def translate_text(text, lang: str = None) -> str:
    """Dịch chuỗi tiếng Việt sang tiếng Anh khi lang == 'en'. Mặc định giữ nguyên."""
    if not isinstance(text, str) or not text:
        return text
    target = normalize_lang(lang if lang is not None else get_lang())
    if target != 'en':
        return text

    exact = EXACT_VI_TO_EN.get(text)
    if exact is not None:
        return exact

    for pattern, repl in REGEX_VI_TO_EN:
        match = pattern.match(text)
        if match:
            return repl(match) if callable(repl) else match.expand(repl)

    return text
