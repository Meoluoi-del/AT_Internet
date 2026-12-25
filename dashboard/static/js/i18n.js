/* ==========================================================================
   NAC / PTIT IAM — Hệ thống đa ngôn ngữ (Tiếng Việt <-> English)
   Nạp đồng bộ trong <head> để gắn data-lang / lang / cookie ngay trước paint.
   An toàn XSS: chỉ thay đổi nodeValue, document.title và các thuộc tính văn bản
   (placeholder, title, aria-label, data-confirm); tuyệt đối không dùng innerHTML.
   Đồng bộ với backend Flask qua cookie 'nac_lang' và giữa các tab qua localStorage.
   ========================================================================== */
(function () {
  'use strict';

  var STORAGE_KEY = 'nac-lang';
  var COOKIE_NAME = 'nac_lang';
  var DEFAULT_LANG = 'vi';
  var TRANSLATABLE_ATTRS = ['placeholder', 'title', 'aria-label', 'data-confirm'];
  var SKIP_TAGS = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, SVG: 1, TEXTAREA: 1, CODE: 1, PRE: 1 };

  var origTextMap = new WeakMap();
  var origAttrMap = new WeakMap();
  var origTitle = null;
  var observer = null;
  var isApplying = false;

  /* ---------- Từ điển chính xác (VI -> EN) ---------- */
  var EXACT = {
    /* ===== Global / Sidebar / Topbar (base.html) ===== */
    'Hệ sinh thái dịch vụ': 'Service Ecosystem',
    'Đang cách ly (VLAN 99)': 'Quarantined (VLAN 99)',
    'Cổng SSO Launchpad': 'SSO Launchpad',
    'Thư viện Số E-Library': 'E-Library',
    'Cổng VPN Zero-Trust': 'Zero-Trust VPN',
    'Webmail PTIT': 'PTIT Webmail',
    'khóa': 'locked',
    'Bảo mật tài khoản': 'Account Security',
    'Cài đặt 2FA / MFA': '2FA / MFA Settings',
    'Quản trị hệ thống': 'Administration',
    'Tổng quan (Overview)': 'Overview',
    'Tài khoản LDAP': 'LDAP Accounts',
    'Chính sách VLAN': 'VLAN Policies',
    'Log Xác thực (RADIUS)': 'Auth Logs (RADIUS)',
    'Phiên trực tuyến (Acct)': 'Active Sessions (Acct)',
    'Nhật ký Audit Admin': 'Admin Audit Logs',
    'Mở rộng bảo mật': 'Security Extensions',
    'Xác thực 2FA / MFA': '2FA / MFA Security',
    'Cổng SSO Tập trung': 'Central SSO Portal',
    'Phiên:': 'Session:',
    'Cụm Microservices Live': 'Microservices Cluster Live',
    'Chế độ Auditor (Chỉ đọc)': 'Auditor Mode (Read-Only)',
    'Đóng menu điều hướng': 'Close navigation menu',
    'Mở menu điều hướng': 'Open navigation menu',
    'Đăng xuất an toàn (SLO)': 'Sign out securely (SLO)',
    'Đóng thông báo': 'Dismiss notification',
    'Thanh điều hướng hệ thống': 'System navigation',
    'Điều hướng chính': 'Main navigation',
    'Phiên đăng nhập được bảo vệ bằng Cookie HttpOnly + SameSite + thu hồi phiên DB': 'Session protected by HttpOnly + SameSite cookie and database revocation',
    '[CẢNH BÁO MỨC ĐỎ] ACTIVE DEFENSE:': '[RED ALERT] ACTIVE DEFENSE:',
    'Phát hiện tấn công Brute-force trên tài khoản': 'Brute-force attack detected on account',
    'Đang phát hiện cuộc tấn công dò mật khẩu vào tài khoản:': 'Ongoing password guessing attack detected on account:',
    '[GIÁM SÁT THỜI GIAN THỰC]': '[REAL-TIME MONITOR]',
    '(Đạt 6 lần sẽ tự động cô lập sang VLAN 99)': '(At 6 attempts, auto-isolates to VLAN 99)',
    '• Số lần tấn công:': '• Failed attempts:',
    'Xử lý ngay': 'Handle now',
    'Mở khóa / Xử lý ngay': 'Unlock / Handle now',
    'Chế độ sáng': 'Light mode',
    'Chế độ tối': 'Dark mode',
    'Chuyển sang chế độ sáng': 'Switch to light mode',
    'Chuyển sang chế độ tối': 'Switch to dark mode',
    'Chuyển chế độ Sáng / Tối': 'Toggle Light / Dark mode',
    'Ẩn mật khẩu': 'Hide password',
    'Hiện mật khẩu': 'Show password',
    'Đã chép': 'Copied',
    'Đã sao chép khóa bí mật vào bộ nhớ tạm.': 'Secret key copied to clipboard.',
    'Không thể sao chép tự động, vui lòng bôi đen để copy.': 'Unable to copy automatically; please select and copy manually.',

    /* ===== Page <title> ===== */
    'NAC Management Center - PTITHCM Network Security': 'NAC Management Center - PTITHCM Network Security',
    'Tổng quan Hệ thống NAC - PTITHCM Network Security': 'NAC System Overview - PTITHCM Network Security',
    'Quản lý Tài khoản OpenLDAP - PTITHCM Network Security': 'OpenLDAP Account Management - PTITHCM Network Security',
    'Ma trận Chính sách Dynamic VLAN - PTITHCM Network Security': 'Dynamic VLAN Policy Matrix - PTITHCM Network Security',
    'Nhật ký Xác thực RADIUS - PTITHCM Network Security': 'RADIUS Authentication Logs - PTITHCM Network Security',
    'Phiên Truy cập Trực tuyến (Accounting) - PTITHCM Network Security': 'Active Sessions (Accounting) - PTITHCM Network Security',
    'Nhật ký Kiểm toán Thao tác Quản trị (Audit Log) - PTITHCM Network Security': 'Admin Audit Logs - PTITHCM Network Security',
    'Cài đặt Xác thực Đa nhân tố (MFA / 2FA) - PTITHCM Network Security': 'Multi-Factor Authentication (MFA / 2FA) - PTITHCM Network Security',
    'Cổng Single Sign-On (SSO Launchpad) - PTITHCM Network Security': 'Single Sign-On Portal (SSO Launchpad) - PTITHCM Network Security',
    'Đăng nhập - NAC Central Authentication Portal': 'Sign In - NAC Central Authentication Portal',
    'Đăng ký tài khoản mới - NAC Central Authentication Portal': 'Create Account - NAC Central Authentication Portal',
    'Khôi phục mật khẩu - NAC & IAM Central Portal': 'Password Recovery - NAC & IAM Central Portal',
    'Đặt lại mật khẩu mới - NAC & IAM Central Portal': 'Reset Password - NAC & IAM Central Portal',
    'Xác thực Bước 2 (MFA TOTP) - NAC Central Portal': 'Step 2 Verification (MFA TOTP) - NAC Central Portal',
    'Xác nhận Đăng xuất (OIDC SLO) - NAC Central Portal': 'Confirm Sign Out (OIDC SLO) - NAC Central Portal',
    'Cổng Đào tạo & Quản lý Học tập (QLĐT / LMS) - Học viện Công nghệ Bưu chính Viễn thông': 'Academic Portal & LMS (QLĐT) - PTIT',
    'Thư viện Số & Học liệu PTIT (E-Library) - Học viện Công nghệ Bưu chính Viễn thông': 'Digital Library & Learning Resources (E-Library) - PTIT',
    'Cổng Truy cập Từ xa (Zero-Trust VPN Gateway) - Học viện Công nghệ Bưu chính Viễn thông': 'Zero-Trust VPN Gateway - PTIT',
    'Hộp thư đến - PTIT Webmail (Google-like Experience) - Học viện Công nghệ Bưu chính Viễn thông': 'Inbox - PTIT Webmail - PTIT',

    /* ===== Auth Pages (login, register, forgot, reset, mfa_verify, logout_confirm) ===== */
    'Đăng nhập': 'Sign In',
    'Cổng xác thực tập trung cho tài khoản OpenLDAP và SSO.': 'Central authentication portal for OpenLDAP and SSO accounts.',
    'Địa chỉ IP đang bị cách ly / tạm chặn': 'IP address is quarantined / temporarily blocked',
    'Địa chỉ IP của bạn đang bị chặn': 'Your IP address is blocked',
    'do liên quan đến': 'due to',
    'bị đưa vào diện cách ly': 'being quarantined',
    'do vi phạm bảo mật đăng nhập': 'due to a sign-in security violation',
    'Mọi yêu cầu đăng nhập từ IP bị chặn đều bị từ chối. Quản trị viên cần mở khóa qua CLI máy chủ (': 'All sign-in requests from a blocked IP are rejected. Administrators must unlock via server CLI (',
    ') hoặc truy cập từ IP thuộc': ') or access from an IP in',
    'Tên đăng nhập (Username)': 'Username',
    'Mật khẩu (Password)': 'Password',
    'Quên mật khẩu?': 'Forgot password?',
    'Đăng nhập Hệ Thống': 'Sign In to System',
    'Địa chỉ IP đang bị tạm chặn': 'IP address temporarily blocked',
    'Chưa có tài khoản?': 'Don\'t have an account?',
    'Tự đăng ký ngay': 'Register now',
    'Thông tin hạ tầng bảo mật': 'Security infrastructure info',
    'Kiểm soát truy cập mạng & Danh tính tập trung': 'Network Access Control & Central Identity',
    'Hạ tầng tích hợp xác thực đa tầng giúp phân tách vùng mạng động theo vai trò và phát hiện sớm tấn công dò mật khẩu.': 'Multi-layer authentication infrastructure providing dynamic role-based VLAN segmentation and early brute-force detection.',
    'Nguồn danh tính duy nhất (Single Source of Truth) với mật khẩu băm {SSHA}.': 'Single Source of Truth identity directory with {SSHA} password hashing.',
    'Tự động gán VLAN 10/20/30 theo nhóm và cô lập VLAN 99 khi vi phạm.': 'Auto-assigns VLAN 10/20/30 by group and isolates to VLAN 99 on violation.',
    'Đăng nhập 1 lần cho QLĐT, E-Library, VPN, Webmail; hỗ trợ MFA TOTP.': 'Single sign-on for QLĐT, E-Library, VPN, Webmail with MFA TOTP support.',

    /* Register */
    'Đăng ký tài khoản mới': 'Create a New Account',
    'Hệ thống Quản lý Truy cập Mạng & SSO Tập trung': 'Central Network Access Control & SSO System',
    'Tên đăng nhập (Username / UID)': 'Username (UID)',
    'Chữ thường, số, dấu gạch dưới (3 - 30 ký tự, không dấu cách).': 'Lowercase letters, numbers, and underscores (3 - 30 characters, no spaces).',
    'Họ và tên đầy đủ': 'Full Name',
    'Họ tên 2 - 64 ký tự, không chứa ký tự < hoặc >': 'Name must be 2 - 64 characters without < or >',
    'Nguyễn Văn An': 'John Doe',
    'Hòm thư điện tử (Email)': 'Email Address',
    'Phân loại tài khoản & Phân vùng mạng': 'Account Type & Network Segment',
    'Sinh viên': 'Student',
    'Giảng viên': 'Lecturer',
    'VLAN 20 (Học tập)': 'VLAN 20 (Academic)',
    'VLAN 30 (Giảng dạy)': 'VLAN 30 (Faculty)',
    'Chưa nhập': 'Not entered',
    'Đạt chuẩn an toàn (100%)': 'Meets security policy (100%)',
    'Chưa đạt chuẩn': 'Does not meet policy',
    'Tối thiểu 12 ký tự (hoa, thường, số, ký tự đặc biệt)': 'Min 12 chars (upper, lower, number, special)',
    'Chính sách mật khẩu bắt buộc:': 'Required password policy:',
    'Tối thiểu 12 ký tự': 'At least 12 characters',
    'Ít nhất 1 chữ in hoa (A-Z)': 'At least 1 uppercase letter (A-Z)',
    'Gồm chữ thường (a-z) & số (0-9)': 'Lowercase (a-z) & number (0-9)',
    'Ít nhất 1 ký tự đặc biệt (!@#$...)': 'At least 1 special character (!@#$...)',
    'Xác nhận lại mật khẩu': 'Confirm Password',
    'Nhập lại chính xác mật khẩu': 'Re-enter your password exactly',
    'Mật khẩu xác nhận khớp hoàn toàn!': 'Passwords match!',
    'Mật khẩu xác nhận chưa khớp!': 'Passwords do not match!',
    'Tạo Tài Khoản & Tham Gia Hệ Thống': 'Create Account & Join',
    'Đã có tài khoản trên hệ thống?': 'Already have an account?',
    'Quay lại Đăng nhập': 'Back to Sign In',
    'Tài khoản sẽ được tự động đồng bộ vào': 'Your account will automatically sync to',
    ', phân đoạn mạng': ', assign dynamic',
    'VLAN động': 'VLAN',
    'qua FreeRADIUS và kích hoạt quyền truy cập': 'via FreeRADIUS, and activate access to',
    'Cổng SSO PTIT': 'PTIT SSO Portal',

    /* Forgot / Reset Password */
    'Khôi phục mật khẩu': 'Password Recovery',
    'Xác thực danh tính an toàn qua Email trường @ptit.edu.vn': 'Secure identity verification via @ptit.edu.vn email',
    'Yêu Cầu Đã Được Tiếp Nhận': 'Request Received',
    'Nếu tài khoản tồn tại trong hệ thống, hướng dẫn khôi phục mật khẩu (thời hạn 15 phút) đã được gửi tới email đăng ký của bạn. Vui lòng kiểm tra Hộp thư đến (hoặc thư mục Spam/Quảng cáo).': 'If the account exists, password reset instructions (valid for 15 minutes) have been sent to your registered email. Please check your inbox (or spam folder).',
    'Liên kết khôi phục (Demo Lab):': 'Recovery link (Demo Lab):',
    'Sẵn sàng': 'Ready',
    'Mở liên kết đổi mật khẩu ngay': 'Open password reset link now',
    'Quay lại trang Đăng nhập': 'Back to Sign In page',
    'Tên đăng nhập hoặc Email trường': 'Username or University Email',
    'sv_vinh hoặc sv_vinh@ptit.edu.vn': 'sv_vinh or sv_vinh@ptit.edu.vn',
    '* Nhập mã sinh viên / tên đăng nhập OpenLDAP hoặc email PTIT của bạn.': '* Enter your student ID / OpenLDAP username or PTIT email.',
    'Gửi Hướng Dẫn Qua Email': 'Send Recovery Instructions',
    'Tự đăng ký mới →': 'Register new account →',
    'Đặt lại mật khẩu mới': 'Set New Password',
    'Tài khoản:': 'Account:',
    'Mật khẩu mới (New Password)': 'New Password',
    'Nhập mật khẩu mới...': 'Enter new password...',
    'Xác nhận mật khẩu mới': 'Confirm New Password',
    'Nhập lại mật khẩu mới...': 'Re-enter new password...',
    'Quy định mật khẩu an toàn:': 'Password security requirements:',
    'Ít nhất 1 chữ hoa (A-Z)': 'At least 1 uppercase letter (A-Z)',
    'Ít nhất 1 chữ thường (a-z)': 'At least 1 lowercase letter (a-z)',
    'Ít nhất 1 chữ số (0-9)': 'At least 1 number (0-9)',
    'Ít nhất 1 ký tự đặc biệt (!@#$%^&*...)': 'At least 1 special character (!@#$%^&*...)',
    'Cập Nhật Mật Khẩu Mới': 'Update Password',
    'Hủy bỏ và Quay lại Đăng nhập': 'Cancel and Back to Sign In',

    /* MFA Verify & Logout Confirm */
    'Xác thực đa nhân tố (MFA)': 'Multi-Factor Authentication (MFA)',
    'Bảo vệ Lớp 2: Mã TOTP 6 Chữ Số': 'Layer 2 Protection: 6-Digit TOTP Code',
    'Đang xác thực tài khoản:': 'Verifying account:',
    'Vui lòng mở ứng dụng': 'Please open',
    'hoặc': 'or',
    'và nhập mã 6 số hiện thời:': 'and enter the current 6-digit code:',
    'Tài khoản bị tạm khóa xác thực': 'Verification Temporarily Locked',
    'Đã nhập sai mã OTP quá 3 lần liên tiếp. Chức năng xác thực bị khóa an toàn trong': 'Too many invalid OTP attempts (over 3). Verification is locked for',
    '10 phút': '10 minutes',
    'để chống tấn công dò mã.': 'to prevent brute-force guessing.',
    'Mã xác thực TOTP 6 chữ số': '6-digit TOTP verification code',
    'Xác nhận & Hoàn tất Đăng nhập': 'Verify & Complete Sign In',
    'Hủy & Quay lại Đăng nhập': 'Cancel & Back to Sign In',
    'Xác nhận Đăng xuất (SLO)': 'Confirm Sign Out (SLO)',
    'Bạn đang yêu cầu đăng xuất tài khoản': 'You are requesting to sign out account',
    'từ ứng dụng': 'from application',
    'Vui lòng xác nhận để hoàn tất Single Logout an toàn (chống Logout CSRF).': 'Please confirm to complete Single Logout securely (Logout CSRF protection).',
    'Hủy bỏ & Quay lại Cổng SSO': 'Cancel & Return to SSO Portal',

    /* ===== Dashboard Overview (index.html) ===== */
    'Bảng điều khiển trung tâm (AAA Console)': 'Central Console (AAA Console)',
    'Giám sát trạng thái danh tính OpenLDAP, máy chủ FreeRADIUS và phân vùng Dynamic VLAN': 'Monitor OpenLDAP identities, FreeRADIUS servers, and Dynamic VLAN segmentation',
    'Thêm User LDAP': 'Add LDAP User',
    'Cấu hình VLAN': 'Configure VLAN',
    'Tổng tài khoản LDAP': 'Total LDAP Accounts',
    'Phân đoạn VLAN': 'VLAN Segments',
    'Từ chối truy cập': 'Access Rejections',
    'Access-Reject (Hôm nay)': 'Access-Reject (Today)',
    'Tài khoản Cách ly': 'Quarantined Accounts',
    'Nhấn để xem danh sách tài khoản bị cách ly cần mở khóa': 'Click to view quarantined accounts requiring unlock',
    'Nhật ký Xác thực RADIUS Mới nhất': 'Latest RADIUS Auth Logs',
    'Xem toàn bộ log →': 'View all logs →',
    'Thời gian': 'Time',
    'Tài khoản': 'Account',
    'Kết quả xác thực': 'Auth Result',
    'Ghi chú': 'Notes',
    'Chưa phát sinh yêu cầu xác thực nào từ RADIUS client.': 'No authentication requests received from RADIUS clients yet.',
    'Chính sách Dynamic VLAN': 'Dynamic VLAN Policies',
    'Tất cả →': 'All →',
    'Tóm tắt vận hành': 'Operational Summary',
    'Ổn định': 'Healthy',
    'Thư mục danh tính': 'Identity Directory',
    'Dịch vụ xác thực': 'Authentication Service',
    'Chính sách đang áp dụng': 'Active Policies',
    'Cách ly tự động': 'Auto Quarantine',
    'Sau 6 lần thất bại → VLAN 99': 'After 6 failures → VLAN 99',

    /* ===== Users (users.html) ===== */
    'Danh mục Tài khoản OpenLDAP': 'OpenLDAP Accounts',
    'Quản lý vòng đời tài khoản tập trung: tra cứu nhanh, kiểm soát phân vùng VLAN và cơ chế cách ly / mở khóa': 'Centralized account lifecycle: quick search, VLAN control, and quarantine / unlock workflow',
    'Thêm Tài Khoản Mới': 'Add New Account',
    'Tất cả tài khoản LDAP': 'All LDAP Accounts',
    'Bấm để xem toàn bộ →': 'Click to view all →',
    'Đang hoạt động (Có thể cách ly)': 'Active (Can Quarantine)',
    'VLAN 10, 20, 30 • Bấm để lọc': 'VLAN 10, 20, 30 • Click to filter',
    'Đang bị cách ly (Cần mở khóa)': 'Quarantined (Needs Unlock)',
    'VLAN 99 (Quarantine) • Bấm mở khóa →': 'VLAN 99 (Quarantine) • Click to unlock →',
    'Tìm kiếm tài khoản (Username / UID)': 'Search accounts (Username / UID)',
    'Gõ từ khóa để lọc tức thì • Nhấn phím': 'Type to filter instantly • Press',
    'để tìm nhanh': 'for quick search',
    'Tìm kiếm tài khoản theo Username (UID)': 'Search account by Username (UID)',
    'Nhập Username (UID) cần tìm... ví dụ: sv_vinh, admin01, gv_nguyen... (Phím tắt: /)': 'Search Username (UID)... e.g., sv_vinh, admin01, gv_nguyen... (Shortcut: /)',
    'Xóa tìm kiếm': 'Clear search',
    'Phím tắt nhanh': 'Quick shortcut',
    'Sắp xếp danh sách tài khoản': 'Sort account list',
    'Ưu tiên Cách ly (Cần mở khóa)': 'Quarantined first (Needs unlock)',
    'Ưu tiên Hoạt động (Có thể cách ly)': 'Active first (Can quarantine)',
    'Họ tên: A → Z': 'Full Name: A → Z',
    'Họ tên: Z → A': 'Full Name: Z → A',
    'Nhóm phân quyền (Group)': 'Permission Group',
    'Lọc theo nhóm LDAP': 'Filter by LDAP group',
    'Tất cả nhóm': 'All groups',
    'Lọc nhanh:': 'Quick filter:',
    'Tất cả': 'All',
    'Cần Mở Khóa (Cách ly VLAN 99)': 'Needs Unlock (VLAN 99 Quarantine)',
    'Đang Hoạt Động (Có thể cách ly)': 'Active (Can Quarantine)',
    'Hiển thị': 'Showing',
    'Đặt lại': 'Reset',
    'Bấm để sắp xếp theo UID': 'Click to sort by UID',
    'Bấm để sắp xếp theo Họ và Tên': 'Click to sort by Full Name',
    'Họ và Tên': 'Full Name',
    'Bấm để sắp xếp theo Email': 'Click to sort by Email',
    'Hòm thư (Email)': 'Email',
    'Bấm để sắp xếp theo Nhóm': 'Click to sort by Group',
    'Nhóm LDAP': 'LDAP Group',
    'Bấm để sắp xếp theo VLAN': 'Click to sort by VLAN',
    'Bấm để sắp xếp theo Trạng thái': 'Click to sort by Status',
    'Trạng thái': 'Status',
    'Thao tác': 'Actions',
    'Bị cách ly (VLAN 99)': 'Quarantined (VLAN 99)',
    'Hoạt động': 'Active',
    'Mở khóa': 'Unlock',
    'Mở khóa tài khoản và khôi phục quyền truy cập': 'Unlock account and restore network access',
    'Cách ly': 'Quarantine',
    'Chuyển vào diện cách ly (VLAN 99)': 'Move account to quarantine (VLAN 99)',
    'Xóa tài khoản vĩnh viễn': 'Delete account permanently',
    'Chỉ xem': 'View only',
    'Không tìm thấy tài khoản phù hợp': 'No matching accounts found',
    'Không có tài khoản nào khớp với điều kiện tìm kiếm hoặc bộ lọc.': 'No accounts match your search query or filters.',
    'Hiện tại không có tài khoản nào trong diện cách ly (VLAN 99).': 'There are currently no accounts in quarantine (VLAN 99).',
    'Không có tài khoản nào phù hợp với bộ lọc đã chọn.': 'No accounts match the selected filter.',
    'Xóa bộ lọc & Hiển thị tất cả': 'Clear filters & Show all',
    'Mở Khóa Tài Khoản LDAP': 'Unlock LDAP Account',
    'Đóng hộp thoại mở khóa': 'Close unlock dialog',
    'Khôi phục quyền truy cập mạng': 'Restore network access',
    'Chọn nhóm quyền khôi phục (Target Group)': 'Select target restore group',
    'sinhvien (VLAN 20 - Học tập)': 'sinhvien (VLAN 20 - Student)',
    'giangvien (VLAN 30 - Nghiệp vụ)': 'giangvien (VLAN 30 - Faculty)',
    'quantri (VLAN 10 - Quản trị mạng)': 'quantri (VLAN 10 - Admin)',
    'quarantine (VLAN 99 - Cách ly)': 'quarantine (VLAN 99 - Quarantine)',
    'Người dùng sẽ được chuyển ra khỏi nhóm': 'The user will be removed from',
    'và kết nối vào VLAN chỉ định.': 'and assigned to the selected VLAN.',
    'Hủy': 'Cancel',
    'Xác nhận Mở Khóa': 'Confirm Unlock',
    'Thêm Tài Khoản Mới vào LDAP': 'Add New Account to LDAP',
    'Đóng hộp thoại thêm tài khoản': 'Close add account dialog',
    'Chỉ chấp nhận chữ cái thường, số và dấu gạch dưới (3 - 30 ký tự)': 'Only lowercase letters, numbers, and underscores (3 - 30 characters)',
    'Họ (SN)': 'Last Name (SN)',
    'Tối đa 64 ký tự, không chứa ký tự < hoặc >': 'Max 64 characters without < or >',
    'Mật khẩu ban đầu': 'Initial Password',
    'Tối thiểu 12 ký tự | Có chữ in hoa (A-Z)': 'Min 12 characters | Uppercase letter (A-Z)',
    'Gồm chữ thường (a-z) & số (0-9) | Ký tự đặc biệt (!@#$...)': 'Lowercase (a-z) & number (0-9) | Special character (!@#$...)',
    'Tự động mã hóa chuẩn {SSHA} với Salt ngẫu nhiên trước khi lưu vào LDAP.': 'Automatically hashed with salted {SSHA} before saving to LDAP.',
    'Tạo User LDAP': 'Create LDAP User',

    /* ===== Policies (policies.html) ===== */
    'Ma trận Chính sách Phân quyền Mạng (Policy Matrix)': 'Network Access Policy Matrix',
    'Cấu hình ánh xạ giữa Nhóm LDAP và Phân đoạn VLAN động (RFC 2868 / RFC 3580) cấp phát bởi FreeRADIUS': 'Map LDAP groups to dynamic VLAN segments (RFC 2868 / RFC 3580) issued by FreeRADIUS',
    'Dải địa chỉ IP (CIDR)': 'IP Subnet (CIDR)',
    'Thời lượng phiên (Session-Timeout)': 'Session Timeout',
    'Thời gian rảnh tối đa (Idle-Timeout)': 'Idle Timeout',
    'Mô tả đặc quyền mạng': 'Network privilege description',
    'Hiệu chỉnh VLAN': 'Edit VLAN',
    'Cập nhật Chính sách Dynamic VLAN': 'Update Dynamic VLAN Policy',
    'Đóng hộp thoại cập nhật chính sách': 'Close policy dialog',
    'Tên phân đoạn VLAN': 'VLAN Segment Name',
    'Mã VLAN ID gán động (1 - 4094)': 'Dynamic VLAN ID (1 - 4094)',
    'Tự động cập nhật bảng policy_matrix và có hiệu lực ngay ở lần xác thực tiếp theo.': 'Automatically updates policy_matrix and takes effect on the next authentication.',
    'Lưu Chính Sách': 'Save Policy',

    /* ===== Logs (logs.html) ===== */
    'Nhật ký Xác thực Mạng (RADIUS Post-Auth)': 'Network Authentication Logs (RADIUS Post-Auth)',
    'Truy vết thời gian thực mọi yêu cầu đăng nhập qua máy chủ FreeRADIUS (bảng radpostauth)': 'Real-time trace of all authentication requests through FreeRADIUS (radpostauth)',
    'Lọc nhật ký theo Username': 'Filter logs by Username',
    'Lọc theo Username...': 'Filter by Username...',
    'Lọc': 'Filter',
    'Xóa lọc': 'Clear',
    'Thời điểm (Timestamp)': 'Timestamp',
    'Tài khoản (Username)': 'Username',
    'Mật khẩu nhập (Masked)': 'Password (Masked)',
    'Không tìm thấy bản ghi xác thực nào.': 'No authentication log records found.',

    /* ===== Sessions (sessions.html) ===== */
    'Phiên Truy cập Đang hoạt động (RADACCT)': 'Active Sessions (RADACCT)',
    'Giám sát các phiên làm việc mạng chưa ngắt kết nối theo giao thức RADIUS Accounting (RFC 2866)': 'Monitor active network sessions via RADIUS Accounting (RFC 2866)',
    'IP Thiết bị (NAS)': 'NAS IP',
    'IP Cấp phát': 'Assigned IP',
    'Thời điểm bắt đầu': 'Start Time',
    'Thời lượng (s)': 'Duration (s)',
    'Lưu lượng (In/Out)': 'Traffic (In/Out)',
    'Hiện không có phiên kết nối trực tuyến nào được báo cáo bởi NAS.': 'No active online sessions are currently reported by NAS.',

    /* ===== Audit (audit.html) ===== */
    'Nhật ký Kiểm toán Quản trị (Audit Logs)': 'Admin Audit Logs',
    'Cơ chế bảo vệ tính toàn vẹn (Integrity) và chống chối bỏ (Non-repudiation) với chuỗi mật mã SHA-256 Hash-Chain': 'Integrity and non-repudiation protection using a SHA-256 hash chain',
    'Hash-Chain Chống Chối Bỏ': 'Non-Repudiation Hash Chain',
    'Bảng chỉ ghi (Append-Only)': 'Append-Only Table',
    'Xác thực mật mã toàn vẹn (SHA-256 Hash-Chain):': 'Cryptographic Integrity Verification (SHA-256 Hash-Chain):',
    'Chuỗi nguyên vẹn (Verified)': 'Chain Verified',
    'Cảnh báo xâm phạm toàn vẹn (Tamper Detected):': 'Integrity Violation Alert (Tamper Detected):',
    'Phát hiện sửa đổi': 'Tamper Detected',
    'Thời điểm (UTC+7)': 'Time (UTC+7)',
    'Người thực hiện (Actor)': 'Actor',
    'Hành động (Action)': 'Action',
    'Đối tượng (Target)': 'Target',
    'Chi tiết thay đổi': 'Change Details',
    'IP Nguồn': 'Source IP',
    'Chưa có nhật ký audit nào được ghi nhận.': 'No audit logs have been recorded yet.',

    /* ===== MFA Setup (mfa_setup.html) ===== */
    'Xác thực Đa nhân tố (MFA / 2FA TOTP)': 'Multi-Factor Authentication (MFA / 2FA TOTP)',
    'Bảo vệ tài khoản cấp cao theo chuẩn thời gian thực RFC 6238 (Tương thích Google Authenticator, Microsoft Authenticator)': 'Protect privileged accounts using RFC 6238 TOTP (Google & Microsoft Authenticator compatible)',
    'MFA Đang Bật (Bảo vệ Hoạt động)': 'MFA Enabled (Protection Active)',
    'MFA Chưa Kích Hoạt (Khuyên dùng)': 'MFA Not Enabled (Recommended)',
    'Quét mã QR với ứng dụng Authenticator': 'Scan QR code with Authenticator app',
    'Vì lý do bảo mật, khóa bí mật TOTP và mã QR đã được': 'For security reasons, the TOTP secret key and QR code are',
    'ẩn hoàn toàn': 'completely hidden',
    'và mã hóa trong cơ sở dữ liệu sau khi kích hoạt.': 'and encrypted in the database once enabled.',
    'Sử dụng ứng dụng': 'Use',
    'trên điện thoại thông minh để quét mã QR bên dưới:': 'on your phone to scan the QR code below:',
    'Khóa bí mật đang được bảo vệ': 'Secret key is protected',
    'Để chuyển sang thiết bị Authenticator mới, hãy xác thực mã OTP 6 số ở cột bên cạnh để tắt MFA, sau đó thiết lập lại với khóa mới.': 'To move to a new Authenticator device, verify a 6-digit OTP code on the right to disable MFA, then re-enroll with a new key.',
    'Khóa bí mật thủ công (Secret Key Base32)': 'Manual Secret Key (Base32)',
    'Mã số biến thiên ngẫu nhiên mỗi 30 giây (Chuẩn TOTP RFC 6238).': 'Codes rotate randomly every 30 seconds (TOTP RFC 6238).',
    'Xác nhận & Kích hoạt': 'Verify & Enable',
    'Tài khoản của bạn đã được bảo vệ bằng 2 lớp!': 'Your account is protected with 2FA!',
    'Mỗi khi đăng nhập từ trình duyệt mới hoặc mở tab mới, hệ thống sẽ yêu cầu bạn cung cấp mã xác thực 6 số hiển thị trên điện thoại.': 'Each time you sign in from a new browser or session, you will be prompted for the 6-digit code on your phone.',
    'Bạn có chắc chắn muốn tắt xác thực 2 lớp? Khóa bí mật hiện tại sẽ bị hủy và tài khoản sẽ giảm mức độ an toàn.': 'Are you sure you want to disable 2FA? The current secret key will be revoked and account security will be reduced.',
    'Nhập mã OTP 6 chữ số để xác nhận tắt MFA': 'Enter 6-digit OTP code to confirm disabling MFA',
    'Tắt Xác thực Đa nhân tố (MFA)': 'Disable Multi-Factor Authentication (MFA)',
    'Nhập mã 6 chữ số đang hiển thị trên ứng dụng Authenticator để hoàn tất việc kết nối:': 'Enter the 6-digit code shown in your Authenticator app to complete setup:',
    'Mã xác thực 6 chữ số (OTP Code)': '6-digit verification code (OTP)',
    'Kích hoạt Bảo vệ MFA Ngay': 'Enable MFA Protection Now',
    'Lưu ý bảo mật:': 'Security note:',
    'Khóa bí mật này được mã hóa Fernet (': 'This secret key is Fernet-encrypted (',
    ') trong CSDL và bị ẩn ngay sau khi kích hoạt. Nếu đổi điện thoại, hãy tắt MFA bằng mã OTP hiện hành rồi thiết lập khóa mới.': ') in the database and hidden once enabled. If changing phones, disable MFA with your current OTP and enroll a new key.',

    /* ===== SSO Portal & Demo ===== */
    'Hạ tầng Quản lý Danh tính Tập trung (Identity Provider - IdP) theo chuẩn OAuth 2.0 & OpenID Connect': 'Centralized Identity Provider (IdP) compliant with OAuth 2.0 & OpenID Connect',
    'Khách vãng lai': 'Guest',
    'Đang bị cách ly (VLAN 99)': 'Quarantined (VLAN 99)',
    'CẢNH BÁO BẢO MẬT NAC: Tài khoản và địa chỉ IP của bạn đã bị đưa vào diện': 'NAC SECURITY WARNING: Your account and IP address have been placed in',
    'Cách ly (VLAN 99)': 'Quarantine (VLAN 99)',
    '. Toàn bộ quyền truy cập vào các ứng dụng nội bộ (QLĐT, Thư viện số, VPN, Webmail) đã bị phong tỏa để đảm bảo an ninh mạng. Vui lòng liên hệ Quản trị viên để được mở khóa.': '. All access to internal applications (QLĐT, E-Library, VPN, Webmail) has been blocked. Please contact an Administrator to unlock.',
    'Phiên SSO đang hoạt động. Bạn có thể truy cập bất kỳ ứng dụng nào bên dưới chỉ với': 'Your SSO session is active. Access any application below with',
    '1-chạm': '1-click',
    'mà không cần nhập lại mật khẩu!': 'without re-entering your password!',
    'Đăng xuất tập trung (SLO)': 'Single Logout (SLO)',
    'Đăng xuất tất cả': 'Sign out everywhere',
    'Thu hồi toàn bộ phiên đăng nhập của tài khoản trên mọi thiết bị': 'Revoke all sessions for this account on every device',
    'Bạn có chắc chắn muốn Đăng xuất tập trung (Single Logout)? Toàn bộ phiên trên TẤT CẢ các website sẽ tự động hết hạn!': 'Are you sure you want to perform Single Logout (SLO)? All sessions across ALL linked websites will expire immediately!',
    'Bạn có chắc chắn muốn Đăng xuất tập trung (Single Logout)? Thao tác này sẽ tự động hủy phiên làm việc trên TOÀN BỘ các website trong hệ thống!': 'Are you sure you want to perform Single Logout (SLO)? This will terminate sessions across ALL linked websites in the system!',
    'Bạn có chắc chắn muốn đăng xuất khỏi TẤT CẢ các thiết bị và trình duyệt khác đang đăng nhập tài khoản này?': 'Are you sure you want to sign out of ALL other devices and browsers using this account?',
    'Chống Session Replay': 'Replay Protected',
    'Các Ứng dụng Liên kết Doanh nghiệp (SSO Connected Apps)': 'Enterprise Connected Apps (SSO)',
    'Bị khóa cách ly (VLAN 99)': 'Locked (Quarantined VLAN 99)',
    'Tài khoản đang trong diện cách ly VLAN 99. Toàn bộ dịch vụ mạng đã bị phong tỏa!': 'Account is quarantined on VLAN 99. All network services are blocked!',
    'Truy cập Website': 'Launch App',
    'Đăng nhập thành công qua Single Sign-On (SSO / OIDC)': 'Signed in successfully via Single Sign-On (SSO / OIDC)',
    'Thông tin Danh tính nhận từ Identity Provider (IdP Claims)': 'Identity Claims from Identity Provider (IdP Claims)',
    'Tài khoản (sub):': 'Account (sub):',
    'Email trường:': 'University email:',
    'Nhóm LDAP (Group):': 'LDAP Group:',
    'Phân vùng mạng động (Dynamic VLAN):': 'Dynamic VLAN:',
    'Không cần nhập lại mật khẩu nhờ cơ chế SSO tập trung.': 'No password re-entry needed thanks to centralized SSO.',
    'Về Cổng SSO Launchpad': 'Back to SSO Launchpad',

    /* ===== Shared SSO Apps Header/Footer (apps/base_app.html) ===== */
    'Xác thực tập trung qua OpenID Connect & RADIUS Dynamic VLAN': 'Centralized auth via OpenID Connect & RADIUS Dynamic VLAN',
    'Cổng SSO': 'SSO Portal',
    'Đăng xuất (SLO)': 'Sign Out (SLO)',
    'Cơ chế Đăng nhập & Đăng xuất một lần (SSO / SLO) đang hoạt động:': 'Single Sign-On & Single Logout (SSO / SLO) active:',
    'Bạn chỉ cần đăng nhập 1 lần tại Cổng SSO để dùng tất cả dịch vụ. Khi bấm': 'Sign in once at the SSO Portal to access all services. Clicking',
    ', phiên trên tất cả các Website liên kết sẽ tự động bị hủy để chống tấn công chiếm phiên (Session Replay Attack).': ' automatically revokes sessions across all linked websites to prevent Session Replay Attacks.',
    'Học viện Công nghệ Bưu chính Viễn thông - Hệ thống Single Sign-On OIDC': 'PTIT - OpenID Connect Single Sign-On System',

    /* ===== QLĐT / LMS (apps/qldt.html) ===== */
    'Cổng Đào tạo & Học tập trực tuyến (QLĐT / LMS)': 'Academic Portal & LMS (QLĐT)',
    'Mã định danh sinh viên / cán bộ:': 'Student / Staff ID:',
    'Khóa học:': 'Cohort:',
    'Hệ đào tạo:': 'Program:',
    'Đại học Chính quy': 'Full-time Undergraduate',
    'Đang theo học': 'Enrolled',
    'Tín chỉ tích lũy': 'Credits Earned',
    'Điểm CPA': 'GPA (4.0)',
    'Xếp loại': 'Standing',
    'Giỏi': 'Good',
    'Thời Khóa Biểu & Lớp Học Tuần Này': 'Weekly Schedule & Classes',
    'Học kỳ 1 - Năm 2026': 'Semester 1 - 2026',
    'Vào lớp LMS': 'Join LMS',
    'Tài liệu tuần 8': 'Week 8 Materials',
    'Nộp bài tập': 'Submit Assignment',
    'An toàn & Bảo mật Mạng máy tính (NT208)': 'Network Security (NT208)',
    'Mật mã học & Ứng dụng Chữ ký số (CR301)': 'Cryptography & Digital Signatures (CR301)',
    'Quản trị Mạng Doanh nghiệp & 802.1X NAC (NA405)': 'Enterprise Networking & 802.1X NAC (NA405)',
    'Bảng Điểm Học Phần Gần Nhất': 'Recent Course Grades',
    'Đã cập nhật ngày hôm nay': 'Updated today',
    'Mã HP': 'Code',
    'Tên Môn Học': 'Course Name',
    'Số TC': 'Credits',
    'Chuyên cần': 'Attendance',
    'Giữa kỳ': 'Midterm',
    'Cuối kỳ': 'Final',
    'Tổng kết (Chữ)': 'Total (Grade)',
    'An toàn Mạng máy tính': 'Computer Network Security',
    'Mật mã học Ứng dụng': 'Applied Cryptography',
    'Quản trị Mạng & 802.1X NAC': 'Network Admin & 802.1X NAC',
    'Thông Báo Đào Tạo Mới Nhất': 'Latest Academic Announcements',
    '15/11/2026 - Phòng Giáo vụ': 'Nov 15, 2026 - Academic Office',
    'Lịch thi sát hạch chứng chỉ ATTT Quốc tế': 'International Cybersecurity Certification Exam Schedule',
    'Sinh viên đủ điều kiện đạt CPA >= 3.2 được đăng ký thi chứng chỉ Security+ miễn phí.': 'Eligible students with GPA >= 3.2 can register for the Security+ exam for free.',
    '14/11/2026 - Trung tâm Khảo thí': 'Nov 14, 2026 - Testing Center',
    'Khai báo phòng thi Học kỳ 1 qua SSO': 'Semester 1 Exam Room Registration via SSO',
    'Học viện áp dụng quy chế nhận diện vân tay & xác thực qua Cổng SSO tập trung.': 'The institute uses biometric check-in and centralized SSO authentication.',
    'Bảo Mật Phiên SSO & SLO': 'SSO & SLO Session Security',
    'Website QLĐT được liên kết với Cổng SSO PTIT. Khi bạn bấm nút': 'QLĐT is connected to PTIT SSO. When you click',
    ', mã định danh phiên và token RS256 sẽ được thu hồi trên cơ sở dữ liệu để chống kẻ tấn công phát lại (Session Replay).': ', the session ID and RS256 token are revoked in the database to prevent replay attacks.',
    'Thuật toán chữ ký': 'Signing Algorithm',
    'Mã Token JTI': 'Token JTI',

    /* ===== E-Library (apps/elibrary.html) ===== */
    'Thư viện Số & Học liệu trực tuyến (E-Library)': 'Digital Library & Learning Resources (E-Library)',
    'Kho Tài liệu Số chuyên ngành An toàn Thông tin': 'Cybersecurity Digital Repository',
    'Tra cứu giáo trình, bài báo khoa học IEEE, tiêu chuẩn NIST và đồ án tốt nghiệp xuất sắc': 'Search textbooks, IEEE papers, NIST standards, and top capstone theses',
    'Tìm kiếm tài liệu số': 'Search digital library',
    'Tìm kiếm giáo trình, luận văn, mã tài liệu (VD: 802.1X, Cryptography, Radius)...': 'Search textbooks, theses, codes (e.g., 802.1X, Cryptography, Radius)...',
    'Tìm kiếm': 'Search',
    'Thẻ Bạn Đọc Điện Tử': 'Digital Library Card',
    'Đang kích hoạt': 'Active',
    'Chủ thẻ': 'Cardholder',
    'Quyền tải tài liệu': 'Download Access',
    '(Toàn quyền)': '(Full Access)',
    '(Giảng dạy)': '(Faculty)',
    '(Sinh viên)': '(Student)',
    'Sách đang mượn': 'Borrowed Books',
    '02 quyển (Còn 12 ngày)': '02 books (12 days left)',
    'Tổng cộng: 1,420 tài liệu số': 'Total: 1,420 digital items',
    'Giáo trình chính': 'Core Textbook',
    'Mã: ATTT-2026-01': 'Code: ATTT-2026-01',
    'Tiêu chuẩn quốc tế': 'International Standard',
    'Mã: NIST-SP-800': 'Code: NIST-SP-800',
    'Đồ án xuất sắc': 'Featured Thesis',
    'Mã: D22-LVTN-09': 'Code: D22-LVTN-09',
    'Tự do đọc trực tuyến': 'Free online reading',
    'Học liệu mở': 'Open resource',
    'Tải về': 'Download',
    'Đọc ngay': 'Read now',

    /* ===== VPN (apps/vpn.html) ===== */
    'Cổng Kết nối Từ xa Zero-Trust (VPN Gateway)': 'Zero-Trust Remote Access (VPN Gateway)',
    'Đường truyền VPN đang hoạt động': 'VPN Tunnel Active',
    'Đường hầm mã hóa bảo mật từ xa kết nối vào mạng nội bộ Học viện PTIT': 'Encrypted remote tunnel connected to the PTIT internal network',
    'IP Ảo Cấp Phát:': 'Assigned Virtual IP:',
    'Giao thức:': 'Protocol:',
    'Đang Kết Nối': 'Connected',
    'Ngắt & SLO': 'Disconnect & SLO',
    'Thống Kê Băng Thông & Tải Trọng Đường Hầm (Real-time Tunnel Traffic)': 'Real-time Tunnel Traffic & Bandwidth',
    'Độ trễ Ping:': 'Ping Latency:',
    'Tốc độ Tải xuống': 'Download Speed',
    'Tốc độ Tải lên': 'Upload Speed',
    'Lưu lượng phiên': 'Session Traffic',
    'Thời gian kết nối': 'Uptime',
    'Kiểm Soát Tuân Thủ An Ninh Mạng Zero-Trust (NAC Posture)': 'Zero-Trust NAC Posture Check',
    'Xác thực Định danh Tập trung (Identity Assertion)': 'Centralized Identity Assertion',
    'Xác thực thành công qua OpenID Connect RS256 token cấp cho tài khoản:': 'Authenticated via OpenID Connect RS256 token issued for account:',
    'Chính sách Phân vùng Mạng Động (Dynamic VLAN Segmentation)': 'Dynamic VLAN Segmentation Policy',
    'Phân định vùng mạng tự động: Gán vào': 'Auto-segmented: Assigned to',
    'Kiểm tra Trạng thái Cách ly (Quarantine Security Check)': 'Quarantine Security Check',
    'Không phát hiện hành vi dò quét mật khẩu hoặc brute-force. Trạng thái: An toàn.': 'No password guessing or brute-force activity detected. Status: Safe.',
    'Tài Nguyên Mạng Cho Phép': 'Allowed Network Resources',
    '10.0.20.0/24 (Học tập & LMS)': '10.0.20.0/24 (Academic & LMS)',
    '10.0.30.0/24 (Thư viện & Học liệu)': '10.0.30.0/24 (Library & Resources)',
    '10.0.10.0/24 (Quản trị Hệ thống)': '10.0.10.0/24 (System Admin)',
    'Cho phép': 'Allowed',
    'Chặn': 'Blocked',
    'Chống Chiếm Phiên VPN (SLO)': 'VPN Session Replay Protection (SLO)',
    'Khi bạn nhấn nút': 'When you click',
    ', phiên VPN cùng tất cả token liên kết sẽ bị thu hồi ngay lập tức trên máy chủ RADIUS và IdP. Kẻ tấn công trên mạng công cộng không thể dùng lại token cũ (Replay) để mở lại kết nối VPN trái phép.': ', your VPN session and linked tokens are immediately revoked on RADIUS and IdP, preventing attackers from replaying old tokens.',

    /* ===== Webmail (apps/webmail.html) ===== */
    'Hệ thống Thư điện tử - PTIT Google Mail & Security Hub': 'PTIT Webmail & Security Hub',
    'Tìm kiếm trong thư': 'Search mail',
    'Tìm kiếm trong thư (tiêu đề, người gửi, từ khóa an ninh)...': 'Search mail (subject, sender, security keywords)...',
    'Mạng:': 'Network:',
    'Làm mới hộp thư': 'Refresh mailbox',
    'Soạn Thư Mới': 'Compose',
    'Thư mục hộp thư': 'Mailbox folders',
    'Hộp thư đến': 'Inbox',
    'Có gắn dấu sao': 'Starred',
    'Đã gửi': 'Sent',
    'Thư nháp': 'Drafts',
    'Thư rác (Spam)': 'Spam',
    'Thùng rác': 'Trash',
    'Bảo mật hệ thống': 'System Security',
    'Thử Khôi Phục Mật Khẩu': 'Try Password Reset',
    'Dung lượng Google:': 'Storage Used:',
    'Chọn tất cả thư': 'Select all messages',
    'Làm mới': 'Refresh',
    'Đánh dấu đã đọc': 'Mark as read',
    'Xóa thư chọn': 'Delete selected',
    'Xóa thư đã chọn': 'Delete selected messages',
    'Phân loại thư': 'Mail categories',
    'Hộp thư chính': 'Primary',
    'Thông báo & Đào tạo': 'Updates & Academic',
    'Xác thực email': 'Email verification',
    '15 phút': '15 min',
    'Mới nhận': 'Just now',
    'Hôm nay': 'Today',
    'Hôm qua': 'Yesterday',
    'Đào tạo': 'Academic',
    'Học tập': 'Study',
    'Hệ thống Giám sát NAC PTIT': 'PTIT NAC Monitoring System',
    'Trung tâm Quản trị Danh tính (IdP)': 'Identity Provider Center (IdP)',
    'Phòng Giáo vụ & Đào tạo PTIT': 'PTIT Academic Affairs Office',
    'Đang hiển thị thư trong Hộp thư đến': 'Showing messages in Inbox',
    'Quay lại': 'Back',
    'Xóa thư này': 'Delete this message',
    'In thư': 'Print message',
    'Tiêu đề email': 'Email subject',
    'Hệ thống An ninh Mạng PTIT': 'PTIT Network Security System',
    'gửi đến:': 'to:',
    'Trả lời (Reply)': 'Reply',
    'Chuyển tiếp (Forward)': 'Forward',
    'Thư Mới (New Message)': 'New Message',
    'Thu nhỏ': 'Minimize',
    'Thu nhỏ hộp soạn thư': 'Minimize compose',
    'Đóng': 'Close',
    'Đóng hộp soạn thư': 'Close compose',
    'Đến (To):': 'To:',
    'Tiêu đề:': 'Subject:',
    'Tiêu đề thư...': 'Subject...',
    'Nội dung thư': 'Message body',
    'Nội dung thư của bạn...': 'Write your message...',
    'Gửi': 'Send',
    'Đính kèm tệp': 'Attach file',
    'Hủy thư': 'Discard draft',
    'Thông báo': 'Notification',
    'Bỏ gắn dấu sao': 'Remove star',
    'Gắn dấu sao': 'Add star',
    'Đã in thư thành công (Mock Print)': 'Email printed (Mock Print)',
    'Đã đính kèm tệp tin': 'File attached',
    'Vui lòng nhập địa chỉ người nhận!': 'Please enter a recipient address!',
    'Vui lòng chọn ít nhất 1 thư để xóa.': 'Please select at least 1 message to delete.',
    'Đã chuyển thư vào Thùng rác.': 'Message moved to Trash.',
    'Đang hiển thị các thư có gắn dấu sao': 'Showing starred messages',
    'Đang hiển thị Thư đã gửi': 'Showing sent messages',
    'Thùng rác đang trống': 'Trash is empty',
    'Đã gắn dấu sao': 'Star added',
    'Đã bỏ gắn dấu sao': 'Star removed',
    'Đã gửi thư thành công!': 'Message sent successfully!',
    'Đã đánh dấu đã đọc.': 'Marked as read.',
    'Đang đồng bộ hộp thư mới nhất...': 'Syncing latest mailbox...',
    'Hộp thư đã cập nhật đầy đủ!': 'Mailbox is up to date!',
    'Vừa xong': 'Just now',
    '(Không có tiêu đề)': '(No subject)',
    '(Không có nội dung)': '(No content)',

    /* ===== Backend exact flash strings (for instant EN <-> VI reverse toggle) ===== */
    'Vui lòng đăng nhập để tiếp tục truy cập.': 'Please sign in to continue.',
    'Phiên làm việc đã hết hạn hoặc bị thu hồi. Vui lòng đăng nhập lại.': 'Your session has expired or been revoked. Please sign in again.',
    'Từ chối quyền truy cập! Trang này chỉ dành cho Quản trị viên hệ thống.': 'Access denied! This page is restricted to System Administrators.',
    'Từ chối quyền truy cập! Vai trò Kiểm toán (Auditor) chỉ được xem, không được chỉnh sửa.': 'Access denied! The Auditor role is read-only and cannot make changes.',
    'Tên đăng nhập hoặc mật khẩu không chính xác.': 'Incorrect username or password.',
    'Bạn đã nhập sai quá số lần cho phép! Quyền đăng nhập tạm thời bị khóa trong 60 phút.': 'Too many failed attempts! Sign-in is temporarily locked for 60 minutes.',
    'Nếu tài khoản tồn tại trong hệ thống, hướng dẫn khôi phục mật khẩu đã được gửi đến email đăng ký của bạn.': 'If the account exists in our system, password reset instructions have been sent to your registered email.',
    'Chưa có bản ghi audit nào.': 'No audit records yet.',
    'Bạn đã đăng xuất an toàn khỏi Cổng SSO và các Website liên kết.': 'You have securely signed out from the SSO Portal and all linked websites.',
    'Đăng xuất thành công qua OIDC Single Logout.': 'Successfully signed out via OIDC Single Logout.'
  };

  /* ---------- Biểu thức chính quy cho chuỗi động (VI -> EN) ---------- */
  var PATTERNS = [
    { re: /^Thời gian còn lại: ~(\d+) phút$/, fn: function (m) { return 'Time remaining: ~' + m[1] + ' min'; } },
    { re: /^Tối thiểu 12 ký tự \((\d+)\/12\)$/, fn: function (m) { return 'At least 12 characters (' + m[1] + '/12)'; } },
    { re: /^Đã thử sai (\d+)\/3 lần \(Quá 3 lần sẽ khóa 10 phút\)$/, fn: function (m) { return 'Failed attempts: ' + m[1] + '/3 (Locked for 10 min after 3)'; } },
    { re: /^Ưu tiên: (\d+)$/, fn: function (m) { return 'Priority: ' + m[1]; } },
    { re: /^(\d+) phân đoạn VLAN$/, fn: function (m) { return m[1] + ' VLAN segment(s)'; } },
    { re: /^Đang bị tấn công \((\d+)\/(\d+) lần\)$/, fn: function (m) { return 'Under attack (' + m[1] + '/' + m[2] + ' attempts)'; } },
    { re: /^\((\d+) lần thất bại liên tiếp - ĐÃ VƯỢT NGƯỠNG 6 LẦN\)\. Đã tự động kích hoạt cô lập sang$/, fn: function (m) { return '(' + m[1] + ' consecutive failures - EXCEEDED THRESHOLD OF 6). Auto-isolated to'; } },
    { re: /^Bạn có chắc chắn muốn xóa tài khoản (\S+) khỏi LDAP\?$/, fn: function (m) { return 'Are you sure you want to delete account ' + m[1] + ' from LDAP?'; } },
    { re: /^Xóa tài khoản (\S+)$/, fn: function (m) { return 'Delete account ' + m[1]; } },
    { re: /^CẢNH BÁO AN TOÀN:\nBạn có chắc chắn muốn CÁCH LY tài khoản '([^']+)'\?\nThiết bị sẽ bị chuyển ngay sang VLAN 99 \(Quarantine\)\.$/, fn: function (m) { return 'SECURITY WARNING:\nAre you sure you want to QUARANTINE account \'' + m[1] + '\'?\nThe device will immediately move to VLAN 99 (Quarantine).'; } },
    { re: /^Không tìm thấy tài khoản nào khớp với từ khóa "([^"]*)"\.$/, fn: function (m) { return 'No accounts found matching "' + m[1] + '".'; } },
    { re: /^Phiên SSO Đang Hoạt Động \((\d+) ứng dụng đã kết nối\):$/, fn: function (m) { return 'Active SSO Session (' + m[1] + ' connected app(s)):'; } },
    { re: /^Nhóm: (\S+) \(VLAN (\d+)\)$/, fn: function (m) { return 'Group: ' + m[1] + ' (VLAN ' + m[2] + ')'; } },
    { re: /^VLAN (\d+) \(Học tập\)$/, fn: function (m) { return 'VLAN ' + m[1] + ' (Academic)'; } },
    { re: /^VLAN (\d+) \(Giảng dạy\)$/, fn: function (m) { return 'VLAN ' + m[1] + ' (Faculty)'; } },
    { re: /^VLAN (\d+), (\d+), (\d+) • Bấm để lọc$/, fn: function (m) { return 'VLAN ' + m[1] + ', ' + m[2] + ', ' + m[3] + ' • Click to filter'; } },
    { re: /^sinhvien \(VLAN (\d+) - Học tập\)$/, fn: function (m) { return 'sinhvien (VLAN ' + m[1] + ' - Student)'; } },
    { re: /^giangvien \(VLAN (\d+) - Nghiệp vụ\)$/, fn: function (m) { return 'giangvien (VLAN ' + m[1] + ' - Faculty)'; } },
    { re: /^quantri \(VLAN (\d+) - Quản trị mạng\)$/, fn: function (m) { return 'quantri (VLAN ' + m[1] + ' - Admin)'; } },
    { re: /^quarantine \(VLAN (\d+) - Cách ly\)$/, fn: function (m) { return 'quarantine (VLAN ' + m[1] + ' - Quarantine)'; } },
    { re: /^Nhóm: (\S+) • VLAN (\d+)$/, fn: function (m) { return 'Group: ' + m[1] + ' • VLAN ' + m[2]; } },
    { re: /^Vai trò: (\S+) \(VLAN (\d+)\)$/, fn: function (m) { return 'Role: ' + m[1] + ' (VLAN ' + m[2] + ')'; } },
    { re: /^Tài Liệu Số Đề Xuất Cho Nhóm \[([^\]]+)\]$/, fn: function (m) { return 'Recommended Resources for [' + m[1] + ']'; } },
    { re: /^Đã cấp phép \(VLAN (\d+)\)$/, fn: function (m) { return 'Authorized (VLAN ' + m[1] + ')'; } },
    { re: /^Dựa trên chính sách VLAN (\d+), đường hầm VPN cấp phép truy cập các phân vùng sau:$/, fn: function (m) { return 'Based on VLAN ' + m[1] + ' policy, the VPN tunnel permits access to these subnets:'; } },
    { re: /^Cách ly VLAN (\d+)$/, fn: function (m) { return 'Quarantine VLAN ' + m[1]; } },
    { re: /^Tìm thấy (\d+) thư khớp từ khóa "([^"]*)"$/, fn: function (m) { return 'Found ' + m[1] + ' message(s) matching "' + m[2] + '"'; } },
    { re: /^Đã xóa (\d+) thư đã chọn\.$/, fn: function (m) { return 'Deleted ' + m[1] + ' selected message(s).'; } },
    { re: /^Gửi đến: (.+)$/, fn: function (m) { return 'To: ' + m[1]; } },
    { re: /^Toàn bộ (\d+) bản ghi audit log hoàn toàn nguyên vẹn, chuỗi hash SHA-256 hợp lệ\.$/, fn: function (m) { return 'All ' + m[1] + ' audit log record(s) are intact; the SHA-256 hash chain is valid.'; } },
    { re: /^Lỗi liên kết chuỗi tại Record #(\d+): prev_hash \(([^)]+)\) không khớp \(([^)]+)\)$/, fn: function (m) { return 'Chain continuity error at Record #' + m[1] + ': prev_hash (' + m[2] + ') does not match (' + m[3] + ').'; } },
    { re: /^Bản ghi Record #(\d+) đã bị làm giả hoặc sửa đổi! Recomputed \(([^)]+)\) != stored \(([^)]+)\)$/, fn: function (m) { return 'Record #' + m[1] + ' has been tampered with or modified! Recomputed (' + m[2] + ') != stored (' + m[3] + ').'; } },
    { re: /^(.+) - Xác thực SSO Thành công$/, fn: function (m) { return m[1] + ' - SSO Authentication Successful'; } },
    { re: /^(\d+:\d+) SA$/, fn: function (m) { return m[1] + ' AM'; } },
    { re: /^(\d+:\d+) CH$/, fn: function (m) { return m[1] + ' PM'; } },
    { re: /^(\d+:\d+) SA \(Hôm nay\)$/, fn: function (m) { return m[1] + ' AM (Today)'; } },
    { re: /^(\d+:\d+) CH \(Hôm nay\)$/, fn: function (m) { return m[1] + ' PM (Today)'; } }
  ];

  /* Bản đồ dịch ngược (EN -> VI) dùng cho flash SSR khi người dùng đổi lại sang VI */
  var REVERSE_EXACT = Object.create(null);
  Object.keys(EXACT).forEach(function (viKey) {
    var enVal = EXACT[viKey];
    if (enVal && !REVERSE_EXACT[enVal]) {
      REVERSE_EXACT[enVal] = viKey;
    }
  });

  function normalizeLang(value) {
    return value === 'en' ? 'en' : DEFAULT_LANG;
  }

  function readCookie(name) {
    try {
      var prefix = name + '=';
      var parts = (document.cookie || '').split(';');
      for (var i = 0; i < parts.length; i++) {
        var part = parts[i].trim();
        if (part.indexOf(prefix) === 0) {
          return decodeURIComponent(part.slice(prefix.length));
        }
      }
    } catch (err) {}
    return '';
  }

  function writeCookie(lang) {
    try {
      var secure = window.location.protocol === 'https:' ? '; Secure' : '';
      document.cookie = COOKIE_NAME + '=' + encodeURIComponent(lang) + '; path=/; max-age=31536000; SameSite=Lax' + secure;
    } catch (err) {}
  }

  function readStoredLang() {
    try {
      var stored = window.localStorage.getItem(STORAGE_KEY);
      if (stored === 'vi' || stored === 'en') return stored;
    } catch (err) {}
    var cookieVal = readCookie(COOKIE_NAME);
    if (cookieVal === 'vi' || cookieVal === 'en') return cookieVal;
    return DEFAULT_LANG;
  }

  function writeStoredLang(lang) {
    try {
      window.localStorage.setItem(STORAGE_KEY, lang);
    } catch (err) {}
    writeCookie(lang);
  }

  function getLang() {
    return normalizeLang(document.documentElement.getAttribute('data-lang'));
  }

  function collapseWs(str) {
    return str.replace(/\s+/g, ' ').trim();
  }

  function lookupTranslation(text, targetLang) {
    if (!text) return null;
    if (targetLang === 'en') {
      if (Object.prototype.hasOwnProperty.call(EXACT, text)) return EXACT[text];
      var collapsed = collapseWs(text);
      if (collapsed !== text && Object.prototype.hasOwnProperty.call(EXACT, collapsed)) {
        return EXACT[collapsed];
      }
      for (var i = 0; i < PATTERNS.length; i++) {
        var p = PATTERNS[i];
        var m = text.match(p.re);
        if (m) return p.fn(m);
        if (collapsed !== text) {
          var mc = collapsed.match(p.re);
          if (mc) return p.fn(mc);
        }
      }
    } else {
      if (Object.prototype.hasOwnProperty.call(REVERSE_EXACT, text)) return REVERSE_EXACT[text];
      var collapsedEn = collapseWs(text);
      if (collapsedEn !== text && Object.prototype.hasOwnProperty.call(REVERSE_EXACT, collapsedEn)) {
        return REVERSE_EXACT[collapsedEn];
      }
    }
    return null;
  }

  function t(text, lang) {
    if (typeof text !== 'string' || !text) return text;
    var target = normalizeLang(lang || getLang());
    var translated = lookupTranslation(text, target);
    return translated !== null ? translated : text;
  }

  function translateTextNode(node, targetLang) {
    var parent = node.parentNode;
    if (!parent || parent.nodeType !== 1) return;
    if (SKIP_TAGS[parent.tagName]) return;
    if (parent.closest && parent.closest('script, style, svg, code, pre, textarea, [data-no-i18n]')) return;

    var current = node.nodeValue;
    if (!current || !current.trim()) return;

    if (targetLang === 'en') {
      var match = current.match(/^(\s*)([\s\S]*?)(\s*)$/);
      if (!match) return;
      var lead = match[1];
      var core = match[2];
      var trail = match[3];
      var en = lookupTranslation(core, 'en');
      if (en !== null && en !== core) {
        if (!origTextMap.has(node)) {
          origTextMap.set(node, current);
        }
        node.nodeValue = lead + en + trail;
      }
    } else {
      if (origTextMap.has(node)) {
        node.nodeValue = origTextMap.get(node);
        origTextMap.delete(node);
      } else {
        var rMatch = current.match(/^(\s*)([\s\S]*?)(\s*)$/);
        if (rMatch) {
          var vi = lookupTranslation(rMatch[2], 'vi');
          if (vi !== null && vi !== rMatch[2]) {
            node.nodeValue = rMatch[1] + vi + rMatch[3];
          }
        }
      }
    }
  }

  function translateElementAttrs(el, targetLang) {
    if (!el || el.nodeType !== 1) return;
    if (el.tagName === 'SCRIPT' || el.tagName === 'STYLE') return;

    var cache = origAttrMap.get(el);
    for (var i = 0; i < TRANSLATABLE_ATTRS.length; i++) {
      var attr = TRANSLATABLE_ATTRS[i];
      if (!el.hasAttribute(attr)) continue;
      var val = el.getAttribute(attr);
      if (!val || !val.trim()) continue;

      if (targetLang === 'en') {
        var en = lookupTranslation(val, 'en');
        if (en !== null && en !== val) {
          if (!cache) {
            cache = Object.create(null);
            origAttrMap.set(el, cache);
          }
          if (!(attr in cache)) cache[attr] = val;
          el.setAttribute(attr, en);
        }
      } else {
        if (cache && (attr in cache)) {
          el.setAttribute(attr, cache[attr]);
          delete cache[attr];
        }
      }
    }
  }

  function translateSubtree(root, targetLang) {
    if (!root) return;
    if (root.nodeType === 3) {
      translateTextNode(root, targetLang);
      return;
    }
    if (root.nodeType !== 1 && root.nodeType !== 9) return;

    var container = root.nodeType === 9 ? root.body : root;
    if (!container) return;

    if (container.nodeType === 1) {
      translateElementAttrs(container, targetLang);
    }

    var els = container.querySelectorAll('[placeholder],[title],[aria-label],[data-confirm]');
    for (var i = 0; i < els.length; i++) {
      translateElementAttrs(els[i], targetLang);
    }

    var walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT, null);
    var node;
    while ((node = walker.nextNode())) {
      translateTextNode(node, targetLang);
    }
  }

  function syncButtons(lang) {
    var isEn = lang === 'en';
    var nextLabel = isEn ? 'Chuyển sang Tiếng Việt' : 'Switch to English';
    var currentLabel = isEn ? 'English' : 'Tiếng Việt';
    var buttons = document.querySelectorAll('[data-lang-toggle]');
    for (var i = 0; i < buttons.length; i++) {
      var btn = buttons[i];
      btn.setAttribute('aria-checked', isEn ? 'true' : 'false');
      btn.setAttribute('aria-label', nextLabel);
      btn.setAttribute('title', isEn ? 'English / Tiếng Việt' : 'Tiếng Việt / English');
      var labelEl = btn.querySelector('[data-lang-label]');
      if (labelEl) labelEl.textContent = currentLabel;
    }
    if (window.nacTheme && typeof window.nacTheme.syncButtons === 'function') {
      window.nacTheme.syncButtons();
    }
  }

  function applyDocumentTitle(targetLang) {
    if (origTitle === null && document.title) {
      origTitle = document.title;
    }
    if (targetLang === 'en') {
      var source = origTitle || document.title;
      var en = lookupTranslation(source, 'en');
      if (en !== null) document.title = en;
    } else if (origTitle !== null) {
      document.title = origTitle;
    }
  }

  function apply(lang, persist) {
    var target = normalizeLang(lang);
    document.documentElement.setAttribute('data-lang', target);
    document.documentElement.setAttribute('lang', target);

    if (persist) writeStoredLang(target);

    if (document.body) {
      isApplying = true;
      try {
        applyDocumentTitle(target);
        translateSubtree(document.body, target);
        syncButtons(target);
      } finally {
        isApplying = false;
      }
    }
    return target;
  }

  function startObserver() {
    if (observer || typeof MutationObserver === 'undefined' || !document.body) return;
    observer = new MutationObserver(function (mutations) {
      if (isApplying || getLang() !== 'en') return;
      isApplying = true;
      try {
        for (var i = 0; i < mutations.length; i++) {
          var m = mutations[i];
          if (m.type === 'childList') {
            for (var j = 0; j < m.addedNodes.length; j++) {
              translateSubtree(m.addedNodes[j], 'en');
            }
          } else if (m.type === 'characterData') {
            translateTextNode(m.target, 'en');
          } else if (m.type === 'attributes') {
            translateElementAttrs(m.target, 'en');
          }
        }
      } finally {
        isApplying = false;
      }
    });
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: TRANSLATABLE_ATTRS
    });
  }

  function toggle() {
    return apply(getLang() === 'en' ? 'vi' : 'en', true);
  }

  // Áp dụng ngay trên <html> và đảm bảo cookie khớp localStorage trước khi render
  var initialLang = readStoredLang();
  document.documentElement.setAttribute('data-lang', initialLang);
  document.documentElement.setAttribute('lang', initialLang);
  writeCookie(initialLang);

  window.nacI18n = {
    getLang: getLang,
    setLang: function (lang) { return apply(lang, true); },
    toggle: toggle,
    t: t,
    apply: function () { return apply(getLang(), false); },
    syncButtons: function () { syncButtons(getLang()); }
  };

  function boot() {
    apply(getLang(), false);
    startObserver();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }

  // Đồng bộ giữa nhiều tab (Dashboard, QLĐT, E-Library, VPN, Webmail)
  window.addEventListener('storage', function (event) {
    if (event.key === STORAGE_KEY) {
      apply(normalizeLang(event.newValue), false);
    }
  });

  // Đồng bộ lại khi khôi phục trang từ bfcache
  window.addEventListener('pageshow', function () {
    apply(readStoredLang(), false);
  });
})();
