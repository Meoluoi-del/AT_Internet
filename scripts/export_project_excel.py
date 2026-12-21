import xlsxwriter
import os

def create_project_schedule_excel():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    excel_path = os.path.join(base_dir, "Phan_Cong_Cong_Viec_Do_An_NAC_AAA.xlsx")
    workbook = xlsxwriter.Workbook(excel_path)

    # -------------------------------------------------------------
    # FORMATS & STYLES
    # -------------------------------------------------------------
    font_name = 'Segoe UI'

    fmt_title = workbook.add_format({
        'font_name': font_name,
        'font_size': 16,
        'bold': True,
        'color': '#1B365D',
        'align': 'center',
        'valign': 'vcenter'
    })

    fmt_subtitle = workbook.add_format({
        'font_name': font_name,
        'font_size': 11,
        'italic': True,
        'color': '#595959',
        'align': 'center',
        'valign': 'vcenter'
    })

    fmt_info_box = workbook.add_format({
        'font_name': font_name,
        'font_size': 10,
        'bg_color': '#F2F4F8',
        'border': 1,
        'border_color': '#D9D9D9',
        'valign': 'vcenter'
    })

    fmt_info_label = workbook.add_format({
        'font_name': font_name,
        'font_size': 10,
        'bold': True,
        'color': '#1B365D',
        'bg_color': '#E9EEF4',
        'border': 1,
        'border_color': '#D9D9D9',
        'valign': 'vcenter'
    })

    fmt_header = workbook.add_format({
        'font_name': font_name,
        'font_size': 10,
        'bold': True,
        'color': '#FFFFFF',
        'bg_color': '#1F4E79',
        'align': 'center',
        'valign': 'vcenter',
        'text_wrap': True,
        'border': 1,
        'border_color': '#FFFFFF'
    })

    fmt_section = workbook.add_format({
        'font_name': font_name,
        'font_size': 10,
        'bold': True,
        'color': '#1B365D',
        'bg_color': '#D9E1F2',
        'valign': 'vcenter',
        'border': 1,
        'border_color': '#B4C6E7'
    })

    fmt_cell = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'valign': 'vcenter',
        'border': 1,
        'border_color': '#E0E0E0',
        'text_wrap': True
    })

    fmt_cell_alt = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'valign': 'vcenter',
        'bg_color': '#F9FAFC',
        'border': 1,
        'border_color': '#E0E0E0',
        'text_wrap': True
    })

    fmt_center = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'align': 'center',
        'valign': 'vcenter',
        'border': 1,
        'border_color': '#E0E0E0'
    })

    fmt_center_alt = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'align': 'center',
        'valign': 'vcenter',
        'bg_color': '#F9FAFC',
        'border': 1,
        'border_color': '#E0E0E0'
    })

    fmt_pct = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'align': 'center',
        'valign': 'vcenter',
        'border': 1,
        'border_color': '#E0E0E0',
        'num_format': '0.0%'
    })

    fmt_pct_alt = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'align': 'center',
        'valign': 'vcenter',
        'bg_color': '#F9FAFC',
        'border': 1,
        'border_color': '#E0E0E0',
        'num_format': '0.0%'
    })

    # Status styles
    fmt_status_done = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'bold': True,
        'color': '#276A3C',
        'bg_color': '#E2EFDA',
        'align': 'center',
        'valign': 'vcenter',
        'border': 1,
        'border_color': '#A9D18E'
    })

    fmt_status_progress = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'bold': True,
        'color': '#B25900',
        'bg_color': '#FFF2CC',
        'align': 'center',
        'valign': 'vcenter',
        'border': 1,
        'border_color': '#FFD966'
    })

    # Total row styles
    fmt_total_label = workbook.add_format({
        'font_name': font_name,
        'font_size': 10,
        'bold': True,
        'align': 'right',
        'valign': 'vcenter',
        'bg_color': '#E9EEF4',
        'border': 1,
        'border_color': '#B4C6E7'
    })

    fmt_total_pct = workbook.add_format({
        'font_name': font_name,
        'font_size': 10,
        'bold': True,
        'align': 'center',
        'valign': 'vcenter',
        'bg_color': '#E9EEF4',
        'border': 1,
        'border_color': '#B4C6E7',
        'num_format': '0.0%'
    })

    fmt_total_note = workbook.add_format({
        'font_name': font_name,
        'font_size': 9.5,
        'bold': True,
        'color': '#1B365D',
        'align': 'center',
        'valign': 'vcenter',
        'bg_color': '#E9EEF4',
        'border': 1,
        'border_color': '#B4C6E7'
    })

    # -------------------------------------------------------------
    # SHEET 1: PHÂN CÔNG CHI TIẾT
    # -------------------------------------------------------------
    ws1 = workbook.add_worksheet("Phan_Cong_Chi_Tiet")
    ws1.set_zoom(95)
    ws1.hide_gridlines(False)

    # Column widths
    ws1.set_column('A:A', 6)    # STT
    ws1.set_column('B:B', 22)   # Module / Giai đoạn
    ws1.set_column('C:C', 45)   # Nội dung chi tiết
    ws1.set_column('D:D', 25)   # Phụ trách chính
    ws1.set_column('E:E', 22)   # Phối hợp
    ws1.set_column('F:F', 13)   # Trọng số
    ws1.set_column('G:G', 18)   # Trạng thái
    ws1.set_column('H:H', 35)   # Sản phẩm bàn giao / Minh chứng

    # Title Block
    ws1.merge_range('A1:H1', 'BẢNG PHÂN CÔNG CÔNG VIỆC VÀ THEO DÕI TIẾN ĐỘ ĐỒ ÁN', fmt_title)
    ws1.set_row(0, 32)
    ws1.merge_range('A2:H2', 'Đề tài: Hệ Thống Quản Lý Truy Cập Mạng Và Xác Thực Trung Tâm (Centralized NAC & AAA)', fmt_subtitle)
    ws1.set_row(1, 20)

    # Project Info Box
    ws1.write('A4', 'Học phần:', fmt_info_label)
    ws1.merge_range('B4:C4', 'An toàn mạng - PTITHCM', fmt_info_box)
    ws1.write('D4', 'Giảng viên HD:', fmt_info_label)
    ws1.write('E4', 'ThS. Nguyễn Hữu Nguyên', fmt_info_box)
    ws1.write('F4', 'Thời gian cập nhật:', fmt_info_label)
    ws1.merge_range('G4:H4', 'Tháng 11/2026 (Tiến độ thực tế)', fmt_info_box)
    ws1.set_row(3, 22)

    # Team Members Info Box
    ws1.write('A5', 'Thành viên 1:', fmt_info_label)
    ws1.merge_range('B5:C5', 'Trưởng nhóm / Hạ tầng & Giao thức AAA (FreeRADIUS, Docker, Unlang)', fmt_info_box)
    ws1.write('D5', 'Thành viên 2:', fmt_info_label)
    ws1.write('E5', 'Phát triển CSDL & Dashboard (OpenLDAP, MariaDB, Flask, Detector)', fmt_info_box)
    ws1.write('F5', 'Thành viên 3:', fmt_info_label)
    ws1.merge_range('G5:H5', 'Kiểm thử, An toàn & Báo cáo (Test Tools, Report, Slide, Video)', fmt_info_box)
    ws1.set_row(4, 22)

    # Table Header (Row 7, index 6)
    headers = [
        'STT', 
        'Hạng mục / Phân hệ', 
        'Nội dung công việc chi tiết', 
        'Người phụ trách chính', 
        'Người phối hợp', 
        'Trọng số', 
        'Trạng thái ghi chú', 
        'Sản phẩm bàn giao / Minh chứng'
    ]
    for col_idx, h in enumerate(headers):
        ws1.write(6, col_idx, h, fmt_header)
    ws1.set_row(6, 28)

    # Detailed Task Data
    # Each entry: (is_section, stt, module, desc, lead, collabs, weight, status, evidence)
    tasks = [
        # Giai đoạn 1
        (True, "I. GIAI ĐOẠN 1: KHỞI TẠO, PHÂN TÍCH & THIẾT KẾ HỆ THỐNG", ""),
        (False, 1, "Phân tích & Phạm vi", "Khảo sát bài toán thực tế, xác định phạm vi In-scope/Out-of-scope, viết đặc tả 10 User Stories cho vai trò Admin và Auditor.", "Thành viên 1", "Thành viên 2, Thành viên 3", 0.03, "Hoàn thành 100%", "docs/day1_scope_and_user_stories.md"),
        (False, 2, "Thiết kế Danh tính", "Thiết kế kiến trúc cây thư mục danh tính LDAP DIT (các OUs, cấu trúc nhóm groupOfNames, schema băm mật khẩu SSHA).", "Thành viên 2", "Thành viên 1", 0.04, "Hoàn thành 100%", "docs/day1_ldap_dit_design.md"),
        (False, 3, "Thiết kế Chính sách", "Xây dựng ma trận chính sách phân đoạn mạng động (Role-based Dynamic VLAN mapping sang VLAN 10, 20, 30, 99 theo RFC 2868/3580).", "Thành viên 1", "Thành viên 2", 0.04, "Hoàn thành 100%", "docs/day1_policy_matrix_design.md"),
        (False, 4, "Kiến trúc & Sơ đồ luồng", "Thiết kế sơ đồ kiến trúc tổng thể và Sequence Diagram luồng xác thực AAA giữa Client, NAS, FreeRADIUS, OpenLDAP và MariaDB.", "Thành viên 3", "Thành viên 1", 0.04, "Hoàn thành 100%", "docs/day1_architecture_and_sequence_diagram.md"),

        # Giai đoạn 2
        (True, "II. GIAI ĐOẠN 2: HẠ TẦNG DOCKER & DỊCH VỤ NỀN TẢNG (BACKEND & DATABASE)", ""),
        (False, 5, "Hạ tầng Container", "Thiết lập môi trường Docker Compose 4 dịch vụ (openldap, freeradius, mariadb, dashboard), quản lý biến môi trường .env và mạng bridge nội bộ.", "Thành viên 1", "Thành viên 2", 0.05, "Hoàn thành 100%", "docker-compose.yml, .env"),
        (False, 6, "Cơ sở dữ liệu SQL", "Thiết kế và triển khai CSDL MariaDB: schema policy_matrix, radgroupreply, radacct, radpostauth và audit_logs kèm index tối ưu.", "Thành viên 2", "Thành viên 1", 0.04, "Hoàn thành 100%", "sql/init-policy.sql"),
        (False, 7, "Cơ sở dữ liệu Danh tính", "Tạo file nạp dữ liệu khởi tạo OpenLDAP (init-ldap.ldif): cấu trúc cây OU, tài khoản mẫu có mật khẩu băm {SSHA} và phân bổ vào các nhóm.", "Thành viên 2", "Thành viên 3", 0.04, "Hoàn thành 100%", "ldap/init-ldap.ldif"),

        # Giai đoạn 3
        (True, "III. GIAI ĐOẠN 3: MÁY CHỦ AAA & LOGIC DYNAMIC NAC (FREERADIUS)", ""),
        (False, 8, "Build Image FreeRADIUS", "Xây dựng Dockerfile cho FreeRADIUS, cài đặt các package bổ trợ module LDAP (rlm_ldap) và SQL (rlm_sql_mysql).", "Thành viên 1", "Thành viên 2", 0.04, "Hoàn thành 100%", "radius/Dockerfile"),
        (False, 9, "Cấu hình Module LDAP", "Cấu hình module ldap trên FreeRADIUS kết nối OpenLDAP port 389, thiết lập user/group filter và bind credentials bảo mật.", "Thành viên 1", "Thành viên 2", 0.05, "Hoàn thành 100%", "radius/mods-available/ldap"),
        (False, 10, "Logic Dynamic VLAN", "Viết logic gán VLAN động bằng ngôn ngữ Unlang trong virtual server (default): kiểm tra group membership và chèn bộ 3 thuộc tính AVP VLAN.", "Thành viên 1", "Thành viên 3", 0.05, "Hoàn thành 100%", "radius/sites-available/default"),
        (False, 11, "Cấu hình Accounting", "Tích hợp module SQL FreeRADIUS ghi nhật ký phiên truy cập mạng (radacct RFC 2866) và lịch sử xác thực (radpostauth) vào MariaDB.", "Thành viên 1", "Thành viên 2", 0.04, "Hoàn thành 100%", "radius/mods-available/sql"),

        # Giai đoạn 4
        (True, "IV. GIAI ĐOẠN 4: WEB DASHBOARD QUẢN TRỊ & PHÒNG VỆ CHỦ ĐỘNG (ACTIVE DEFENSE)", ""),
        (False, 12, "Backend Flask & RBAC", "Khởi tạo ứng dụng Flask, phân quyền truy cập RBAC nghiêm ngặt: Vai trò Admin (toàn quyền can thiệp) và Auditor (chỉ đọc, ẩn nút tác vụ).", "Thành viên 2", "Thành viên 3", 0.04, "Hoàn thành 100%", "dashboard/app.py"),
        (False, 13, "Module LDAP Client", "Xây dựng thư viện ldap_client.py: thực hiện CRUD người dùng LDAP, gán/chuyển nhóm quyền và tự động băm mật khẩu SSHA chuẩn RFC.", "Thành viên 2", "Thành viên 1", 0.04, "Hoàn thành 100%", "dashboard/ldap_client.py"),
        (False, 14, "Giao diện Web UI", "Thiết kế giao diện hiện đại với Tailwind CSS: trang Dashboard tổng quan, Quản lý tài khoản, Chính sách VLAN, Phiên trực tuyến và Audit log.", "Thành viên 2", "Thành viên 3", 0.05, "Hoàn thành 100%", "dashboard/templates/*.html"),
        (False, 15, "Active Defense Worker", "Phát triển worker chạy ngầm (detector.py): phát hiện hành vi dò mật khẩu (Brute-force > 5 lần sai) và tự động cô lập tài khoản sang VLAN 99.", "Thành viên 2", "Thành viên 1", 0.04, "Hoàn thành 100%", "dashboard/detector.py"),

        # Giai đoạn 5
        (True, "V. GIAI ĐOẠN 5: BỘ CÔNG CỤ TEST TỰ ĐỘNG & ĐÁNH GIÁ BẢO MẬT", ""),
        (False, 16, "RADIUS Test Client", "Phát triển thư viện thuần Python radius_client.py sử dụng Socket UDP, đóng gói bản tin xác thực RFC 2865 và Accounting Start/Stop RFC 2866.", "Thành viên 3", "Thành viên 1", 0.04, "Hoàn thành 100%", "tests/radius_client.py"),
        (False, 17, "Kịch bản Test Xác thực", "Xây dựng script simulate_auth.py: tự động kiểm thử kịch bản đăng nhập đúng/sai mật khẩu cho các nhóm và kiểm tra VLAN ID trả về.", "Thành viên 3", "Thành viên 1", 0.04, "Hoàn thành 100%", "tests/simulate_auth.py"),
        (False, 18, "Kịch bản Test Brute-force", "Xây dựng script simulate_bruteforce.py: giả lập tấn công từ điển dò mật khẩu, kiểm tra kích hoạt cảnh báo và chuyển nhóm cách ly tự động.", "Thành viên 3", "Thành viên 2", 0.04, "Hoàn thành 100%", "tests/simulate_bruteforce.py"),
        (False, 19, "Kiểm thử Toàn diện E2E", "Xây dựng kịch bản kiểm tra chất lượng toàn hệ thống verify_all.py: kiểm tra đồng bộ giữa Docker, LDAP, RADIUS, SQL và Dashboard.", "Thành viên 3", "Thành viên 1, Thành viên 2", 0.03, "Hoàn thành 100%", "tests/verify_all.py"),

        # Giai đoạn 6
        (True, "VI. GIAI ĐOẠN 6: TÀI LIỆU HỌC THUẬT, BÁO CÁO & SLIDE BẢO VỆ", ""),
        (False, 20, "Báo cáo Đồ án 6 Chương", "Biên soạn tài liệu báo cáo toàn diện 6 chương: Tổng quan, Cơ sở lý thuyết AAA/NAC, Phân tích 5 bước & tính toán ALE, Triển khai, Đánh giá bảo mật, Kết luận.", "Thành viên 3", "Thành viên 1, Thành viên 2", 0.05, "Hoàn thành 100%", "docs/bao_cao_do_an_an_toan_mang.docx/md"),
        (False, 21, "Đề cương Slide Thuyết trình", "Thiết kế bộ Slide báo cáo bảo vệ: trình bày đặt vấn đề an toàn mạng, kiến trúc tập trung, luồng xác thực dynamic VLAN và cơ chế chủ động phòng thủ.", "Thành viên 3", "Thành viên 1", 0.03, "Hoàn thành 100%", "docs/slide_thuyet_trinh.docx/md"),

        # Giai đoạn 7
        (True, "VII. GIAI ĐOẠN 7: NGHIỆM THU CUỐI KỲ & BẢO VỆ ĐỒ ÁN (CÁC PHẦN ĐANG HOÀN THIỆN)", ""),
        (False, 22, "Video Clip Demo Sản phẩm", "Quay và dựng video clip demo kịch bản hoàn chỉnh (3 - 5 phút): demo đăng nhập các phân đoạn VLAN, demo tấn công brute-force và cô lập tự động.", "Thành viên 3", "Thành viên 2", 0.04, "Đang hoàn thiện", "Kịch bản demo sẵn sàng, đang ghi hình video"),
        (False, 23, "Ảnh Minh chứng Nghiệm thu", "Chụp ảnh màn hình thực tế từ Dashboard đang chạy, log gói tin FreeRADIUS và log CSDL để hoàn thiện các minh chứng thực nghiệm trong file Word nộp in.", "Thành viên 2", "Thành viên 3", 0.03, "Đang hoàn thiện", "Đang tổng hợp ảnh chụp nghiệm thu vào báo cáo"),
        (False, 24, "Kịch bản Phản biện Q&A", "Xây dựng ngân hàng câu hỏi và kịch bản trả lời tình huống phản biện với hội đồng (RADIUS vs TACACS+, bảo mật LDAP injection, hạn chế môi trường lab).", "Thành viên 1", "Thành viên 2, Thành viên 3", 0.04, "Đang hoàn thiện", "Đang biên soạn tài liệu Q&A bảo vệ"),
        (False, 25, "Nghiên cứu Mở rộng (Chương 6)", "Hoàn thiện nội dung định hướng phát triển tương lai: nghiên cứu xác thực đa yếu tố (MFA/OTP), Single Sign-On (SSO / Kerberos) và chuyển giao switch thật.", "Thành viên 1", "Thành viên 2, Thành viên 3", 0.03, "Đang hoàn thiện", "Đang hoàn thiện phần đánh giá mở rộng"),
    ]

    current_row = 7
    data_row_indices = []

    for item in tasks:
        is_sec = item[0]
        if is_sec:
            ws1.merge_range(current_row, 0, current_row, 7, item[1], fmt_section)
            ws1.set_row(current_row, 22)
            current_row += 1
        else:
            _, stt, module, desc, lead, collabs, weight, status, evidence = item
            data_row_indices.append(current_row + 1) # 1-based for Excel formula
            
            is_alt = (len(data_row_indices) % 2 == 0)
            c_cell = fmt_cell_alt if is_alt else fmt_cell
            c_center = fmt_center_alt if is_alt else fmt_center
            c_pct = fmt_pct_alt if is_alt else fmt_pct
            c_status = fmt_status_done if status == "Hoàn thành 100%" else fmt_status_progress

            ws1.write(current_row, 0, stt, c_center)
            ws1.write(current_row, 1, module, c_cell)
            ws1.write(current_row, 2, desc, c_cell)
            ws1.write(current_row, 3, lead, c_center)
            ws1.write(current_row, 4, collabs, c_center)
            ws1.write(current_row, 5, weight, c_pct)
            ws1.write(current_row, 6, status, c_status)
            ws1.write(current_row, 7, evidence, c_cell)

            ws1.set_row(current_row, 26)
            current_row += 1

    # Total Row
    first_data_r = data_row_indices[0]
    last_data_r = data_row_indices[-1]
    
    ws1.merge_range(current_row, 0, current_row, 4, "TỔNG CỘNG TIẾN ĐỘ & KHỐI LƯỢNG TOÀN DỰ ÁN", fmt_total_label)
    ws1.write_formula(current_row, 5, f"=SUM(F{first_data_r}:F{last_data_r})", fmt_total_pct)
    ws1.write_formula(current_row, 6, f'=COUNTIF(G{first_data_r}:G{last_data_r}, "Hoàn thành 100%") & "/25 Việc"', fmt_total_note)
    ws1.write(current_row, 7, '21 việc Đã hoàn thành (86%) - 4 việc Đang hoàn thiện (14%)', fmt_total_note)
    ws1.set_row(current_row, 25)

    # Freeze header pane
    ws1.freeze_panes(7, 0)


    # -------------------------------------------------------------
    # SHEET 2: TỔNG HỢP TIẾN ĐỘ & THỐNG KÊ (KPI SUMMARY)
    # -------------------------------------------------------------
    ws2 = workbook.add_worksheet("Tong_Hop_Tien_Do")
    ws2.set_zoom(100)
    ws2.hide_gridlines(False)

    ws2.set_column('A:A', 5)
    ws2.set_column('B:B', 22)
    ws2.set_column('C:C', 30)
    ws2.set_column('D:D', 15)
    ws2.set_column('E:E', 15)
    ws2.set_column('F:F', 15)
    ws2.set_column('G:G', 16)
    ws2.set_column('H:H', 18)

    # Sheet Title
    ws2.merge_range('B2:H2', 'BÁO CÁO THỐNG KÊ TIẾN ĐỘ & PHÂN CHIA KHỐI LƯỢNG', fmt_title)
    ws2.merge_range('B3:H3', 'Theo dõi mức độ hoàn thành nhiệm vụ theo từng thành viên', fmt_subtitle)
    ws2.set_row(1, 28)
    ws2.set_row(2, 18)

    # Summary Table Headers
    sum_headers = [
        'Thành viên', 
        'Vai trò chuyên trách', 
        'Số việc chính', 
        'Đã xong (100%)', 
        'Đang hoàn thiện', 
        'Tỷ lệ đảm nhiệm (%)', 
        'Tiến độ cá nhân'
    ]
    for idx, h in enumerate(sum_headers):
        ws2.write(4, idx + 1, h, fmt_header)
    ws2.set_row(4, 26)

    # Summary Data Rows
    members_data = [
        ("Thành viên 1", "Trưởng nhóm / Mạng & Hạ tầng AAA", 9, 7, 2, 0.37, 0.30),
        ("Thành viên 2", "Phát triển CSDL & Dashboard", 8, 7, 1, 0.32, 0.29),
        ("Thành viên 3", "Kiểm thử, An toàn & Báo cáo", 8, 7, 1, 0.31, 0.27),
    ]

    r = 5
    for m in members_data:
        name, role, total_tasks, done, prog, weight, done_weight = m
        ws2.write(r, 1, name, fmt_cell)
        ws2.write(r, 2, role, fmt_cell)
        ws2.write_formula(r, 3, f'=COUNTIFS(Phan_Cong_Chi_Tiet!$D${first_data_r}:$D${last_data_r}, "{name}")', fmt_center)
        ws2.write_formula(r, 4, f'=COUNTIFS(Phan_Cong_Chi_Tiet!$D${first_data_r}:$D${last_data_r}, "{name}", Phan_Cong_Chi_Tiet!$G${first_data_r}:$G${last_data_r}, "Hoàn thành 100%")', fmt_center)
        ws2.write_formula(r, 5, f'=COUNTIFS(Phan_Cong_Chi_Tiet!$D${first_data_r}:$D${last_data_r}, "{name}", Phan_Cong_Chi_Tiet!$G${first_data_r}:$G${last_data_r}, "Đang hoàn thiện")', fmt_center)
        ws2.write_formula(r, 6, f'=SUMIFS(Phan_Cong_Chi_Tiet!$F${first_data_r}:$F${last_data_r}, Phan_Cong_Chi_Tiet!$D${first_data_r}:$D${last_data_r}, "{name}")', fmt_pct)
        ws2.write_formula(r, 7, f'=SUMIFS(Phan_Cong_Chi_Tiet!$F${first_data_r}:$F${last_data_r}, Phan_Cong_Chi_Tiet!$D${first_data_r}:$D${last_data_r}, "{name}", Phan_Cong_Chi_Tiet!$G${first_data_r}:$G${last_data_r}, "Hoàn thành 100%")', fmt_pct)
        ws2.set_row(r, 22)
        r += 1

    # Total row in Summary
    ws2.merge_range(r, 1, r, 2, "TỔNG CỘNG DỰ ÁN", fmt_total_label)
    ws2.write_formula(r, 3, f'=SUM(D6:D8)', fmt_center)
    ws2.write_formula(r, 4, f'=SUM(E6:E8)', fmt_center)
    ws2.write_formula(r, 5, f'=SUM(F6:F8)', fmt_center)
    ws2.write_formula(r, 6, f'=SUM(G6:G8)', fmt_total_pct)
    ws2.write_formula(r, 7, f'=SUM(H6:H8)', fmt_total_pct)
    ws2.set_row(r, 24)

    # Status Overview Box
    ws2.merge_range('B11:D11', 'TỔNG QUAN TIẾN ĐỘ DỰ ÁN', fmt_section)
    ws2.write('B12', 'Trạng thái', fmt_info_label)
    ws2.write('C12', 'Số công việc', fmt_info_label)
    ws2.write('D12', 'Tỷ lệ đóng góp', fmt_info_label)

    ws2.write('B13', 'Hoàn thành 100%', fmt_status_done)
    ws2.write_formula('C13', f'=COUNTIF(Phan_Cong_Chi_Tiet!$G${first_data_r}:$G${last_data_r}, "Hoàn thành 100%")', fmt_center)
    ws2.write_formula('D13', f'=SUMIF(Phan_Cong_Chi_Tiet!$G${first_data_r}:$G${last_data_r}, "Hoàn thành 100%", Phan_Cong_Chi_Tiet!$F${first_data_r}:$F${last_data_r})', fmt_pct)

    ws2.write('B14', 'Đang hoàn thiện', fmt_status_progress)
    ws2.write_formula('C14', f'=COUNTIF(Phan_Cong_Chi_Tiet!$G${first_data_r}:$G${last_data_r}, "Đang hoàn thiện")', fmt_center)
    ws2.write_formula('D14', f'=SUMIF(Phan_Cong_Chi_Tiet!$G${first_data_r}:$G${last_data_r}, "Đang hoàn thiện", Phan_Cong_Chi_Tiet!$F${first_data_r}:$F${last_data_r})', fmt_pct)

    ws2.write('B15', 'Tổng cộng', fmt_total_label)
    ws2.write_formula('C15', '=SUM(C13:C14)', fmt_center)
    ws2.write_formula('D15', '=SUM(D13:D14)', fmt_total_pct)

    # -------------------------------------------------------------
    # ADD CHARTS
    # -------------------------------------------------------------
    # Chart 1: Doughnut chart for Overall Progress
    chart_doughnut = workbook.add_chart({'type': 'doughnut'})
    chart_doughnut.add_series({
        'name': 'Tỷ lệ hoàn thành đồ án',
        'categories': ['Tong_Hop_Tien_Do', 12, 1, 13, 1],
        'values':     ['Tong_Hop_Tien_Do', 12, 3, 13, 3],
        'points': [
            {'fill': {'color': '#2E7D32'}}, # Green for 100%
            {'fill': {'color': '#F57C00'}}, # Amber for in-progress
        ],
        'data_labels': {'value': True, 'percentage': True, 'leader_lines': True}
    })
    chart_doughnut.set_title({'name': 'Tỷ Lệ Tiến Độ Dự Án (%)', 'name_font': {'name': font_name, 'size': 11, 'bold': True}})
    chart_doughnut.set_size({'width': 350, 'height': 240})
    ws2.insert_chart('B17', chart_doughnut)

    # Chart 2: Column chart for Workload Distribution
    chart_col = workbook.add_chart({'type': 'column'})
    chart_col.add_series({
        'name': 'Đã hoàn thành 100%',
        'categories': ['Tong_Hop_Tien_Do', 5, 1, 7, 1],
        'values':     ['Tong_Hop_Tien_Do', 5, 4, 7, 4],
        'fill': {'color': '#2E7D32'},
    })
    chart_col.add_series({
        'name': 'Đang hoàn thiện',
        'categories': ['Tong_Hop_Tien_Do', 5, 1, 7, 1],
        'values':     ['Tong_Hop_Tien_Do', 5, 5, 7, 5],
        'fill': {'color': '#F57C00'},
    })
    chart_col.set_title({'name': 'Số Lượng Nhiệm Vụ Theo Từng Thành Viên', 'name_font': {'name': font_name, 'size': 11, 'bold': True}})
    chart_col.set_y_axis({'name': 'Số đầu việc'})
    chart_col.set_size({'width': 440, 'height': 240})
    ws2.insert_chart('E11', chart_col)

    workbook.close()
    print("Excel file created successfully at:", excel_path)

if __name__ == "__main__":
    create_project_schedule_excel()
