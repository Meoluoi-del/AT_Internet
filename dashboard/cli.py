#!/usr/bin/env python3
"""
Công cụ CLI quản trị & cứu hộ (Break-Glass Admin CLI) cho NAC Dashboard.
Thay thế hoàn toàn cơ chế bypass khóa IP bằng mật khẩu hardcode trên giao diện web.

Ví dụ sử dụng:
  docker exec nac_dashboard python cli.py list-users
  docker exec nac_dashboard python cli.py unlock-ip 192.168.1.50
  docker exec nac_dashboard python cli.py unlock-ip --all
  docker exec nac_dashboard python cli.py unlock-account admin
  docker exec nac_dashboard python cli.py reset-password --username admin --password "NewStrongPass!2026"
  docker exec nac_dashboard python cli.py create-user --username sec_ops --password "StrongPass!2026" --role auditor --name "Cán Bộ Giám Sát"
"""
import argparse
import getpass
import re
import sys

from models import DBManager


def validate_strong_password(password: str) -> tuple:
    if not password or len(password) < 12:
        return False, "Mật khẩu phải có tối thiểu 12 ký tự."
    if len(password.encode('utf-8')) > 72:
        return False, "Mật khẩu không được vượt quá 72 byte (giới hạn bcrypt)."
    if not re.search(r'[A-Z]', password):
        return False, "Mật khẩu phải có ít nhất 1 chữ cái in hoa (A-Z)."
    if not re.search(r'[a-z]', password):
        return False, "Mật khẩu phải có ít nhất 1 chữ cái thường (a-z)."
    if not re.search(r'[0-9]', password):
        return False, "Mật khẩu phải có ít nhất 1 chữ số (0-9)."
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`"\'\\]', password):
        return False, "Mật khẩu phải có ít nhất 1 ký tự đặc biệt."
    return True, ""


def cmd_list_users(_args):
    DBManager.ensure_dashboard_users_table()
    users = DBManager.list_dashboard_users()
    if not users:
        print("Chưa có tài khoản nào trong bảng dashboard_users.")
        return 0
    print(f"{'USERNAME':<16} {'ROLE':<10} {'GROUP':<12} {'VLAN':<6} {'ACTIVE':<8} {'EMAIL':<26} DISPLAY NAME")
    print("-" * 100)
    for u in users:
        print(
            f"{u['username']:<16} {u['role']:<10} {u['group_name']:<12} "
            f"{u['vlan_id']:<6} {u['is_active']:<8} {u['email']:<26} {u['display_name']}"
        )
    return 0


def cmd_create_user(args):
    DBManager.ensure_dashboard_users_table()
    password = args.password or getpass.getpass(f"Nhập mật khẩu cho '{args.username}': ")
    ok, err = validate_strong_password(password)
    if not ok:
        print(f"[LỖI] {err}", file=sys.stderr)
        return 1

    group_name = args.group or ('quantri' if args.role == 'admin' else 'giangvien')
    vlan_id = args.vlan if args.vlan is not None else (10 if args.role == 'admin' else 30)
    email = args.email or f"{args.username}@ptit.edu.vn"

    created = DBManager.create_dashboard_user(
        username=args.username,
        password=password,
        role=args.role,
        display_name=args.name,
        group_name=group_name,
        vlan_id=vlan_id,
        email=email,
    )
    if not created:
        print(f"[LỖI] Tài khoản '{args.username}' đã tồn tại trong dashboard_users.", file=sys.stderr)
        return 1

    DBManager.add_audit_log(
        actor="SYSTEM_CLI",
        action="CLI_CREATE_DASHBOARD_USER",
        target=args.username,
        new_val=f"Created dashboard user role={args.role}, group={group_name}, vlan={vlan_id} (bcrypt)",
        ip="127.0.0.1",
    )
    print(f"[OK] Đã tạo tài khoản quản trị '{args.username}' ({args.role}) với mật khẩu băm bcrypt.")
    return 0


def cmd_reset_password(args):
    DBManager.ensure_dashboard_users_table()
    user = DBManager.get_dashboard_user(args.username, include_inactive=True)
    if not user:
        print(f"[LỖI] Không tìm thấy tài khoản '{args.username}' trong dashboard_users.", file=sys.stderr)
        return 1

    password = args.password or getpass.getpass(f"Nhập mật khẩu mới cho '{args.username}': ")
    ok, err = validate_strong_password(password)
    if not ok:
        print(f"[LỖI] {err}", file=sys.stderr)
        return 1

    updated = DBManager.update_dashboard_user_password(args.username, password)
    if not updated:
        print(f"[LỖI] Không thể cập nhật mật khẩu cho '{args.username}'.", file=sys.stderr)
        return 1

    revoked = DBManager.terminate_sso_single_logout(username=args.username, revoke_all=True)
    DBManager.add_audit_log(
        actor="SYSTEM_CLI",
        action="CLI_RESET_DASHBOARD_PASSWORD",
        target=args.username,
        new_val=f"Đổi mật khẩu quản trị qua CLI (bcrypt). Thu hồi {revoked} phiên SSO cũ.",
        ip="127.0.0.1",
    )
    print(f"[OK] Đã cập nhật mật khẩu bcrypt mới cho '{args.username}' và thu hồi {revoked} phiên SSO.")
    return 0


def cmd_unlock_ip(args):
    if not args.all and not args.ip:
        print("[LỖI] Vui lòng truyền địa chỉ IP hoặc cờ --all.", file=sys.stderr)
        return 1

    removed = DBManager.unlock_dashboard_ip(ip_address=args.ip, unlock_all=args.all)
    target = "ALL_IPS" if args.all else args.ip
    DBManager.add_audit_log(
        actor="SYSTEM_CLI",
        action="CLI_UNLOCK_IP",
        target=target,
        new_val=f"Mở khóa IP cứu hộ qua CLI (đã gỡ {removed} bản ghi khóa IP).",
        ip="127.0.0.1",
    )
    print(f"[OK] Đã mở khóa IP ({target}): gỡ {removed} bản ghi khỏi dashboard_ip_lockouts.")
    return 0


def cmd_unlock_account(args):
    removed = DBManager.unlock_dashboard_account(args.username)
    DBManager.add_audit_log(
        actor="SYSTEM_CLI",
        action="CLI_UNLOCK_ACCOUNT",
        target=args.username,
        new_val=f"Mở khóa tài khoản Dashboard qua CLI (đã gỡ {removed} bản ghi khóa).",
        ip="127.0.0.1",
    )
    print(f"[OK] Đã mở khóa tài khoản '{args.username}' (gỡ {removed} bản ghi khóa).")
    return 0


def main():
    parser = argparse.ArgumentParser(description="NAC Dashboard Break-Glass & Admin Management CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list-users", help="Liệt kê tài khoản quản trị trong dashboard_users")
    p_list.set_defaults(func=cmd_list_users)

    p_create = sub.add_parser("create-user", help="Tạo tài khoản quản trị mới (băm bcrypt)")
    p_create.add_argument("--username", required=True)
    p_create.add_argument("--password", default="")
    p_create.add_argument("--role", choices=["admin", "auditor"], required=True)
    p_create.add_argument("--name", required=True)
    p_create.add_argument("--group", default="")
    p_create.add_argument("--vlan", type=int, default=None)
    p_create.add_argument("--email", default="")
    p_create.set_defaults(func=cmd_create_user)

    p_reset = sub.add_parser("reset-password", help="Đặt lại mật khẩu bcrypt cho tài khoản quản trị")
    p_reset.add_argument("--username", required=True)
    p_reset.add_argument("--password", default="")
    p_reset.set_defaults(func=cmd_reset_password)

    p_ip = sub.add_parser("unlock-ip", help="Mở khóa địa chỉ IP bị chặn trên Dashboard")
    p_ip.add_argument("ip", nargs="?", default=None, help="Địa chỉ IP cần mở khóa")
    p_ip.add_argument("--all", action="store_true", help="Mở khóa toàn bộ IP đang bị chặn")
    p_ip.set_defaults(func=cmd_unlock_ip)

    p_acc = sub.add_parser("unlock-account", help="Mở khóa tài khoản bị tạm khóa trên Dashboard")
    p_acc.add_argument("username", help="Tên tài khoản cần mở khóa")
    p_acc.set_defaults(func=cmd_unlock_account)

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
