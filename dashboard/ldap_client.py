import os
import re
import ssl
import hashlib
import base64
import logging
from ldap3 import Server, Connection, Tls, ALL, SUBTREE, BASE, MODIFY_REPLACE, MODIFY_ADD, MODIFY_DELETE
from ldap3.core.exceptions import LDAPInvalidDnError
from ldap3.utils.dn import escape_rdn, parse_dn
from ldap3.utils.conv import escape_filter_chars
from config import Config

UID_PATTERN = re.compile(r'^[a-z0-9_]{3,30}$')
ALLOWED_LDAP_GROUPS = {'sinhvien', 'giangvien', 'quantri', 'quarantine'}
_DEFAULT_VLAN_STR_MAP = {'quantri': '10', 'sinhvien': '20', 'giangvien': '30', 'quarantine': '99'}


def _get_dynamic_vlan_str_map(vlan_map=None) -> dict:
    """Đọc bảng ánh xạ group -> VLAN (str) từ DB policy_matrix, fallback về mặc định nếu không kết nối được DB."""
    resolved = dict(_DEFAULT_VLAN_STR_MAP)
    if isinstance(vlan_map, dict):
        for k, v in vlan_map.items():
            if k and v is not None:
                resolved[str(k)] = str(v)
        return resolved
    try:
        from models import DBManager
        for k, v in DBManager.get_group_vlan_map().items():
            if k and v is not None:
                resolved[str(k)] = str(v)
    except Exception:
        pass
    return resolved


def _is_valid_ldap_str(value, max_len: int = 128, allow_empty: bool = False) -> bool:
    """Chặn kiểu dữ liệu sai, ký tự điều khiển (0x00-0x1F, 0x7F) và chuỗi quá dài."""
    if not isinstance(value, str):
        return False
    if not value:
        return allow_empty
    if len(value) > max_len:
        return False
    return not any(ord(c) < 32 or ord(c) == 127 for c in value)

def ssha_hash(password: str) -> str:
    """Generate standard OpenLDAP SSHA password hash with 4-byte random salt."""
    salt = os.urandom(4)
    h = hashlib.sha1(password.encode('utf-8') + salt).digest()
    return '{SSHA}' + base64.b64encode(h + salt).decode('ascii')

class LDAPClient:
    def __init__(self):
        use_ssl = bool(getattr(Config, 'LDAP_USE_SSL', True) or int(Config.LDAP_PORT) == 636)
        tls_config = None
        if use_ssl:
            ca_file = (getattr(Config, 'LDAP_CA_CERT', '') or '').strip()
            if ca_file and os.path.isfile(ca_file):
                tls_config = Tls(
                    ca_certs_file=ca_file,
                    validate=ssl.CERT_REQUIRED,
                    version=ssl.PROTOCOL_TLS_CLIENT,
                )
            else:
                tls_config = Tls(
                    validate=ssl.CERT_REQUIRED,
                    version=ssl.PROTOCOL_TLS_CLIENT,
                )
        self.server = Server(
            Config.LDAP_HOST,
            port=Config.LDAP_PORT,
            use_ssl=use_ssl,
            tls=tls_config,
            get_info=ALL,
        )
        self.base_dn = Config.LDAP_BASE_DN
        self.users_dn = f"ou=users,{self.base_dn}"
        self.groups_dn = f"ou=groups,{self.base_dn}"
        
    def _get_connection(self):
        conn = Connection(
            self.server,
            user=Config.LDAP_BIND_DN,
            password=Config.LDAP_BIND_PASSWORD,
            auto_bind=True
        )
        return conn

    def _user_dn(self, uid: str) -> str:
        """Tạo user DN an toàn bằng escape_rdn (chống LDAP DN Injection)."""
        if not _is_valid_ldap_str(uid, max_len=64):
            raise ValueError("Invalid LDAP uid")
        return f"uid={escape_rdn(uid)},{self.users_dn}"

    def _group_dn(self, group_name: str) -> str:
        """Tạo group DN an toàn bằng escape_rdn (chống LDAP DN Injection)."""
        if not _is_valid_ldap_str(group_name, max_len=64):
            raise ValueError("Invalid LDAP group name")
        return f"cn={escape_rdn(group_name)},{self.groups_dn}"

    def get_all_users(self, vlan_map=None):
        """Retrieve all users with their group memberships and VLAN status."""
        resolved_vlan_map = _get_dynamic_vlan_str_map(vlan_map)
        conn = self._get_connection()
        try:
            # 1. Search all users
            conn.search(
                search_base=self.users_dn,
                search_filter='(objectClass=inetOrgPerson)',
                search_scope=SUBTREE,
                attributes=['uid', 'cn', 'sn', 'mail', 'description']
            )
            users_map = {}
            for entry in conn.entries:
                uid = str(entry.uid)
                users_map[uid] = {
                    'uid': uid,
                    'cn': str(entry.cn) if entry.cn else '',
                    'mail': str(entry.mail) if entry.mail else '',
                    'description': str(entry.description) if entry.description else '',
                    'group': 'Chưa gán',
                    'vlan': '99',
                    'status': 'active'
                }
            
            # 2. Search groups to find memberships
            conn.search(
                search_base=self.groups_dn,
                search_filter='(objectClass=groupOfNames)',
                search_scope=SUBTREE,
                attributes=['cn', 'member']
            )
            for g_entry in conn.entries:
                g_name = str(g_entry.cn)
                members = [str(m) for m in g_entry.member.values] if g_entry.member else []
                for m_dn in members:
                    # Phân tích DN chuẩn RFC 4514 bằng parse_dn (an toàn với dấu phẩy escaped)
                    try:
                        rdns = parse_dn(m_dn)
                    except (ValueError, LDAPInvalidDnError):
                        continue
                    if (
                        len(rdns) >= 2
                        and rdns[0][0].lower() == 'uid'
                        and rdns[1][0].lower() == 'ou'
                        and rdns[1][1].lower() == 'users'
                    ):
                        uid = rdns[0][1]
                        if uid in users_map:
                            users_map[uid]['group'] = g_name
                            if g_name in resolved_vlan_map:
                                users_map[uid]['vlan'] = resolved_vlan_map[g_name]
                            if g_name == 'quarantine':
                                users_map[uid]['status'] = 'quarantined'
                                    
            return list(users_map.values())
        finally:
            conn.unbind()

    def authenticate(self, uid: str, password: str) -> bool:
        """
        Xác thực tài khoản người dùng qua OpenLDAP theo chuẩn Search-then-Bind:
        1. Tìm đúng 1 entry bằng filter đã escape_filter_chars.
        2. Bind trực tiếp bằng entry.entry_dn thật trả về từ OpenLDAP (không ghép DN từ input).
        """
        if not _is_valid_ldap_str(uid, max_len=64):
            return False
        if not isinstance(password, str) or not password or '\x00' in password:
            return False
        conn = None
        try:
            conn = self._get_connection()
            conn.search(
                search_base=self.users_dn,
                search_filter=f'(&(objectClass=inetOrgPerson)(uid={escape_filter_chars(uid)}))',
                search_scope=SUBTREE,
                attributes=['uid']
            )
            if len(conn.entries) != 1:
                return False
            entry_dn = str(conn.entries[0].entry_dn or '').strip()
            if not entry_dn:
                return False
        except Exception:
            return False
        finally:
            if conn:
                conn.unbind()

        try:
            user_conn = Connection(self.server, user=entry_dn, password=password)
            if user_conn.bind():
                user_conn.unbind()
                return True
            return False
        except Exception:
            return False

    def get_user_info(self, uid: str, vlan_map=None) -> dict:
        """Lấy thông tin hồ sơ chi tiết của người dùng từ OpenLDAP (trả về uid canonical từ LDAP)."""
        if not _is_valid_ldap_str(uid, max_len=64):
            return None
        resolved_vlan_map = _get_dynamic_vlan_str_map(vlan_map)
        conn = self._get_connection()
        try:
            conn.search(
                search_base=self.users_dn,
                search_filter=f'(&(objectClass=inetOrgPerson)(uid={escape_filter_chars(uid)}))',
                search_scope=SUBTREE,
                attributes=['uid', 'cn', 'sn', 'mail', 'description']
            )
            if len(conn.entries) != 1:
                return None
            entry = conn.entries[0]
            canonical_uid = str(entry.uid)
            entry_dn = str(entry.entry_dn or '')
            group = self.get_user_group(canonical_uid, user_dn=entry_dn) or 'sinhvien'
            default_sv_vlan = resolved_vlan_map.get('sinhvien', '20')
            return {
                'uid': canonical_uid,
                'cn': str(entry.cn) if entry.cn else canonical_uid,
                'mail': str(entry.mail) if entry.mail else f"{canonical_uid}@ptit.edu.vn",
                'group': group,
                'vlan': resolved_vlan_map.get(group, default_sv_vlan),
                'status': 'quarantined' if group == 'quarantine' else 'active'
            }
        finally:
            conn.unbind()

    def user_exists(self, uid: str) -> bool:
        """Kiểm tra tài khoản có thực sự tồn tại trong cây thư mục OpenLDAP hay không."""
        if not _is_valid_ldap_str(uid, max_len=64):
            return False
        conn = self._get_connection()
        try:
            conn.search(
                search_base=self.users_dn,
                search_filter=f'(&(objectClass=inetOrgPerson)(uid={escape_filter_chars(uid)}))',
                search_scope=SUBTREE,
                attributes=['uid']
            )
            return len(conn.entries) == 1
        finally:
            conn.unbind()

    def get_user_group(self, uid: str, user_dn: str = None):
        if not _is_valid_ldap_str(uid, max_len=64):
            return None
        if user_dn is not None and not _is_valid_ldap_str(user_dn, max_len=512):
            return None
        conn = self._get_connection()
        try:
            target_dn = user_dn if user_dn else self._user_dn(uid)
            conn.search(
                search_base=self.groups_dn,
                search_filter=f'(&(objectClass=groupOfNames)(member={escape_filter_chars(target_dn)}))',
                search_scope=SUBTREE,
                attributes=['cn']
            )
            if conn.entries:
                return str(conn.entries[0].cn)
            return None
        finally:
            conn.unbind()

    def create_user(self, uid: str, cn: str, sn: str, mail: str, password: str, group_name: str, desc: str = ""):
        if not isinstance(uid, str) or not UID_PATTERN.match(uid):
            raise ValueError("Invalid LDAP uid format")
        if group_name not in ALLOWED_LDAP_GROUPS:
            raise ValueError("Invalid LDAP group name")
        if not _is_valid_ldap_str(cn, max_len=128) or not _is_valid_ldap_str(sn or '', max_len=128, allow_empty=True):
            raise ValueError("Invalid LDAP name attribute")
        if not _is_valid_ldap_str(mail or '', max_len=128, allow_empty=True):
            raise ValueError("Invalid LDAP mail attribute")
        if not isinstance(password, str) or not password or '\x00' in password:
            raise ValueError("Invalid LDAP password")
        conn = self._get_connection()
        try:
            user_dn = self._user_dn(uid)
            password_ssha = ssha_hash(password)
            
            # 1. Add inetOrgPerson object
            attrs = {
                'objectClass': ['top', 'person', 'organizationalPerson', 'inetOrgPerson'],
                'uid': uid,
                'cn': cn,
                'sn': sn or cn.split()[-1] if cn.split() else 'User',
                'mail': mail,
                'userPassword': password_ssha,
                'description': desc or f"User {cn} - Group {group_name}"
            }
            conn.add(user_dn, attributes=attrs)
            if conn.result.get('result') != 0:
                raise Exception(f"Failed to create LDAP user: {conn.result.get('description')}")
            
            # 2. Add user DN to the specified group
            group_dn = self._group_dn(group_name)
            conn.modify(group_dn, {'member': [(MODIFY_ADD, [user_dn])]})
            if conn.result.get('result') not in (0, 68):
                # Rollback user entry on failure
                conn.delete(user_dn)
                raise Exception(f"Failed to add user to group {group_name}: {conn.result.get('description')}")
            return True
        finally:
            conn.unbind()

    def delete_user(self, uid: str):
        conn = self._get_connection()
        try:
            user_dn = self._user_dn(uid)
            # 1. Remove from all groups
            conn.search(
                search_base=self.groups_dn,
                search_filter=f'(&(objectClass=groupOfNames)(member={escape_filter_chars(user_dn)}))',
                search_scope=SUBTREE,
                attributes=['cn']
            )
            for g_entry in conn.entries:
                g_dn = g_entry.entry_dn
                conn.modify(g_dn, {'member': [(MODIFY_DELETE, [user_dn])]})
                
            # 2. Delete user entry
            conn.delete(user_dn)
            return conn.result.get('result') in (0, 32)
        finally:
            conn.unbind()

    def change_user_group(self, uid: str, new_group: str) -> bool:
        """
        Chuyển nhóm người dùng trên OpenLDAP có kiểm tra kết quả chặt chẽ.
        Đảm bảo không nuốt lỗi, thêm vào nhóm đích trước khi gỡ khỏi nhóm cũ.
        """
        conn = self._get_connection()
        try:
            user_dn = self._user_dn(uid)
            target_group_dn = self._group_dn(new_group)

            # 1. Kiểm tra nhóm đích có tồn tại trong OpenLDAP không
            conn.search(
                search_base=target_group_dn,
                search_filter='(objectClass=groupOfNames)',
                search_scope=BASE,
                attributes=['cn']
            )
            if not conn.entries:
                logging.error(f"[LDAP] Nhóm đích '{new_group}' không tồn tại trong DIT.")
                return False

            # 2. Thêm người dùng vào nhóm đích trước (result 0 = success, 68 = already member)
            conn.modify(target_group_dn, {'member': [(MODIFY_ADD, [user_dn])]})
            if conn.result.get('result') not in (0, 68):
                logging.error(f"[LDAP] Không thể thêm {uid} vào nhóm {new_group}: {conn.result.get('description')}")
                return False

            # 3. Gỡ người dùng khỏi các nhóm khác
            conn.search(
                search_base=self.groups_dn,
                search_filter=f'(&(objectClass=groupOfNames)(member={escape_filter_chars(user_dn)}))',
                search_scope=SUBTREE,
                attributes=['cn']
            )
            for g_entry in conn.entries:
                g_dn = g_entry.entry_dn
                if g_dn.lower() != target_group_dn.lower():
                    conn.modify(g_dn, {'member': [(MODIFY_DELETE, [user_dn])]})
                    if conn.result.get('result') not in (0, 16):
                        logging.warning(f"[LDAP] Cảnh báo: Không thể gỡ {uid} khỏi {g_dn}: {conn.result.get('description')}")

            return True
        except Exception as e:
            logging.error(f"[LDAP] Lỗi nghiêm trọng khi chuyển nhóm cho {uid} sang {new_group}: {e}")
            return False
        finally:
            conn.unbind()

    def quarantine_user(self, uid: str):
        """Move user to quarantine group (VLAN 99)."""
        return self.change_user_group(uid, 'quarantine')

    def unquarantine_user(self, uid: str, target_group: str = 'sinhvien'):
        """Restore user from quarantine back to operational group."""
        return self.change_user_group(uid, target_group)

    def get_user_by_email_or_uid(self, identifier: str) -> dict:
        """Tra cứu thông tin người dùng từ OpenLDAP bằng username (uid) hoặc email."""
        if not isinstance(identifier, str):
            return None
        # Chặn ký tự điều khiển TRƯỚC khi strip() để không âm thầm nuốt \r, \n, \t
        if not _is_valid_ldap_str(identifier, max_len=128):
            return None
        identifier = identifier.strip()
        if not identifier:
            return None
        conn = self._get_connection()
        try:
            safe_id = escape_filter_chars(identifier)
            conn.search(
                search_base=self.users_dn,
                search_filter=f'(&(objectClass=inetOrgPerson)(|(uid={safe_id})(mail={safe_id})))',
                search_scope=SUBTREE,
                attributes=['uid', 'cn', 'sn', 'mail', 'description']
            )
            if len(conn.entries) != 1:
                return None
            entry = conn.entries[0]
            canonical_uid = str(entry.uid)
            entry_dn = str(entry.entry_dn or '')
            group = self.get_user_group(canonical_uid, user_dn=entry_dn) or 'sinhvien'
            return {
                'uid': canonical_uid,
                'cn': str(entry.cn) if entry.cn else canonical_uid,
                'mail': str(entry.mail) if entry.mail else f"{canonical_uid}@ptit.edu.vn",
                'group': group
            }
        finally:
            conn.unbind()

    def reset_user_password(self, uid: str, new_password: str) -> bool:
        """
        Đặt lại mật khẩu cho tài khoản người dùng trên OpenLDAP.
        Tự động băm SSHA với muối ngẫu nhiên (RFC-compliant salted SHA-1).
        """
        if not _is_valid_ldap_str(uid, max_len=64) or not isinstance(new_password, str) or not new_password or '\x00' in new_password:
            return False
        conn = self._get_connection()
        try:
            user_dn = self._user_dn(uid)
            password_ssha = ssha_hash(new_password)
            conn.modify(user_dn, {'userPassword': [(MODIFY_REPLACE, [password_ssha])]})
            return conn.result.get('result') == 0
        except Exception as e:
            logging.error(f"[LDAP] Lỗi khi đổi mật khẩu cho {uid}: {e}")
            return False
        finally:
            conn.unbind()
