"""
Kiểm thử hồi quy chống LDAP Filter Injection & DN Injection (CWE-90):
1. Kiểm tra _is_valid_ldap_str, _user_dn, _group_dn (escape_rdn, chặn ký tự điều khiển & quá dài)
2. Kiểm tra Search-then-Bind ở LDAPClient.authenticate()
3. Kiểm tra parse_dn ở LDAPClient.get_all_users() (chống giả mạo DN chứa ,uid=...)
4. Kiểm tra allowlist trong LDAPClient.create_user()
5. Kiểm tra LDAPS thật (read-only): payload Filter/DN Injection trả None/False, 'SV_AN' chuẩn hóa về 'sv_an'
6. Kiểm tra route Flask (/login, /forgot-password, /register, /users/*) và detector.py
"""
import re
import sys
import os
from unittest.mock import MagicMock, patch

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
DASHBOARD_DIR = os.path.join(ROOT_DIR, 'dashboard')
if not os.path.isdir(DASHBOARD_DIR) and os.path.isdir('/app'):
    DASHBOARD_DIR = '/app'
sys.path.insert(0, DASHBOARD_DIR)

import app as m
import detector
from ldap_client import LDAPClient, _is_valid_ldap_str

INJECTION_PAYLOADS = [
    '*',
    'sv_an*',
    '*)(uid=*',
    ')(objectClass=*)',
    'sv_an)(|(uid=*)',
    'sv_an)(&(objectClass=*))',
    'sv_an)(mail=*',
    'sv_an\x00',
    'sv_an\nadmin',
    'sv_an\r\n',
    'sv_an\x7f',
    'sv_an,ou=admins',
    'uid=admin01+cn=x',
    '../admin',
    'sv_an\\2a',
    'a' * 129,
]


def _unwrap(name):
    fn = m.app.view_functions[name]
    while hasattr(fn, '__wrapped__'):
        fn = fn.__wrapped__
    return fn


def run_tests():
    # 1. Helper validation & DN escaping
    assert _is_valid_ldap_str('sv_an') is True
    assert _is_valid_ldap_str('sv_an@ptit.edu.vn') is True
    for bad in ['', None, 123, 'a\x00b', 'a\nb', 'a\tb', 'a\x1fb', 'a\x7fb', 'x' * 129]:
        assert _is_valid_ldap_str(bad) is False, f'Should reject {bad!r}'

    lc = LDAPClient()
    assert lc._user_dn('sv_an,cn=admin') == r'uid=sv_an\,cn\=admin,' + lc.users_dn
    assert lc._group_dn('sinhvien,cn=quantri') == r'cn=sinhvien\,cn\=quantri,' + lc.groups_dn
    for bad in ['', None, 'sv\x00an', 'sv\nan', 'a' * 65]:
        try:
            lc._user_dn(bad)
            raise AssertionError(f'_user_dn must reject {bad!r}')
        except ValueError:
            pass
    print('[PASS] 1. _is_valid_ldap_str, _user_dn, _group_dn OK.')

    # 2. create_user allowlist (defense-in-depth at LDAPClient layer)
    for bad_uid, bad_grp in [
        ('sv_an,ou=admin', 'sinhvien'),
        ('SV_AN', 'sinhvien'),
        ('ab', 'sinhvien'),
        ('sv_bad*', 'sinhvien'),
        ('sv_valid', 'root_group'),
        ('sv_valid', 'sinhvien,cn=quantri'),
    ]:
        try:
            lc.create_user(bad_uid, 'Test User', 'User', 't@ptit.edu.vn', 'StrongPass!2026', bad_grp)
            raise AssertionError(f'create_user must reject {(bad_uid, bad_grp)!r}')
        except ValueError:
            pass
    print('[PASS] 2. LDAPClient.create_user allowlist OK.')

    # 3. Search-then-Bind: authenticate() binds with real entry.entry_dn from LDAP, never raw input
    fake_entry = MagicMock()
    fake_entry.entry_dn = f'uid=sv_an,{lc.users_dn}'
    fake_svc_conn = MagicMock()
    fake_svc_conn.entries = [fake_entry]
    fake_user_conn = MagicMock()
    fake_user_conn.bind.return_value = True
    with patch.object(lc, '_get_connection', return_value=fake_svc_conn), \
         patch('ldap_client.Connection', return_value=fake_user_conn) as mock_conn_cls:
        assert lc.authenticate('SV_AN', 'AnyNonEmptyPass') is True
        assert mock_conn_cls.call_args.kwargs['user'] == f'uid=sv_an,{lc.users_dn}'
        assert 'escape' not in str(fake_svc_conn.search.call_args)
    assert lc.authenticate('sv_an', 'bad\x00pw') is False
    print('[PASS] 3. Search-then-Bind binds using canonical entry_dn OK.')

    # 4. get_all_users uses parse_dn (rejects spoofed leading RDN)
    u_entry = MagicMock()
    u_entry.uid = 'admin01'
    u_entry.cn = 'Admin 01'
    u_entry.mail = 'admin01@ptit.edu.vn'
    u_entry.description = ''

    g_entry = MagicMock()
    g_entry.cn = 'quarantine'
    g_entry.member.values = [f'cn=spoof,uid=admin01,ou=users,{lc.base_dn}']

    fake_conn = MagicMock()
    fake_conn.search.side_effect = [None, None]
    type(fake_conn).entries = property(lambda self: [u_entry] if fake_conn.search.call_count == 1 else [g_entry])
    with patch.object(lc, '_get_connection', return_value=fake_conn):
        res = lc.get_all_users()
        assert len(res) == 1 and res[0]['group'] == 'Chưa gán', f'Spoofed member DN accepted: {res}'
    print('[PASS] 4. get_all_users parse_dn rejects spoofed member DN OK.')

    # 5. Real read-only LDAPS checks (canonicalization + injection payloads)
    info = lc.get_user_info('sv_an')
    assert info and info['uid'] == 'sv_an', f'Expected sv_an, got {info}'
    info_upper = lc.get_user_info('SV_AN')
    assert info_upper and info_upper['uid'] == 'sv_an', f'Expected canonical sv_an for SV_AN, got {info_upper}'
    info_by_email = lc.get_user_by_email_or_uid('SV_AN')
    assert info_by_email and info_by_email['uid'] == 'sv_an', f'Expected canonical sv_an, got {info_by_email}'

    for payload in INJECTION_PAYLOADS:
        assert lc.get_user_info(payload) is None, f'get_user_info matched {payload!r}'
        assert lc.user_exists(payload) is False, f'user_exists matched {payload!r}'
        assert lc.get_user_by_email_or_uid(payload) is None, f'get_user_by_email_or_uid matched {payload!r}'
        assert lc.get_user_group(payload) is None, f'get_user_group matched {payload!r}'
        assert lc.authenticate(payload, 'P@ssword123!') is False, f'authenticate accepted {payload!r}'
    print(f'[PASS] 5. Real LDAPS checks passed for {len(INJECTION_PAYLOADS)} injection payloads + SV_AN canonicalization.')

    # 6. Flask routes: /login, /forgot-password, /users/*
    client = m.app.test_client()

    def get_csrf(path):
        r = client.get(path)
        assert r.status_code == 200
        mt = re.search(r'name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']', r.get_data(as_text=True))
        assert mt
        return mt.group(1)

    # 6a. /login blocks control chars / >128 chars before LDAP, canonicalizes SV_AN -> sv_an
    with patch.object(m, 'get_effective_ip_lock', return_value={'is_blocked': False}), \
         patch.object(m.DBManager, 'get_dashboard_user', return_value=None), \
         patch.object(m.DBManager, 'check_dashboard_account_lock', return_value={'is_locked': False}) as mock_acc_lock, \
         patch.object(m.DBManager, 'record_dashboard_ip_failure', return_value={'is_blocked': False, 'failed_attempts': 1, 'remaining_attempts': 4}), \
         patch.object(m.DBManager, 'record_dashboard_login_failure', return_value={'is_locked': False, 'failed_attempts': 1, 'remaining_attempts': 4}) as mock_login_fail, \
         patch.object(m.DBManager, 'verify_dummy_dashboard_password'), \
         patch.object(m.DBManager, 'add_audit_log'), \
         patch.object(m.ldap_client, 'get_user_info', return_value=None) as mock_get_info, \
         patch.object(m.ldap_client, 'authenticate', return_value=False):
        r_bad = client.post('/login', data={'csrf_token': get_csrf('/login'), 'username': 'sv\x00an', 'password': 'pw'})
        assert r_bad.status_code == 200 and m.LOGIN_FAILED_MESSAGE in r_bad.get_data(as_text=True)
        assert mock_get_info.call_count == 0, '/login must reject control chars before LDAP'

        mock_get_info.return_value = {'uid': 'sv_an', 'cn': 'SV An', 'mail': 'sv_an@ptit.edu.vn', 'group': 'sinhvien', 'vlan': '20', 'status': 'active'}
        r_upper = client.post('/login', data={'csrf_token': get_csrf('/login'), 'username': 'SV_AN', 'password': 'wrong'})
        assert r_upper.status_code == 200
        assert mock_acc_lock.call_args.args[0] == 'sv_an', 'Account lock check must use canonical uid'
        assert mock_login_fail.call_args.args[0] == 'sv_an', 'Login failure tracking must use canonical uid'

    # 6b. /forgot-password blocks control chars / >128 chars before LDAP with unified message
    with patch.object(m, 'get_effective_ip_lock', return_value={'is_blocked': False}), \
         patch.object(m.DBManager, 'add_audit_log'), \
         patch.object(m.ldap_client, 'get_user_by_email_or_uid') as mock_fp_lookup:
        r_fp = client.post('/forgot-password', data={'csrf_token': get_csrf('/forgot-password'), 'identifier': 'sv_an\x00*'})
        assert r_fp.status_code == 200 and m.PASSWORD_RESET_UNIFIED_MESSAGE in r_fp.get_data(as_text=True)
        assert mock_fp_lookup.call_count == 0

    # 6c. Admin user routes reject injection UIDs
    with patch.object(m.ldap_client, 'create_user') as mc, \
         patch.object(m.ldap_client, 'delete_user') as md, \
         patch.object(m.ldap_client, 'quarantine_user') as mq, \
         patch.object(m.ldap_client, 'unquarantine_user') as mu:
        for payload in ['sv_an,ou=admins', 'a*)(uid=*', 'sv\x00an', 'bad-uid']:
            with m.app.test_request_context('/users/create', method='POST',
                                            data={'uid': payload, 'cn': 'Test User', 'password': 'StrongPass!2026', 'group': 'sinhvien'}):
                _unwrap('user_create')()
            with m.app.test_request_context(f'/users/delete/{payload}', method='POST'):
                _unwrap('user_delete')(payload)
            with m.app.test_request_context(f'/users/quarantine/{payload}', method='POST'):
                _unwrap('user_quarantine')(payload)
            with m.app.test_request_context(f'/users/unlock/{payload}', method='POST', data={'target_group': 'sinhvien'}):
                _unwrap('user_unlock')(payload)
        assert mc.call_count == 0 and md.call_count == 0 and mq.call_count == 0 and mu.call_count == 0
    print('[PASS] 6. Flask route LDAP Injection guards OK.')

    # 7. detector.py skips malformed usernames before querying LDAP
    assert detector._SAFE_RADIUS_USER_RE.match('sv_an') is not None
    assert detector._SAFE_RADIUS_USER_RE.match('SV_AN') is not None
    for payload in ['*', 'sv_an)(uid=*', 'sv_an,ou=admins', 'sv\x00an', 'a' * 31]:
        assert detector._SAFE_RADIUS_USER_RE.match(payload) is None, f'detector regex matched {payload!r}'
    print('[PASS] 7. detector.py early allowlist filter OK.')

    print('\n=== ALL_LDAP_INJECTION_TESTS_PASSED ===')


if __name__ == '__main__':
    run_tests()
