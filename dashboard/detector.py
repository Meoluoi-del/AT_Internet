import re
import time
import threading
import logging
from datetime import datetime, timedelta, timezone
from config import Config
from models import DBManager, get_db_connection
from ldap_client import LDAPClient
from sso import dispatch_backchannel_logout

_SAFE_RADIUS_USER_RE = re.compile(r'^[a-zA-Z0-9_]{3,30}$')
_VN_TZ = timezone(timedelta(hours=7))


def _format_vn_time(value) -> str:
    if value is None:
        return ''
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(_VN_TZ).strftime('%Y-%m-%d %H:%M:%S')
    return str(value)

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')

class ActiveDefenseDetector:
    def __init__(self):
        self.running = False
        self.thread = None
        self.ldap_client = LDAPClient()
        self.recent_alerts = []

    def start(self):
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
            self.thread.start()
            logging.info("Active Defense Brute-force Detector thread started.")

    def _monitor_loop(self):
        while self.running:
            try:
                self._check_bruteforce_attempts()
            except Exception as e:
                logging.error(f"Error in Active Defense monitor: {e}")
            time.sleep(2)  # Check every 2 seconds for ultra-responsive defense

    def _check_bruteforce_attempts(self):
        conn = None
        try:
            conn = get_db_connection()
            with conn.cursor() as cursor:
                # Query failed attempts in the last window seconds (e.g. 180s)
                # QUAN TRỌNG: Chỉ đếm Access-Reject phát sinh SAU mốc thời gian giải phóng (RELEASE) gần nhất!
                # Giữ nguyên radpostauth bất biến làm bằng chứng điều tra số, không sửa hay xoá.
                cursor.execute("""
                    SELECT r.username, COUNT(*) as failed_count, MAX(r.authdate) as last_attempt
                    FROM radpostauth r
                    LEFT JOIN (
                        SELECT username, MAX(event_time) AS last_release
                        FROM quarantine_events
                        WHERE event_type = 'RELEASE'
                        GROUP BY username
                    ) qe ON r.username = qe.username
                    WHERE r.reply = 'Access-Reject'
                      AND r.authdate >= NOW() - INTERVAL %s SECOND
                      AND (qe.last_release IS NULL OR r.authdate > qe.last_release)
                    GROUP BY r.username
                    HAVING failed_count >= %s
                """, (Config.BRUTEFORCE_WINDOW_SECONDS, Config.BRUTEFORCE_THRESHOLD))
                suspicious_users = cursor.fetchall()

                for row in suspicious_users:
                    username = row['username']
                    count = row['failed_count']
                    
                    # Bỏ qua tài khoản rỗng, service account hoặc chuỗi không khớp allowlist (tránh đẩy payload sang LDAPS)
                    if not username or username == 'radius-svc' or not _SAFE_RADIUS_USER_RE.match(username):
                        continue

                    # Bỏ qua nếu tài khoản không tồn tại trong OpenLDAP
                    if not self.ldap_client.user_exists(username):
                        continue

                    # Check current group of user in LDAP
                    current_group = self.ldap_client.get_user_group(username)
                    if current_group and current_group != 'quarantine':
                        logging.warning(f"[ACTIVE DEFENSE] Detected Brute-Force on user '{username}' ({count} failed attempts >= {Config.BRUTEFORCE_THRESHOLD}). Quarantining...")
                        
                        # 1. Move to quarantine group in LDAP
                        self.ldap_client.quarantine_user(username)
                        
                        # 2. Thu hồi toàn bộ phiên SSO đang hoạt động của user (Instant SLO + Back-Channel Logout)
                        DBManager.terminate_sso_single_logout(username=username)
                        try:
                            u_info = self.ldap_client.get_user_info(username)
                            u_email = u_info.get('mail') if u_info else f"{username}@ptit.edu.vn"
                            issuer = (Config.OIDC_ISSUER or Config.PUBLIC_BASE_URL or 'https://localhost').rstrip('/')
                            dispatch_backchannel_logout(username=username, email=u_email, issuer=issuer)
                            DBManager.revoke_external_sso_client_sessions(username, ['toolnest', 'room_rental'])
                        except Exception as bcl_err:
                            logging.warning(f"[ACTIVE DEFENSE] Back-channel logout lỗi cho '{username}': {bcl_err}")

                        # 3. Ghi nhận sự kiện cách ly vào quarantine_events (Append-Only)
                        DBManager.record_quarantine_event(
                            username=username,
                            event_type='QUARANTINE',
                            reason=f"Vượt ngưỡng brute-force {count} lần trong {Config.BRUTEFORCE_WINDOW_SECONDS}s. Cô lập VLAN 99 & thu hồi phiên SSO.",
                            failed_count=count,
                            source='SYSTEM_ACTIVE_DEFENSE',
                            previous_group=current_group
                        )

                        # 4. Record in Audit Log (Hash-Chain)
                        DBManager.add_audit_log(
                            actor="SYSTEM_ACTIVE_DEFENSE",
                            action="AUTO_QUARANTINE_BRUTEFORCE",
                            target=username,
                            old_val=f"Group: {current_group}",
                            new_val="Group: quarantine (VLAN 99) | Revoked SSO",
                            ip="127.0.0.1"
                        )
                        
                        # 5. Add to recent alerts
                        alert_msg = {
                            'username': username,
                            'failed_count': count,
                            'time': datetime.now(_VN_TZ).strftime('%Y-%m-%d %H:%M:%S'),
                            'action': 'Đã tự động cô lập vào nhóm quarantine (VLAN 99) & thu hồi phiên SSO'
                        }
                        self.recent_alerts.insert(0, alert_msg)
                        if len(self.recent_alerts) > 20:
                            self.recent_alerts.pop()
                    elif current_group == 'quarantine':
                        # Nếu tài khoản đã bị cô lập nhưng kẻ tấn công vẫn tiếp tục thử sai:
                        # Cập nhật số đếm failed_count mới nhất vào recent_alerts để UI nhảy số thời gian thực
                        found = False
                        for alert in self.recent_alerts:
                            if alert['username'] == username:
                                alert['failed_count'] = count
                                found = True
                                break
                        if not found:
                            self.recent_alerts.insert(0, {
                                'username': username,
                                'failed_count': count,
                                'time': datetime.now(_VN_TZ).strftime('%Y-%m-%d %H:%M:%S'),
                                'action': 'Đang bị tấn công liên tục & đã bị giam giữ tại VLAN 99'
                            })
        except Exception as ex:
            logging.error(f"[ACTIVE DEFENSE ERROR] Exception in _check_bruteforce_attempts: {ex}", exc_info=True)
        finally:
            if conn:
                conn.close()

    def get_live_attacks(self):
        """Lấy danh sách chi tiết các cuộc tấn công đang diễn ra trong cửa sổ 180s (chỉ tính sau lần giải phóng cuối)."""
        conn = None
        attacks = []
        try:
            conn = get_db_connection()
            with conn.cursor() as cursor:
                cursor.execute("""
                    SELECT r.username, COUNT(*) as failed_count, MAX(r.authdate) as last_attempt
                    FROM radpostauth r
                    LEFT JOIN (
                        SELECT username, MAX(event_time) AS last_release
                        FROM quarantine_events
                        WHERE event_type = 'RELEASE'
                        GROUP BY username
                    ) qe ON r.username = qe.username
                    WHERE r.reply = 'Access-Reject'
                      AND r.authdate >= NOW() - INTERVAL %s SECOND
                      AND (qe.last_release IS NULL OR r.authdate > qe.last_release)
                    GROUP BY r.username
                    ORDER BY last_attempt DESC
                """, (Config.BRUTEFORCE_WINDOW_SECONDS,))
                rows = cursor.fetchall()
                for r in rows:
                    u = r['username']
                    if not u or u == 'radius-svc' or not _SAFE_RADIUS_USER_RE.match(u):
                        continue
                    
                    # Bỏ qua tài khoản không tồn tại trong OpenLDAP (tránh cảnh báo user không có thật)
                    if not self.ldap_client.user_exists(u):
                        continue

                    grp = self.ldap_client.get_user_group(u)
                    is_quarantined = (grp == 'quarantine')
                    attacks.append({
                        'username': u,
                        'failed_count': r['failed_count'],
                        'last_attempt': _format_vn_time(r['last_attempt']),
                        'threshold': Config.BRUTEFORCE_THRESHOLD,
                        'is_quarantined': is_quarantined,
                        'group': grp or 'Chưa gán'
                    })
        except Exception as ex:
            logging.error(f"Error in get_live_attacks: {ex}")
        finally:
            if conn:
                conn.close()
        return attacks

detector_instance = ActiveDefenseDetector()
