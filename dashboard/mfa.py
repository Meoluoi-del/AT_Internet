import os
import time
import hmac
import hashlib
import struct
import base64
import logging
import urllib.parse
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from config import Config

logger = logging.getLogger(__name__)

MFA_ENC_PREFIX = 'enc:v1:'
_HKDF_SALT = b'ptit-nac-mfa-secret-salt-v1'
_HKDF_INFO = b'ptit-nac-mfa-secret-fernet-v1'
_FALLBACK_WARNED = False


def _derive_fernet_key(raw_key: str) -> bytes:
    """Chấp nhận trực tiếp Fernet key hợp lệ hoặc dẫn xuất khóa 32-byte bằng HKDF-SHA256."""
    raw_bytes = raw_key.encode('utf-8')
    try:
        Fernet(raw_bytes)
        return raw_bytes
    except (ValueError, TypeError):
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_HKDF_SALT,
            info=_HKDF_INFO,
        )
        return base64.urlsafe_b64encode(hkdf.derive(raw_bytes))


def _get_mfa_fernet() -> Fernet:
    """Tạo đối tượng Fernet từ MFA_ENCRYPTION_KEY (ưu tiên) hoặc dẫn xuất HKDF từ SECRET_KEY."""
    global _FALLBACK_WARNED
    configured = (getattr(Config, 'MFA_ENCRYPTION_KEY', '') or '').strip()
    if configured:
        return Fernet(_derive_fernet_key(configured))
    if not _FALLBACK_WARNED:
        logger.warning(
            "MFA_ENCRYPTION_KEY chưa được cấu hình; đang dẫn xuất khóa mã hóa MFA qua HKDF từ SECRET_KEY. "
            "Khuyến nghị cấu hình riêng MFA_ENCRYPTION_KEY trong môi trường/.env."
        )
        _FALLBACK_WARNED = True
    return Fernet(_derive_fernet_key(Config.SECRET_KEY))


def is_encrypted_mfa_secret(value: str) -> bool:
    """Kiểm tra giá trị secret_key đã ở định dạng mã hóa enc:v1: hay chưa."""
    return isinstance(value, str) and value.startswith(MFA_ENC_PREFIX)


def encrypt_mfa_secret(plaintext: str) -> str:
    """Mã hóa TOTP secret_key bằng Fernet (AES-128-CBC + HMAC-SHA256) kèm tiền tố enc:v1:."""
    if not plaintext or not isinstance(plaintext, str):
        raise ValueError("MFA secret không hợp lệ.")
    if is_encrypted_mfa_secret(plaintext):
        return plaintext
    token = _get_mfa_fernet().encrypt(plaintext.encode('utf-8')).decode('ascii')
    return f"{MFA_ENC_PREFIX}{token}"


def decrypt_mfa_secret(stored_value: str) -> str:
    """Giải mã secret_key định dạng enc:v1:; giữ tương thích ngược với dữ liệu cũ dạng plaintext."""
    if not stored_value or not isinstance(stored_value, str):
        return stored_value
    if not is_encrypted_mfa_secret(stored_value):
        return stored_value
    token = stored_value[len(MFA_ENC_PREFIX):].encode('ascii')
    try:
        return _get_mfa_fernet().decrypt(token).decode('utf-8')
    except InvalidToken as exc:
        raise ValueError("Không thể giải mã MFA secret_key (sai khóa mã hóa hoặc dữ liệu bị sửa đổi).") from exc

def generate_secret() -> str:
    """Tạo khóa bí mật ngẫu nhiên Base32 chuẩn RFC 4648 (160-bit)."""
    return base64.b32encode(os.urandom(20)).decode('ascii').replace('=', '')

def get_totp_code(secret_b32: str, for_time: float = None, interval: int = 30, digits: int = 6) -> str:
    """Sinh mã xác thực TOTP 6 chữ số theo chuẩn RFC 6238."""
    if for_time is None:
        for_time = time.time()
    secret_clean = secret_b32.strip().replace(' ', '').upper()
    padding = (8 - len(secret_clean) % 8) % 8
    key = base64.b32decode(secret_clean + '=' * padding, casefold=True)
    counter = int(for_time // interval)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = (struct.unpack(">I", digest[offset:offset+4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{binary:0{digits}d}"

def verify_totp_detailed(secret_b32: str, code: str, window: int = 1, interval: int = 30, last_verified_step: int = None) -> tuple:
    """
    Kiểm tra mã TOTP trong cửa sổ dung sai (+/- 30 giây) và chống dùng lại mã (RFC 6238 Section 5.2).
    Returns: (is_valid: bool, reason: str, matched_step: int or None)
        reason có thể là:
          - 'OK': Mã hợp lệ và chưa từng được sử dụng.
          - 'REPLAY': Mã đúng nhưng đã được sử dụng trước đó (chống Replay Attack).
          - 'INVALID': Mã không khớp hoặc không đúng định dạng.
    """
    code = (code or '').strip()
    if len(code) != 6 or not code.isdigit():
        return False, 'INVALID', None
    now = time.time()
    for step in range(-window, window + 1):
        target_time = now + (step * interval)
        step_counter = int(target_time // interval)
        try:
            expected_code = get_totp_code(secret_b32, target_time, interval)
            if hmac.compare_digest(expected_code, code):
                # Kiểm tra chống dùng lại mã (Replay Protection):
                # Nếu bước thời gian đã nhỏ hơn hoặc bằng bước đã xác thực lần gần nhất -> từ chối
                if last_verified_step is not None and step_counter <= int(last_verified_step):
                    return False, 'REPLAY', step_counter
                return True, 'OK', step_counter
        except Exception:
            continue
    return False, 'INVALID', None

def verify_totp(secret_b32: str, code: str, window: int = 1, interval: int = 30, last_verified_step: int = None) -> bool:
    """Kiểm tra mã TOTP (wrapper trả về True/False)."""
    valid, _, _ = verify_totp_detailed(secret_b32, code, window, interval, last_verified_step)
    return valid

def get_totp_uri(secret_b32: str, username: str, issuer: str = "PTITHCM NAC") -> str:
    """Tạo chuỗi URI chuẩn otpauth:// quét bằng Google/Microsoft Authenticator."""
    label = f"{issuer}:{username}"
    params = {
        'secret': secret_b32.strip().replace(' ', '').upper(),
        'issuer': issuer,
        'algorithm': 'SHA1',
        'digits': '6',
        'period': '30'
    }
    return f"otpauth://totp/{urllib.parse.quote(label)}?{urllib.parse.urlencode(params)}"
