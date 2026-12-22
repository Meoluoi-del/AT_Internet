"""Helper trích xuất Anti-CSRF token cho các bộ kiểm thử tự động."""
import re


def extract_csrf_token(html: str) -> str:
    """Trích xuất giá trị csrf_token từ input ẩn hoặc thẻ meta trong HTML."""
    if not html:
        return ""
    patterns = [
        r'<input[^>]*name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']',
        r'<input[^>]*value=["\']([^"\']+)["\'][^>]*name=["\']csrf_token["\']',
        r'<meta[^>]*name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)["\']',
        r'<meta[^>]*content=["\']([^"\']+)["\'][^>]*name=["\']csrf-token["\']',
    ]
    for pat in patterns:
        m = re.search(pat, html, flags=re.IGNORECASE)
        if m:
            return m.group(1)
    return ""


def get_csrf_requests(sess, url: str) -> str:
    """GET trang qua requests.Session và trích xuất csrf_token."""
    resp = sess.get(url, allow_redirects=True)
    token = extract_csrf_token(resp.text)
    assert token, f"Không tìm thấy csrf_token tại {url} (HTTP {resp.status_code})"
    return token


def get_csrf_urllib(opener, url: str) -> str:
    """GET trang qua urllib opener và trích xuất csrf_token."""
    resp = opener.open(url)
    html = resp.read().decode("utf-8", errors="replace")
    token = extract_csrf_token(html)
    assert token, f"Không tìm thấy csrf_token tại {url}"
    return token
