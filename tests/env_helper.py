"""Helper đọc cấu hình từ file .env cho các bộ kiểm thử (không hardcode secret)."""
import os
import pathlib

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
CA_CERT_PATH = str(ROOT_DIR / "certs" / "ca.crt")


def load_env():
    env_path = ROOT_DIR / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, val)


load_env()


def get_radius_secret() -> str:
    sec = os.environ.get("RADIUS_SECRET", "").strip()
    if not sec:
        raise RuntimeError("Thiếu biến RADIUS_SECRET trong môi trường hoặc file .env")
    return sec


def get_base_url() -> str:
    https_port = os.environ.get("HTTPS_PORT", "443").strip()
    default_url = "https://localhost" if https_port == "443" else f"https://localhost:{https_port}"
    return os.environ.get("TEST_BASE_URL", default_url).rstrip("/")


def get_verify_ca():
    return CA_CERT_PATH if os.path.isfile(CA_CERT_PATH) else True
