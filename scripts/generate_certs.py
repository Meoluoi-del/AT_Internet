#!/usr/bin/env python3
"""
Sinh chứng chỉ TLS/X.509 thống nhất từ 1 Internal Root CA cho môi trường Lab NAC & IAM:
- certs/ca.crt, certs/ca.key       : Root CA nội bộ (dùng chung cho Flask, FreeRADIUS, kiểm thử)
- certs/web.crt, certs/web.key     : Chứng chỉ HTTPS TLS 1.3 cho Nginx Reverse Proxy (CN=localhost)
- certs/ldap.crt, certs/ldap.key   : Chứng chỉ LDAPS (cổng 636) cho OpenLDAP (CN=nac_ldap)

Chạy lại an toàn: chỉ sinh mới khi file chưa tồn tại (truyền --force để ghi đè).
"""
import argparse
import datetime
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CERTS_DIR = os.path.join(ROOT_DIR, "certs")


def _write_pem_key(path: str, key):
    data = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(path, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _write_pem_cert(path: str, cert):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def _load_key_and_cert(key_path: str, cert_path: str):
    with open(key_path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return key, cert


def generate_ca(ca_key_path: str, ca_cert_path: str, days: int = 1825):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PTITHCM NAC & IAM Lab"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Network Security"),
        x509.NameAttribute(NameOID.COMMON_NAME, "PTITHCM NAC Internal Root CA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    _write_pem_key(ca_key_path, ca_key)
    _write_pem_cert(ca_cert_path, ca_cert)
    return ca_key, ca_cert


def generate_server_cert(
    ca_key,
    ca_cert,
    key_path: str,
    cert_path: str,
    common_name: str,
    dns_names: list,
    ip_addrs: list,
    days: int = 825,
):
    now = datetime.datetime.now(datetime.timezone.utc)
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PTITHCM NAC & IAM Lab"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    san_entries = [x509.DNSName(d) for d in dns_names]
    san_entries.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_addrs)

    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    _write_pem_key(key_path, srv_key)
    _write_pem_cert(cert_path, srv_cert)


def main():
    parser = argparse.ArgumentParser(description="Sinh chứng chỉ Internal Root CA, Web HTTPS và OpenLDAP LDAPS.")
    parser.add_argument("--force", action="store_true", help="Ghi đè lại toàn bộ chứng chỉ hiện có.")
    args = parser.parse_args()

    os.makedirs(CERTS_DIR, exist_ok=True)
    ca_key_path = os.path.join(CERTS_DIR, "ca.key")
    ca_cert_path = os.path.join(CERTS_DIR, "ca.crt")
    web_key_path = os.path.join(CERTS_DIR, "web.key")
    web_cert_path = os.path.join(CERTS_DIR, "web.crt")
    ldap_key_path = os.path.join(CERTS_DIR, "ldap.key")
    ldap_cert_path = os.path.join(CERTS_DIR, "ldap.crt")

    if args.force or not (os.path.exists(ca_key_path) and os.path.exists(ca_cert_path)):
        ca_key, ca_cert = generate_ca(ca_key_path, ca_cert_path)
        print(f"[OK] Đã sinh Internal Root CA: {ca_cert_path}")
    else:
        ca_key, ca_cert = _load_key_and_cert(ca_key_path, ca_cert_path)
        print(f"[SKIP] Đã có Root CA: {ca_cert_path}")

    if args.force or not (os.path.exists(web_key_path) and os.path.exists(web_cert_path)):
        generate_server_cert(
            ca_key,
            ca_cert,
            web_key_path,
            web_cert_path,
            common_name="localhost",
            dns_names=["localhost", "nac_proxy", "nac.attt.ptit.edu.vn"],
            ip_addrs=["127.0.0.1"],
        )
        print(f"[OK] Đã sinh chứng chỉ Web HTTPS: {web_cert_path}")
    else:
        print(f"[SKIP] Đã có chứng chỉ Web HTTPS: {web_cert_path}")

    if args.force or not (os.path.exists(ldap_key_path) and os.path.exists(ldap_cert_path)):
        generate_server_cert(
            ca_key,
            ca_cert,
            ldap_key_path,
            ldap_cert_path,
            common_name="nac_ldap",
            dns_names=["nac_ldap", "localhost", "ldap.attt.ptit.edu.vn"],
            ip_addrs=["127.0.0.1"],
        )
        print(f"[OK] Đã sinh chứng chỉ OpenLDAP LDAPS: {ldap_cert_path}")
    else:
        print(f"[SKIP] Đã có chứng chỉ OpenLDAP LDAPS: {ldap_cert_path}")


if __name__ == "__main__":
    sys.exit(main() or 0)
