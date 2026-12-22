#!/bin/bash
set -e

TLS_SRC_DIR="${LDAP_TLS_SRC_DIR:-/certs}"
TLS_DST_DIR="/etc/ldap/tls"
ADMIN_PW="${LDAP_ADMIN_PASSWORD:-}"

# 1. Sao chép chứng chỉ TLS vào /etc/ldap/tls với quyền chuẩn cho user openldap
if [ -f "${TLS_SRC_DIR}/ca.crt" ] && [ -f "${TLS_SRC_DIR}/ldap.crt" ] && [ -f "${TLS_SRC_DIR}/ldap.key" ]; then
    mkdir -p "${TLS_DST_DIR}"
    cp -f "${TLS_SRC_DIR}/ca.crt" "${TLS_DST_DIR}/ca.crt"
    cp -f "${TLS_SRC_DIR}/ldap.crt" "${TLS_DST_DIR}/ldap.crt"
    cp -f "${TLS_SRC_DIR}/ldap.key" "${TLS_DST_DIR}/ldap.key"
    chown openldap:openldap "${TLS_DST_DIR}" "${TLS_DST_DIR}/ca.crt" "${TLS_DST_DIR}/ldap.crt" "${TLS_DST_DIR}/ldap.key"
    chmod 750 "${TLS_DST_DIR}"
    chmod 644 "${TLS_DST_DIR}/ca.crt" "${TLS_DST_DIR}/ldap.crt"
    chmod 600 "${TLS_DST_DIR}/ldap.key"
    TLS_READY=1
else
    echo "[!] ERROR: Thiếu chứng chỉ TLS trong ${TLS_SRC_DIR} (ca.crt, ldap.crt, ldap.key)." >&2
    exit 1
fi

# 2. Khởi chạy slapd tạm qua Unix Socket nội bộ (ldapi:///) để khởi tạo dữ liệu & cấu hình TLS
NEED_BOOTSTRAP=0
if [ ! -f /var/lib/ldap/INITIALIZED_FLAG ]; then
    NEED_BOOTSTRAP=1
fi

echo "[*] Starting temporary slapd on ldapi:/// to verify TLS & bootstrap config..."
slapd -h "ldapi:///" -u openldap -g openldap
sleep 2

if [ "${NEED_BOOTSTRAP}" -eq 1 ]; then
    if [ -z "${ADMIN_PW}" ]; then
        echo "[!] ERROR: Cần biến môi trường LDAP_ADMIN_PASSWORD khi khởi tạo OpenLDAP lần đầu." >&2
        pkill slapd || true
        exit 1
    fi
    echo "[*] Setting olcRootPW (SSHA Hashed) and ACLs..."
    ROOT_PW_HASH=$(slappasswd -s "${ADMIN_PW}")
    ldapmodify -Y EXTERNAL -H ldapi:/// << EOF || true
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcRootPW
olcRootPW: ${ROOT_PW_HASH}
-
replace: olcAccess
olcAccess: {0}to * by dn.exact=gidNumber=0+uidNumber=0,cn=peercred,cn=external manage by * break
olcAccess: {1}to attrs=userPassword by dn.exact="cn=radius-svc,ou=services,dc=attt,dc=ptit,dc=edu,dc=vn" read by dn.exact="cn=dashboard-svc,ou=services,dc=attt,dc=ptit,dc=edu,dc=vn" write by self write by anonymous auth by * none
olcAccess: {2}to dn.subtree="ou=users,dc=attt,dc=ptit,dc=edu,dc=vn" by dn.exact="cn=dashboard-svc,ou=services,dc=attt,dc=ptit,dc=edu,dc=vn" write by * read
olcAccess: {3}to dn.subtree="ou=groups,dc=attt,dc=ptit,dc=edu,dc=vn" by dn.exact="cn=dashboard-svc,ou=services,dc=attt,dc=ptit,dc=edu,dc=vn" write by * read
olcAccess: {4}to attrs=shadowLastChange by self write by * read
olcAccess: {5}to * by * read
EOF

    echo "[*] Importing custom entries from init-ldap.ldif..."
    ldapadd -x -c -H ldapi:/// -D "cn=admin,dc=attt,dc=ptit,dc=edu,dc=vn" -w "${ADMIN_PW}" -f /etc/ldap/init-ldap.ldif || true
    touch /var/lib/ldap/INITIALIZED_FLAG
fi

# 3. Luôn đảm bảo cấu hình TLS (LDAPS) được áp dụng vào cn=config (tương thích cả volume cũ)
echo "[*] Configuring OpenLDAP TLS (LDAPS 636, TLS >= 1.2)..."
ldapmodify -Y EXTERNAL -H ldapi:/// << EOF
dn: cn=config
changetype: modify
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: ${TLS_DST_DIR}/ca.crt
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: ${TLS_DST_DIR}/ldap.crt
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: ${TLS_DST_DIR}/ldap.key
-
replace: olcTLSProtocolMin
olcTLSProtocolMin: 3.3
-
replace: olcTLSVerifyClient
olcTLSVerifyClient: never
EOF

echo "[*] Shutting down temporary slapd..."
pkill slapd || true
sleep 1

echo "[+] Starting production slapd on LDAPS port 636 ONLY (plaintext 389 disabled)..."
exec slapd -h "ldaps://0.0.0.0:636/ ldapi:///" -u openldap -g openldap -d 256
