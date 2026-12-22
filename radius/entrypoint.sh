#!/bin/sh
set -e

CA_SRC="${RADIUS_CA_CERT_SRC:-/certs/ca.crt}"
CA_DST="/etc/raddb/certs/ca.crt"

if [ ! -f "${CA_SRC}" ]; then
    echo "[!] ERROR: Thiếu chứng chỉ CA cho FreeRADIUS LDAPS tại ${CA_SRC}" >&2
    exit 1
fi

mkdir -p /etc/raddb/certs
cp -f "${CA_SRC}" "${CA_DST}"
chown freerad:freerad "${CA_DST}"
chmod 644 "${CA_DST}"

for var in RADIUS_SECRET RADIUS_CLIENT_SUBNET RADIUS_LDAP_PASSWORD MYSQL_PASSWORD; do
    eval "val=\${$var:-}"
    if [ -z "${val}" ]; then
        echo "[!] ERROR: Thiếu biến môi trường bắt buộc: ${var}" >&2
        exit 1
    fi
done

echo "[+] Starting FreeRADIUS with LDAPS (require_cert=demand) & restricted client subnet ${RADIUS_CLIENT_SUBNET}..."
exec freeradius -f -l stdout
