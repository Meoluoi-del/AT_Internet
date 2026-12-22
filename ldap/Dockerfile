FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

# Preseed debconf for slapd (không hardcode mật khẩu production trong layer nếu truyền build-arg)
ARG LDAP_INIT_PASSWORD=bootstrap-override-at-runtime
RUN echo "slapd slapd/domain string attt.ptit.edu.vn" | debconf-set-selections && \
    echo "slapd slapd/admin_password password ${LDAP_INIT_PASSWORD}" | debconf-set-selections && \
    echo "slapd slapd/admin_password_again password ${LDAP_INIT_PASSWORD}" | debconf-set-selections

# Install slapd, ldap-utils and TLS CA utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    slapd \
    ldap-utils \
    ca-certificates \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Copy bootstrap LDIF and entrypoint
COPY init-ldap.ldif /etc/ldap/init-ldap.ldif
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && \
    mkdir -p /etc/ldap/tls && \
    chown -R openldap:openldap /var/lib/ldap /etc/ldap

EXPOSE 636

ENTRYPOINT ["/entrypoint.sh"]
