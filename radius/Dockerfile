FROM freeradius/freeradius-server:3.2.10

# Copy custom configurations
COPY clients.conf /etc/raddb/clients.conf
COPY mods-available/ldap /etc/raddb/mods-available/ldap
COPY mods-available/sql /etc/raddb/mods-available/sql
COPY mods-config/ /etc/raddb/mods-config/
COPY sites-available/default /etc/raddb/sites-available/default
COPY entrypoint.sh /entrypoint.sh

# Enable ldap and sql modules, prepare certs dir and fix permissions
RUN ln -sf /etc/raddb/mods-available/ldap /etc/raddb/mods-enabled/ldap && \
    ln -sf /etc/raddb/mods-available/sql /etc/raddb/mods-enabled/sql && \
    mkdir -p /etc/raddb/certs && \
    chmod +x /entrypoint.sh && \
    chown -R freerad:freerad /etc/raddb

EXPOSE 1812/udp 1813/udp

ENTRYPOINT ["/entrypoint.sh"]
