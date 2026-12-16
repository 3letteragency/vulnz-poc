FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends slapd ldap-utils \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/lib/ldap

COPY slapd.conf /etc/ldap/slapd.conf
COPY base.ldif /etc/ldap/base.ldif
RUN chmod 0644 /etc/ldap/slapd.conf /etc/ldap/base.ldif \
 && slapadd -f /etc/ldap/slapd.conf -l /etc/ldap/base.ldif \
 && chown -R openldap:openldap /var/lib/ldap

# Unprivileged port and an unprivileged user: no capabilities required.
USER openldap
EXPOSE 1389
CMD ["slapd", "-f", "/etc/ldap/slapd.conf", "-h", "ldap://0.0.0.0:1389", "-d", "0"]
