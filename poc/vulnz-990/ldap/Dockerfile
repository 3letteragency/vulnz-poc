FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends slapd ldap-utils \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/run/slapd /var/lib/ldap
COPY slapd.conf /etc/ldap/slapd.conf
COPY base.ldif /etc/ldap/base.ldif
RUN slapadd -f /etc/ldap/slapd.conf -l /etc/ldap/base.ldif
EXPOSE 389
CMD ["slapd", "-f", "/etc/ldap/slapd.conf", "-h", "ldap://0.0.0.0:389", "-d", "0"]
