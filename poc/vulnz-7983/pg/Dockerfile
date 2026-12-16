FROM postgres@sha256:e62fbf9d3e2b49816a32c400ed2dba83e3b361e6833e624024309c35d334b412

# Backend authentication is trust: PgBouncer is the authentication boundary in
# this deployment, exactly as in the setups affected by CVE-2026-145678.
COPY pg_hba.conf /etc/poc/pg_hba.conf
COPY init.sql /docker-entrypoint-initdb.d/10-init.sql
RUN chmod 0644 /etc/poc/pg_hba.conf /docker-entrypoint-initdb.d/10-init.sql
