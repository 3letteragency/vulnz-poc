# vulnz-2464 — ClickHouse HTTP Basic external authentication, colon user name
# identity confusion (auth bypass -> privilege escalation).
#
# Two real, pinned upstream release binaries are baked in so the driver can
# exercise the exact vulnerable and fixed code paths:
#   vulnerable: v26.9.55.4-stable  (sha512 7d805f62...668dd81)
#   fixed:      v26.9.56.21-stable (sha512 f8bc94d6...51d119)
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl python3 \
 && rm -rf /var/lib/apt/lists/*

# Pinned release identifiers and tarball digests (GitHub release assets).
ARG VULN_VERSION=26.9.55.4
ARG FIXED_VERSION=26.9.56.21
ARG VULN_SHA512=7d805f62dbc100a5fbecceee43e073b2f87b9374a3b25ae6831d41440627dd771cddb267134ca02505d57a57da853b612ca4906d9c0ed69580b1f2df0668dd81
ARG FIXED_SHA512=f8bc94d6208ff1b56d688a2fae165f8adffe9451f563af254b075515fe079892186408f68b67a51d9347f3aaf6a46f00c47f973e0ce9a5634f4899f1be51d119

WORKDIR /poc
COPY poc.py run.sh /poc/

RUN set -eux; \
    mkdir -p /opt/ch/vulnerable /opt/ch/fixed; \
    fetch() { \
        version="$1"; sha="$2"; dest="$3"; \
        url="https://github.com/ClickHouse/ClickHouse/releases/download/v${version}-stable/clickhouse-common-static-${version}-amd64.tgz"; \
        curl -fsSL -o /tmp/clickhouse.tgz "$url"; \
        echo "${sha}  /tmp/clickhouse.tgz" | sha512sum -c -; \
        tar -xzf /tmp/clickhouse.tgz -C "$dest" --strip-components=3 \
            "clickhouse-common-static-${version}/usr/bin/clickhouse"; \
        rm -f /tmp/clickhouse.tgz; \
    }; \
    fetch "$VULN_VERSION" "$VULN_SHA512" /opt/ch/vulnerable; \
    fetch "$FIXED_VERSION" "$FIXED_SHA512" /opt/ch/fixed; \
    chmod +x /opt/ch/vulnerable/clickhouse /opt/ch/fixed/clickhouse; \
    /opt/ch/vulnerable/clickhouse client --version; \
    /opt/ch/fixed/clickhouse client --version

ENTRYPOINT ["/poc/run.sh"]
