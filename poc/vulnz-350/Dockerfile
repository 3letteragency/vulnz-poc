# syntax=docker/dockerfile:1
#
# vulnz-350 — ClickHouse `CREATE TABLE dst AS src` row-policy bypass.
#
# Two official, checksum-pinned ClickHouse builds:
#   /opt/ch-vuln   v26.11.18.10-stable  (before the fix)
#   /opt/ch-fixed  v26.11.19.9-stable   (with the fix, backport of PR #140617)
#
# The server runs with a minimal embedded configuration and never touches the
# network beyond 127.0.0.1 (verify.sh runs the container with --network=none).

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl python3 \
 && rm -rf /var/lib/apt/lists/*

ARG VULN_TAG=26.11.18.10
ARG FIXED_TAG=26.11.19.9
# sha256 of clickhouse-common-static-<tag>-amd64.tgz, from the GitHub release
# asset digest and re-checked here with sha256sum -c.
ARG VULN_SHA256=73f81569817129b41df52f8449a25c05094d5d288047a885848ffd3ebf4ea7c9
ARG FIXED_SHA256=6958dc6750625e786949745dd21abb8744dc59f7f3a08ba364103403a378c6af

RUN set -eux; \
    for pair in "vuln:${VULN_TAG}:${VULN_SHA256}" "fixed:${FIXED_TAG}:${FIXED_SHA256}"; do \
      side="${pair%%:*}"; rest="${pair#*:}"; tag="${rest%%:*}"; sha="${rest#*:}"; \
      url="https://github.com/ClickHouse/ClickHouse/releases/download/v${tag}-stable/clickhouse-common-static-${tag}-amd64.tgz"; \
      mkdir -p "/opt/ch-${side}"; \
      curl -fsSL --retry 5 --retry-delay 2 -o /tmp/clickhouse.tgz "$url"; \
      echo "${sha}  /tmp/clickhouse.tgz" | sha256sum -c -; \
      tar -xzf /tmp/clickhouse.tgz -C "/opt/ch-${side}" --strip-components=1; \
      rm -f /tmp/clickhouse.tgz; \
      "/opt/ch-${side}/usr/bin/clickhouse" local -q 'SELECT version()' > "/opt/ch-${side}/version"; \
      cat "/opt/ch-${side}/version"; \
    done

RUN useradd --create-home --uid 1000 --shell /bin/sh poc

COPY poc.py /poc/poc.py
WORKDIR /poc
USER poc
ENV HOME=/home/poc

ENTRYPOINT ["/usr/bin/python3", "/poc/poc.py"]
CMD ["--vuln-binary", "/opt/ch-vuln/usr/bin/clickhouse", \
     "--fixed-binary", "/opt/ch-fixed/usr/bin/clickhouse"]
