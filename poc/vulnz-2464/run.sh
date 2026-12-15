#!/bin/sh
# Runs the same scenario against the pinned vulnerable and fixed ClickHouse
# releases inside the container. Each driver prints one RESULT_JSON: line.
set -u

python3 /poc/poc.py \
    --clickhouse /opt/ch/vulnerable/clickhouse \
    --build vulnerable --release-tag v26.9.55.4-stable \
    --tcp-port 9000 --http-port 8123 --auth-port 8000 || exit 90

python3 /poc/poc.py \
    --clickhouse /opt/ch/fixed/clickhouse \
    --build fixed --release-tag v26.9.56.21-stable \
    --tcp-port 9100 --http-port 8124 --auth-port 8001 || exit 91

echo "[+] drivers completed"
