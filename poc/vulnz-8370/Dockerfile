# CVE-2026-149818 - grpc.aio server, non-UTF-8 request path.
#
# One image carries both pinned upstream wheels:
#   /opt/grpcio/1.86.0  vulnerable
#   /opt/grpcio/1.86.1  fixed (upstream fix 2bed7b3, PR grpc/grpc#44251)
# Wheels are fetched by exact URL and verified by sha256 at build time; the
# runtime needs no network (the harness only uses loopback).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG GRPCIO_VULN_URL=https://files.pythonhosted.org/packages/6b/c1/042dcf2faeaf9f70b1e0b6a5aaf98e91b3da3399791bec09ddfff3567036/grpcio-1.86.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
ARG GRPCIO_VULN_SHA256=89c611fed8c28cc7963d92ce5364f4f380c8928186db90b636046aa52944cd5c
ARG GRPCIO_FIXED_URL=https://files.pythonhosted.org/packages/58/8e/c1f39eac3738ac4af0a1de015f29cbd2f2de6deeceea26773e3fe3c05060/grpcio-1.86.1-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
ARG GRPCIO_FIXED_SHA256=9c0c24336610a4a02607336b73ddd12d8751cbff6fb1d6e3ba937ef30a3bffb5
# grpcio's only runtime dependency on CPython < 3.13 (typing-extensions~=4.12)
ARG TYPING_EXTENSIONS_URL=https://files.pythonhosted.org/packages/49/d3/b8441a820a491ddfc024b0b0cf0393375b75ea13866d9c66727e54c2fc80/typing_extensions-4.16.0-py3-none-any.whl
ARG TYPING_EXTENSIONS_SHA256=481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*; \
    VULN_WHEEL="/tmp/$(basename "$GRPCIO_VULN_URL")"; \
    FIXED_WHEEL="/tmp/$(basename "$GRPCIO_FIXED_URL")"; \
    TE_WHEEL="/tmp/$(basename "$TYPING_EXTENSIONS_URL")"; \
    curl -fsSL -o "$VULN_WHEEL" "$GRPCIO_VULN_URL"; \
    echo "$GRPCIO_VULN_SHA256  $VULN_WHEEL" | sha256sum -c -; \
    curl -fsSL -o "$FIXED_WHEEL" "$GRPCIO_FIXED_URL"; \
    echo "$GRPCIO_FIXED_SHA256  $FIXED_WHEEL" | sha256sum -c -; \
    curl -fsSL -o "$TE_WHEEL" "$TYPING_EXTENSIONS_URL"; \
    echo "$TYPING_EXTENSIONS_SHA256  $TE_WHEEL" | sha256sum -c -; \
    mkdir -p /opt/grpcio/1.86.0 /opt/grpcio/1.86.1 /opt/grpcio/deps; \
    python3 -m pip install --no-cache-dir --no-deps --no-index \
        --target /opt/grpcio/1.86.0 "$VULN_WHEEL"; \
    python3 -m pip install --no-cache-dir --no-deps --no-index \
        --target /opt/grpcio/1.86.1 "$FIXED_WHEEL"; \
    python3 -m pip install --no-cache-dir --no-deps --no-index \
        --target /opt/grpcio/deps "$TE_WHEEL"; \
    rm -f "$VULN_WHEEL" "$FIXED_WHEEL" "$TE_WHEEL"; \
    PYTHONPATH=/opt/grpcio/1.86.0:/opt/grpcio/deps python3 -c \
        "import grpc; assert grpc.__version__ == '1.86.0', grpc.__version__"; \
    PYTHONPATH=/opt/grpcio/1.86.1:/opt/grpcio/deps python3 -c \
        "import grpc; assert grpc.__version__ == '1.86.1', grpc.__version__"

COPY harness.py /poc/harness.py
COPY run.sh /poc/run.sh
RUN chmod 0755 /poc/run.sh /poc/harness.py

ENTRYPOINT ["/bin/sh", "/poc/run.sh"]
CMD ["1.86.0", "/tmp/out"]
