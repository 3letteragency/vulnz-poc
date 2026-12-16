# Pinned reproduction environment for vulnz-6955
# (CVE-2026-152979: mcp-atlassian SSE transport authentication bypass).
#
# mcp-atlassian 0.22.0 (FastMCP 2.x) and 0.23.1 (FastMCP 3.x) cannot share a
# dependency set, so each release gets its own virtualenv.  Every transitive
# dependency is pinned in requirements-v*.lock and the two target wheels are
# installed separately with their PyPI sha256 hashes.
#
# verify.sh runs the image with --network=none; the harness only talks to
# 127.0.0.1 listeners it starts itself.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /poc

COPY requirements-v220.lock requirements-v231.lock /poc/
COPY requirements-mcp220.txt requirements-mcp231.txt /poc/

RUN python -m venv /opt/mcp220 \
 && /opt/mcp220/bin/pip install --no-cache-dir --no-compile \
        -r /poc/requirements-v220.lock \
 && /opt/mcp220/bin/pip install --no-cache-dir --no-compile --no-deps \
        --require-hashes -r /poc/requirements-mcp220.txt

RUN python -m venv /opt/mcp231 \
 && /opt/mcp231/bin/pip install --no-cache-dir --no-compile \
        -r /poc/requirements-v231.lock \
 && /opt/mcp231/bin/pip install --no-cache-dir --no-compile --no-deps \
        --require-hashes -r /poc/requirements-mcp231.txt

COPY harness.py poc.py verify.sh README.md analysis.md /poc/

RUN useradd --no-log-init -r -u 10001 poc \
 && chown -R poc:poc /poc

USER poc

ENTRYPOINT ["python3", "/poc/poc.py"]
