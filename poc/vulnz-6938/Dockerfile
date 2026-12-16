# Pinned reproduction environment for vulnz-6938
# (CVE-2026-152952: mcp-atlassian Confluence download_attachment attachment_id
#  path injection / cross-origin credential forwarding).
#
# Both released packages are installed side by side from PyPI with their wheel
# hashes pinned:
#   vulnerable  0.24.0  (sha256 b2d2bdd3...b794cbb)
#   fixed       0.24.1  (sha256 a9adacc8...c3b48ac)
# Transitive dependencies are frozen in requirements.lock.
#
# verify.sh runs the image with --network=none; the harness only talks to
# loopback listeners it starts itself.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /poc

COPY requirements.lock /poc/requirements.lock
RUN pip install --no-cache-dir --no-compile -r /poc/requirements.lock

# Two target trees on top of the shared dependency set.  PYTHONPATH picks one.
COPY requirements-mcp240.txt requirements-mcp241.txt /poc/
RUN pip install --no-cache-dir --no-compile --no-deps --require-hashes \
        --target /opt/mcp240 -r /poc/requirements-mcp240.txt \
 && pip install --no-cache-dir --no-compile --no-deps --require-hashes \
        --target /opt/mcp241 -r /poc/requirements-mcp241.txt

COPY harness.py poc.py verify.sh README.md analysis.md /poc/

RUN useradd --no-log-init -r -u 10001 poc \
    && chown -R poc:poc /poc

USER poc

ENTRYPOINT ["python3", "/poc/poc.py"]
