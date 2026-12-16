# Pinned reproduction environment for vulnz-5798
# (CVE-2026-152634 / GHSA-4jqg-h6hg-7wgv).
#
# The image only needs the ORBIT middleware sources vendored under ./vendor and
# the pinned Python packages in requirements.lock.  verify.sh runs the image
# with --network=none; the harness never opens a socket (Starlette's TestClient
# is in-process and the client address is supplied explicitly).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /poc

COPY requirements.lock /poc/requirements.lock
RUN pip install --no-cache-dir --no-compile -r /poc/requirements.lock

COPY vendor /poc/vendor
COPY poc.py verify.sh README.md analysis.md /poc/

RUN useradd --no-log-init -r -u 10001 poc \
    && chown -R poc:poc /poc

USER poc

ENTRYPOINT ["python3", "/poc/poc.py", "--json"]
