# Pinned reproduction environment for vulnz-6548
# (CVE-2026-152871: python3-saml metadata signature wrapping in
#  OneLogin_Saml2_Utils.validate_metadata_sign()).
#
# The library is vendored twice from tag v1.16.0 (the PyPI release):
#   /opt/vuln/src    unmodified, vulnerable
#   /opt/fixed/src   v1.16.0 + fix-metadata-signature-wrapping.patch
# Third-party dependencies are hash-pinned in requirements.lock.
#
# verify.sh runs the image with --network=none; the harness only performs
# in-process SAML parsing/signing and never opens a socket.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /poc

# `patch` applies the reference remediation to the second copy at build time;
# the build fails if the patch does not apply cleanly.
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends patch >/dev/null \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.lock /poc/requirements.lock
RUN pip install --no-cache-dir --no-compile --require-hashes -r /poc/requirements.lock

COPY src-vuln /opt/vuln/src
COPY src-vuln /opt/fixed/src
COPY fix-metadata-signature-wrapping.patch /opt/fix-metadata-signature-wrapping.patch
RUN patch -p1 -d /opt/fixed/src --dry-run < /opt/fix-metadata-signature-wrapping.patch \
 && patch -p1 -d /opt/fixed/src < /opt/fix-metadata-signature-wrapping.patch \
 && chmod -R a+rX /opt/vuln /opt/fixed /opt/fix-metadata-signature-wrapping.patch

COPY fixtures /poc/fixtures
COPY harness.py poc.py verify.sh README.md analysis.md /poc/

RUN useradd --no-log-init -r -u 10001 poc \
    && chown -R poc:poc /poc

USER poc

ENTRYPOINT ["python3", "/poc/poc.py"]
