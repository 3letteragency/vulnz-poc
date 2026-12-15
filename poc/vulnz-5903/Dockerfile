# Pinned reproduction environment for vulnz-5903.
#
# The verifier only needs git (with safe.bareRepository support, >= 2.38) and
# python3. Alpine 3.22 ships a modern git; the harness itself probes that the
# fix key is enforced and that the vulnerable baseline (git's default) still
# accepts an implicit bare repository, so a future git default change fails
# the run loudly instead of producing a false PASS.
FROM python:3.12.11-alpine3.22@sha256:efcdfa6a6b2fd2afb9c7dfa9a5b288a6f68338b5cfdebe6b637d986067d85757

RUN apk add --no-cache git

WORKDIR /poc
COPY poc.py verify.sh README.md analysis.md /poc/
RUN chmod 0755 /poc/verify.sh /poc/poc.py \
    && adduser -D -u 10001 poc \
    && chown -R poc:poc /poc

USER poc
# No ports, volumes, host network or secrets; the harness only creates
# file:// repositories inside a private temporary directory.
ENTRYPOINT ["/poc/verify.sh"]
