FROM python:3.12-slim

# Offline, stdlib-only reproduction of CVE-2026-132226. No pip install, no
# network access needed at build or run time.
WORKDIR /poc
COPY . /poc
RUN chmod 0755 /poc/verify.sh /poc/harness.py
CMD ["/poc/verify.sh"]
