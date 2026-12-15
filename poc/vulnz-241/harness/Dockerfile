# Harness image: RESP client only, no target binaries.  Runs unprivileged.
FROM python:3.12-alpine@sha256:efcdfa6a6b2fd2afb9c7dfa9a5b288a6f68338b5cfdebe6b637d986067d85757

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /work
COPY poc.py /work/poc.py
RUN chmod 0444 /work/poc.py

USER 65534:65534
ENTRYPOINT ["python3", "/work/poc.py"]
