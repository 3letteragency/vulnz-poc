# Harness image for the Metabase v0.65.8 / v0.65.9 pair.
# The target images themselves are pinned by digest in docker-compose.yml.
FROM python:3.12-alpine@sha256:bc21b0346f531d55bcf3759f1f03df668fa0f0ba6bb1f5fa50f395f9dd680ea7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /work
COPY --chmod=0444 poc.py /work/poc.py
USER 65534:65534
ENTRYPOINT ["python3", "/work/poc.py"]
