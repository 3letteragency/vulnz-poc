FROM python:3.12.11-alpine3.22@sha256:efcdfa6a6b2fd2afb9c7dfa9a5b288a6f68338b5cfdebe6b637d986067d85757

WORKDIR /app
COPY poc.py /app/poc.py

RUN chmod 0644 /app/poc.py && adduser -D -u 10001 poc
USER poc

ENTRYPOINT ["python3", "/app/poc.py"]
