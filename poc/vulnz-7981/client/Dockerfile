FROM python@sha256:efcdfa6a6b2fd2afb9c7dfa9a5b288a6f68338b5cfdebe6b637d986067d85757

WORKDIR /app
COPY probe.py drive.py /app/
RUN chmod 0644 /app/probe.py /app/drive.py && adduser -D -u 10001 probe
USER probe
ENTRYPOINT ["python3", "/app/drive.py"]
