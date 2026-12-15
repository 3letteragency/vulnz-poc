# Local seed image: the pre-initialised TeamCity 2026.2.2 datadir plus the
# official CVE-2026-136858 patch plugin.  Baking these into an image avoids
# host bind mounts; the compose seed service copies them into named volumes.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc

COPY seed/datadir /seed/datadir
COPY CVE-2026-136858-patch.zip /seed/plugin/CVE-2026-136858-patch.zip
