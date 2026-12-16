# Target image wrapper for CVE-2026-55756 (Aerospike Lua UDF sandbox escape).
#
# The vulnerable/fixed server binaries come from the official CE images; the
# unchanged upstream image is only extended with the two pinned config files so
# the harness can select a configuration without host mounts.
#
# Digests are pinned so a re-tagged base image cannot silently change the
# evidence:
#   aerospike/aerospike-server:8.1.1.2 -> sha256:9fab3e95d4ebd2fd460f39b28fc9ab178abbd0b0c02b331c783691146c301941
#   aerospike/aerospike-server:8.1.2.2 -> sha256:a2d949adff34a5e17e03351582c02cf444550427eaa05a486bf0da75efd8fed9
ARG BASE_IMAGE=aerospike/aerospike-server:8.1.1.2@sha256:9fab3e95d4ebd2fd460f39b28fc9ab178abbd0b0c02b331c783691146c301941
FROM ${BASE_IMAGE}

COPY target/aerospike-vulnerable.conf \
     target/aerospike-hardened.conf \
     target/aerospike-default-lua.conf \
     /etc/aerospike/
