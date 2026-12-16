FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /poc
COPY shim/ shim/
COPY src/vuln/ src/vuln/
COPY src/fixed/ src/fixed/
COPY harness.c run.sh ./

# Build the pinned vulnerable (v1.0_cfe_6.7) and fixed (0ae2373) SBN-Client
# translation units with AddressSanitizer.  Only the four objects on the
# receive path are compiled: sbn_client.c, sbn_client_ingest.c,
# sbn_client_utils.c, sbn_client_logger.c.
RUN set -eux; \
    for v in vuln fixed; do \
      gcc -no-pie -fsanitize=address -fno-omit-frame-pointer -g -O1 -Wall \
        -Wno-array-bounds -Wno-stringop-overread \
        -Ishim -I"src/$v" \
        -o "harness-$v" harness.c \
        "src/$v/sbn_client.c" \
        "src/$v/sbn_client_ingest.c" \
        "src/$v/sbn_client_utils.c" \
        "src/$v/sbn_client_logger.c" \
        -lpthread; \
    done

CMD ["./run.sh"]
