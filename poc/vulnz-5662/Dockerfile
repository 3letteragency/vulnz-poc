# vulnz-5662: NATS server operator-mode auth callout with an invalid sentinel JWT.
#
# Builds two unmodified upstream nats-server binaries (vulnerable v2.14.10 and
# fixed v2.14.11) plus the Go harness that drives both, and packages them in a
# netless runtime image.  Source tags are pinned by commit SHA so the build
# fails if a tag is ever moved.
FROM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build

# Fully static binaries so the runtime stage can be "scratch".
ENV CGO_ENABLED=0

ARG VULN_SHA=d3b938b8e7045e2fba2d218eb14118ebf2e4e9dc
ARG FIXED_SHA=a74c7d07bb87915a19695c95d59ed32c34690a0c

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN mkdir -p /out

# Vulnerable build: v2.14.10
RUN git clone --depth 1 --branch v2.14.10 https://github.com/nats-io/nats-server.git vuln \
 && test "$(git -C vuln rev-parse HEAD)" = "$VULN_SHA" \
 && cd vuln \
 && go build -trimpath -buildvcs=false -o /out/nats-server-vuln .

# Fixed build: v2.14.11
RUN git clone --depth 1 --branch v2.14.11 https://github.com/nats-io/nats-server.git fixed \
 && test "$(git -C fixed rev-parse HEAD)" = "$FIXED_SHA" \
 && cd fixed \
 && go build -trimpath -buildvcs=false -o /out/nats-server-fixed .

COPY harness /src/harness
RUN cd /src/harness \
 && go build -trimpath -buildvcs=false -o /out/vulnz-5662-harness .

FROM scratch
COPY --from=build /out/nats-server-vuln /poc/bin/nats-server-vuln
COPY --from=build /out/nats-server-fixed /poc/bin/nats-server-fixed
COPY --from=build /out/vulnz-5662-harness /poc/bin/vulnz-5662-harness
ENV NATS_VULN_BIN=/poc/bin/nats-server-vuln \
    NATS_FIXED_BIN=/poc/bin/nats-server-fixed \
    HARNESS_WORKDIR=/tmp/vulnz-5662
ENTRYPOINT ["/poc/bin/vulnz-5662-harness"]
