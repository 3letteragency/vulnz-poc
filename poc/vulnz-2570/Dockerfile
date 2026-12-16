# Minimal vulnerable/fixed pair for CVE-2026-115487 (genai-toolbox tool auth bypass).
# Vulnerable: googleapis/genai-toolbox v1.14.0 (6b743efff8bf0541d0ec6b204084a6a7ce492adf).
# Fixed:      same tree + upstream commit 00ce6356a539242ebb94729038efe960c7173387
#             ("fix(tools): remove Authorized() from Tool interface ...", PR #4254).
FROM golang:1.26-bookworm AS build

ENV DEBIAN_FRONTEND=noninteractive \
    GOTOOLCHAIN=local \
    CGO_ENABLED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*

ARG VULN_COMMIT=6b743efff8bf0541d0ec6b204084a6a7ce492adf
WORKDIR /src
RUN git init -q vuln \
 && cd vuln \
 && git remote add origin https://github.com/googleapis/genai-toolbox.git \
 && git fetch -q --depth 1 origin "${VULN_COMMIT}" \
 && git checkout -q FETCH_HEAD
COPY fix-tool-auth.patch /src/fix-tool-auth.patch
RUN cp -a /src/vuln /src/fixed \
 && cd /src/fixed \
 && git apply /src/fix-tool-auth.patch

RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,target=/root/.cache/go-build,sharing=locked \
    cd /src/vuln \
 && go build -trimpath -o /out/toolbox-vuln . \
 && cd /src/fixed \
 && go build -trimpath -o /out/toolbox-fixed .

FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /poc
COPY --from=build /out/toolbox-vuln /poc/toolbox-vuln
COPY --from=build /out/toolbox-fixed /poc/toolbox-fixed
COPY config.yaml run.sh /poc/

CMD ["./run.sh"]
