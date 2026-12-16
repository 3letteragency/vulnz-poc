# PgBouncer 1.26.1 / 1.26.2 (CVE-2026-145679) reproduction image.
#
# The vulnerable and the fixed build are produced by the same recipe; only the
# upstream tag/commit (and optionally the one-line fix patch) differ, so the
# observed delta can only come from that source change.
FROM ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 AS build

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        build-essential ca-certificates git meson ninja-build pkg-config \
        libevent-dev libssl-dev libldap-dev libpam0g-dev \
 && rm -rf /var/lib/apt/lists/*

# Upstream tag and the commit it must resolve to (verified below).
ARG PGB_TAG=pgbouncer_1_26_1
ARG PGB_COMMIT=f03e9bf263d7ccd5d1d152a61811bf3258dd6b87
# Optional single patch applied on top of PGB_TAG ("" = pristine tag).
ARG PGB_PATCH=""

WORKDIR /src
RUN git init -q . \
 && git remote add origin https://github.com/pgbouncer/pgbouncer.git \
 && git fetch -q --depth 1 origin "refs/tags/${PGB_TAG}:refs/tags/${PGB_TAG}" \
 && git checkout -q "refs/tags/${PGB_TAG}" \
 && test "$(git rev-parse HEAD)" = "${PGB_COMMIT}" \
 && echo "verified source: ${PGB_TAG} ${PGB_COMMIT}"

COPY fix-client-replication-hba.patch /patches/fix-client-replication-hba.patch
RUN if [ -n "${PGB_PATCH}" ]; then \
        git apply --check "/patches/${PGB_PATCH}" && \
        git apply "/patches/${PGB_PATCH}" && \
        echo "applied ${PGB_PATCH}"; \
    fi

RUN meson setup /build /src -Dldap=enabled -Dpam=enabled && ninja -C /build pgbouncer

FROM ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        libevent-2.1-7t64 libssl3t64 libldap2 libpam0g ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin pgb

COPY --from=build /build/pgbouncer /usr/local/bin/pgbouncer
COPY pgbouncer.ini /etc/pgbouncer/pgbouncer.ini
COPY pg_hba.conf /etc/pgbouncer/pg_hba.conf
COPY userlist.txt /etc/pgbouncer/userlist.txt
RUN chmod 0644 /etc/pgbouncer/*

USER 10001
EXPOSE 6432
CMD ["/usr/local/bin/pgbouncer", "/etc/pgbouncer/pgbouncer.ini"]
