# PgBouncer 1.26.1 / 1.26.2 (CVE-2026-145678) reproduction image.
#
# One recipe produces the vulnerable build, the fixed build and an
# attribution build (vulnerable tag + the single upstream fix).  Only PGB_TAG,
# PGB_COMMIT and PGB_PATCH differ, so any behavioural delta comes from that
# source change alone.
FROM ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 AS build

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        build-essential ca-certificates git meson ninja-build pkg-config \
        libevent-dev libssl-dev \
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

COPY fix-auth-query-null-password.patch /patches/fix-auth-query-null-password.patch
RUN if [ -n "${PGB_PATCH}" ]; then \
        git apply --check "/patches/${PGB_PATCH}" && \
        git apply "/patches/${PGB_PATCH}" && \
        echo "applied ${PGB_PATCH}"; \
    fi

RUN meson setup /build /src && ninja -C /build pgbouncer

FROM ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        libevent-2.1-7t64 libssl3t64 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin pgb

COPY --from=build /build/pgbouncer /usr/local/bin/pgbouncer
COPY pgbouncer.ini /etc/pgbouncer/pgbouncer.ini
COPY pgbouncer-password.ini /etc/pgbouncer/pgbouncer-password.ini
COPY userlist.txt /etc/pgbouncer/userlist.txt
RUN chmod 0644 /etc/pgbouncer/*

USER 10001
EXPOSE 6432
# The compose services override the command to pick pgbouncer.ini (md5) or
# pgbouncer-password.ini (cleartext "password" auth); this default is the
# vulnerable CVE-2026-145678 configuration.
CMD ["/usr/local/bin/pgbouncer", "/etc/pgbouncer/pgbouncer.ini"]
