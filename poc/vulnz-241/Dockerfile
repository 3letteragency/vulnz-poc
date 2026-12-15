# Single build image containing both the vulnerable (8.8.5) and fixed (8.8.6)
# redis-server binaries.  The compose services select one with $REDIS_VERSION.
#
# Sources are the pinned upstream tags; the shallow clones are verified against
# the expected commit so a moved tag cannot silently change the artifact.
FROM debian:bookworm-slim AS build

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates git \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN set -eux; \
    git clone --depth 1 --branch 8.8.5 https://github.com/redis/redis.git src-8.8.5; \
    git clone --depth 1 --branch 8.8.6 https://github.com/redis/redis.git src-8.8.6; \
    test "$(git -C src-8.8.5 rev-parse HEAD)" = c3322e799c581a17d4a66420462f22e4aa27dd89; \
    test "$(git -C src-8.8.6 rev-parse HEAD)" = 2c30c4009b0ff2aa7f848e420508f80769d37881; \
    for v in 8.8.5 8.8.6; do \
      make -C "src-$v" -j"$(nproc)" MALLOC=libc; \
      test -x "src-$v/src/redis-server"; \
    done

FROM debian:bookworm-slim

RUN set -eux; \
    groupadd -r -g 999 redis; \
    useradd -r -g redis -u 999 -d /data redis; \
    mkdir -p /data /opt/redis; \
    chown redis:redis /data

COPY --from=build /build/src-8.8.5/src/redis-server /opt/redis/8.8.5/redis-server
COPY --from=build /build/src-8.8.6/src/redis-server /opt/redis/8.8.6/redis-server
COPY redis.conf /etc/redis/redis.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod 0555 /opt/redis/8.8.5/redis-server /opt/redis/8.8.6/redis-server \
                  /usr/local/bin/entrypoint.sh \
 && chmod 0444 /etc/redis/redis.conf

USER redis
WORKDIR /data
EXPOSE 6379
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
