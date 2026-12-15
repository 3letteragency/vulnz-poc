#!/bin/sh
# Pick the pinned redis-server build and exec it in the foreground.
set -eu
: "${REDIS_VERSION:?REDIS_VERSION must be 8.8.5 or 8.8.6}"
exec "/opt/redis/${REDIS_VERSION}/redis-server" /etc/redis/redis.conf
