FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates git python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /poc
COPY harness.c gen_caf_mace6.py run.sh ./

# Build the vulnerable (8.0.3) and fixed (8.0.4) release branches,
# minimal decoder-only, with AddressSanitizer.
RUN set -eux; \
    ulimit -n 1024 || true; \
    export ASAN_OPTIONS=detect_leaks=0; \
    for v in 8.0.3 8.0.4; do \
      git clone --depth 1 --branch "n${v}" https://github.com/FFmpeg/FFmpeg.git "src-${v}"; \
      ( cd "src-${v}"; \
        ./configure \
          --prefix="/poc/out-${v}" \
          --disable-everything --disable-autodetect \
          --enable-demuxer=caf --enable-decoder=mace6 --enable-protocol=file \
          --disable-programs --disable-doc --disable-network --disable-x86asm \
          --disable-zlib --disable-bzlib --disable-lzma --disable-iconv \
          --disable-avfilter --disable-swscale --disable-swresample \
          --disable-avdevice --disable-hwaccels \
          --enable-static --disable-shared \
          --extra-cflags='-fsanitize=address -fno-omit-frame-pointer -g -O1' \
          --extra-ldflags='-fsanitize=address'; \
        make -j"$(nproc)"; \
      ); \
      gcc -fsanitize=address -fno-omit-frame-pointer -g -O1 \
        -I "src-${v}" -I "src-${v}/libavformat" \
        -I "src-${v}/libavcodec" -I "src-${v}/libavutil" \
        -o "harness-${v}" harness.c \
        "src-${v}/libavformat/libavformat.a" \
        "src-${v}/libavcodec/libavcodec.a" \
        "src-${v}/libavutil/libavutil.a" \
        -lm -lpthread -fsanitize=address; \
    done

CMD ["./run.sh"]
