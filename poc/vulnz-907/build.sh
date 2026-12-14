#!/bin/sh
set -eu
# Non-container local build (64-bit; ASan must be available).
set -x
git clone --depth 1 --branch n8.0.3 https://github.com/FFmpeg/FFmpeg.git src-8.0.3
git clone --depth 1 --branch n8.0.4 https://github.com/FFmpeg/FFmpeg.git src-8.0.4
for v in 8.0.3 8.0.4; do
  ( cd "src-$v"
    ./configure --disable-everything --disable-autodetect \
      --enable-demuxer=caf --enable-decoder=mace6 --enable-protocol=file \
      --disable-programs --disable-doc --disable-network --disable-x86asm \
      --disable-zlib --disable-bzlib --disable-lzma --disable-iconv \
      --disable-avfilter --disable-swscale --disable-swresample \
      --disable-avdevice --disable-hwaccels \
      --enable-static --disable-shared \
      --extra-cflags='-fsanitize=address -fno-omit-frame-pointer -g -O1' \
      --extra-ldflags='-fsanitize=address'
    make -j"$(nproc)" )
  gcc -fsanitize=address -fno-omit-frame-pointer -g -O1 \
    -I "src-$v" -I "src-$v/libavformat" -I "src-$v/libavcodec" -I "src-$v/libavutil" \
    -o "harness-$v" harness.c \
    "src-$v/libavformat/libavformat.a" "src-$v/libavcodec/libavcodec.a" \
    "src-$v/libavutil/libavutil.a" -lm -lpthread -fsanitize=address
done
