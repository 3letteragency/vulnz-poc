#include <stdio.h>
#include <stdlib.h>
#include <libavformat/avformat.h>
#include <libavcodec/avcodec.h>

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s file\n", argv[0]); return 2; }
    AVFormatContext *fmt = NULL;
    int ret = avformat_open_input(&fmt, argv[1], NULL, NULL);
    if (ret < 0) { fprintf(stderr, "open: %d\n", ret); return 1; }
    ret = avformat_find_stream_info(fmt, NULL);
    if (ret < 0) { fprintf(stderr, "info: %d\n", ret); return 1; }
    const AVCodec *codec = NULL;
    int idx = av_find_best_stream(fmt, AVMEDIA_TYPE_AUDIO, -1, -1, &codec, 0);
    if (idx < 0) { fprintf(stderr, "no audio stream\n"); return 1; }
    fprintf(stderr, "stream %d codec=%s\n", idx, codec->name);
    AVCodecContext *c = avcodec_alloc_context3(codec);
    if (!c) return 1;
    avcodec_parameters_to_context(c, fmt->streams[idx]->codecpar);
    ret = avcodec_open2(c, codec, NULL);
    if (ret < 0) { fprintf(stderr, "codec open: %d\n", ret); return 1; }
    AVPacket *pkt = av_packet_alloc();
    AVFrame *frame = av_frame_alloc();
    while ((ret = av_read_frame(fmt, pkt)) >= 0) {
        fprintf(stderr, "packet size=%d\n", pkt->size);
        ret = avcodec_send_packet(c, pkt);
        if (ret < 0) fprintf(stderr, "send: %d\n", ret);
        while ((ret = avcodec_receive_frame(c, frame)) == 0) {
            fprintf(stderr, "frame nb_samples=%d\n", frame->nb_samples);
        }
        av_packet_unref(pkt);
    }
    fprintf(stderr, "done read=%d\n", ret);
    av_frame_free(&frame); av_packet_free(&pkt); avcodec_free_context(&c);
    avformat_close_input(&fmt);
    return 0;
}
