#include "tr_voice.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#ifdef TAILREMOTE_HAS_PIPEWIRE
#include <pipewire/pipewire.h>
#include <spa/param/audio/format-utils.h>
#endif

enum {
    TR_VOICE_RATE = 16000,
    TR_VOICE_FRAME = 512,
    TR_VOICE_RING = 16000 * 4 / 10, /* 400 ms */
    TR_VOICE_PREROLL = 16000 * 8 / 100, /* 80 ms */
};

struct tr_voice {
    tr_voice_mic_cb on_mic;
    void *userdata;
    bool running;
    pthread_mutex_t mu;
    int16_t ring[TR_VOICE_RING];
    size_t head;  /* read index */
    size_t count; /* queued samples */
    bool playing;
    int16_t mic_accum[TR_VOICE_FRAME];
    size_t mic_fill;
#ifdef TAILREMOTE_HAS_PIPEWIRE
    struct pw_thread_loop *loop;
    struct pw_stream *capture;
    struct pw_stream *playback;
#endif
};

#ifdef TAILREMOTE_HAS_PIPEWIRE
static pthread_once_t g_voice_pw_once = PTHREAD_ONCE_INIT;
static void voice_pw_init(void) { pw_init(NULL, NULL); }

static void on_capture_process(void *userdata) {
    struct tr_voice *v = (struct tr_voice *)userdata;
    struct pw_buffer *b = pw_stream_dequeue_buffer(v->capture);
    if (!b) return;
    struct spa_buffer *buf = b->buffer;
    if (buf && buf->n_datas > 0 && buf->datas[0].data && buf->datas[0].chunk) {
        const int16_t *src = (const int16_t *)((const uint8_t *)buf->datas[0].data + buf->datas[0].chunk->offset);
        size_t n = buf->datas[0].chunk->size / sizeof(int16_t);
        while (n > 0) {
            size_t take = TR_VOICE_FRAME - v->mic_fill;
            if (take > n) take = n;
            memcpy(v->mic_accum + v->mic_fill, src, take * sizeof(int16_t));
            v->mic_fill += take;
            src += take;
            n -= take;
            if (v->mic_fill == TR_VOICE_FRAME) {
                if (v->on_mic) v->on_mic(v->mic_accum, TR_VOICE_FRAME, v->userdata);
                v->mic_fill = 0;
            }
        }
    }
    pw_stream_queue_buffer(v->capture, b);
}

static void on_playback_process(void *userdata) {
    struct tr_voice *v = (struct tr_voice *)userdata;
    struct pw_buffer *b = pw_stream_dequeue_buffer(v->playback);
    if (!b) return;
    struct spa_buffer *buf = b->buffer;
    if (!buf || buf->n_datas < 1 || !buf->datas[0].data) {
        pw_stream_queue_buffer(v->playback, b);
        return;
    }
    int16_t *dst = (int16_t *)buf->datas[0].data;
    size_t want = buf->datas[0].maxsize / sizeof(int16_t);
    if (b->requested && b->requested < want) want = (size_t)b->requested;
    pthread_mutex_lock(&v->mu);
    if (!v->playing && v->count >= TR_VOICE_PREROLL) v->playing = true;
    if (v->playing && v->count == 0) v->playing = false;
    size_t i = 0;
    if (v->playing) {
        for (; i < want && v->count > 0; ++i) {
            dst[i] = v->ring[v->head];
            v->head = (v->head + 1) % TR_VOICE_RING;
            v->count--;
        }
    }
    pthread_mutex_unlock(&v->mu);
    if (i < want) memset(dst + i, 0, (want - i) * sizeof(int16_t));
    buf->datas[0].chunk->offset = 0;
    buf->datas[0].chunk->stride = sizeof(int16_t);
    buf->datas[0].chunk->size = (uint32_t)(want * sizeof(int16_t));
    pw_stream_queue_buffer(v->playback, b);
}

static const struct pw_stream_events k_capture_events = {
    PW_VERSION_STREAM_EVENTS, .process = on_capture_process,
};
static const struct pw_stream_events k_playback_events = {
    PW_VERSION_STREAM_EVENTS, .process = on_playback_process,
};

static struct pw_stream *voice_stream(struct tr_voice *v, const char *name, const char *category,
                                      const struct pw_stream_events *events, enum pw_direction dir) {
    struct pw_properties *props = pw_properties_new(PW_KEY_MEDIA_TYPE, "Audio", PW_KEY_MEDIA_CATEGORY, category,
                                                    PW_KEY_MEDIA_ROLE, "Communication", PW_KEY_NODE_LATENCY, "512/16000", NULL);
    struct pw_stream *s = pw_stream_new_simple(pw_thread_loop_get_loop(v->loop), name, props, events, v);
    if (!s) return NULL;
    uint8_t pod_buf[512];
    struct spa_pod_builder b = SPA_POD_BUILDER_INIT(pod_buf, sizeof(pod_buf));
    struct spa_audio_info_raw info;
    memset(&info, 0, sizeof(info));
    info.format = SPA_AUDIO_FORMAT_S16;
    info.channels = 1;
    info.rate = TR_VOICE_RATE;
    info.position[0] = SPA_AUDIO_CHANNEL_MONO;
    const struct spa_pod *params[1];
    params[0] = spa_format_audio_raw_build(&b, SPA_PARAM_EnumFormat, &info);
    const enum pw_stream_flags flags = (enum pw_stream_flags)(PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS |
                                                              PW_STREAM_FLAG_RT_PROCESS);
    if (pw_stream_connect(s, dir, PW_ID_ANY, flags, params, 1) < 0) {
        pw_stream_destroy(s);
        return NULL;
    }
    return s;
}
#endif

tr_voice_t *tr_voice_create(tr_voice_mic_cb on_mic, void *userdata) {
    struct tr_voice *v = (struct tr_voice *)calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->on_mic = on_mic;
    v->userdata = userdata;
    pthread_mutex_init(&v->mu, NULL);
    return v;
}

int tr_voice_start(tr_voice_t *v) {
    if (!v) return -1;
    if (v->running) return 0;
#ifdef TAILREMOTE_HAS_PIPEWIRE
    pthread_once(&g_voice_pw_once, voice_pw_init);
    v->loop = pw_thread_loop_new("tailremote-voice", NULL);
    if (!v->loop) return 0; /* no PipeWire: no-op */
    pw_thread_loop_lock(v->loop);
    v->capture = voice_stream(v, "tailremote-mic", "Capture", &k_capture_events, PW_DIRECTION_INPUT);
    v->playback = voice_stream(v, "tailremote-voice", "Playback", &k_playback_events, PW_DIRECTION_OUTPUT);
    if (pw_thread_loop_start(v->loop) < 0) {
        if (v->capture) pw_stream_destroy(v->capture);
        if (v->playback) pw_stream_destroy(v->playback);
        v->capture = v->playback = NULL;
        pw_thread_loop_unlock(v->loop);
        pw_thread_loop_destroy(v->loop);
        v->loop = NULL;
        return 0;
    }
    pw_thread_loop_unlock(v->loop);
#endif
    v->running = true;
    return 0;
}

void tr_voice_stop(tr_voice_t *v) {
    if (!v || !v->running) return;
#ifdef TAILREMOTE_HAS_PIPEWIRE
    if (v->loop) {
        pw_thread_loop_lock(v->loop);
        if (v->capture) { pw_stream_disconnect(v->capture); pw_stream_destroy(v->capture); v->capture = NULL; }
        if (v->playback) { pw_stream_disconnect(v->playback); pw_stream_destroy(v->playback); v->playback = NULL; }
        pw_thread_loop_unlock(v->loop);
        pw_thread_loop_stop(v->loop);
        pw_thread_loop_destroy(v->loop);
        v->loop = NULL;
    }
#endif
    pthread_mutex_lock(&v->mu);
    v->head = v->count = 0;
    v->playing = false;
    pthread_mutex_unlock(&v->mu);
    v->mic_fill = 0;
    v->running = false;
}

void tr_voice_destroy(tr_voice_t *v) {
    if (!v) return;
    tr_voice_stop(v);
    pthread_mutex_destroy(&v->mu);
    free(v);
}

void tr_voice_push(tr_voice_t *v, const uint8_t *pcm, size_t bytes) {
    if (!v || !v->running || !pcm) return;
    size_t n = bytes / 2;
    pthread_mutex_lock(&v->mu);
    for (size_t i = 0; i < n; ++i) {
        if (v->count == TR_VOICE_RING) { /* drop oldest */
            v->head = (v->head + 1) % TR_VOICE_RING;
            v->count--;
        }
        int16_t s = (int16_t)((uint16_t)pcm[2 * i] | ((uint16_t)pcm[2 * i + 1] << 8));
        v->ring[(v->head + v->count) % TR_VOICE_RING] = s;
        v->count++;
    }
    pthread_mutex_unlock(&v->mu);
}
