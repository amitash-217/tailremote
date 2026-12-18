#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Two-way voice: 16 kHz mono PCM16. Plays viewer audio on the default sink and captures the
 * default source (host mic). */
typedef void (*tr_voice_mic_cb)(const int16_t *samples, size_t count, void *userdata);

typedef struct tr_voice tr_voice_t;

tr_voice_t *tr_voice_create(tr_voice_mic_cb on_mic, void *userdata);
int tr_voice_start(tr_voice_t *voice);
void tr_voice_stop(tr_voice_t *voice);
void tr_voice_destroy(tr_voice_t *voice);
/* Viewer microphone samples (little-endian PCM16) -> speakers. Thread-safe. */
void tr_voice_push(tr_voice_t *voice, const uint8_t *pcm, size_t bytes);

#ifdef __cplusplus
}
#endif
