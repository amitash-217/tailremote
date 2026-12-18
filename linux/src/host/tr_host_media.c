#include "tr_host_internal.h"
#include "transfer_pacer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void on_encoded_packet(const tr_encoded_pkt_t *pkt, void *userdata) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s || !s->rtc || !pkt || !pkt->data || pkt->size == 0) return;

    if (s->first_video_pts_us == 0) s->first_video_pts_us = pkt->pts_us;
    int64_t delta_us = pkt->pts_us - s->first_video_pts_us;
    if (delta_us < 0) delta_us = 0;
    uint32_t rtp_ts = (uint32_t)(((uint64_t)delta_us * 90ULL) / 1000ULL);

    tailrtc_video_frame_t vf;
    memset(&vf, 0, sizeof(vf));
    vf.codec = (s->codec == TR_CODEC_HEVC) ? TAILRTC_CODEC_H265 : TAILRTC_CODEC_H264;
    vf.data = pkt->data;
    vf.len = pkt->size;
    vf.is_avcc = 0; /* Annex-B bitstream from tr_encoder */
    vf.rtp_timestamp_90khz = rtp_ts;
    vf.is_keyframe = pkt->is_keyframe ? 1 : 0;

    tailrtc_send_video_frame_ex(s->rtc, &vf);
    atomic_fetch_add(&s->frames_encoded, 1);
    s->total_encode_sec += pkt->encode_ms / 1000.0;
}

static void on_capture_frame(const tr_frame_t *frame, void *userdata) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s || !frame || frame->width == 0 || frame->height == 0) return;
    if (!atomic_load(&s->connected) || atomic_load(&s->tearing_down)) return;

    pthread_mutex_lock(&s->media_mu);
    int cur_fps = s->fps > 0 ? s->fps : 60;
    uint32_t enc_w = frame->width;
    uint32_t enc_h = frame->height;
    tr_capture_fit_size(frame->width, frame->height, cur_fps,
                        &s->capture_limits, s->max_capture_width, s->max_capture_height,
                        &enc_w, &enc_h);

    if (!s->enc || s->frame_width != enc_w || s->frame_height != enc_h || s->enc_fps != cur_fps) {
        if (s->enc) {
            tr_encoder_destroy(s->enc);
            s->enc = NULL;
        }
        tr_encoder_cfg_t ecfg;
        memset(&ecfg, 0, sizeof(ecfg));
        ecfg.codec = s->codec;
        ecfg.width = enc_w;
        ecfg.height = enc_h;
        ecfg.fps = (uint32_t)cur_fps;
        ecfg.bitrate_bps = s->target_bitrate_bps > 0 ? s->target_bitrate_bps : s->max_bitrate_bps;
        ecfg.h264_profile_idc = 100; /* High profile */
        ecfg.h264_profile_iop = 0;

        s->enc = tr_encoder_create(&ecfg, on_encoded_packet, s);
        if (!s->enc) {
            snprintf(s->last_error, sizeof(s->last_error), "Hardware encoder initialization failed");
            pthread_mutex_unlock(&s->media_mu);
            return;
        }
        s->frame_width = enc_w;
        s->frame_height = enc_h;
        s->enc_fps = cur_fps;
        const char *bname = tr_encoder_backend_name(s->enc);
        snprintf(s->backend, sizeof(s->backend), "%s", bname ? bname : "hw");
        atomic_store(&s->force_idr, true);
    }

    bool idr = atomic_exchange(&s->force_idr, false);
    if (tr_encoder_encode(s->enc, frame, idr) != 0) {
        if (frame->is_dmabuf && s->cap) {
            atomic_store(&s->capture_dmabuf, false);
            tr_capture_disable_dmabuf(s->cap);
        } else {
            snprintf(s->last_error, sizeof(s->last_error), "Frame encode error");
        }
    } else {
        atomic_store(&s->capture_dmabuf, frame->is_dmabuf);
    }
    pthread_mutex_unlock(&s->media_mu);
}

static void on_audio_packet(const uint8_t *opus_data, size_t opus_len,
                            int64_t pts_us, void *userdata) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s || !s->rtc || !opus_data || opus_len == 0) return;
    if (s->first_audio_pts_us == 0) s->first_audio_pts_us = pts_us;
    int64_t delta_us = pts_us - s->first_audio_pts_us;
    if (delta_us < 0) delta_us = 0;
    uint32_t rtp_ts = (uint32_t)(((uint64_t)delta_us * 48ULL) / 1000ULL);
    tailrtc_send_audio_packet(s->rtc, opus_data, opus_len, rtp_ts);
}

static void on_rtc_connected(void *userdata) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s || atomic_load(&s->tearing_down)) return;
    atomic_store(&s->connected, true);
    atomic_store(&s->disconnected_ms, 0);
    atomic_store(&s->force_idr, true);
    pthread_mutex_lock(&s->media_mu);
    if (!atomic_load(&s->tearing_down)) {
        if (!atomic_exchange(&s->pacer_active, true)) {
            tailhttp_pacer_session_started();
        }
        if (s->cap) {
            tr_capture_request_settle(s->cap);
        }
    }
    pthread_mutex_unlock(&s->media_mu);
    pthread_mutex_lock(&s->host->mu);
    tr_host_refresh_idle_inhibit_locked(s->host);
    pthread_mutex_unlock(&s->host->mu);
}

static void on_rtc_disconnected(void *userdata) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s) return;
    atomic_store(&s->connected, false);
    atomic_store(&s->disconnected_ms, tr_host_now_ms());
    pthread_mutex_lock(&s->media_mu);
    if (atomic_exchange(&s->pacer_active, false)) {
        tailhttp_pacer_session_ended();
    }
    pthread_mutex_unlock(&s->media_mu);
    if (atomic_load(&s->tearing_down)) return;
    pthread_mutex_lock(&s->host->mu);
    tr_host_refresh_idle_inhibit_locked(s->host);
    pthread_mutex_unlock(&s->host->mu);
}

static void on_rtc_request_keyframe(void *userdata) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s) return;
    atomic_store(&s->force_idr, true);
}

static void on_rtc_target_bitrate(void *userdata, uint32_t bitrate_bps) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s) return;
    pthread_mutex_lock(&s->media_mu);
    uint32_t cap = s->max_bitrate_bps > 0 ? s->max_bitrate_bps : bitrate_bps;
    uint32_t clamped = bitrate_bps < 300000u ? 300000u : bitrate_bps;
    if (cap > 0 && clamped > cap) {
        clamped = cap;
    }
    uint32_t effective_prev = (cap > 0 && s->target_bitrate_bps > cap) ? cap : s->target_bitrate_bps;
    const bool congested = tr_pacer_bitrate_dropped(effective_prev, clamped);
    s->target_bitrate_bps = clamped;
    if (s->enc) {
        tr_encoder_set_bitrate(s->enc, clamped);
    }
    pthread_mutex_unlock(&s->media_mu);
    if (congested) {
        tailhttp_pacer_note_congestion();
    }
}

static void on_rtc_datachannel_open(void *userdata, const char *label) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s || !s->rtc || !label) return;
    if (strcmp(label, "input") == 0) {
        const char *msg = "{\"type\":\"cursor-embedded\",\"embedded\":false}";
        tailrtc_send_datachannel(s->rtc, msg, strlen(msg));
    }
}

static void on_voice_mic(const int16_t *samples, size_t count, void *userdata) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s || !s->rtc || count > 1024) return;
    uint8_t frame[2 + 1024 * 2];
    frame[0] = 0xA1;
    frame[1] = 1;
    memcpy(frame + 2, samples, count * 2);
    tailrtc_send_datachannel_binary(s->rtc, frame, 2 + count * 2);
}

static void on_rtc_datachannel_message(void *userdata, const uint8_t *data, size_t len) {
    tr_session_t *s = (tr_session_t *)userdata;
    if (!s || !data || len == 0) return;

    if (len > 2 && data[0] == 0xA1) {
        pthread_mutex_lock(&s->media_mu);
        tr_voice_push(s->voice, data + 2, len - 2);
        pthread_mutex_unlock(&s->media_mu);
        return;
    }
    if (len == 8 && memcmp(data, "voice-on", 8) == 0) {
        pthread_mutex_lock(&s->media_mu);
        if (!s->voice) {
            s->voice = tr_voice_create(on_voice_mic, s);
            if (s->voice) tr_voice_start(s->voice);
        }
        pthread_mutex_unlock(&s->media_mu);
        return;
    }
    if (len == 9 && memcmp(data, "voice-off", 9) == 0) {
        pthread_mutex_lock(&s->media_mu);
        tr_voice_t *voice = s->voice;
        s->voice = NULL;
        pthread_mutex_unlock(&s->media_mu);
        tr_voice_destroy(voice);
        return;
    }

    /* Plain text control messages */
    if (len == 16 && memcmp(data, "request-keyframe", 16) == 0) {
        atomic_store(&s->force_idr, true);
        pthread_mutex_lock(&s->media_mu);
        if (s->cap) tr_capture_request_settle(s->cap);
        pthread_mutex_unlock(&s->media_mu);
        return;
    }
    if (len == 11 && memcmp(data, "video-ready", 11) == 0) {
        return;
    }
}

tailrtc_t *tr_host_create_rtc(tr_session_t *s) {
    tailrtc_config_t rcfg;
    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.user_data = s;
    rcfg.on_connected = on_rtc_connected;
    rcfg.on_disconnected = on_rtc_disconnected;
    rcfg.on_request_keyframe = on_rtc_request_keyframe;
    rcfg.on_target_bitrate = on_rtc_target_bitrate;
    rcfg.on_datachannel_open = on_rtc_datachannel_open;
    rcfg.on_datachannel_message = on_rtc_datachannel_message;
    rcfg.max_bitrate_bps = s->max_bitrate_bps;
    rcfg.min_bitrate_bps = 300000u;
    rcfg.mtu = 1200;
    rcfg.tailscale_only = (!s->direct && !s->host->cfg.allow_local_offer) ? 1 : 0;

    return tailrtc_create(&rcfg);
}

tr_capture_t *tr_host_create_capture(tr_session_t *s) {
    tr_capture_t *new_cap = tr_capture_create(s->display_id, s->fps, on_capture_frame, s);
    if (new_cap) tr_capture_set_show_cursor(new_cap, s->show_cursor);
    return new_cap;
}

void tr_host_start_audio(tr_session_t *s) {
    s->audio = tr_audio_create(on_audio_packet, s);
    if (s->audio) tr_audio_start(s->audio);
}

void tr_host_teardown_session_resources(tr_session_t *s) {
    if (!s) return;
    atomic_store(&s->tearing_down, true);
    atomic_store(&s->connected, false);
    if (s->audio) {
        tr_audio_stop(s->audio);
        tr_audio_destroy(s->audio);
        s->audio = NULL;
    }
    pthread_mutex_lock(&s->media_mu);
    tr_voice_t *voice = s->voice;
    s->voice = NULL;
    pthread_mutex_unlock(&s->media_mu);
    tr_voice_destroy(voice);
    pthread_mutex_lock(&s->media_mu);
    tr_capture_t *cap = s->cap;
    s->cap = NULL;
    pthread_mutex_unlock(&s->media_mu);
    if (cap) {
        tr_capture_stop(cap);
        tr_capture_destroy(cap);
    }
    if (s->rtc) {
        tailrtc_destroy(s->rtc);
        s->rtc = NULL;
    }
    pthread_mutex_lock(&s->media_mu);
    if (atomic_exchange(&s->pacer_active, false)) {
        tailhttp_pacer_session_ended();
    }
    if (s->enc) {
        tr_encoder_destroy(s->enc);
        s->enc = NULL;
    }
    pthread_mutex_unlock(&s->media_mu);
    pthread_mutex_destroy(&s->media_mu);
    free(s);
}
