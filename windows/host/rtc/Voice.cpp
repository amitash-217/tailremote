#include "Voice.h"
#include "media/Desktop.h"
#include <audioclient.h>
#include <mmdeviceapi.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace tv {
namespace {
constexpr UINT32 kRate = 16000;
constexpr size_t kMaxRing = kRate * 4 / 10;   // 400 ms
constexpr size_t kStartRing = kRate * 8 / 100; // 80 ms before playback starts
constexpr REFERENCE_TIME kBufferHns = 2000000;  // 200 ms

bool ok(HRESULT hr, const char* op) {
    if (SUCCEEDED(hr)) return true;
    std::fprintf(stderr, "Voice: %s failed (0x%08lx)\n", op, static_cast<unsigned long>(hr));
    return false;
}

WAVEFORMATEX voiceFormat() {
    return WAVEFORMATEX{WAVE_FORMAT_PCM, 1, kRate, kRate * 2, 2, 16, 0};
}

bool openClient(EDataFlow flow, ComPtr<IAudioClient>& client) {
    ComPtr<IMMDeviceEnumerator> endpoints;
    ComPtr<IMMDevice> device;
    WAVEFORMATEX fmt = voiceFormat();
    return ok(CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL, IID_PPV_ARGS(&endpoints)), "endpoints") &&
           ok(endpoints->GetDefaultAudioEndpoint(flow, eConsole, &device), "default endpoint") &&
           ok(device->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr, (void**)client.GetAddressOf()), "activate") &&
           ok(client->Initialize(AUDCLNT_SHAREMODE_SHARED,
                                 AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
                                 kBufferHns, 0, &fmt, nullptr), "initialize");
}
} // namespace

void Voice::start(SendCallback onMic) {
    if (running_.exchange(true)) return;
    {
        std::lock_guard lock(mutex_);
        ring_.clear();
    }
    renderThread_ = std::jthread([this](std::stop_token stop) { renderLoop(stop); });
    captureThread_ = std::jthread([this, cb = std::move(onMic)](std::stop_token stop) mutable { captureLoop(stop, std::move(cb)); });
}

void Voice::stop() {
    running_.store(false);
    if (renderThread_.joinable()) { renderThread_.request_stop(); renderThread_.join(); }
    if (captureThread_.joinable()) { captureThread_.request_stop(); captureThread_.join(); }
    std::lock_guard lock(mutex_);
    ring_.clear();
}

void Voice::push(const uint8_t* pcm, size_t bytes) {
    if (!running_.load(std::memory_order_relaxed) || !pcm) return;
    const size_t n = bytes / 2;
    std::vector<int16_t> samples(n);
    std::memcpy(samples.data(), pcm, n * 2);
    std::lock_guard lock(mutex_);
    ring_.insert(ring_.end(), samples.begin(), samples.end());
    if (ring_.size() > kMaxRing) ring_.erase(ring_.begin(), ring_.end() - kMaxRing);
}

void Voice::renderLoop(std::stop_token stop) {
    const HRESULT init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    {
        ComPtr<IAudioClient> client;
        ComPtr<IAudioRenderClient> render;
        UINT32 frames = 0;
        if (openClient(eRender, client) && ok(client->GetBufferSize(&frames), "render buffer size") &&
            ok(client->GetService(IID_PPV_ARGS(&render)), "render service") && ok(client->Start(), "render start")) {
            bool playing = false;
            while (!stop.stop_requested()) {
                Sleep(10);
                UINT32 padding = 0;
                if (!ok(client->GetCurrentPadding(&padding), "render padding")) break;
                const UINT32 avail = frames - padding;
                size_t have;
                {
                    std::lock_guard lock(mutex_);
                    have = ring_.size();
                }
                if (!playing) {
                    if (have < kStartRing) continue;
                    playing = true;
                }
                if (have == 0) { playing = false; continue; }
                const UINT32 n = static_cast<UINT32>(std::min<size_t>(avail, have));
                if (n == 0) continue;
                BYTE* out = nullptr;
                if (!ok(render->GetBuffer(n, &out), "render buffer")) break;
                {
                    std::lock_guard lock(mutex_);
                    auto* dst = reinterpret_cast<int16_t*>(out);
                    for (UINT32 i = 0; i < n; ++i) { dst[i] = ring_.front(); ring_.pop_front(); }
                }
                render->ReleaseBuffer(n, 0);
            }
            client->Stop();
        }
    }
    if (SUCCEEDED(init)) CoUninitialize();
}

void Voice::captureLoop(std::stop_token stop, SendCallback onMic) {
    const HRESULT init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    {
        ComPtr<IAudioClient> client;
        ComPtr<IAudioCaptureClient> capture;
        if (openClient(eCapture, client) && ok(client->GetService(IID_PPV_ARGS(&capture)), "capture service") &&
            ok(client->Start(), "capture start")) {
            std::vector<int16_t> pending;
            pending.reserve(kFrameSamples * 4);
            while (!stop.stop_requested()) {
                Sleep(10);
                UINT32 size = 0;
                if (!ok(capture->GetNextPacketSize(&size), "capture packet size")) break;
                while (size > 0) {
                    BYTE* data = nullptr;
                    UINT32 got = 0;
                    DWORD flags = 0;
                    if (!ok(capture->GetBuffer(&data, &got, &flags, nullptr, nullptr), "capture buffer")) { size = 0; break; }
                    if (flags & AUDCLNT_BUFFERFLAGS_SILENT) pending.insert(pending.end(), got, 0);
                    else pending.insert(pending.end(), reinterpret_cast<int16_t*>(data), reinterpret_cast<int16_t*>(data) + got);
                    capture->ReleaseBuffer(got);
                    if (!ok(capture->GetNextPacketSize(&size), "capture packet size")) size = 0;
                }
                size_t off = 0;
                while (pending.size() - off >= kFrameSamples) {
                    if (onMic) onMic(pending.data() + off, kFrameSamples);
                    off += kFrameSamples;
                }
                pending.erase(pending.begin(), pending.begin() + off);
            }
            client->Stop();
        }
    }
    if (SUCCEEDED(init)) CoUninitialize();
}
} // namespace tv
