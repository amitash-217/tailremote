#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>

namespace tv {
// Two-way voice over the data channel: 16 kHz mono PCM16. Plays viewer audio on the default
// speaker and captures the default microphone (host mic -> viewer) while started.
class Voice {
public:
    using SendCallback = std::function<void(const int16_t* samples, size_t count)>;
    static constexpr size_t kFrameSamples = 512;

    ~Voice() { stop(); }
    void start(SendCallback onMic);
    void stop();
    void push(const uint8_t* pcm, size_t bytes);
    bool running() const { return running_.load(std::memory_order_relaxed); }

private:
    void renderLoop(std::stop_token stop);
    void captureLoop(std::stop_token stop, SendCallback onMic);

    std::jthread renderThread_;
    std::jthread captureThread_;
    std::atomic_bool running_{false};
    std::mutex mutex_;
    std::deque<int16_t> ring_;
};
} // namespace tv
