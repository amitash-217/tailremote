import AVFoundation
import Foundation

/// Two-way voice over the data channel: 16 kHz mono PCM16 frames `[0xA1, 0x01, ...samples]`.
/// Plays viewer audio on the default output and captures the default microphone while started.
@MainActor
final class VoiceBridge {
    static let tag: UInt8 = 0xA1
    private static let frameSamples = 512

    private let engine = AVAudioEngine()
    private let player = AVAudioPlayerNode()
    private let playFormat = AVAudioFormat(commonFormat: .pcmFormatFloat32, sampleRate: 16_000, channels: 1, interleaved: false)!
    private let wireFormat = AVAudioFormat(commonFormat: .pcmFormatInt16, sampleRate: 16_000, channels: 1, interleaved: true)!
    private var running = false
    private let send: @MainActor (Data) -> Void

    init(send: @escaping @MainActor (Data) -> Void) {
        self.send = send
    }

    func start() {
        guard !running else { return }
        AVCaptureDevice.requestAccess(for: .audio) { [weak self] granted in
            Task { @MainActor in
                guard let self, !self.running else { return }
                self.running = true
                self.configure(captureMic: granted)
            }
        }
    }

    func stop() {
        guard running else { return }
        running = false
        engine.inputNode.removeTap(onBus: 0)
        player.stop()
        engine.stop()
        engine.detach(player)
    }

    /// Viewer microphone frame -> speakers.
    func play(_ data: Data) {
        guard running, data.count > 2, data.first == Self.tag else { return }
        let samples = (data.count - 2) / 2
        guard let buffer = AVAudioPCMBuffer(pcmFormat: playFormat, frameCapacity: AVAudioFrameCount(samples)) else { return }
        buffer.frameLength = AVAudioFrameCount(samples)
        let out = buffer.floatChannelData![0]
        data.withUnsafeBytes { raw in
            let src = raw.baseAddress!.advanced(by: 2)
            for i in 0..<samples {
                let v = src.loadUnaligned(fromByteOffset: i * 2, as: Int16.self)
                out[i] = Float(Int16(littleEndian: v)) / 32768.0
            }
        }
        player.scheduleBuffer(buffer, completionHandler: nil)
        if !player.isPlaying { player.play() }
    }

    private func configure(captureMic: Bool) {
        engine.attach(player)
        engine.connect(player, to: engine.mainMixerNode, format: playFormat)
        if captureMic { installMicTap() }
        do {
            try engine.start()
            player.play()
        } catch {
            NSLog("TailRemote voice: engine start failed: %@", error.localizedDescription)
            running = false
        }
    }

    private func installMicTap() {
        let input = engine.inputNode
        let inFormat = input.inputFormat(forBus: 0)
        guard inFormat.sampleRate > 0, let converter = AVAudioConverter(from: inFormat, to: wireFormat) else { return }
        let frames = Self.frameSamples
        let send = self.send
        let wire = wireFormat
        var pending = Data()
        input.installTap(onBus: 0, bufferSize: 1024, format: inFormat) { buffer, _ in
            let ratio = wire.sampleRate / inFormat.sampleRate
            let capacity = AVAudioFrameCount(Double(buffer.frameLength) * ratio) + 16
            guard let out = AVAudioPCMBuffer(pcmFormat: wire, frameCapacity: capacity) else { return }
            var fed = false
            var error: NSError?
            converter.convert(to: out, error: &error) { _, status in
                if fed { status.pointee = .noDataNow; return nil }
                fed = true
                status.pointee = .haveData
                return buffer
            }
            guard error == nil, out.frameLength > 0, let samples = out.int16ChannelData?[0] else { return }
            pending.append(Data(bytes: samples, count: Int(out.frameLength) * 2))
            while pending.count >= frames * 2 {
                var frame = Data([VoiceBridge.tag, 1])
                frame.append(pending.prefix(frames * 2))
                pending.removeFirst(frames * 2)
                Task { @MainActor in send(frame) }
            }
        }
    }
}
