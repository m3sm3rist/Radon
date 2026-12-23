import AppKit
import Foundation

@MainActor
enum RadonSound {
    private static let sampleRate: Double = 44100
    private static var active: NSSound?
    private static let connectedWAV: Data = makeWAV(samples: synthesizeGeiger())
    private static let failedWAV: Data = makeWAV(samples: synthesizeMorseSOS())

    static func playConnected() {
        play(connectedWAV)
    }

    static func playFailed() {
        play(failedWAV)
    }

    static func stop() {
        active?.stop()
        active = nil
    }

    private static func play(_ data: Data) {
        stop()
        guard let sound = NSSound(data: data) else { return }
        sound.volume = 0.55
        active = sound
        sound.play()
    }

    /// Short, warm, tactile Geiger-Müller click burst (~0.72 s).
    private static func synthesizeGeiger() -> [Int16] {
        let totalSamples = Int(sampleRate * 0.74)
        var mix = [Double](repeating: 0, count: totalSamples)
        // Organic Poisson-like spacing that gently settles down.
        let events: [(time: Double, amp: Double, pitch: Double)] = [
            (0.015, 0.24, 1.00),
            (0.072, 0.19, 1.12),
            (0.118, 0.27, 0.94),
            (0.195, 0.22, 1.08),
            (0.248, 0.17, 1.18),
            (0.325, 0.26, 0.97),
            (0.435, 0.21, 1.05),
            (0.575, 0.18, 0.92)
        ]
        let clickLength = Int(sampleRate * 0.008) // 8 ms per click
        for event in events {
            let start = Int(event.time * sampleRate)
            let f1 = 1580.0 * event.pitch
            let f2 = 2420.0 * event.pitch
            let attack = 0.00035
            let decay = 0.00125
            for i in 0..<clickLength {
                let idx = start + i
                guard idx < totalSamples else { break }
                let t = Double(i) / sampleRate
                let env = min(1.0, t / attack) * exp(-t / decay)
                let wave = 0.68 * sin(2.0 * .pi * f1 * t) + 0.32 * sin(2.0 * .pi * f2 * t)
                mix[idx] += event.amp * env * wave
            }
        }
        return quantize(mix)
    }

    /// Soft, warm dosimeter Morse SOS (... --- ...) at 660 Hz with smooth envelopes.
    private static func synthesizeMorseSOS() -> [Int16] {
        let dot = 0.062
        let dash = dot * 3
        let intra = 0.055
        let inter = 0.125
        let pattern: [[Double]] = [
            [dot, dot, dot],
            [dash, dash, dash],
            [dot, dot, dot]
        ]

        var cursor = 0.02
        var segments: [(start: Double, duration: Double)] = []
        for (letterIndex, letter) in pattern.enumerated() {
            for (symIndex, dur) in letter.enumerated() {
                segments.append((cursor, dur))
                cursor += dur
                if symIndex + 1 < letter.count { cursor += intra }
            }
            if letterIndex + 1 < pattern.count { cursor += inter }
        }
        let totalSamples = Int((cursor + 0.06) * sampleRate)
        var mix = [Double](repeating: 0, count: totalSamples)
        let f1 = 660.0
        let f2 = 1320.0
        let ramp = 0.010 // 10 ms raised-cosine ramp prevents clicks
        let amplitude = 0.15

        for seg in segments {
            let start = Int(seg.start * sampleRate)
            let count = Int(seg.duration * sampleRate)
            for i in 0..<count {
                let idx = start + i
                guard idx < totalSamples else { break }
                let t = Double(i) / sampleRate
                let remaining = seg.duration - t
                var env = 1.0
                if t < ramp {
                    env = 0.5 * (1.0 - cos(.pi * t / ramp))
                } else if remaining < ramp {
                    env = 0.5 * (1.0 - cos(.pi * max(0.0, remaining) / ramp))
                }
                let tone = 0.88 * sin(2.0 * .pi * f1 * t) + 0.12 * sin(2.0 * .pi * f2 * t)
                mix[idx] += amplitude * env * tone
            }
        }
        return quantize(mix)
    }

    private static func quantize(_ samples: [Double]) -> [Int16] {
        samples.map { value in
            let clamped = max(-0.98, min(0.98, value))
            return Int16((clamped * Double(Int16.max)).rounded())
        }
    }

    private static func makeWAV(samples: [Int16]) -> Data {
        let dataBytes = UInt32(samples.count * 2)
        let rate = UInt32(sampleRate)
        let byteRate = rate * 2
        var wav = Data(capacity: 44 + Int(dataBytes))
        wav.append(contentsOf: "RIFF".utf8)
        appendLE(&wav, UInt32(36) + dataBytes)
        wav.append(contentsOf: "WAVEfmt ".utf8)
        appendLE(&wav, UInt32(16))        // PCM chunk size
        appendLE(&wav, UInt16(1))         // PCM format
        appendLE(&wav, UInt16(1))         // Mono
        appendLE(&wav, rate)
        appendLE(&wav, byteRate)
        appendLE(&wav, UInt16(2))         // Block align
        appendLE(&wav, UInt16(16))        // Bits per sample
        wav.append(contentsOf: "data".utf8)
        appendLE(&wav, dataBytes)
        for sample in samples {
            appendLE(&wav, UInt16(bitPattern: sample))
        }
        return wav
    }

    private static func appendLE<T: FixedWidthInteger>(_ data: inout Data, _ value: T) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
    }
}
