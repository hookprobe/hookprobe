# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The instrument behind film_sound.py: a tape, a few voices, one room, and the loudness that the platforms measure.

It runs inside Blender's Python, which brings numpy. No recording and no library: every sound is calculated.
"""
import wave

import numpy as np

RATE = 48000
D = 73.416                                               # D2, the root of everything


def note(steps: float) -> float:
    """So many half steps above the root, in Hz."""
    return D * 2 ** (steps / 12)


def struck(freq, length, bright=1.0, soft=0.004):
    """A struck note: clear, short in the high tones, long in the low one."""
    t = np.arange(int(RATE * length)) / RATE
    tone = sum(a * np.exp(-t * d / length) * np.sin(2 * np.pi * freq * k * t) for k, a, d in ((1, 1, 4), (2, 0.35 * bright, 7), (3.01, 0.16 * bright, 11), (5.4, 0.05 * bright, 20)))
    return tone * np.minimum(1, t / soft) * np.minimum(1, (length - t) / 0.05)


class Tape:
    def __init__(self, seconds, seed):
        self.seconds, self.len = seconds, int(RATE * seconds)
        self.t = np.arange(self.len) / RATE
        self.rng = np.random.default_rng(seed)
        self.dry, self.wet = np.zeros((self.len, 2)), np.zeros((self.len, 2))

    def curve(self, *points):
        """A line through (second, level) points."""
        at, level = zip(*points)
        return np.interp(self.t, at, level)

    def band(self, low, high, seed):
        """Quiet air between two frequencies."""
        spec = np.fft.rfft(np.random.default_rng(seed).standard_normal(self.len))
        f = np.fft.rfftfreq(self.len, 1 / RATE)
        spec *= 1 / (1 + (low / np.maximum(f, 1)) ** 4) / (1 + (f / high) ** 4)
        out = np.fft.irfft(spec, self.len)
        return out / np.abs(out).max()

    def lay(self, sound, at, level, side=0.0, room=0.4):
        """Put a sound on the tape: when, how loud, where from left (-1) to right (1), and how much of the room it gets."""
        i = int(at * RATE)
        n = min(len(sound), self.len - i)
        if n <= 0:
            return
        pan = np.array([np.cos((side + 1) * np.pi / 4), np.sin((side + 1) * np.pi / 4)]) * level
        self.dry[i:i + n] += sound[:n, None] * pan * (1 - room)
        self.wet[i:i + n] += sound[:n, None] * pan * room

    def pad(self, steps, a, b, rise, fall, level, wide=0.6):
        """A held tone of two slightly different voices, one to each side."""
        t = self.t[int(a * RATE):int(min(b, self.seconds) * RATE)] - a
        env = np.minimum(1, t / rise) ** 1.5 * np.minimum(1, np.maximum(0, (b - a - t)) / fall)
        for side, off in ((-wide, 0.9982), (wide, 1.0018)):
            f = note(steps) * off
            self.lay(env * sum(np.sin(2 * np.pi * f * k * t + k) * w for k, w in ((1, 1), (2, 0.28), (3, 0.10), (4, 0.04))), a, level, side, 0.5)

    def rub(self, level):
        """The shadow: two low tones that rub against each other, with enough above them for a phone to play."""
        t = self.t
        self.lay(np.tanh(2.2 * (np.sin(2 * np.pi * note(-11.9) * 2 * t) + np.sin(2 * np.pi * note(-11) * 2 * t))) * 0.5 * level, 0, 1, 0, 0.3)

    def mixed(self):
        """Everything together in one room: two seconds of falling air, different on each side."""
        n = int(RATE * 2.4)
        fall = np.exp(-np.arange(n) / RATE * 2.9)[:, None] * np.random.default_rng(11).standard_normal((n, 2))
        size = 1 << (self.len + n).bit_length()
        f = np.fft.rfftfreq(size, 1 / RATE)
        shape = 1 / (1 + (f / 5200) ** 2) / (1 + (160 / np.maximum(f, 1)) ** 2)
        room = np.stack([np.fft.irfft(np.fft.rfft(self.wet[:, c], size) * np.fft.rfft(fall[:, c], size) * shape, size)[:self.len] for c in (0, 1)], 1)
        return self.dry + self.wet * 0.35 + room * 0.055

    def save(self, path, goal, ceiling, early=0, gain=None):
        """As loud as wanted; what is too high is rounded, not cut. Returns loudness and peak."""
        mix = self.mixed()
        if gain is not None:
            mix *= gain[:, None]
        mix *= np.minimum(1, (self.seconds - self.t) / 0.8)[:, None] * np.minimum(1, self.t / 0.02)[:, None]
        for _ in range(6):
            mix *= 10 ** ((goal - loudness(mix)) / 20)
            top = 10 ** ((ceiling - 0.3) / 20)
            over = np.abs(mix) > 0.7 * top
            mix = np.where(over, np.sign(mix) * top * (0.7 + 0.3 * np.tanh((np.abs(mix) / top - 0.7) / 0.3)), mix)
        mix = np.concatenate([mix[early:], np.zeros((early, 2))])          # the encoder puts this many empty samples in front
        with wave.open(path, "wb") as w:
            w.setnchannels(2)
            w.setsampwidth(2)
            w.setframerate(RATE)
            w.writeframes((np.clip(mix + self.rng.uniform(-0.5, 0.5, mix.shape) / 32768, -1, 1) * 32767).astype("<i2").tobytes())
        return loudness(mix), peak(mix)


def loudness(x):
    """Integrated loudness, ITU-R BS.1770-4, in LUFS."""
    f = np.fft.rfftfreq(len(x), 1 / RATE)
    z = np.exp(-2j * np.pi * f / RATE)

    def section(b, a):
        return (b[0] + b[1] * z + b[2] * z * z) / (1 + a[0] * z + a[1] * z * z)
    k = section((1.53512485958697, -2.69169618940638, 1.19839281085285), (-1.69065929318241, 0.73248077421585)) * section((1.0, -2.0, 1.0), (-1.99004745483398, 0.99007225036621))
    y = np.stack([np.fft.irfft(np.fft.rfft(x[:, c]) * k, len(x)) for c in (0, 1)], 1)
    hop, block = int(0.1 * RATE), int(0.4 * RATE)
    power = np.array([(y[i:i + block] ** 2).mean(0).sum() for i in range(0, len(y) - block + 1, hop)])
    level = -0.691 + 10 * np.log10(np.maximum(power, 1e-12))
    power = power[level > -70]
    gate = -0.691 + 10 * np.log10(power.mean()) - 10
    return -0.691 + 10 * np.log10(power[-0.691 + 10 * np.log10(power) > gate].mean())


def peak(x):
    """The highest point between the samples, in dB: four times as many samples."""
    spec = np.fft.rfft(x, axis=0)
    more = np.fft.irfft(np.concatenate([spec, np.zeros((len(x) * 3 // 2, 2))]), len(x) * 4, axis=0) * 4
    return 20 * np.log10(np.abs(more).max())
