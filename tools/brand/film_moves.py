# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""How things move in our films: as if they had weight. Numbers only, nothing is drawn here.

A hand, a head and a camera on a good arm move with the least jerk: they never start, stop or turn at once. What falls gets
faster. What is hit gives way a little and comes back, once: nothing of ours bounces. A film uses these and no others, and the sound takes its moments
from the same numbers (film_journey.py writes them down, film_sound.py reads them). Needs numpy, which Blender brings.
"""
import numpy as np


def soft(x):
    """For light and colour: in and out."""
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


def between(t, a, b):
    return soft((np.asarray(t, dtype=float) - a) / (b - a))


def out(x, p=3.0):
    """Fast first, then calm: the brand's enter curve, near enough for numbers."""
    return 1 - (1 - np.clip(x, 0, 1)) ** p


def lerp(a, b, k):
    return a + (b - a) * k


def move(x):
    """For everything that changes its place: the movement with the least jerk from standing to standing."""
    x = np.clip(x, 0, 1)
    return x ** 3 * (10 - 15 * x + 6 * x * x)


def travel(t, a, b):
    return move((np.asarray(t, dtype=float) - a) / (b - a))


def arrive(t, at, takes=0.3):
    """Something appears: at once and quickly, and then it settles. It never goes too far, so nothing bounces."""
    s = np.maximum(np.asarray(t, dtype=float) - at, 0) / takes * 6.6
    return 1 - (1 + 0.35 * s) * np.exp(-s) * (s < 40)


def give(t, at, soon=0.05):
    """What is hit gives way and comes back to its place, once: 0, then 1 after `soon` seconds, and 0 again. It does not swing."""
    s = np.maximum(np.asarray(t, dtype=float) - at, 0) / soon
    return s * np.exp(1 - s)


def latch(t, a, b):
    """A ring that closes: it starts slowly and is shut at b, at once. That is the moment one hears."""
    return np.clip((np.asarray(t, dtype=float) - a) / (b - a), 0, 1) ** 2.2


def fall(t, start, end):
    """From one (time, height) to another, a little faster all the time. It has its own speed at the start."""
    (t0, z0), (t1, z1) = start, end
    s = np.clip((np.asarray(t, dtype=float) - t0) / (t1 - t0), 0, 1)
    return z0 + (z1 - z0) * (0.45 * s + 0.55 * s * s)


def brake(z, stop, over=1.1):
    """What comes down and is held stops as if in something soft, and not at a wall."""
    return stop + over * np.logaddexp(0, (np.asarray(z, dtype=float) - stop) / over)


class Glide:
    """A path through points as something heavy would take it: near each point, and with the least jerk on the way.

    `heavy` is in seconds: whatever would change faster than this is rounded. `exact` lists the times where the path has to
    be in its place and at rest (a cut from ring to ring, the last picture); from `still` on it does not move at all."""

    def __init__(self, times, rows, heavy=0.4, exact=(), still=None, rate=60, through=()):
        times, rows = np.asarray(times, dtype=float), np.asarray(rows, dtype=float)
        rows = rows[:, None] if rows.ndim == 1 else rows
        self.t0, self.rate = times[0], rate
        n = int(round((times[-1] - times[0]) * rate)) + 1
        t = times[0] + np.arange(n) / rate
        want = self.monotone(times, rows, t)
        w = np.ones(n)
        for e in exact:                                  # three samples: the place, and no speed
            i = int(round((e - times[0]) * rate))
            w[max(0, i - 1):i + 2] = 1e7
            want[max(0, i - 1):i + 2] = want[min(max(i, 0), n - 1)]
        for e in through:                                # the place only
            w[min(n - 1, int(round((e - times[0]) * rate)))] = 1e7
        if still is not None:
            w[t >= still - 1e-6] = 1e7
        d = np.diff(np.eye(n), 3, axis=0) if n > 3 else np.zeros((1, n))
        self.p = np.linalg.solve(np.diag(w) + (heavy * rate) ** 6 * d.T @ d, w[:, None] * want)

    @staticmethod
    def monotone(times, rows, t):
        """Through the points without passing them: the first idea of the path."""
        h, m = np.diff(times), np.zeros_like(rows)
        slope = np.diff(rows, axis=0) / h[:, None]
        if len(times) > 2:
            a, b = slope[:-1], slope[1:]
            m[1:-1] = np.where(a * b > 0, 2 * a * b / np.where(a + b == 0, 1, a + b), 0)
        m[0], m[-1] = slope[0], slope[-1]
        i = np.clip(np.searchsorted(times, t, side="right") - 1, 0, len(times) - 2)
        s, k = ((t - times[i]) / h[i])[:, None], h[i][:, None]
        return (2 * s ** 3 - 3 * s * s + 1) * rows[i] + (s ** 3 - 2 * s * s + s) * k * m[i] + (3 * s * s - 2 * s ** 3) * rows[i + 1] + (s ** 3 - s * s) * k * m[i + 1]

    def __call__(self, t):
        """The place at a time, also between two samples: the blur of a picture needs it."""
        x = np.clip((np.asarray(t, dtype=float) - self.t0) * self.rate, 0, len(self.p) - 1)
        i = np.minimum(x.astype(int), len(self.p) - 2) if x.ndim else min(int(x), len(self.p) - 2)
        s = (x - i)[..., None] if np.ndim(x) else x - i
        last = len(self.p) - 1
        a, b, c, d = (self.p[np.clip(i + k, 0, last)] for k in (-1, 0, 1, 2))
        return b + 0.5 * s * (c - a + s * (2 * a - 5 * b + 4 * c - d + s * (3 * (b - c) + d - a)))


def when(path, value, a, b, rate=600):
    """The first time between a and b that a path passes a value, from either side."""
    t = np.linspace(a, b, int((b - a) * rate) + 1)
    y = np.array([float(path(x)) for x in t]) - value
    i = np.nonzero((y[:-1] <= 0) & (y[1:] > 0) | (y[:-1] >= 0) & (y[1:] < 0))[0]
    if not len(i):
        raise ValueError(f"never at {value} between {a} and {b}")
    return float(t[i[0]] + (t[i[0] + 1] - t[i[0]]) * y[i[0]] / (y[i[0]] - y[i[0] + 1]))
