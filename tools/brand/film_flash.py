# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""How often a film flashes (WCAG 2.2, general flash). film_measure.py feeds it one picture after the other; it needs numpy and no
Blender, so its rule can be tested everywhere. More than three flashes in a second can hurt people."""
import numpy as np


class Flashes:
    """The light of each place goes up or down by a tenth of white, where the darker state is below 0.8, and back again."""

    def __init__(self):
        self.extreme, self.way, self.turns = None, None, []      # turns: where the light turned, and by enough to be seen as a flash

    def see(self, here):
        if self.extreme is None:
            self.extreme, self.way = here.copy(), np.zeros(here.shape, np.int8)
        step = here - self.extreme
        up, down = (step >= 0.1) & (self.extreme < 0.8), (step <= -0.1) & (here < 0.8)
        # a place that was quiet has no way yet: its first change is a turn too, or the first flash of a film counts as half a one
        self.turns.append((up & (self.way <= 0)) | (down & (self.way >= 0)))
        self.way = np.where(up, 1, np.where(down, -1, self.way)).astype(np.int8)
        follow = up | down | ((self.way > 0) & (here > self.extreme)) | ((self.way < 0) & (here < self.extreme)) | (self.way == 0) & (np.abs(step) < 0.02)
        self.extreme = np.where(follow, here, self.extreme)

    def most(self, fps):
        """(the most flashes within one second, the second at which it begins). Two turns in the same place are one flash. It counts where
        a quarter of a field flashes, and a field is a third of the picture wide and high (WCAG 2.2: 341 by 256 points of a screen of
        1024 by 768)."""
        shape, count = self.turns[0].shape, len(self.turns)
        run = np.cumsum(np.concatenate([np.zeros((1, *shape), np.int32), np.array(self.turns)]), 0)
        fh, fw = (max(1, round(v / 3)) for v in shape)

        def seen(often):
            """The largest number of flashes that a quarter of some field shows."""
            n = 0
            while n < often.max():
                total = np.pad(np.cumsum(np.cumsum(often > n, 0), 1), ((1, 0), (1, 0)))
                if (total[fh:, fw:] - total[:-fh, fw:] - total[fh:, :-fw] + total[:-fh, :-fw]).max() < fh * fw / 4:
                    break
                n += 1
            return n

        flashes = [seen((run[min(count, i + fps)] - run[i]) // 2) for i in range(count)]
        return max(flashes), int(np.argmax(flashes)) / fps
