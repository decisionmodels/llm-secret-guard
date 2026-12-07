"""Stage-0 filter: hashed char n-gram logistic regression (numpy only, ~0.3 ms per candidate).

Candidates it is very sure are NOT secrets skip the transformer. Trained offline on the same synthetic candidate data as the model.
"""
from __future__ import annotations

import os
import zlib

import numpy as np

DIM = 1 << 18


def feats(window: str) -> dict:
    span = window.split("[[ ", 1)[-1].rsplit(" ]]", 1)[0]
    out: dict[int, float] = {}
    for tag, text, ns in (("w", window, (2, 3, 4, 5)), ("s", span, (1, 2, 3))):
        for n in ns:
            for i in range(max(len(text) - n + 1, 0)):
                h = zlib.crc32((tag + str(n) + text[i:i + n]).encode()) & (DIM - 1)
                out[h] = out.get(h, 0.0) + 1.0
    # sublinear tf + l2 norm
    for k in out:
        out[k] = 1.0 + np.log(out[k])
    norm = np.sqrt(sum(v * v for v in out.values())) or 1.0
    return {k: v / norm for k, v in out.items()}


class Prefilter:
    def __init__(self, path: str | None):
        self.ok = bool(path and os.path.exists(path))
        if self.ok:
            z = np.load(path)
            self.w, self.b, self.lo = z["w"], float(z["b"]), float(z["lo"])

    def prob(self, window: str) -> float:
        f = feats(window)
        z = self.b + sum(self.w[k] * v for k, v in f.items())
        return float(1.0 / (1.0 + np.exp(-z)))

    def skip(self, window: str) -> bool:
        return self.ok and self.prob(window) < self.lo
